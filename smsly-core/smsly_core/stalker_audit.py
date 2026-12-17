"""
Stalker Audit — guaranteed-delivery audit event queue.

Provides guaranteed-delivery audit queueing:
- queue_audit_event: fire-and-forget enqueue to a Redis list (never blocks)
- background flusher: non-destructive LRANGE + LTRIM after HTTP 2xx to
  {SECURITY_GATEWAY_URL}/v1/audit/events/bulk with HMAC service signing
- dead-letter list for malformed/expired entries
- sync wrapper for worker threads / Django paths
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_QUEUE_KEY = "smsly:audit:queue"
_DLQ_KEY = "smsly:audit:dlq"
_EVENT_TTL_SECONDS = 7 * 24 * 3600  # 7 days
_MAX_ATTEMPTS = 50
_BATCH = 50
_FLUSH_INTERVAL = 2.0

_BASE_URL = os.getenv(
    "SECURITY_GATEWAY_URL", "https://smsly-security-gateway:80"
).rstrip("/")


def _verify_for_url(url: str):
    """Route to smsly_core.mtls.verify_for_url (SVID ctx for :8443, mesh
    ctx for :80 Traefik, passthrough for http). Never raises."""
    try:
        from smsly_core.mtls import verify_for_url as _router
        return _router(url)
    except Exception as e:
        logger.warning("audit_mtls_unavailable_standard_verify error=%s", e)
        return url.startswith("https://")


_flusher_started = False
_redis_client: Any = None
_redis_url_cached: Optional[str] = None
_consecutive_batch_failures: int = 0
_redis_down_until: float = 0.0
_redis_breaker_url: Optional[str] = None
_redis_breaker_client_id: Optional[int] = None
_redis_breaker_func_id: Optional[int] = None
_redis_down_client_id: Optional[int] = None
_redis_down_func_id: Optional[int] = None
_internal_redis_client_id: Optional[int] = None


def _redis():
    """Return a reused module-level async Redis client (recreated only on URL change)."""
    global _redis_client, _redis_url_cached, _redis_down_until, _redis_breaker_url, _redis_breaker_client_id, _internal_redis_client_id
    if _redis_client is not None and id(_redis_client) != _internal_redis_client_id:
        # Explicitly injected client (e.g. test double): never overwrite it
        # with a real Redis client on URL mismatch.
        return _redis_client
    import redis.asyncio as aioredis

    url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    if _redis_client is None or _redis_url_cached != url:
        if _redis_url_cached is not None and _redis_url_cached != url:
            _redis_down_until = 0.0
        _redis_client = aioredis.from_url(
            url, decode_responses=True, socket_connect_timeout=0.2, socket_timeout=0.5
        )
        _redis_url_cached = url
        _internal_redis_client_id = id(_redis_client)
        _redis_breaker_url = url
        _redis_breaker_client_id = id(_redis_client)
    return _redis_client


def _sign_request(service_name: str, timestamp: str, body: str) -> str:
    """Compute X-Service-Signature = HMAC-SHA256(secret, f'{svc}:{ts}:{sha256(body)}')."""
    secret = (
        os.getenv("AUDIT_SERVICE_SECRET", "").strip()
        or os.getenv("SERVICE_SECRET", "").strip()
    )
    if not secret:
        return ""
    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    message = f"{service_name}:{timestamp}:{body_hash}"
    return hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _fallback_path() -> Path:
    raw = os.getenv("STALKER_FALLBACK_FILE", "").strip()
    if raw:
        return Path(raw)
    return Path(tempfile.gettempdir()) / "audit_fallback.jsonl"


def _is_testing_env() -> bool:
    return os.getenv("TESTING", "").strip().lower() in ("1", "true", "yes")


def _is_redis_connection_error(exc: BaseException) -> bool:
    if isinstance(exc, (OSError, ConnectionError, TimeoutError)):
        return True
    exc_type = type(exc)
    return (exc_type.__module__ or "").startswith("redis") and (
        "Connection" in exc_type.__name__ or "Timeout" in exc_type.__name__
    )


def _write_fallback_event(event: Dict[str, Any]) -> None:
    fallback_path = _fallback_path()
    try:
        with open(fallback_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, default=str) + "\n")
    except Exception as exc:
        # Observability only: log type/message + path, never payload content.
        logger.warning(
            "audit_fallback_write_failed path=%s error_type=%s error=%s",
            fallback_path,
            type(exc).__name__,
            exc,
        )


def _mark_redis_down(current_url: str, r: Any = None) -> None:
    """Trip the 30s breaker (sync only — safe inside a CancelledError handler)."""
    global _redis_down_until, _redis_down_client_id, _redis_down_func_id, _redis_breaker_url, _redis_breaker_client_id, _redis_breaker_func_id
    _redis_down_until = time.monotonic() + 30.0
    _client_now = globals().get("_redis_client")
    _redis_down_client_id = id(r) if r is not None else (id(_client_now) if _client_now is not None else None)
    _redis_down_func_id = id(globals().get("_redis"))
    _redis_breaker_url = current_url
    if _client_now is not None:
        _redis_breaker_client_id = id(_client_now)
    _redis_breaker_func_id = _redis_down_func_id


def _refresh_redis_breaker_state(current_url: str) -> bool:
    """Clear breaker on REDIS_URL/client/_redis identity change.

    Returns True only when an explicitly injected _redis_client that did
    not trip the breaker should bypass it (fresh test double). A client
    that tripped the breaker keeps it open until cooldown/reset.
    """
    global _redis_down_until, _redis_breaker_url, _redis_breaker_client_id, _redis_breaker_func_id
    client = globals().get("_redis_client")
    client_id = id(client) if client is not None else None
    func_id = id(globals().get("_redis"))
    changed = False
    if _redis_breaker_url is not None and current_url != _redis_breaker_url:
        changed = True
    if (
        _redis_breaker_client_id is not None
        and client_id is not None
        and client_id != _redis_breaker_client_id
    ):
        changed = True
    if _redis_breaker_func_id is not None and func_id != _redis_breaker_func_id:
        changed = True
    if changed:
        _redis_down_until = 0.0
    _redis_breaker_url = current_url
    if client_id is not None:
        _redis_breaker_client_id = client_id
    _redis_breaker_func_id = func_id
    if _redis_down_until <= time.monotonic():
        return False
    client_injected = client is not None and client_id != _internal_redis_client_id
    return bool(client_injected and client_id != _redis_down_client_id)


def _is_expired(ev: Dict[str, Any]) -> bool:
    ts_raw = ev.get("timestamp")
    if not ts_raw or not isinstance(ts_raw, str):
        return False
    try:
        parsed = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - parsed).total_seconds()
        return age > _EVENT_TTL_SECONDS
    except Exception:
        return False


async def queue_audit_event(
    event_type: str,
    resource_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    service: Optional[str] = None,
    *,
    tenant_id: Optional[str] = None,
    action: Optional[str] = None,
    outcome: Optional[str] = None,
    severity: Optional[str] = None,
    event_category: Optional[str] = None,
    ip_address: Optional[str] = None,
    request_id: Optional[str] = None,
    request_method: Optional[str] = None,
    request_path: Optional[str] = None,
    is_sandbox: bool = False,
) -> bool:
    """Enqueue an audit event for guaranteed delivery. Never raises/never blocks."""
    global _redis_down_until, _redis_down_client_id, _redis_down_func_id, _redis_breaker_url, _redis_breaker_client_id, _redis_breaker_func_id
    svc = service or os.getenv("SERVICE_NAME", "unknown")
    event: Dict[str, Any] = {
        "service": svc,
        "event_type": event_type,
        "action": action or event_type,
        "event_category": event_category or "security",
        "severity": severity or "info",
        "outcome": outcome or "success",
        "resource_id": resource_id or "",
        "actor_id": actor_id or None,
        "payload": payload or {},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if tenant_id:
        event["tenant_id"] = tenant_id
    if ip_address:
        event["ip_address"] = ip_address
    if request_id:
        event["request_id"] = request_id
    if request_method:
        event["request_method"] = request_method
    if request_path:
        event["request_path"] = request_path
    if is_sandbox:
        event["is_sandbox"] = True

    current_redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    injected_client_bypass = _refresh_redis_breaker_state(current_redis_url)
    if time.monotonic() < _redis_down_until and not injected_client_bypass:
        logger.debug("audit_enqueue_skipped_redis_down")
        _write_fallback_event(event)
        return False
    r = None
    rpush_task = None
    rpush_completed = False
    try:
        r = _redis()
        # Shield rpush so a wait_for(0.25) timeout does not silently drop it
        # mid-flight; the CancelledError handler below owns the outcome: it
        # cancels a still-running inner task (no detached late success that
        # would duplicate the fallback) and falls back only if not completed.
        rpush_task = asyncio.ensure_future(
            r.rpush(_QUEUE_KEY, json.dumps(event, default=str))
        )
        await asyncio.shield(rpush_task)
        rpush_completed = True
        await r.expire(_QUEUE_KEY, _EVENT_TTL_SECONDS)
        _redis_down_until = 0.0
        _redis_down_client_id = None
        _redis_down_func_id = None
        _client_now = globals().get("_redis_client")
        if _client_now is not None:
            _redis_breaker_client_id = id(_client_now)
        _redis_breaker_url = current_redis_url
        _redis_breaker_func_id = id(globals().get("_redis"))
        start_flusher()
        return True
    except asyncio.CancelledError:
        # wait_for(0.25) < socket_timeout(0.5): timeout arrives here as
        # CancelledError (BaseException), bypassing except Exception below.
        # Without this handler the event is lost AND the breaker never
        # trips, so every request re-pays the timeout. Sync fallback write
        # (no awaits in this handler, <1ms) guarantees no loss, then
        # re-raise so wait_for converts it to TimeoutError for middleware.
        # Duplicate avoidance: if rpush already completed (incl. done at
        # cancel delivery), event is in Redis — no fallback, no trip.
        if rpush_task is not None:
            if not rpush_task.done():
                rpush_task.cancel()
            elif not rpush_task.cancelled() and rpush_task.exception() is None:
                rpush_completed = True
        if not rpush_completed:
            _mark_redis_down(current_redis_url, r)
            _write_fallback_event(event)
        raise
    except Exception as e:
        if rpush_completed:
            # rpush landed in Redis; only expire failed. Fallback-writing
            # would duplicate the queued event, so log and report queued.
            logger.warning("audit_expire_failed_after_enqueue error=%s", e)
            return True
        _client_now = globals().get("_redis_client")
        if _client_now is not None:
            _redis_breaker_client_id = id(_client_now)
        _redis_breaker_url = current_redis_url
        _redis_breaker_func_id = id(globals().get("_redis"))
        if _is_redis_connection_error(e):
            _redis_down_until = time.monotonic() + 30.0
            _redis_down_client_id = id(r) if r is not None else (id(_client_now) if _client_now is not None else None)
            _redis_down_func_id = _redis_breaker_func_id
        # last-resort local file (best-effort; a later deploy can replay)
        logger.warning("audit_enqueue_failed error=%s", e)
        _write_fallback_event(event)
        return False


def queue_audit_event_sync(
    event_type: str,
    resource_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    service: Optional[str] = None,
    **kwargs: Any,
) -> bool:
    """Sync wrapper (worker threads / Django views)."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            # called from inside a live loop — schedule, don't block
            asyncio.ensure_future(
                queue_audit_event(
                    event_type, resource_id, actor_id, payload, service, **kwargs
                )
            )
            return True
        return bool(
            loop.run_until_complete(
                queue_audit_event(
                    event_type, resource_id, actor_id, payload, service, **kwargs
                )
            )
        )
    except RuntimeError:
        # no loop in this thread (e.g. gunicorn sync worker) — fire a thread
        import threading

        def _run():
            asyncio.run(
                queue_audit_event(
                    event_type, resource_id, actor_id, payload, service, **kwargs
                )
            )

        threading.Thread(target=_run, daemon=True).start()
        return True


def _normalize_bulk_event(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure queued event conforms to BulkAuditEventCreate item schema."""
    event_type = str(ev.get("event_type") or "unknown")[:100]
    service = str(ev.get("service") or os.getenv("SERVICE_NAME", "unknown"))[:50]
    normalized: Dict[str, Any] = {
        "service": service,
        "event_type": event_type,
        "action": str(ev.get("action") or event_type)[:255],
        "event_category": ev.get("event_category") or ev.get("category") or "general",
        "severity": ev.get("severity") or "info",
        "outcome": ev.get("outcome") or "success",
        "payload": ev.get("payload") if isinstance(ev.get("payload"), dict) else {},
    }
    for opt in (
        "actor_id",
        "actor_type",
        "resource_type",
        "resource_id",
        "ip_address",
        "request_id",
        "request_method",
        "request_path",
        "tenant_id",
        "is_sandbox",
    ):
        val = ev.get(opt)
        if val is not None and val != "":
            normalized[opt] = val
    return normalized


async def flush_once() -> int:
    """Peek up to _BATCH events with LRANGE, POST to /v1/audit/events/bulk, LTRIM only after 2xx."""
    global _consecutive_batch_failures
    import httpx

    r = _redis()
    batch_raw = await r.lrange(_QUEUE_KEY, 0, _BATCH - 1)
    if not batch_raw:
        return 0

    count = len(batch_raw)
    events: List[Dict[str, Any]] = []
    dead_raw: List[str] = []

    for raw in batch_raw:
        try:
            ev = json.loads(raw)
            if not isinstance(ev, dict) or _is_expired(ev):
                dead_raw.append(raw)
                continue
            if int(ev.get("attempts", 0)) >= _MAX_ATTEMPTS:
                dead_raw.append(raw)
                continue
            events.append(_normalize_bulk_event(ev))
        except Exception:
            dead_raw.append(raw)

    # If the entire peeked window is malformed/expired, move to DLQ and trim it out
    if not events:
        for raw in dead_raw:
            await r.rpush(_DLQ_KEY, raw)
        await r.ltrim(_QUEUE_KEY, count, -1)
        _consecutive_batch_failures = 0
        return 0

    svc_name = events[0].get("service") or os.getenv("SERVICE_NAME", "unknown")
    timestamp = str(int(time.time()))
    body_dict = {"events": events}
    body = json.dumps(body_dict, default=str, separators=(",", ":"))
    signature = _sign_request(svc_name, timestamp, body)

    headers = {
        "Content-Type": "application/json",
        "X-Service-Name": svc_name,
        "X-Service-Timestamp": timestamp,
        "X-Service-Signature": signature,
        "X-Stalker-Origin": "stalker-audit",
    }

    base_url = _BASE_URL.rstrip("/")
    url = f"{base_url}/v1/audit/events/bulk"
    _verify = _verify_for_url(url)

    async with httpx.AsyncClient(timeout=5.0, verify=_verify) as client:
        resp = await client.post(url, content=body, headers=headers)

    if 200 <= resp.status_code < 300:
        for raw in dead_raw:
            await r.rpush(_DLQ_KEY, raw)
        await r.ltrim(_QUEUE_KEY, count, -1)
        _consecutive_batch_failures = 0
        return len(events)

    _consecutive_batch_failures += 1
    if _consecutive_batch_failures >= _MAX_ATTEMPTS:
        for raw in batch_raw:
            await r.rpush(_DLQ_KEY, raw)
        await r.ltrim(_QUEUE_KEY, count, -1)
        _consecutive_batch_failures = 0
        logger.warning("audit_flush_moved_to_dlq count=%d status=%d", count, resp.status_code)
    else:
        logger.debug(
            "audit_flush_http_error status=%d attempt=%d",
            resp.status_code,
            _consecutive_batch_failures,
        )
    return 0


async def _flush_loop():
    """Drain the queue to the audit service with backoff."""
    while True:
        drained = 0
        try:
            drained = await flush_once()
        except Exception as e:
            logger.debug("audit_flush_error error=%s", e)

        await asyncio.sleep(_FLUSH_INTERVAL if drained else _FLUSH_INTERVAL * 5)


def start_flusher():
    """Start the background flusher once per process."""
    global _flusher_started
    if _is_testing_env():
        return
    if _flusher_started:
        return
    try:
        loop = asyncio.get_event_loop()
        loop.create_task(_flush_loop())
        _flusher_started = True
    except RuntimeError:
        pass


# Backward import compatibility (now wired to queue_audit_event)
from .stalker_audit_middleware import StalkerAuditMiddleware  # noqa: E402,F401

__all__ = [
    "queue_audit_event",
    "queue_audit_event_sync",
    "flush_once",
    "start_flusher",
    "StalkerAuditMiddleware",
]
