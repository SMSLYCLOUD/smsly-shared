"""
Async HTTP Audit Client for Python Services.

Provides a resilient, batched audit client that talks directly to the
Audit Service via HTTP (Gateway-routed). Replaces the per-service HTTP clients
with a single shared implementation.

Features:
- Client-streaming batch ingestion (amortized latency)
- Circuit breaker with exponential backoff
- Local fallback buffer on transient failures
- Configurable fail-closed / fail-open per event
- HMAC request signing (for backward-compat HTTP proxy path)

Usage:
    from audit.integration.audit_client import get_audit_client

    client = get_audit_client()
    await client.start()

    await client.log(
        event_type="sms.sent",
        resource_id="msg_123",
        actor_id="user_456",
        category="messaging",
    )

    # Or batch manually
    await client.flush()

    # On shutdown
    await client.stop()
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Optional

import httpx

from .events import (
    AuditEvent,
    AuditEventBatch,
    Category,
    Outcome,
    Severity,
    make_event,
)

logger = logging.getLogger(__name__)

# ============================================================================
# Configuration
# ============================================================================

# Unified audit endpoint (single source). Set AUDIT_URL in Grid.
def _expand_port_templates(url: str, port: str) -> str:
    url = re.sub(r"\$\{PORT(?::-[^}]*)?\}", port, url)
    return url.replace("$PORT", port)


def _default_audit_url() -> str:
    # Direct-to-audit (Phase 4 SPIFFE mTLS via sidecar). Bulk endpoint.
    return "https://smsly-audit-log-service:8443/v1/audit/events/bulk"


def _resolve_audit_url() -> str:
    """Single source: AUDIT_URL. No fallback to split base+path."""
    default_url = _default_audit_url()
    raw = os.getenv("AUDIT_URL", default_url).strip() or default_url
    port = os.getenv("PORT", "8000").strip() or "8000"
    url = _expand_port_templates(raw, port)
    if re.search(r"\$\{?PORT|\bPORT\b", url):
        logger.warning("invalid_audit_url_template url=%s", raw)
        return default_url
    return url.rstrip("/")


AUDIT_URL = _resolve_audit_url()

SERVICE_NAME = os.getenv("SERVICE_NAME", "unknown-service")
SERVICE_SECRET = os.getenv("SERVICE_SECRET", "")


def _resolve_svid_paths() -> Optional[tuple[str, str, str]]:
    """Locate (cert, key, bundle) SVID paths, preferring per-service SPIFFE_SVID_DIR."""
    try:
        from smsly_core.mtls import _resolve_svid_files
        triple = _resolve_svid_files()
        if triple:
            return tuple(str(p) for p in triple)  # type: ignore[return-value]
    except Exception:
        pass

    env_dir = os.getenv("SPIFFE_SVID_DIR", "").strip()
    env_cert = os.getenv("SPIFFE_SVID_CERT_PATH", "").strip()
    env_key = os.getenv("SPIFFE_SVID_KEY_PATH", "").strip()
    env_bundle = os.getenv("SPIFFE_BUNDLE_PATH", "").strip()

    candidates: List[tuple[str, str, str]] = []
    if env_dir and os.path.normpath(env_dir) != os.path.normpath("/opt/spire/svids"):
        for c, k, b in (("cert.pem", "key.pem", "bundle.pem"), ("svid.0.pem", "svid.0.key", "bundle.0.pem")):
            candidates.append((os.path.join(env_dir, c), os.path.join(env_dir, k), os.path.join(env_dir, b)))
    if env_cert and env_key and env_bundle:
        candidates.append((env_cert, env_key, env_bundle))
    for d in (env_dir or "/opt/spire/svids", "/opt/spire/svids"):
        for c, k, b in (("cert.pem", "key.pem", "bundle.pem"), ("svid.0.pem", "svid.0.key", "bundle.0.pem")):
            candidates.append((os.path.join(d, c), os.path.join(d, k), os.path.join(d, b)))

    for triple in candidates:
        if all(os.path.isfile(p) for p in triple):
            return triple
    return None


def _svid_signature() -> Optional[tuple[tuple[str, int, int], ...]]:
    """Return stat signature (path, mtime_ns, size) for active SVID files."""
    paths = _resolve_svid_paths()
    if paths is None:
        return None
    try:
        return tuple((p, st.st_mtime_ns, st.st_size) for p in paths for st in (os.stat(p),))
    except OSError:
        return None


def _is_tls_cert_error(exc: BaseException) -> bool:
    """True when an httpx/SSL exception chain indicates an expired or mismatched SVID."""
    import ssl as _ssl
    cur: Optional[BaseException] = exc
    for _ in range(8):
        if cur is None:
            break
        if isinstance(cur, _ssl.SSLError):
            return True
        msg = (str(cur) or "").lower()
        if any(
            token in msg
            for token in (
                "certificate_verify_failed",
                "certificate has expired",
                "certificate expired",
                "unknown ca",
                "bad certificate",
                "tlsv1 alert",
                "ssl:",
            )
        ):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _svid_ssl_context():
    """SPIFFE client-cert context from fetched SVID files (stdlib only).

    Resolves valid SVIDs via smsly_core.mtls._resolve_svid_files() first so
    expired shared-volume leaf certs are skipped when valid SVIDs exist.
    """
    import ssl as _ssl
    resolved = _resolve_svid_paths()
    if resolved is None:
        return None
    cert, key, bundle = resolved
    try:
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_cert_chain(certfile=cert, keyfile=key)
        ctx.load_verify_locations(cafile=bundle)
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_REQUIRED
        ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
        return ctx
    except Exception as exc:
        logger.warning("svid_context_failed error=%s", exc)
        return None

# Tuning - tolerant parsing (Grid may inject false/empty for unset numerics)
def _env_int(key, default):
    try:
        return int(str(os.getenv(key, default)).strip() or default)
    except (ValueError, TypeError):
        return default

def _env_float(key, default):
    try:
        return float(str(os.getenv(key, default)).strip() or default)
    except (ValueError, TypeError):
        return default

BATCH_SIZE = _env_int("AUDIT_BATCH_SIZE", 50)
FLUSH_INTERVAL_S = _env_float("AUDIT_FLUSH_INTERVAL", 2.0)
BATCH_TIMEOUT_S = _env_float("AUDIT_BATCH_TIMEOUT", 5.0)
HTTP_TIMEOUT_S = _env_float("AUDIT_HTTP_TIMEOUT", _env_float("AUDIT_TIMEOUT", 8.0))
CIRCUIT_FAILURE_THRESHOLD = _env_int("AUDIT_CIRCUIT_THRESHOLD", 5)
CIRCUIT_RECOVERY_S = _env_float("AUDIT_CIRCUIT_RECOVERY", 30.0)

# Fail-closed env (production default: true)
# AUDIT_FAIL_CLOSED overrides per-service; falls back to environment-based default
_fail_closed_override = os.getenv("AUDIT_FAIL_CLOSED", "")
if _fail_closed_override:
    FAIL_CLOSED_DEFAULT = _fail_closed_override.lower() == "true"
else:
    _env = os.getenv("ENVIRONMENT", "development").lower()
    FAIL_CLOSED_DEFAULT = _env in ("production", "prod", "staging")

# Fallback buffer — Grid's gVisor is read-only at /var/log, so auto-fallback to /app/tmp if needed


def _resolve_fallback_dir():
    candidates = []
    raw = os.getenv("AUDIT_FALLBACK_DIR", "/app/tmp/audit_fallback")
    if raw.startswith("/var/log"):
        raw = "/app/tmp/audit_fallback"
    candidates.append(Path(raw))
    candidates.append(Path("/app/tmp/audit_fallback"))
    candidates.append(Path(tempfile.gettempdir()) / "smsly_audit_fallback")
    for p in candidates:
        try:
            p.mkdir(parents=True, exist_ok=True)
            test = p / ".writetest"
            test.touch(exist_ok=True)
            test.unlink(missing_ok=True)
            return p
        except Exception:
            continue
    return candidates[-1]


FALLBACK_DIR = _resolve_fallback_dir()
FALLBACK_FILE = FALLBACK_DIR / "audit_fallback.jsonl"
FALLBACK_MAX_BYTES = _env_int("AUDIT_FALLBACK_MAX_MB", 50) * 1024 * 1024


# ============================================================================
# Circuit Breaker
# ============================================================================

class CircuitBreaker:
    """Simple state-machine circuit breaker."""

    def __init__(
        self,
        failure_threshold: int = CIRCUIT_FAILURE_THRESHOLD,
        recovery_timeout: float = CIRCUIT_RECOVERY_S,
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self._failures = 0
        self._last_failure = 0.0
        self._state = "closed"  # closed | open | half_open

    @property
    def is_open(self) -> bool:
        if self._state == "closed":
            return False
        if self._state == "open":
            if time.monotonic() - self._last_failure >= self.recovery_timeout:
                self._state = "half_open"
                return False
            return True
        return False  # half_open — allow one attempt

    def record_success(self):
        self._failures = 0
        self._state = "closed"

    def record_failure(self):
        self._failures += 1
        self._last_failure = time.monotonic()
        if self._failures >= self.failure_threshold:
            self._state = "open"

    @property
    def state(self) -> str:
        return self._state


# ============================================================================
# Fallback Buffer
# ============================================================================

class FallbackBuffer:
    """Local JSONL buffer for events when Audit Service is unreachable.

    Disk is the source of truth (append-only JSONL); the in-memory deque is a
    working set loaded at startup. Popped events are only removed from disk
    AFTER the caller confirms successful send (ack), so a crash mid-replay
    re-sends at-least-once (audit events are idempotent via event_id).
    """

    MAX_REPLAY_FILE_BYTES = FALLBACK_MAX_BYTES  # 50MB cap, drop-oldest

    def __init__(self):
        try:
            FALLBACK_DIR.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
        self._queue: deque[dict] = deque()
        self._max_queue = 10_000
        self._replaying = False
        self._load_from_disk()

    def _load_from_disk(self):
        """Load previously buffered events from disk into memory at boot.

        Survives process restarts: events buffered before a crash/redeploy are
        replayed once the audit service is reachable again.
        """
        try:
            if FALLBACK_FILE.exists():
                with open(FALLBACK_FILE, "r") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            ev = json.loads(line)
                        except Exception:
                            continue  # corrupt line — skip
                        if len(self._queue) < self._max_queue:
                            self._queue.append(ev)
                size_kb = FALLBACK_FILE.stat().st_size // 1024
                logger.info(
                    "audit_fallback_reloaded events=%d file_kb=%d",
                    len(self._queue), size_kb,
                )
                # Rewrite the file as just the loaded events (dedupes partial
                # writes from prior runs and keeps file == queue)
                self._rewrite_disk()
        except Exception as e:
            logger.warning("audit_fallback_load_failed error=%s", str(e))

    def push(self, event: AuditEvent) -> bool:
        """Append event to fallback. Returns False if buffer full."""
        if len(self._queue) >= self._max_queue:
            logger.error("audit_fallback_buffer_full")
            return False
        ev_dict = event.model_dump(mode="json")
        self._queue.append(ev_dict)
        self._append_to_disk(ev_dict)
        return True

    def pop_batch(self, count: int) -> List[dict]:
        """Pop up to `count` events from the front of the queue (memory only).

        Caller MUST call ack_batch(events) after successful send, which
        removes them from disk. If not acked, they stay on disk and will be
        re-loaded on next boot.
        """
        batch = []
        while self._queue and len(batch) < count:
            batch.append(self._queue.popleft())
        return batch

    def ack_batch(self, batch: List[dict]):
        """Remove acked events from disk after successful send."""
        if not batch:
            return
        try:
            acked_ids = {id(e) for e in batch}
            remaining = [e for e in self._queue]
            # Rewrite disk with everything still in memory (queue holds
            # un-acked events; acked ones were already popped)
            self._rewrite_disk()
        except Exception as e:
            logger.warning("fallback_ack_failed error=%s", str(e))

    def _append_to_disk(self, ev: dict):
        """Append ONE event to the JSONL file (O(1), no rewrite)."""
        try:
            with open(FALLBACK_FILE, "a") as f:
                f.write(json.dumps(ev, default=str) + "\n")
            # Cap file size: drop-oldest by rewriting without the head
            if FALLBACK_FILE.exists() and FALLBACK_FILE.stat().st_size > self.MAX_REPLAY_FILE_BYTES:
                self._trim_disk()
        except Exception as e:
            logger.warning("fallback_disk_flush_failed error=%s", str(e))

    def _rewrite_disk(self):
        """Rewrite the file to exactly mirror the in-memory queue."""
        try:
            tmp = FALLBACK_FILE.with_suffix(".jsonl.tmp")
            with open(tmp, "w") as f:
                for ev in self._queue:
                    f.write(json.dumps(ev, default=str) + "\n")
            tmp.replace(FALLBACK_FILE)
        except Exception as e:
            logger.warning("fallback_disk_rewrite_failed error=%s", str(e))

    def _trim_disk(self):
        """Drop oldest half of the file when over the size cap."""
        try:
            lines = FALLBACK_FILE.read_text().splitlines(keepends=True)
            keep = lines[len(lines) // 2:]
            tmp = FALLBACK_FILE.with_suffix(".jsonl.tmp")
            tmp.write_text("".join(keep))
            tmp.replace(FALLBACK_FILE)
            # Mirror trim in memory (front of deque == oldest)
            for _ in range(len(self._queue) // 2):
                if self._queue:
                    self._queue.popleft()
            logger.warning("audit_fallback_trimmed remaining=%d", len(self._queue))
        except Exception as e:
            logger.warning("fallback_disk_trim_failed error=%s", str(e))

    @property
    def size(self) -> int:
        return len(self._queue)


# ============================================================================
# Core Client
# ============================================================================

class AuditClient:
    """
    Async audit client with batched ingestion and fail-closed semantics.

    Lifecycle:
        client = AuditClient()
        await client.start()   # opens HTTP pool + starts flush loop
        ... log events ...
        await client.stop()    # drains buffer, closes connections
    """

    def __init__(self):
        self._http: Optional[httpx.AsyncClient] = None
        self._http_created: float = 0
        self._svid_sig: Optional[tuple[tuple[str, int, int], ...]] = None
        self._circuit = CircuitBreaker()
        self._buffer = FallbackBuffer()
        self._batch: List[AuditEvent] = []
        self._batch_lock = asyncio.Lock()
        self._rebuild_lock = asyncio.Lock()
        self._last_rebuild_at: float = 0.0
        self._stale_http: Optional[httpx.AsyncClient] = None
        self._flush_task: Optional[asyncio.Task] = None
        self._running = False
        self._service_name = SERVICE_NAME

    def _open_client(self) -> None:
        """(Re)build the HTTP pool. SVID client certs first, legacy fallback."""
        self._svid_sig = _svid_signature()
        _svid_ctx = _svid_ssl_context()
        if _svid_ctx is not None:
            _verify = _svid_ctx
        else:
            try:
                from smsly_core.mtls import verify_for_url as _vf
                _verify = _vf(AUDIT_URL)
            except Exception:
                _verify = True
        self._http = httpx.AsyncClient(
            timeout=httpx.Timeout(HTTP_TIMEOUT_S, connect=min(HTTP_TIMEOUT_S, 3.0)),
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16, keepalive_expiry=25.0),
            verify=_verify,
        )
        self._http_created = time.time()
        self._last_rebuild_at = time.monotonic()

    async def _rebuild_client(self, *, force: bool = False) -> None:
        """Close the current HTTP pool and rebuild with fresh SVID material (coalesced)."""
        async with self._rebuild_lock:
            now = time.monotonic()
            if (
                not force
                and self._http is not None
                and not self._http.is_closed
                and self._stale_http is not None
                and self._http is not self._stale_http
                and (now - self._last_rebuild_at) < 2.0
            ):
                return
            if self._http is not None:
                try:
                    await self._http.aclose()
                except Exception:
                    pass
            self._stale_http = None
            self._open_client()

    async def _maybe_rotate_client(self) -> None:
        """Rebuild the pool immediately when SVID files rotate on disk or past half TTL."""
        if self._http is None:
            self._open_client()
            return
        current_sig = _svid_signature()
        svid_changed = current_sig is not None and current_sig != self._svid_sig
        if svid_changed or (time.time() - self._http_created > 1800):
            if svid_changed:
                logger.info("audit_svid_rotated_reloading_client service=%s", self._service_name)
            await self._rebuild_client(force=svid_changed)

    # ---- Lifecycle ----

    async def start(self):
        if self._running:
            return
        self._running = True
        self._open_client()
        self._flush_task = asyncio.create_task(self._flush_loop())
        logger.info("audit_client_started service=%s", self._service_name)

    async def stop(self):
        self._running = False
        if self._flush_task:
            self._flush_task.cancel()
            try:
                await self._flush_task
            except asyncio.CancelledError:
                pass
        # Final flush
        await self.flush()
        if self._http:
            await self._http.aclose()
            self._http = None
        logger.info("audit_client_stopped")

    # ---- Public API ----

    async def log(
        self,
        event_type: str,
        resource_id: str,
        *,
        actor_id: Optional[str] = None,
        resource_type: Optional[str] = None,
        action: Optional[str] = None,
        outcome: Outcome = Outcome.SUCCESS,
        category: Category = Category.GENERAL,
        severity: Severity = Severity.INFO,
        ip_address: Optional[str] = None,
        request_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        pii_accessed: bool = False,
        fail_closed: Optional[bool] = None,
    ) -> bool:
        """
        Log an audit event (best-effort batching).

        Args:
            fail_closed: Override default fail-closed. If True and the
                         batch send fails, raises AuditUnavailableError.

        Returns True if the event was accepted into the batch or sent
        successfully. Returns False if buffered locally.
        Raises AuditUnavailableError if fail_closed=True and send fails.
        """
        if not self._running:
            return True

        event = make_event(
            service=self._service_name,
            event_type=event_type,
            category=category,
            severity=severity,
            outcome=outcome,
            action=action,
            actor_id=actor_id,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            ip_address=ip_address,
            payload=payload,
            pii_accessed=pii_accessed,
        )

        should_fail_closed = fail_closed if fail_closed is not None else FAIL_CLOSED_DEFAULT
        events_to_send: Optional[List[AuditEvent]] = None
        async with self._batch_lock:
            self._batch.append(event)
            if len(self._batch) >= BATCH_SIZE:
                events_to_send = self._batch[:]
                self._batch.clear()

        if events_to_send is not None:
            return await self._send_events(events_to_send, should_fail_closed)

        return True

    async def log_event(self, event: AuditEvent, *, fail_closed: Optional[bool] = None) -> bool:
        """Log a pre-built AuditEvent directly."""
        if not self._running:
            return True

        should_fail_closed = fail_closed if fail_closed is not None else FAIL_CLOSED_DEFAULT
        events_to_send: Optional[List[AuditEvent]] = None
        async with self._batch_lock:
            self._batch.append(event)
            if len(self._batch) >= BATCH_SIZE:
                events_to_send = self._batch[:]
                self._batch.clear()

        if events_to_send is not None:
            return await self._send_events(events_to_send, should_fail_closed)

        return True

    async def flush(self) -> bool:
        """Force-flush the current batch without holding batch lock over I/O."""
        async with self._batch_lock:
            if not self._batch:
                return True
            events_to_send = self._batch[:]
            self._batch.clear()
        return await self._send_events(events_to_send, fail_closed=False)

    # ---- Internal ----

    async def _flush_loop(self):
        """Periodic flush of buffered events + replay of fallback backlog."""
        while self._running:
            try:
                await asyncio.sleep(FLUSH_INTERVAL_S)
                await self.flush()
                await self._replay_backlog()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.warning("audit_flush_loop_error error=%s", str(e))

    async def _send_batch(self, fail_closed: bool) -> bool:
        """Drain buffered batch events and dispatch over HTTP."""
        async with self._batch_lock:
            if not self._batch:
                return True
            events = self._batch[:]
            self._batch.clear()
        return await self._send_events(events, fail_closed)

    async def _send_events(self, events: List[AuditEvent], fail_closed: bool) -> bool:
        """Send a drained batch via HTTP to Gateway -> Audit Service."""
        if not events:
            return True

        # Rotate the pool past half SVID TTL so the client cert never expires.
        await self._maybe_rotate_client()

        # Circuit breaker check
        if self._circuit.is_open:
            logger.warning("audit_circuit_open_buffering count=%d", len(events))
            for ev in events:
                self._buffer.push(ev)
            if fail_closed:
                raise AuditUnavailableError("Audit service circuit breaker open")
            return False

        # Build request
        batch = AuditEventBatch(
            service=self._service_name,
            events=events,
        )
        body = batch.model_dump_json()
        timestamp = datetime.now(timezone.utc).isoformat()
        signature = self._sign(timestamp, body)

        headers = {
            "Content-Type": "application/json",
            "X-Service-Name": self._service_name,
            "X-Service-Timestamp": timestamp,
            "X-Service-Signature": signature,
        }

        for attempt in range(2):
            active_http = self._http
            try:
                assert active_http is not None
                response = await active_http.post(
                    AUDIT_URL,
                    content=body,
                    headers=headers,
                )

                if response.status_code < 400:
                    self._circuit.record_success()
                    return True

                logger.warning("audit_batch_rejected status=%s", response.status_code)
                self._circuit.record_failure()
                break

            except httpx.RequestError as e:
                err_desc = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
                if attempt == 0 and _is_tls_cert_error(e):
                    logger.warning(
                        "audit_tls_error_rebuilding_client service=%s error=%s",
                        self._service_name,
                        err_desc,
                    )
                    if self._http is active_http or self._http is None:
                        self._stale_http = active_http
                        await self._rebuild_client()
                    continue
                logger.warning("audit_batch_send_failed error=%s", err_desc)
                self._circuit.record_failure()
                break

        # Fallback: buffer locally
        for ev in events:
            self._buffer.push(ev)

        if fail_closed:
            raise AuditUnavailableError(
                f"Audit batch send failed ({len(events)} events buffered)"
            )

        return False

    # ---- Backlog replay (gap fix: buffered events were never drained) ----

    async def _replay_backlog(self):
        """Drain the fallback buffer after the circuit recovers.

        Runs on the flush cadence; only sends when the circuit is closed and
        the live batch path is healthy. Reconstructs AuditEvent objects from
        buffered dicts so they go through the normal signed-send path.
        Batches at BATCH_SIZE per cycle to bound memory; acks each batch
        (removed from disk) only after a confirmed send.
        """
        if self._buffer._replaying:
            return
        if self._circuit.state != "closed":
            return  # wait for circuit recovery; live batches probe first
        if self._buffer.size == 0:
            return

        self._buffer._replaying = True
        try:
            for _ in range(4):  # up to 4 batches per cycle (200 events)
                if self._circuit.state != "closed":
                    break
                pending = self._buffer.pop_batch(BATCH_SIZE)
                if not pending:
                    break
                try:
                    batch_obj = AuditEventBatch(
                        service=self._service_name,
                        events=[AuditEvent(**ev) for ev in pending],
                    )
                    body = batch_obj.model_dump_json()
                    timestamp = datetime.now(timezone.utc).isoformat()
                    headers = {
                        "Content-Type": "application/json",
                        "X-Service-Name": self._service_name,
                        "X-Service-Timestamp": timestamp,
                        "X-Service-Signature": self._sign(timestamp, body),
                    }
                    assert self._http is not None
                    response = await self._http.post(
                        AUDIT_URL, content=body, headers=headers
                    )
                    if response.status_code < 400:
                        self._circuit.record_success()
                        self._buffer.ack_batch(pending)
                        logger.info(
                            "audit_backlog_replayed count=%d remaining=%d",
                            len(pending), self._buffer.size,
                        )
                    else:
                        self._circuit.record_failure()
                        # Re-queue at the front; stop replay this cycle
                        self._requeue_front(pending)
                        break
                except httpx.RequestError as e:
                    self._circuit.record_failure()
                    err_desc = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
                    logger.warning("audit_backlog_replay_failed error=%s", err_desc)
                    self._requeue_front(pending)
                    break
                except Exception:
                    # Malformed buffered event — drop it (don't poison the well)
                    logger.warning("audit_backlog_bad_event_skipped")
                    self._buffer.ack_batch(pending)
        finally:
            self._buffer._replaying = False

    def _requeue_front(self, pending: List[dict]):
        """Put unsent replay events back at the front of the buffer."""
        for ev in reversed(pending):
            self._buffer._queue.appendleft(ev)

    def _sign(self, timestamp: str, body: str) -> str:
        if not SERVICE_SECRET:
            return ""
        body_hash = hashlib.sha256(body.encode()).hexdigest()
        message = f"{self._service_name}:{timestamp}:{body_hash}"
        return hmac.new(
            SERVICE_SECRET.encode(), message.encode(), hashlib.sha256
        ).hexdigest()


# ============================================================================
# Exceptions
# ============================================================================

class AuditUnavailableError(Exception):
    """Raised when audit logging fails and fail-closed mode is active."""
    pass


# ============================================================================
# Singleton
# ============================================================================

_client: Optional[AuditClient] = None


def get_audit_client() -> AuditClient:
    global _client
    if _client is None:
        _client = AuditClient()
    return _client
