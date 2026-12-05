"""
FastAPI Audit Middleware — integrates audit logging into the request lifecycle.

Wires into FastAPI/Starlette middleware stack to emit audit events at:
  - Phase 1 (Ingress): api.request_start
  - Phase 6 (Response): api.request_complete

Business operations are NEVER blocked by audit failures (fail-open with fallback).

Usage (main.py):
    from audit.integration.fastapi_audit_middleware import FastAPIAuditMiddleware

    app = FastAPI()
    app.add_middleware(FastAPIAuditMiddleware)

Then in route handlers:
    from audit.integration.fastapi_audit_middleware import audit_log

    await audit_log("sms.sent", message_id, actor_id=user_id, category="messaging")
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from typing import Any, Dict, Optional

from .audit_client import get_audit_client
from .events import Category, Outcome, Severity

logger = logging.getLogger(__name__)
_PENDING_AUDIT_TASKS: set[asyncio.Task] = set()


def _schedule_audit(coro) -> None:
    """Schedule fire-and-forget audit emit with strong ref and silent exception drain."""
    if len(_PENDING_AUDIT_TASKS) >= 2048:
        try:
            coro.close()
        except Exception:
            pass
        return
    task = asyncio.create_task(coro)
    _PENDING_AUDIT_TASKS.add(task)
    task.add_done_callback(_PENDING_AUDIT_TASKS.discard)


def _header_value(headers, target: bytes) -> Optional[str]:
    for k, v in headers:
        if k.lower() == target:
            return v.decode("latin-1", errors="ignore")
    return None

# ============================================================================
# Configuration
# ============================================================================

SERVICE_NAME = os.getenv("SERVICE_NAME", "unknown-service")

SKIP_PATHS = frozenset({"/health", "/ready", "/metrics", "/docs", "/openapi.json"})
SKIP_PREFIXES = ("/api/v1/audit", "/v1/health", "/v1/ready")


# ============================================================================
# Async audit logging helper (for FastAPI route handlers / dependencies)
# ============================================================================

async def audit_log(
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
) -> bool:
    """
    Async audit logging for FastAPI route handlers.

    Non-blocking: returns False on failure, never raises in production.
    """
    client = get_audit_client()
    return await client.log(
        event_type=event_type,
        resource_id=resource_id,
        actor_id=actor_id,
        resource_type=resource_type,
        action=action,
        outcome=outcome,
        category=category,
        severity=severity,
        ip_address=ip_address,
        request_id=request_id,
        payload=payload,
        pii_accessed=pii_accessed,
        fail_closed=False,
    )


# ============================================================================
# FastAPI Middleware
# ============================================================================

class FastAPIAuditMiddleware:
    """
    Pure ASGI middleware that emits non-blocking audit events at ingress and egress.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or ""
        if path in SKIP_PATHS or any(path.startswith(p) for p in SKIP_PREFIXES):
            await self.app(scope, receive, send)
            return

        raw_headers = scope.get("headers") or ()
        state = scope.get("state") if isinstance(scope.get("state"), dict) else {}
        request_id = (
            state.get("request_id")
            or _header_value(raw_headers, b"x-request-id")
            or str(uuid.uuid4())
        )
        actor_id = (
            _header_value(raw_headers, b"x-smsly-account-id")
            or _header_value(raw_headers, b"x-trulay-key-id")
            or _header_value(raw_headers, b"x-smsly-key-id")
        )
        client_tuple = scope.get("client")
        ip_address = state.get("client_ip") or (client_tuple[0] if client_tuple else None)
        method = scope.get("method", "GET")
        raw_qs = (scope.get("query_string") or b"").decode("latin-1", errors="ignore")
        start_time = time.perf_counter()

        client = get_audit_client()
        try:
            _schedule_audit(
                client.log(
                    event_type="api.request_start",
                    resource_id=path,
                    actor_id=actor_id,
                    resource_type="api",
                    action=f"{method} {path}",
                    outcome=Outcome.PENDING,
                    request_id=request_id,
                    ip_address=ip_address,
                    payload={
                        "method": method,
                        "path": path,
                        "query": raw_qs,
                    },
                    fail_closed=False,
                )
            )
        except Exception as e:
            logger.debug("audit_ingress_emit_failed error=%s", str(e))

        status_code = 500

        async def send_wrapper(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            latency_ms = (time.perf_counter() - start_time) * 1000
            final_state = scope.get("state") if isinstance(scope.get("state"), dict) else {}
            final_actor = actor_id or (final_state.get("user") or {}).get("account_id")
            try:
                _schedule_audit(
                    client.log(
                        event_type="api.request_complete",
                        resource_id=path,
                        actor_id=final_actor,
                        resource_type="api",
                        action=f"{method} {path}",
                        outcome=Outcome.SUCCESS if status_code < 400 else Outcome.FAILURE,
                        severity=Severity.INFO if status_code < 400 else Severity.WARNING,
                        request_id=request_id,
                        ip_address=ip_address,
                        payload={
                            "status_code": status_code,
                            "latency_ms": round(latency_ms, 2),
                        },
                        fail_closed=False,
                    )
                )
            except Exception as e:
                logger.debug("audit_egress_emit_failed error=%s", str(e))


# Backward compat alias
ResilientAuditMiddleware = FastAPIAuditMiddleware
