"""
Stalker Audit Middleware
========================
Guaranteed-delivery audit middleware sitting outside AuthMiddleware so
pre-auth denials (401/403/429) as well as normal requests are recorded via
``queue_audit_event(...)`` with sanitized query strings and tenant/actor context.
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from typing import Optional
from urllib.parse import parse_qsl, urlencode

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
import structlog

logger = structlog.get_logger(__name__)

_SKIP_PATHS = frozenset({"/health", "/ready", "/live", "/metrics"})

_SENSITIVE_PARAM_TOKENS = (
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "otp",
    "code",
    "pin",
    "passcode",
    "key",
    "apikey",
    "api_key",
    "auth",
    "signature",
    "sig",
    "jwt",
    "session",
    "cookie",
    "credential",
    "email",
    "phone",
    "mobile",
    "msisdn",
    "tel",
    "ssn",
    "card",
    "cvv",
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{8,16}\d)(?!\w)")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_KEY_PREFIX_RE = re.compile(r"\b(?:sk|pk|tlk|trulay|smsly)_[A-Za-z0-9_-]{8,}\b", re.IGNORECASE)


def sanitize_query_string(raw_query: str) -> str:
    """Scrub tokens, OTPs, API keys, emails, and phone numbers from query strings."""
    if not raw_query:
        return ""
    pairs = parse_qsl(raw_query, keep_blank_values=True)
    cleaned = []
    for k, v in pairs:
        k_lower = k.lower()
        if any(tok in k_lower for tok in _SENSITIVE_PARAM_TOKENS):
            cleaned.append((k, "[REDACTED]"))
            continue
        val = _JWT_RE.sub("[REDACTED_TOKEN]", v)
        val = _KEY_PREFIX_RE.sub("[REDACTED_KEY]", val)
        val = _EMAIL_RE.sub("[REDACTED_EMAIL]", val)
        val = _PHONE_RE.sub("[REDACTED_PHONE]", val)
        cleaned.append((k, val))
    return urlencode(cleaned, safe="[]")


def _extract_actor(request: Request) -> Optional[str]:
    state = getattr(request, "state", None)
    for attr in ("actor_id", "user_id", "spiffe_id", "service_name"):
        val = getattr(state, attr, None)
        if val:
            return str(val)
    for hdr in ("X-Actor-Id", "X-User-Id", "X-Service-Name"):
        val = request.headers.get(hdr)
        if val:
            return val.strip()
    return None


def _extract_tenant(request: Request) -> Optional[str]:
    state = getattr(request, "state", None)
    val = getattr(state, "tenant_id", None)
    if val:
        return str(val)
    for hdr in ("X-Tenant-Id", "X-Organization-Id", "X-TRULAY-Account-Id", "X-Smsly-Account-Id"):
        hdr_val = request.headers.get(hdr)
        if hdr_val:
            return hdr_val.strip()
    return None


class StalkerAuditMiddleware(BaseHTTPMiddleware):
    """
    Guaranteed-delivery passthrough audit middleware.

    Records requests and pre-auth denials (401/403/429) through
    ``stalker_audit.queue_audit_event`` without ever blocking the response.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        if path in _SKIP_PATHS or request.headers.get("X-Stalker-Origin") == "stalker-audit":
            return await call_next(request)

        start = time.perf_counter()
        status_code = 500
        response: Optional[Response] = None
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            sanitized_query = sanitize_query_string(request.url.query)
            actor_id = _extract_actor(request)
            tenant_id = _extract_tenant(request)
            request_id = (
                getattr(getattr(request, "state", None), "request_id", None)
                or request.headers.get("X-Request-ID")
            )
            ip_address = request.client.host if request.client else None

            if status_code in (401, 403):
                event_type = "http.auth_denied"
                outcome = "blocked"
                severity = "warning"
                category = "security"
            elif status_code == 429:
                event_type = "http.rate_limited"
                outcome = "blocked"
                severity = "warning"
                category = "security"
            elif status_code >= 500:
                event_type = "http.request_error"
                outcome = "failure"
                severity = "error"
                category = "general"
            elif status_code >= 400:
                event_type = "http.request_failed"
                outcome = "failure"
                severity = "warning"
                category = "general"
            else:
                event_type = "http.request"
                outcome = "success"
                severity = "info"
                category = "general"

            try:
                from .stalker_audit import queue_audit_event

                await asyncio.wait_for(queue_audit_event(
                    event_type=event_type,
                    resource_id=path,
                    actor_id=actor_id,
                    tenant_id=tenant_id,
                    action=f"{request.method} {path}",
                    outcome=outcome,
                    severity=severity,
                    event_category=category,
                    ip_address=ip_address,
                    request_id=request_id,
                    request_method=request.method,
                    request_path=path,
                    service=os.getenv("SERVICE_NAME", "unknown"),
                    payload={
                        "method": request.method,
                        "path": path,
                        "query": sanitized_query,
                        "status_code": status_code,
                        "latency_ms": latency_ms,
                        "tenant_id": tenant_id,
                    },
                ), timeout=0.25)
            except asyncio.TimeoutError:
                # queue_audit_event guarantees fallback JSONL write before
                # re-raising CancelledError (converted to TimeoutError here).
                logger.warning("stalker_audit_queue_timeout", event_type=event_type)
            except Exception as exc:
                logger.warning("stalker_audit_queue_failed", error=str(exc), path=path)


__all__ = ["StalkerAuditMiddleware", "sanitize_query_string"]
