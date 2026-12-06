"""Shared direct-to-audit target resolution helper."""

from __future__ import annotations

import os
from typing import Tuple

_EVENT_SUFFIXES = (
    "/v1/audit/events/bulk",
    "/v1/audit/events",
    "/api/v1/audit/events/bulk",
    "/api/v1/audit/events",
)


def resolve_direct_audit_target(explicit_url: str | None = None) -> Tuple[str, str]:
    """Return ``(base_url, event_path)`` defaulting to direct ``smsly-audit-log-service``."""
    raw = (
        (explicit_url or "").strip()
        or os.getenv("AUDIT_SERVICE_URL", "").strip()
        or os.getenv("AUDIT_URL", "").strip()
        or "https://smsly-audit-log-service:80"
    )
    base_url = raw.rstrip("/")
    for suffix in _EVENT_SUFFIXES:
        if base_url.endswith(suffix):
            base_url = base_url[: -len(suffix)].rstrip("/")
            break
    if not base_url:
        base_url = "https://smsly-audit-log-service:80"
    if "smsly-security-gateway" in base_url or ":3000" in base_url:
        if base_url.endswith("/audit"):
            return base_url, "/v1/audit/events"
        return base_url, "/api/v1/audit/events"
    return base_url, "/v1/audit/events"
