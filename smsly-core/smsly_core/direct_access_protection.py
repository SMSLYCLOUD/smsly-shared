"""
Direct Access Protection Middleware
====================================

Protects microservices from direct access attempts that bypass the Security Gateway.

Behavior:
- 1st attempt: Warning with proper URL guidance
- 2nd attempt: Final warning
- 3rd attempt: Block and blacklist the IP
- Subsequent attempts: Immediate block

Operator whitelist (DIRECT_ACCESS_WHITELIST_CIDRS, loopback by
default): whitelisted ranges bypass warn/blacklist accounting entirely —
they can never be blacklisted, and pre-existing blacklist entries are
ignored for them (no Redis surgery to un-ban infra IPs). Ranges only:
a single IP is a /32 (IPv6 /128).

Uses Redis for distributed tracking across all microservices.
"""

import asyncio
import ipaddress
import os
import time
from collections import OrderedDict
from typing import Optional, Set
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send
from datetime import datetime, timezone
import structlog
import hashlib
import hmac

logger = structlog.get_logger(__name__)

# Frozen Wave5A must match database.py:50-51
_PROD_ENVS = {"production", "staging", "prod"}
_DEV_ENVS = {"test", "testing", "dev", "development", "local"}


def _is_test_bypass_env() -> bool:
    env = os.getenv("ENVIRONMENT", "").strip().lower()
    if env in {"test", "testing"}:
        return True
    return env in _DEV_ENVS and os.getenv("TESTING", "").strip().lower() in {"1", "true"}


from smsly_core.auth_middleware import AuthMiddleware  # noqa: E402

# Configuration
GATEWAY_IPS = set(os.getenv("GATEWAY_IPS", "").split(",")) if os.getenv("GATEWAY_IPS") else set()
GATEWAY_URL = os.getenv("SECURITY_GATEWAY_URL", "https://smsly-security-gateway:80")
SERVICE_NAME = os.getenv("SERVICE_NAME", "smsly-microservice")
MAX_WARNINGS = int(os.getenv("DIRECT_ACCESS_MAX_WARNINGS", "2"))  # Block on 3rd attempt
BLACKLIST_DURATION_HOURS = int(os.getenv("BLACKLIST_DURATION_HOURS", "24"))

# Internal/allowed IPs that bypass protection (for health checks, etc.)
INTERNAL_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.", 
                     "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                     "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                     "172.30.", "172.31.", "192.168.", "127.")


# Operator IP whitelist: CIDR ranges that bypass warn/blacklist accounting
# entirely (LB / health-prober / mesh ranges that must never be banned for
# unattested probe traffic). Fail-closed defaults: trusts nothing but
# loopback; every other entry is explicit env. Ranges only — a single IP
# is a /32 (IPv6 /128); bare IPs are normalized to host routes.
#   DIRECT_ACCESS_WHITELIST_CIDRS="172.30.0.0/16,10.0.0.0/8,203.0.113.10/32"
#   DIRECT_ACCESS_WHITELIST_LOOPBACK="true"  (127.0.0.1/::1; set false to enforce)
WHITELIST_LOOPBACK = os.getenv("DIRECT_ACCESS_WHITELIST_LOOPBACK", "true").lower() in (
    "1", "true", "yes",
)


def _parse_whitelist_cidrs() -> list:
    nets = []
    parts = [
        part.strip()
        for part in os.getenv("DIRECT_ACCESS_WHITELIST_CIDRS", "").split(",")
    ]
    legacy = [
        part.strip()
        for part in os.getenv("DIRECT_ACCESS_WHITELIST_IPS", "").split(",")
        if part.strip()
    ]
    if legacy:
        logger.warning(
            "direct_access_whitelist_ips_deprecated",
            count=len(legacy),
            hint="move entries to DIRECT_ACCESS_WHITELIST_CIDRS as /32 ranges",
        )
        parts.extend(legacy)
    for part in parts:
        if not part:
            continue
        if "/" not in part:
            # Bare IP -> host route (ranges are the only mechanism).
            try:
                addr = ipaddress.ip_address(part)
            except ValueError:
                logger.warning("direct_access_whitelist_bad_cidr", cidr=part)
                continue
            part = f"{part}/32" if addr.version == 4 else f"{part}/128"
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            logger.warning("direct_access_whitelist_bad_cidr", cidr=part)
    return nets


WHITELIST_NETS = _parse_whitelist_cidrs()


def is_internal_ip(ip: str) -> bool:
    """Check if IP is internal/local."""
    return any(ip.startswith(prefix) for prefix in INTERNAL_PREFIXES)


def is_whitelisted_ip(ip: str) -> bool:
    """True when an IP bypasses warn/blacklist accounting entirely.

    Ranges only: loopback (unless disabled), then CIDR containment.
    Non-IP identifiers never match. Invalid CIDRs are skipped at parse
    time with a warning — never fatal.
    """
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if WHITELIST_LOOPBACK and addr.is_loopback:
        return True
    try:
        return any(addr in net for net in WHITELIST_NETS)
    except Exception:
        return False


def _has_tls_peer_cert(request: Request) -> bool:
    """True when the connection presented a TLS client certificate.

    Delegates to the shared smsly_core.spiffe_auth helper (MtlsHTTPProtocol
    scope extensions first, legacy scope["connection"] fallback).
    Only possible on mTLS listeners (server requires client certs).
    Plaintext and edge-terminated connections never have one.
    """
    try:
        from smsly_core.spiffe_auth import extract_peer_cert_der
        return bool(extract_peer_cert_der(request))
    except Exception:
        return False


def is_gateway_ip(ip: str) -> bool:
    """Check if request comes from the Security Gateway."""
    if not ip:
        return False
    
    if GATEWAY_IPS and ip in GATEWAY_IPS:
        return True
    
    # Do NOT fall back to trusting all internal IPs when GATEWAY_IPS is unset.
    # Production must explicitly configure GATEWAY_IPS.
    if not GATEWAY_IPS:
        environment = os.getenv("ENVIRONMENT", "").strip().lower()
        if environment not in _DEV_ENVS:
            return False
        if is_internal_ip(ip):
            return True
    
    return False


class _ASGIPassthroughResponse(Response):
    """Sentinel returned to monkeypatched dispatch() once self.app has already run."""


_NEG_CACHE_TTL_S = 2.0
_NEG_CACHE_MAX = 4096


class DirectAccessProtectionMiddleware:
    """
    Pure ASGI middleware protecting microservices from direct access.

    Any IP attempting to access the service without going through the
    Security Gateway will be:
    1. Warned (1st-2nd attempt) with guidance on the proper URL
    2. Blocked and blacklisted (3rd+ attempt)

    Uses Redis for distributed tracking across multiple service instances,
    with a short in-process negative blacklist cache and non-blocking
    worker-thread dispatch for sync Redis calls.
    """

    def __init__(
        self,
        app: ASGIApp,
        service_name: str = None,
        gateway_url: str = None,
        max_warnings: int = None,
        blacklist_hours: int = None,
        redis_url: str = None,
        excluded_paths: Set[str] = None,
        allowed_callers: Optional[Set[str]] = None,
    ):
        self.app = app
        self.service_name = service_name or os.getenv("SERVICE_NAME") or SERVICE_NAME
        self.gateway_url = gateway_url or GATEWAY_URL
        self.max_warnings = max_warnings if max_warnings is not None else MAX_WARNINGS
        self.blacklist_hours = blacklist_hours if blacklist_hours is not None else BLACKLIST_DURATION_HOURS
        self.excluded_paths = excluded_paths or {"/health", "/ready", "/metrics"}
        self.allowed_callers = set(allowed_callers) if allowed_callers is not None else None
        self._neg_blacklist_cache: OrderedDict[str, float] = OrderedDict()

        # Initialize Redis for distributed tracking
        self._redis = None
        self._init_redis(redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    
    def _init_redis(self, redis_url: str):
        """Initialize Redis connection."""
        try:
            import redis
            self._redis = redis.from_url(redis_url, decode_responses=True)
            self._redis.ping()
            logger.info("direct_access_protection_redis_connected")
        except Exception as e:
            logger.warning(
                "direct_access_protection_redis_unavailable",
                error=str(e),
                fallback="in-memory tracking (not distributed)"
            )
            self._redis = None
            self._memory_attempts = {}  # Fallback
            self._memory_blacklist = set()
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract real client IP from request."""
        # Check forwarded headers (but don't trust them for non-gateway requests!)
        # For security, we primarily use the direct connection IP
        client = request.client
        if client:
            return client.host
        return "unknown"
    
    def _get_attempt_key(self, ip: str) -> str:
        """Generate Redis key for tracking attempts."""
        return f"direct_access:attempts:{ip}"
    
    def _get_blacklist_key(self, ip: str) -> str:
        """Generate Redis key for blacklist."""
        return f"direct_access:blacklist:{ip}"
    
    def _neg_cache_get(self, ip: str) -> bool:
        cache = getattr(self, "_neg_blacklist_cache", None)
        if not cache:
            return False
        exp = cache.get(ip)
        if exp is None:
            return False
        if time.monotonic() < exp:
            cache.move_to_end(ip)
            return True
        cache.pop(ip, None)
        return False

    def _neg_cache_set(self, ip: str) -> None:
        cache = getattr(self, "_neg_blacklist_cache", None)
        if cache is None:
            cache = OrderedDict()
            self._neg_blacklist_cache = cache
        cache[ip] = time.monotonic() + _NEG_CACHE_TTL_S
        cache.move_to_end(ip)
        if len(cache) > _NEG_CACHE_MAX:
            cache.popitem(last=False)

    def _neg_cache_evict(self, ip: str) -> None:
        cache = getattr(self, "_neg_blacklist_cache", None)
        if cache:
            cache.pop(ip, None)

    def _is_blacklisted_redis_uncached(self, ip: str) -> bool:
        return bool(self._redis.exists(self._get_blacklist_key(ip)) > 0)

    def _is_blacklisted(self, ip: str) -> bool:
        """Check if IP is blacklisted."""
        if self._neg_cache_get(ip):
            return False
        if self._redis:
            try:
                is_blocked = self._is_blacklisted_redis_uncached(ip)
                if not is_blocked:
                    self._neg_cache_set(ip)
                return is_blocked
            except Exception:
                pass
        
        # Fallback to memory
        return ip in getattr(self, '_memory_blacklist', set())

    async def _is_blacklisted_async(self, ip: str) -> bool:
        """Non-blocking blacklist check with 2s negative cache."""
        if self._neg_cache_get(ip):
            return False
        if self._redis:
            try:
                is_blocked = await asyncio.to_thread(self._is_blacklisted_redis_uncached, ip)
                if not is_blocked:
                    self._neg_cache_set(ip)
                return is_blocked
            except Exception:
                pass
        return ip in getattr(self, '_memory_blacklist', set())
    
    def _add_to_blacklist(self, ip: str):
        """Add IP to blacklist."""
        self._neg_cache_evict(ip)
        ttl_seconds = self.blacklist_hours * 3600
        
        if self._redis:
            try:
                key = self._get_blacklist_key(ip)
                self._redis.setex(key, ttl_seconds, datetime.now(timezone.utc).isoformat())
                logger.warning(
                    "ip_blacklisted_direct_access",
                    ip=ip,
                    service=self.service_name,
                    duration_hours=self.blacklist_hours
                )
                return
            except Exception as e:
                logger.error("redis_blacklist_failed", error=str(e))
        
        # Fallback to memory
        if not hasattr(self, '_memory_blacklist'):
            self._memory_blacklist = set()
        self._memory_blacklist.add(ip)
    
    def _get_attempt_count(self, ip: str) -> int:
        """Get current attempt count for IP."""
        if self._redis:
            try:
                count = self._redis.get(self._get_attempt_key(ip))
                return int(count) if count else 0
            except Exception:
                pass
        
        # Fallback to memory
        return getattr(self, '_memory_attempts', {}).get(ip, 0)
    
    def _increment_attempts(self, ip: str) -> int:
        """Increment and return attempt count."""
        if self._redis:
            try:
                key = self._get_attempt_key(ip)
                pipe = self._redis.pipeline()
                pipe.incr(key)
                pipe.expire(key, 3600)  # Reset after 1 hour
                results = pipe.execute()
                return results[0]
            except Exception as e:
                logger.error("redis_increment_failed", error=str(e))
        
        # Fallback to memory
        if not hasattr(self, '_memory_attempts'):
            self._memory_attempts = {}
        self._memory_attempts[ip] = self._memory_attempts.get(ip, 0) + 1
        return self._memory_attempts[ip]
    
    def _verify_gateway_signature_parts(
        self, headers: Headers, path: str, body: bytes
    ) -> bool:
        """Verify HMAC gateway signature against already-read headers/path/body."""
        timestamp = headers.get("X-Gateway-Timestamp")
        signature = headers.get("X-Gateway-Signature")

        if not timestamp or not signature:
            return False

        try:
            ts_str = timestamp
            if ts_str.endswith("Z"):
                ts_str = ts_str[:-1] + "+00:00"
            ts = datetime.fromisoformat(ts_str)
            now = datetime.now(timezone.utc)
            if abs((now - ts).total_seconds()) > 300:
                logger.warning("expired_gateway_signature", timestamp=timestamp)
                return False
        except Exception:
            return False

        secret = os.getenv("GATEWAY_SECRET") or os.getenv("INTERNAL_API_SECRET")
        if not secret:
            logger.error("missing_secret_for_signature_verification")
            return False

        msg = f"{timestamp}:{path}"
        if body:
            msg += f":{hashlib.sha256(body).hexdigest()}"

        expected = hmac.new(
            secret.encode(),
            msg.encode(),
            hashlib.sha256,
        ).hexdigest()

        return hmac.compare_digest(expected, signature)

    async def _verify_gateway_signature(self, request: Request) -> bool:
        """Verify the gateway signature (compat helper for direct dispatch callers)."""
        try:
            body = await request.body()

            async def receive_body():
                return {"type": "http.request", "body": body, "more_body": False}

            request._receive = receive_body
        except Exception as e:
            logger.warning("failed_to_read_body_for_signature", error=str(e))
            return False
        return self._verify_gateway_signature_parts(
            request.headers, request.url.path, body
        )

    def _verify_attested_mesh_headers(
        self, headers: Headers, client_ip: str, path: str, method: str = ""
    ) -> bool:
        """Accept gateway-attested mesh traffic (explicit opt-in only)."""
        return AuthMiddleware._verify_attested_mesh_headers(
            headers, client_ip, method, path
        )

    def _verify_attested_mesh(self, request: Request, client_ip: str) -> bool:
        """Accept gateway-attested mesh traffic (explicit opt-in only)."""
        return self._verify_attested_mesh_headers(
            request.headers, client_ip, path=request.url.path, method=request.method
        )

    def _resolve_xfcc_allowed_callers(self) -> Optional[Set[str]]:
        """Resolve allowed SPIFFE callers for Envoy loopback XFCC verification."""
        explicit = getattr(self, "allowed_callers", None)
        if explicit is not None:
            return set(explicit)

        validator = getattr(self, "spiffe_validator", None) or getattr(
            self, "_spiffe_validator", None
        )
        if validator is not None and getattr(validator, "allowed_callers", None) is not None:
            return set(validator.allowed_callers)

        raw_env = os.getenv("ENVOY_XFCC_ALLOWED_CALLERS", "").strip()
        if raw_env:
            trust_domain = (
                os.getenv("SPIFFE_TRUST_DOMAIN") or "trulay.co"
            ).strip() or "trulay.co"
            parsed: Set[str] = set()
            for part in raw_env.split(","):
                item = part.strip()
                if not item:
                    continue
                if "{trust_domain}" in item:
                    item = item.replace("{trust_domain}", trust_domain)
                parsed.add(item)
            return parsed

        service_name = (
            getattr(self, "service_name", None) or os.getenv("SERVICE_NAME", "")
        ).strip()
        if service_name:
            try:
                from smsly_core.spiffe_auth import (
                    DEFAULT_ALLOWED_CALLERS,
                    _load_communication_rules,
                    get_allowed_callers,
                )

                if os.getenv("COMMUNICATION_RULES_PATH", "").strip():
                    rules = _load_communication_rules()
                    if service_name in rules:
                        return set(rules[service_name])
                    return None
                if service_name in DEFAULT_ALLOWED_CALLERS:
                    return set(get_allowed_callers(service_name))
                callers = get_allowed_callers(service_name)
                if callers:
                    return set(callers)
            except Exception:
                return None

        return None

    async def _increment_attempts_async(self, ip: str) -> int:
        if self._redis:
            return await asyncio.to_thread(self._increment_attempts, ip)
        return self._increment_attempts(ip)

    async def _add_to_blacklist_async(self, ip: str) -> None:
        if self._redis:
            await asyncio.to_thread(self._add_to_blacklist, ip)
        else:
            self._add_to_blacklist(ip)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        if type(self).dispatch is not _ORIG_DAP_DISPATCH:
            request = Request(scope, receive)

            async def _call_next(req: Request):
                await self.app(req.scope, req.receive, send)
                return _ASGIPassthroughResponse(status_code=200)

            resp = await self.dispatch(request, _call_next)
            if not isinstance(resp, _ASGIPassthroughResponse) and resp is not None:
                await resp(scope, receive, send)
            return

        path = scope.get("path") or "/"
        if path in self.excluded_paths or _is_test_bypass_env():
            await self.app(scope, receive, send)
            return

        if _has_tls_peer_cert(scope):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if isinstance(client, (tuple, list)) and client else "unknown"

        if is_whitelisted_ip(client_ip) or is_gateway_ip(client_ip):
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        if headers.get("x-gateway-signature"):
            chunks: list[bytes] = []
            while True:
                msg = await receive()
                if msg.get("type") == "http.request":
                    part = msg.get("body", b"")
                    if part:
                        chunks.append(part)
                    if not msg.get("more_body", False):
                        break
                elif msg.get("type") == "http.disconnect":
                    break
            body = b"".join(chunks)

            async def _replay_receive():
                return {"type": "http.request", "body": body, "more_body": False}

            receive = _replay_receive
            if self._verify_gateway_signature_parts(headers, path, body):
                await self.app(scope, receive, send)
                return
            logger.warning(
                "invalid_gateway_signature_detected",
                ip=client_ip,
                path=path,
            )

        from smsly_core.spiffe_auth import verify_envoy_loopback_xfcc
        if self._verify_attested_mesh_headers(headers, client_ip, path, method=scope.get("method", "")) or verify_envoy_loopback_xfcc(
            scope, allowed_callers=self._resolve_xfcc_allowed_callers()
        ):
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET")
        resp = await self._enforce_direct_access_response(client_ip, path, method)
        await resp(scope, receive, send)

    async def _enforce_direct_access_response(
        self, client_ip: str, path: str, method: str
    ) -> JSONResponse:
        if await self._is_blacklisted_async(client_ip):
            logger.warning(
                "blocked_blacklisted_ip",
                ip=client_ip,
                path=path,
                service=self.service_name,
            )
            return JSONResponse(
                status_code=403,
                content={
                    "error": "access_denied",
                    "message": "Your IP has been blocked due to repeated unauthorized access attempts.",
                    "code": "IP_BLACKLISTED",
                    "support": "Contact support@trulay.co if you believe this is an error.",
                },
            )

        attempt_count = await self._increment_attempts_async(client_ip)
        logger.warning(
            "direct_access_attempt",
            ip=client_ip,
            path=path,
            method=method,
            service=self.service_name,
            attempt=attempt_count,
            max_warnings=self.max_warnings,
        )

        if attempt_count > self.max_warnings:
            await self._add_to_blacklist_async(client_ip)
            return JSONResponse(
                status_code=403,
                content={
                    "error": "access_denied",
                    "message": (
                        f"You have been blocked and blacklisted for {self.blacklist_hours} hours "
                        "due to repeated unauthorized direct access attempts to this microservice."
                    ),
                    "code": "IP_BLOCKED_AND_BLACKLISTED",
                    "proper_access": {
                        "message": "All API requests must go through the SMSLY Security Gateway.",
                        "gateway_url": self.gateway_url,
                        "documentation": f"{self.gateway_url}/docs",
                    },
                    "support": "Contact support@trulay.co if you believe this is an error.",
                },
            )

        warnings_remaining = self.max_warnings - attempt_count + 1
        warning_message = (
            f"⚠️ WARNING: Direct access to this microservice is not allowed. "
            f"This is attempt {attempt_count} of {self.max_warnings + 1}. "
            f"You have {warnings_remaining} warning(s) remaining before your IP is blocked."
        )
        return JSONResponse(
            status_code=403,
            content={
                "error": "direct_access_forbidden",
                "message": warning_message,
                "code": "DIRECT_ACCESS_WARNING",
                "attempt": attempt_count,
                "max_attempts": self.max_warnings + 1,
                "warnings_remaining": warnings_remaining,
                "proper_access": {
                    "message": "All API requests must go through the SMSLY Security Gateway.",
                    "gateway_url": self.gateway_url,
                    "api_base_url": f"{self.gateway_url}/api/v1",
                    "documentation": f"{self.gateway_url}/docs",
                    "example": f"curl -X GET {self.gateway_url}/api/v1/{self.service_name.replace('smsly-', '')}/health",
                },
                "why": (
                    "The Security Gateway provides authentication, rate limiting, "
                    "audit logging, and threat protection for all API requests. "
                    "Direct access to microservices bypasses these security controls."
                ),
            },
        )

    async def dispatch(self, request: Request, call_next):
        """Process request and enforce direct access protection."""
        path = request.url.path

        # Allow health checks and metrics (needed for orchestrators)
        if path in self.excluded_paths or _is_test_bypass_env():
            return await call_next(request)

        # mTLS listeners (:8443 ingest) authenticate callers via SPIFFE
        # client certs — that IS access control, not a bypass of it.
        # Without this, SVID-authenticated service callers are flagged as
        # "direct access" and blacklisted (2026-09-26: audit blacklisted
        # every service trying mTLS delivery). Authorization still happens
        # downstream (SPIFFE allowlist + permission checks).
        if _has_tls_peer_cert(request):
            return await call_next(request)

        client_ip = self._get_client_ip(request)

        # Operator whitelist (LB/health-prober IPs, mesh CIDRs, loopback):
        # bypasses warn/blacklist accounting entirely — whitelisted IPs
        # can never be blacklisted, and pre-existing blacklist entries
        # are ignored for them (no Redis surgery to un-ban infra IPs).
        # Checked before the blacklist so whitelisting un-bans live.
        if is_whitelisted_ip(client_ip):
            return await call_next(request)

        # Allow requests from Security Gateway
        if is_gateway_ip(client_ip):
            return await call_next(request)
        
        # Allow requests with VALID gateway signature (even if IP changed due to proxy)
        if request.headers.get("X-Gateway-Signature"):
            if await self._verify_gateway_signature(request):
                return await call_next(request)
            else:
                logger.warning(
                    "invalid_gateway_signature_detected",
                    ip=client_ip,
                    path=path
                )
                # Fall through to enforcement (block)

        # Mesh attestation: the gateway authenticated the caller (SDK HMAC)
        # and attested it over the private mesh. Opt-in via
        # TRUST_ATTESTED_MESH + CIDR pin (GATEWAY_IPS and/or
        # GATEWAY_ALLOWED_IPS); fail closed otherwise. The gateway scrubs
        # inbound forgeries at its edge, and mesh peers dial plaintext HTTP
        # where no peer cert exists — without this, legitimate mesh hops
        # are warned then blacklisted (2026-09-28: platform blacklisted
        # itself calling rate-limit/policy through the mesh).
        from smsly_core.spiffe_auth import verify_envoy_loopback_xfcc
        if self._verify_attested_mesh(request, client_ip) or verify_envoy_loopback_xfcc(
            request, allowed_callers=self._resolve_xfcc_allowed_callers()
        ):
            return await call_next(request)
        
        # =========================================================================
        # DIRECT ACCESS DETECTED - Enforce protection
        # =========================================================================
        
        # Check if already blacklisted
        if self._is_blacklisted(client_ip):
            logger.warning(
                "blocked_blacklisted_ip",
                ip=client_ip,
                path=path,
                service=self.service_name
            )
            return JSONResponse(
                status_code=403,
                content={
                    "error": "access_denied",
                    "message": "Your IP has been blocked due to repeated unauthorized access attempts.",
                    "code": "IP_BLACKLISTED",
                    "support": "Contact support@trulay.co if you believe this is an error."
                }
            )

        # Increment attempt counter
        attempt_count = self._increment_attempts(client_ip)
        
        # Log the attempt
        logger.warning(
            "direct_access_attempt",
            ip=client_ip,
            path=path,
            method=request.method,
            service=self.service_name,
            attempt=attempt_count,
            max_warnings=self.max_warnings
        )
        
        # Check if should be blocked
        if attempt_count > self.max_warnings:
            # 3rd+ attempt - BLOCK AND BLACKLIST
            self._add_to_blacklist(client_ip)
            
            return JSONResponse(
                status_code=403,
                content={
                    "error": "access_denied",
                    "message": (
                        f"You have been blocked and blacklisted for {self.blacklist_hours} hours "
                        "due to repeated unauthorized direct access attempts to this microservice."
                    ),
                    "code": "IP_BLOCKED_AND_BLACKLISTED",
                    "proper_access": {
                        "message": "All API requests must go through the SMSLY Security Gateway.",
                        "gateway_url": self.gateway_url,
                        "documentation": f"{self.gateway_url}/docs",
                    },
                    "support": "Contact support@trulay.co if you believe this is an error."
                }
            )

        # 1st or 2nd attempt - WARNING
        warnings_remaining = self.max_warnings - attempt_count + 1
        
        warning_message = (
            f"⚠️ WARNING: Direct access to this microservice is not allowed. "
            f"This is attempt {attempt_count} of {self.max_warnings + 1}. "
            f"You have {warnings_remaining} warning(s) remaining before your IP is blocked."
        )
        
        return JSONResponse(
            status_code=403,
            content={
                "error": "direct_access_forbidden",
                "message": warning_message,
                "code": "DIRECT_ACCESS_WARNING",
                "attempt": attempt_count,
                "max_attempts": self.max_warnings + 1,
                "warnings_remaining": warnings_remaining,
                "proper_access": {
                    "message": "All API requests must go through the SMSLY Security Gateway.",
                    "gateway_url": self.gateway_url,
                    "api_base_url": f"{self.gateway_url}/api/v1",
                    "documentation": f"{self.gateway_url}/docs",
                    "example": f"curl -X GET {self.gateway_url}/api/v1/{self.service_name.replace('smsly-', '')}/health"
                },
                "why": (
                    "The Security Gateway provides authentication, rate limiting, "
                    "audit logging, and threat protection for all API requests. "
                    "Direct access to microservices bypasses these security controls."
                ),
            }
        )


_ORIG_DAP_DISPATCH = DirectAccessProtectionMiddleware.dispatch


def get_direct_access_stats(redis_client, max_keys: int = 10_000) -> dict:
    """
    Get statistics about direct access attempts using non-blocking SCAN.
    
    Args:
        redis_client: Redis connection
        max_keys: Safety cap on scanned keys per prefix
        
    Returns:
        Dict with attempt and blacklist statistics
    """
    try:
        def _scan_prefix(pattern: str) -> list[str]:
            found: list[str] = []
            for raw_key in redis_client.scan_iter(match=pattern, count=200):
                key_str = raw_key.decode("utf-8", errors="replace") if isinstance(raw_key, bytes) else str(raw_key)
                found.append(key_str)
                if len(found) >= max_keys:
                    break
            return found

        blacklist_keys = _scan_prefix("direct_access:blacklist:*")
        attempt_keys = _scan_prefix("direct_access:attempts:*")

        return {
            "blacklisted_ips": len(blacklist_keys),
            "tracked_ips": len(attempt_keys),
            "blacklist_entries": [
                key.split(":")[-1] for key in blacklist_keys[:100]  # Limit to 100
            ]
        }
    except Exception as e:
        logger.error(
            "direct_access_stats_failed", error_type=type(e).__name__
        )
        return {"error": "Internal server error"}
