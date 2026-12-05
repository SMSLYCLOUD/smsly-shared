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

import ipaddress
import os
from typing import Set
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from datetime import datetime, timezone
import structlog
import hashlib
import hmac

logger = structlog.get_logger(__name__)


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
        environment = os.getenv("ENVIRONMENT", "development")
        if environment in ("production", "staging", "prod"):
            return False
        if is_internal_ip(ip):
            return True
    
    return False


class DirectAccessProtectionMiddleware(BaseHTTPMiddleware):
    """
    Middleware that protects microservices from direct access.
    
    Any IP attempting to access the service without going through the
    Security Gateway will be:
    1. Warned (1st-2nd attempt) with guidance on the proper URL
    2. Blocked and blacklisted (3rd+ attempt)
    
    Uses Redis for distributed tracking across multiple service instances.
    """
    
    def __init__(
        self,
        app,
        service_name: str = None,
        gateway_url: str = None,
        max_warnings: int = None,
        blacklist_hours: int = None,
        redis_url: str = None,
        excluded_paths: Set[str] = None,
    ):
        super().__init__(app)
        self.service_name = service_name or SERVICE_NAME
        self.gateway_url = gateway_url or GATEWAY_URL
        self.max_warnings = max_warnings if max_warnings is not None else MAX_WARNINGS
        self.blacklist_hours = blacklist_hours if blacklist_hours is not None else BLACKLIST_DURATION_HOURS
        self.excluded_paths = excluded_paths or {"/health", "/ready", "/metrics"}
        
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
    
    def _is_blacklisted(self, ip: str) -> bool:
        """Check if IP is blacklisted."""
        if self._redis:
            try:
                return self._redis.exists(self._get_blacklist_key(ip)) > 0
            except Exception:
                pass
        
        # Fallback to memory
        return ip in getattr(self, '_memory_blacklist', set())
    
    def _add_to_blacklist(self, ip: str):
        """Add IP to blacklist."""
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
    
    async def _verify_gateway_signature(self, request: Request) -> bool:
        """Verify the gateway signature."""
        timestamp = request.headers.get("X-Gateway-Timestamp")
        signature = request.headers.get("X-Gateway-Signature")

        if not timestamp or not signature:
            return False

        # 1. Verify timestamp freshness (5 minutes)
        try:
            # Handle ISO format with Z or offset
            ts_str = timestamp
            if ts_str.endswith('Z'):
                ts_str = ts_str[:-1] + '+00:00'
            ts = datetime.fromisoformat(ts_str)
            now = datetime.now(timezone.utc)
            # Allow 5 mins clock skew
            if abs((now - ts).total_seconds()) > 300:
                logger.warning("expired_gateway_signature", timestamp=timestamp)
                return False
        except Exception:
             return False

        # 2. Reconstruct signature
        # Try specific secrets
        secret = os.getenv("GATEWAY_SECRET") or os.getenv("INTERNAL_API_SECRET")
        if not secret:
            # If no secret configured, we can't verify, so we must assume invalid
            logger.error("missing_secret_for_signature_verification")
            return False

        # We attempt to verify. Note: The proxy might sign the full path or relative.
        # We try strict match first.
        # Also need body hash.
        body_hash = None
        try:
            # Only read body if we can do so safely without consuming the stream
            # Starlette's BaseHTTPMiddleware consumes the stream if we await request.body()
            # UNLESS we are in a context where it's already cached or we use the set_body workaround.

            # To be safe and compatible with BaseHTTPMiddleware:
            # We read the body, but then we MUST restore it for the downstream app.

            body = await request.body()
            if body:
                body_hash = hashlib.sha256(body).hexdigest()

            # RESTORE BODY FOR DOWNSTREAM APP
            # This is the critical fix for BaseHTTPMiddleware consumption issue
            async def receive_body():
                return {"type": "http.request", "body": body, "more_body": False}
            request._receive = receive_body

        except Exception as e:
            logger.warning("failed_to_read_body_for_signature", error=str(e))
            return False

        # Reconstruct message: timestamp:path[:body_hash]
        path = request.url.path

        # Check signature
        msg = f"{timestamp}:{path}"
        if body_hash:
            msg += f":{body_hash}"

        expected = hmac.new(
            secret.encode(),
            msg.encode(),
            hashlib.sha256
        ).hexdigest()

        if hmac.compare_digest(expected, signature):
            return True

        # Fallback: Check if path was signed with prefix (common in proxy scenarios)
        # e.g. /v1/audit/events signed vs /events received
        # But for security, strict match is better.
        # If verification fails, we log and return False.
        return False

    def _verify_attested_mesh(self, request: Request, client_ip: str) -> bool:
        """Accept gateway-attested mesh traffic (explicit opt-in only)."""
        if os.getenv("TRUST_ATTESTED_MESH", "false").strip().lower() not in (
            "1", "true", "yes",
        ):
            return False
        raw = (
            request.headers.get("x-trulay-validated")
            or request.headers.get("x-smsly-validated", "")
            or ""
        )
        if not any(p.strip().lower() == "true" for p in raw.split(",")):
            return False
        import ipaddress as _ip
        exact = {
            p.strip() for p in os.getenv("GATEWAY_IPS", "").split(",") if p.strip()
        }
        if client_ip and client_ip in exact:
            pinned = True
        else:
            pinned = False
            try:
                addr = _ip.ip_address(client_ip)
            except ValueError:
                return False
            for cidr in (
                p.strip() for p in os.getenv("GATEWAY_ALLOWED_IPS", "").split(",")
                if p.strip()
            ):
                try:
                    if addr in _ip.ip_network(cidr, strict=False):
                        pinned = True
                        break
                except ValueError:
                    continue
        if not pinned:
            logger.debug("attested_mesh_unpinned", ip=client_ip)
            return False
        logger.debug("attested_mesh_passed", ip=client_ip, path=request.url.path)
        return True

    async def dispatch(self, request: Request, call_next):
        """Process request and enforce direct access protection."""
        path = request.url.path

        # Allow health checks and metrics (needed for orchestrators)
        _env = os.getenv("ENVIRONMENT", "").strip().lower()
        _is_test_bypass = _env not in ("production", "staging", "prod") and (
            os.getenv("TESTING") == "true"
            or _env in ("test", "testing")
        )
        if path in self.excluded_paths or _is_test_bypass:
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
        if self._verify_attested_mesh(request, client_ip) or verify_envoy_loopback_xfcc(request):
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
        return {"error": str(e)}
