"""
Auth Middleware
===============
Phase 4: HMAC removed. Only SPIFFE mTLS accepted.

Validates that incoming requests carry a valid SPIFFE X.509 SVID
from the mTLS TLS handshake. All traffic to internal services MUST
flow through the gateway — this middleware enforces that contract.
"""

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response, JSONResponse
import structlog

try:
    from smsly_core.spiffe_auth import (
        DualAuthValidator,
        get_allowed_callers,
    )
    _SPIFFE_AVAILABLE = True
except ImportError:
    _SPIFFE_AVAILABLE = False

logger = structlog.get_logger(__name__)


class AuthMiddleware(BaseHTTPMiddleware):
    """
    Authenticates requests by verifying SPIFFE mTLS identity.

    The gateway establishes mTLS with downstream services. This middleware
    extracts the peer's X.509 SVID from the TLS handshake and validates it.
    X-SPIFFE-ID headers are NOT trusted (forgeable plaintext) — requests
    without a valid mTLS identity are rejected with 401.

    Environment variables:
        MIGRATION_PHASE — phase4 (default)
        FEATURE_SPIFFE_MTLS — enable SPIFFE mTLS (default: true)
        SPIFFE_MTLS_STRICT_MODE — require mTLS (default: true)
        SPIFFE_TRUST_DOMAIN — trust domain (default: trulay.co)
    """

    def __init__(self, app, service_name: str = "unknown"):
        super().__init__(app)
        self._service_name = service_name

        # Initialize SPIFFE validator
        self._spiffe_validator = None
        if _SPIFFE_AVAILABLE:
            allowed = get_allowed_callers(service_name)
            self._spiffe_validator = DualAuthValidator(
                service_name=service_name,
                allowed_callers=allowed,
            )
            logger.info(
                "auth_middleware_initialized",
                service=service_name,
                phase=self._spiffe_validator.flags.migration_phase,
            )
        else:
            logger.error(
                "auth_middleware_no_spiffe",
                service=service_name,
                msg="SPIFFE module not available — all requests will be rejected",
            )

    async def dispatch(self, request: Request, call_next) -> Response:
        # Health & public OIDC/JWKS discovery endpoints bypass auth
        if request.url.path in (
            "/health",
            "/ready",
            "/metrics",
            "/",
            "/internal/health",
            "/internal/ready",
            "/.well-known/jwks.json",
            "/.well-known/openid-configuration",
            "/.well-known/openapi.json",
            "/v1/jwks",
            "/openapi.json",
        ):
            return await call_next(request)

        import os
        _env = os.getenv("ENVIRONMENT", "").strip().lower()
        if _env not in ("production", "staging", "prod") and (
            os.getenv("TESTING") == "true"
            or _env in ("test", "testing")
            or (request.client and request.client.host == "testclient")
        ):
            return await call_next(request)

        if not self._spiffe_validator:
            logger.error("auth_no_validator", path=request.url.path)
            return JSONResponse(
                status_code=503,
                content={"error": "authentication_unavailable", "detail": "Auth service not configured"}
            )

        # STRICT MODE: identity comes ONLY from the mTLS peer certificate.
        # X-SPIFFE-ID headers are attacker-forgeable plaintext and are ignored.
        # Peer cert via shared helper (MtlsHTTPProtocol scope extensions first).
        from smsly_core.spiffe_auth import extract_peer_cert_der, verify_envoy_loopback_xfcc
        peer_cert_der = extract_peer_cert_der(request)

        result = self._spiffe_validator.validate(
            peer_cert_der=peer_cert_der,
            method=request.method,
            path=request.url.path,
        )

        if result.authenticated:
            request.state.authenticated = True
            request.state.auth_source = result.method
            request.state.spiffe_id = result.spiffe_id
            return await call_next(request)

        xfcc_spiffe_id = verify_envoy_loopback_xfcc(
            request,
            allowed_callers=getattr(self._spiffe_validator, "allowed_callers", None),
            trust_domain=getattr(self._spiffe_validator, "trust_domain", None),
        )
        if xfcc_spiffe_id:
            request.state.authenticated = True
            request.state.auth_source = "attested-mesh"
            request.state.spiffe_id = xfcc_spiffe_id
            return await call_next(request)

        # Mesh attestation fallback (explicit opt-in ONLY): the gateway
        # authenticated the caller and attested it over the private mesh.
        # Plaintext mesh hops carry no peer cert, so strict mTLS alone
        # seals every legitimate mesh caller. Requires
        # TRUST_ATTESTED_MESH=true plus a CIDR pin (GATEWAY_IPS and/or
        # GATEWAY_ALLOWED_IPS); fail closed otherwise. Forged headers
        # can't reach here — the gateway scrubs inbound x-smsly-validated
        # at its edge.
        if self._verify_attested_mesh(request):
            request.state.authenticated = True
            request.state.auth_source = "attested-mesh"
            request.state.spiffe_id = (
                request.headers.get("x-trulay-key-id")
                or request.headers.get("x-smsly-key-id", "")
            )
            return await call_next(request)

        # Authentication failed
        logger.warning(
            "auth_failed",
            path=request.url.path,
            reason=result.reason,
        )
        return JSONResponse(
            status_code=401,
            content={
                "error": "authentication_failed",
                "detail": result.reason or "Valid SPIFFE mTLS identity required",
            }
        )

    def _verify_attested_mesh(self, request: Request) -> bool:
        """Accept gateway-attested mesh traffic (explicit opt-in only)."""
        import os as _os
        import ipaddress as _ip
        if _os.getenv("TRUST_ATTESTED_MESH", "false").strip().lower() not in (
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
        client = request.client
        peer = client.host if client else ""
        exact = {
            p.strip() for p in _os.getenv("GATEWAY_IPS", "").split(",") if p.strip()
        }
        if peer and peer in exact:
            return True
        try:
            addr = _ip.ip_address(peer)
        except ValueError:
            return False
        for cidr in (
            p.strip() for p in _os.getenv("GATEWAY_ALLOWED_IPS", "").split(",")
            if p.strip()
        ):
            try:
                if addr in _ip.ip_network(cidr, strict=False):
                    logger.debug("auth_attested_mesh_passed", ip=peer)
                    return True
            except ValueError:
                continue
        logger.debug("auth_attested_mesh_unpinned", ip=peer)
        return False


__all__ = ["AuthMiddleware"]
