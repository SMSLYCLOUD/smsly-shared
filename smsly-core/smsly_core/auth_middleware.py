"""
Auth Middleware
===============
Phase 4: HMAC removed. Only SPIFFE mTLS accepted.

Validates that incoming requests carry a valid SPIFFE X.509 SVID
from the mTLS TLS handshake. All traffic to internal services MUST
flow through the gateway — this middleware enforces that contract.
"""

import asyncio
import ipaddress as _ip
import os as _os
from fastapi import Request
from starlette.datastructures import Headers
from starlette.responses import Response, JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send
import structlog

try:
    from smsly_core.spiffe_auth import (
        DualAuthValidator,
        extract_peer_cert_der,
        get_allowed_callers,
        verify_envoy_loopback_xfcc,
    )
    _SPIFFE_AVAILABLE = True
except ImportError:
    _SPIFFE_AVAILABLE = False
    extract_peer_cert_der = None  # type: ignore[assignment]
    verify_envoy_loopback_xfcc = None  # type: ignore[assignment]

logger = structlog.get_logger(__name__)

_BYPASS_PATHS = frozenset({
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
})


class _ASGIPassthroughResponse(Response):
    """Sentinel returned to monkeypatched dispatch() once self.app has already run."""


class AuthMiddleware:
    """
    Pure ASGI middleware authenticating requests via SPIFFE mTLS / Envoy XFCC.

    Phase 4: HMAC removed. Only SPIFFE mTLS (or pinned Envoy loopback XFCC /
    explicitly enabled attested mesh) is accepted.

    Environment variables:
        MIGRATION_PHASE — phase4 (default)
        FEATURE_SPIFFE_MTLS — enable SPIFFE mTLS (default: true)
        SPIFFE_MTLS_STRICT_MODE — require mTLS (default: true)
        SPIFFE_TRUST_DOMAIN — trust domain (default: trulay.co)
    """

    def __init__(self, app: ASGIApp, service_name: str = "unknown"):
        self.app = app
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

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        if type(self).dispatch is not _ORIG_AUTH_MIDDLEWARE_DISPATCH:
            request = Request(scope, receive)

            async def _call_next(req: Request):
                await self.app(req.scope, req.receive, send)
                return _ASGIPassthroughResponse(status_code=200)

            resp = await self.dispatch(request, _call_next)
            if not isinstance(resp, _ASGIPassthroughResponse) and resp is not None:
                await resp(scope, receive, send)
            return

        path = scope.get("path") or "/"
        if path in _BYPASS_PATHS:
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        peer = client[0] if isinstance(client, (tuple, list)) and client else ""
        _env = _os.getenv("ENVIRONMENT", "").strip().lower()
        if _env not in ("production", "staging", "prod") and (
            _os.getenv("TESTING") == "true"
            or _env in ("test", "testing")
            or peer == "testclient"
        ):
            await self.app(scope, receive, send)
            return

        if not self._spiffe_validator:
            logger.error("auth_no_validator", path=path)
            resp = JSONResponse(
                status_code=503,
                content={"error": "authentication_unavailable", "detail": "Auth service not configured"},
            )
            await resp(scope, receive, send)
            return

        peer_cert_der = extract_peer_cert_der(scope) if extract_peer_cert_der is not None else None
        result = self._spiffe_validator.validate(
            peer_cert_der=peer_cert_der,
            method=scope.get("method", ""),
            path=path,
            warn_on_missing=False,
        )

        if result.authenticated:
            state = scope.setdefault("state", {})
            state["authenticated"] = True
            state["auth_source"] = result.method
            state["spiffe_id"] = result.spiffe_id
            await self.app(scope, receive, send)
            return

        if verify_envoy_loopback_xfcc is not None:
            xfcc_spiffe_id = verify_envoy_loopback_xfcc(
                scope,
                allowed_callers=getattr(self._spiffe_validator, "allowed_callers", None),
                trust_domain=getattr(self._spiffe_validator, "trust_domain", None),
            )
            if xfcc_spiffe_id:
                state = scope.setdefault("state", {})
                state["authenticated"] = True
                state["auth_source"] = "attested-mesh"
                state["spiffe_id"] = xfcc_spiffe_id
                await self.app(scope, receive, send)
                return

        headers = Headers(scope=scope)
        if self._verify_attested_mesh_headers(headers, peer):
            state = scope.setdefault("state", {})
            state["authenticated"] = True
            state["auth_source"] = "attested-mesh"
            state["spiffe_id"] = (
                headers.get("x-trulay-key-id")
                or headers.get("x-smsly-key-id", "")
            )
            await self.app(scope, receive, send)
            return

        logger.warning("auth_failed", path=path, reason=result.reason)
        resp = JSONResponse(
            status_code=401,
            content={
                "error": "authentication_failed",
                "detail": result.reason or "Valid SPIFFE mTLS identity required",
            },
        )
        await resp(scope, receive, send)

    async def dispatch(self, request: Request, call_next) -> Response:
        # Health & public OIDC/JWKS discovery endpoints bypass auth
        if request.url.path in _BYPASS_PATHS:
            return await call_next(request)

        _env = _os.getenv("ENVIRONMENT", "").strip().lower()
        if _env not in ("production", "staging", "prod") and (
            _os.getenv("TESTING") == "true"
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

        peer_cert_der = extract_peer_cert_der(request) if extract_peer_cert_der is not None else None
        result = self._spiffe_validator.validate(
            peer_cert_der=peer_cert_der,
            method=request.method,
            path=request.url.path,
            warn_on_missing=False,
        )

        if result.authenticated:
            request.state.authenticated = True
            request.state.auth_source = result.method
            request.state.spiffe_id = result.spiffe_id
            return await call_next(request)

        if verify_envoy_loopback_xfcc is not None:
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

    @staticmethod
    def _verify_attested_mesh_headers(headers: Headers, peer: str) -> bool:
        """Accept gateway-attested mesh traffic (explicit opt-in only)."""
        if _os.getenv("TRUST_ATTESTED_MESH", "false").strip().lower() not in (
            "1", "true", "yes",
        ):
            return False
        raw = (
            headers.get("x-trulay-validated")
            or headers.get("x-smsly-validated", "")
            or ""
        )
        if not any(p.strip().lower() == "true" for p in raw.split(",")):
            return False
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

    def _verify_attested_mesh(self, request: Request) -> bool:
        """Accept gateway-attested mesh traffic (explicit opt-in only)."""
        peer = request.client.host if request.client else ""
        return self._verify_attested_mesh_headers(request.headers, peer)


_ORIG_AUTH_MIDDLEWARE_DISPATCH = AuthMiddleware.dispatch


__all__ = ["AuthMiddleware"]
