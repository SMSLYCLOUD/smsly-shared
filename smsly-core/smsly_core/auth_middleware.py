"""
Auth Middleware
===============
Phase 4: HMAC removed. Only SPIFFE mTLS accepted.

Validates that incoming requests carry a valid SPIFFE X.509 SVID
from the mTLS TLS handshake. All traffic to internal services MUST
flow through the gateway — this middleware enforces that contract.
"""

import asyncio
import hashlib
import hmac
import ipaddress as _ip
import os as _os
import time as _time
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

# Frozen Wave5A must match database.py:50-51
_PROD_ENVS = {"production", "staging", "prod"}
_DEV_ENVS = {"test", "testing", "dev", "development", "local"}


def _is_auth_bypass_env() -> bool:
    env = _os.getenv("ENVIRONMENT", "").strip().lower()
    if env in {"test", "testing"}:
        return True
    # TESTING only counts in {"1", "true"} and never overrides prod-like/unknown envs.
    return env in _DEV_ENVS and _os.getenv("TESTING", "").strip().lower() in {"1", "true"}


def _is_prod_like() -> bool:
    """Prod-like := env not in _DEV_ENVS (unset/empty/unknown/prod all fail closed)."""
    return _os.getenv("ENVIRONMENT", "").strip().lower() not in _DEV_ENVS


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
    "/v1/backoffice/jwks",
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
        if _is_auth_bypass_env():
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
        if self._verify_attested_mesh_headers(headers, peer, method=scope.get("method", ""), path=path):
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

        if _is_auth_bypass_env():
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
    def _attestation_secret() -> str:
        for _k in ("GATEWAY_ATTESTATION_SECRET", "TRUST_ATTESTED_MESH_SECRET", "INTERNAL_API_SECRET", "GATEWAY_SIGNING_SECRET", "SERVICE_SECRET"):
            _v = _os.getenv(_k, "").strip()
            if _v:
                return _v
        return ""

    # Alias for callers/tests that access the helper via the class.
    _is_auth_bypass_env = staticmethod(_is_auth_bypass_env)

    @staticmethod
    def _is_test_compat() -> bool:
        # NOTE: name collision with smsly_core.database._is_test_compat, which
        # differs (any _DEV_ENVS env is compat there). Here it is the same
        # predicate as _is_auth_bypass_env: test/testing, or dev env + TESTING.
        return _is_auth_bypass_env()

    @staticmethod
    def _verify_attested_mesh_headers(headers: Headers, peer: str, method: str = "", path: str = "") -> bool:
        """Accept gateway-attested mesh traffic only with a signed attestation.

        Requires TRUST_ATTESTED_MESH opt-in, a pinned gateway peer (exact
        GATEWAY_IPS or GATEWAY_ALLOWED_IPS CIDR), validated=true, AND an
        HMAC-SHA256 signature over method/path/key-id/validated/timestamp
        (fresh, 300s) using a configured attestation secret. Bare
        validated+CIDR is accepted only in explicit test/dev compat.
        """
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
        pinned = False
        exact = {
            p.strip() for p in _os.getenv("GATEWAY_IPS", "").split(",") if p.strip()
        }
        if peer and peer in exact:
            pinned = True
        else:
            try:
                addr = _ip.ip_address(peer)
            except ValueError:
                addr = None
            if addr is not None:
                for cidr in (
                    p.strip() for p in _os.getenv("GATEWAY_ALLOWED_IPS", "").split(",")
                    if p.strip()
                ):
                    try:
                        if addr in _ip.ip_network(cidr, strict=False):
                            pinned = True
                            break
                    except ValueError:
                        continue
        if not pinned:
            logger.debug("auth_attested_mesh_unpinned", ip=peer)
            return False
        secret = AuthMiddleware._attestation_secret()
        sig = (
            headers.get("x-trulay-attestation")
            or headers.get("x-smsly-attestation", "")
            or ""
        ).strip().lower()
        ts_raw = (
            headers.get("x-trulay-attestation-timestamp")
            or headers.get("x-smsly-attestation-timestamp", "")
            or ""
        ).strip()
        key_id = (
            headers.get("x-trulay-key-id")
            or headers.get("x-smsly-key-id", "")
            or ""
        ).strip()
        secret_configured = bool(secret)
        if secret_configured or _is_prod_like():
            if not (secret and sig and ts_raw):
                return False
            try:
                if abs(int(_time.time()) - int(ts_raw)) > 300:
                    return False
            except (ValueError, TypeError):
                return False
            canonical = "\n".join([str(method or "").upper(), str(path or ""), key_id, "true", ts_raw])
            expected = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected, sig):
                logger.debug("auth_attested_mesh_signed_passed", ip=peer)
                return True
            return False
        if not secret_configured and not _is_prod_like() and AuthMiddleware._is_test_compat():
            return True
        return False

    def _verify_attested_mesh(self, request: Request) -> bool:
        """Accept gateway-attested mesh traffic (explicit opt-in only)."""
        peer = request.client.host if request.client else ""
        return self._verify_attested_mesh_headers(
            request.headers, peer, method=request.method, path=request.url.path
        )


_ORIG_AUTH_MIDDLEWARE_DISPATCH = AuthMiddleware.dispatch


__all__ = ["AuthMiddleware"]
