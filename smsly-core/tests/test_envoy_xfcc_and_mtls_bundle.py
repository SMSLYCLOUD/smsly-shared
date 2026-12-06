"""Regression tests for Envoy SANITIZE_SET loopback XFCC fallback and SPIFFE CA bundle loading."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from smsly_core import mtls
from smsly_core.auth_middleware import AuthMiddleware
from smsly_core.direct_access_protection import DirectAccessProtectionMiddleware
from smsly_core.spiffe_auth import (
    extract_verified_xfcc_spiffe_id,
    is_loopback_peer,
    verify_envoy_loopback_xfcc,
)


def _make_scope(
    path: str = "/v1/audit/events",
    client: tuple[str, int] = ("127.0.0.1", 44210),
    headers: dict[str, str] | None = None,
) -> dict:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "root_path": "",
        "headers": raw_headers,
        "client": client,
        "server": ("127.0.0.1", 8000),
    }


def test_resolve_spiffe_bundle_and_create_mesh_client_context(tmp_path, monkeypatch):
    bundle = tmp_path / "bundle.pem"
    bundle.write_text("DUMMY", encoding="utf-8")

    monkeypatch.setenv("SPIFFE_BUNDLE_PATH", str(bundle))
    captured: dict[str, object] = {}

    class _FakeCtx:
        check_hostname = True

    def _fake_create_default_context(*args, **kwargs):
        captured["cafile"] = kwargs.get("cafile")
        return _FakeCtx()

    monkeypatch.setattr(mtls.ssl, "create_default_context", _fake_create_default_context)
    ctx = mtls.create_mesh_client_context()
    assert captured["cafile"] == str(bundle)
    assert ctx.check_hostname is False

    # Falls back to default trust store cleanly when no SPIFFE bundle exists
    monkeypatch.delenv("SPIFFE_BUNDLE_PATH", raising=False)
    monkeypatch.setenv("SPIFFE_SVID_DIR", str(tmp_path / "missing"))
    monkeypatch.setattr(mtls, "SVID_DIR", tmp_path / "missing")
    monkeypatch.setattr(mtls, "_resolve_spiffe_bundle_file", lambda: None)
    captured.clear()
    ctx_default = mtls.create_mesh_client_context()
    assert captured["cafile"] is None
    assert ctx_default.check_hostname is False


def test_extract_verified_xfcc_spiffe_id_validation():
    allowed = {"spiffe://trulay.co/service/smsly-analytics-dashboard"}

    valid = (
        'By=spiffe://trulay.co/ns/default/sa/smsly;Hash=abc;'
        'Subject="CN=analytics";URI=spiffe://trulay.co/service/smsly-analytics-dashboard'
    )
    assert (
        extract_verified_xfcc_spiffe_id(valid, allowed_callers=allowed)
        == "spiffe://trulay.co/service/smsly-analytics-dashboard"
    )

    # Cross-trust-domain workload match stays valid across ecosystem.local <-> trulay.co
    legacy_uri = "URI=spiffe://ecosystem.local/service/smsly-analytics-dashboard"
    assert (
        extract_verified_xfcc_spiffe_id(legacy_uri, allowed_callers=allowed)
        == "spiffe://ecosystem.local/service/smsly-analytics-dashboard"
    )

    # Multiple comma-separated hops outside quotes must fail closed
    multi = f"{valid}, URI=spiffe://trulay.co/service/attacker"
    assert extract_verified_xfcc_spiffe_id(multi, allowed_callers=allowed) is None

    # Unclosed quotes must fail closed
    assert extract_verified_xfcc_spiffe_id('Subject="unclosed;URI=spiffe://trulay.co/service/smsly-analytics-dashboard', allowed) is None

    # Unauthorized caller must fail closed
    other = "URI=spiffe://trulay.co/service/untrusted"
    assert extract_verified_xfcc_spiffe_id(other, allowed_callers=allowed) is None


def test_verify_envoy_loopback_xfcc_peer_and_opt_out(monkeypatch):
    monkeypatch.delenv("TRUST_ENVOY_XFCC", raising=False)
    monkeypatch.delenv("TRUST_ATTESTED_MESH", raising=False)
    assert is_loopback_peer("127.0.0.1") is True
    assert is_loopback_peer("::1") is True
    assert is_loopback_peer("203.0.113.10") is False

    xfcc = {"x-forwarded-client-cert": "URI=spiffe://trulay.co/service/smsly-analytics-dashboard"}
    req_loop = Request(_make_scope(client=("127.0.0.1", 50000), headers=xfcc))
    assert (
        verify_envoy_loopback_xfcc(
            req_loop,
            allowed_callers={"spiffe://trulay.co/service/smsly-analytics-dashboard"},
        )
        == "spiffe://trulay.co/service/smsly-analytics-dashboard"
    )

    # Non-loopback TCP peer cannot spoof XFCC even if X-Forwarded-For is loopback
    req_ext = Request(
        _make_scope(
            client=("203.0.113.5", 50000),
            headers={**xfcc, "x-forwarded-for": "127.0.0.1"},
        )
    )
    assert verify_envoy_loopback_xfcc(req_ext) is None

    # Explicit opt-out disables fallback cleanly
    monkeypatch.setenv("TRUST_ENVOY_XFCC", "false")
    assert verify_envoy_loopback_xfcc(req_loop) is None


def test_auth_middleware_and_direct_access_accept_envoy_loopback_xfcc(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SPIFFE_MTLS_STRICT_MODE", "true")
    monkeypatch.setenv("DIRECT_ACCESS_WHITELIST_LOOPBACK", "false")
    monkeypatch.setenv("TRUST_ATTESTED_MESH", "false")
    monkeypatch.setenv("TRUST_ENVOY_XFCC", "true")
    monkeypatch.setenv("GATEWAY_IPS", "10.0.0.99")

    async def _handler(request: Request):
        return JSONResponse(
            {
                "authenticated": getattr(request.state, "authenticated", False),
                "auth_source": getattr(request.state, "auth_source", None),
                "spiffe_id": getattr(request.state, "spiffe_id", None),
            }
        )

    inner = Starlette(routes=[Route("/v1/audit/events", _handler, methods=["POST"])])
    inner.add_middleware(AuthMiddleware, service_name="smsly-audit-log-service")
    # Ensure non-empty allowed_callers mirrors TRUST/communication_rules.json ("*")
    for mw in inner.user_middleware:
        pass
    app = DirectAccessProtectionMiddleware(inner, max_warnings=0)

    # Walk middleware stack to inject explicit test allowlist on built AuthMiddleware instance
    async def _run(scope: dict):
        statuses = []
        bodies = []

        async def _receive():
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def _send(msg):
            if msg["type"] == "http.response.start":
                statuses.append(msg["status"])
            elif msg["type"] == "http.response.body":
                bodies.append(msg.get("body", b""))

        # Ensure built AuthMiddleware has validator allowlist set when rules file isn't mounted
        cur = app
        while hasattr(cur, "app"):
            if isinstance(cur, AuthMiddleware) and cur._spiffe_validator is not None:
                cur._spiffe_validator.allowed_callers = {"*"}
            cur = cur.app

        await app(scope, _receive, _send)
        return statuses[0], b"".join(bodies)

    # First force middleware stack build on dummy call
    async def _exercise():
        # Loopback without XFCC is rejected with 403/401
        st_no_xfcc, _ = await _run(_make_scope(client=("127.0.0.1", 51000), headers={}))
        assert st_no_xfcc in (401, 403)

        # Loopback with valid SANITIZE_SET XFCC succeeds end-to-end
        st_ok, raw = await _run(
            _make_scope(
                client=("127.0.0.1", 51001),
                headers={
                    "x-forwarded-client-cert": "URI=spiffe://trulay.co/service/smsly-analytics-dashboard",
                },
            )
        )
        assert st_ok == 200
        import json as _json
        data = _json.loads(raw)
        assert data == {
            "authenticated": True,
            "auth_source": "attested-mesh",
            "spiffe_id": "spiffe://trulay.co/service/smsly-analytics-dashboard",
        }

    asyncio.run(_exercise())


def test_envoy_xfcc_suppresses_no_spiffe_id_warning_and_negative_blacklist_caches(monkeypatch):
    from starlette.middleware.base import BaseHTTPMiddleware
    from smsly_core import spiffe_auth

    assert not issubclass(AuthMiddleware, BaseHTTPMiddleware)
    assert not issubclass(DirectAccessProtectionMiddleware, BaseHTTPMiddleware)

    warnings: list[str] = []
    orig_warn = spiffe_auth.logger.warning
    monkeypatch.setattr(
        spiffe_auth.logger,
        "warning",
        lambda event, *args, **kwargs: (warnings.append(str(event)), orig_warn(event, *args, **kwargs)),
    )

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SPIFFE_MTLS_STRICT_MODE", "true")
    monkeypatch.setenv("DIRECT_ACCESS_WHITELIST_LOOPBACK", "false")
    monkeypatch.setenv("TRUST_ATTESTED_MESH", "false")
    monkeypatch.setenv("TRUST_ENVOY_XFCC", "true")
    monkeypatch.setenv("GATEWAY_IPS", "10.0.0.99")

    async def _handler(request: Request):
        return JSONResponse({"ok": True})

    inner = Starlette(routes=[Route("/v1/audit/events", _handler, methods=["POST"])])
    inner.add_middleware(AuthMiddleware, service_name="smsly-audit-log-service")
    app = DirectAccessProtectionMiddleware(inner, max_warnings=0)

    class _FakeRedis:
        def __init__(self):
            self.exists_calls = 0
            self.blocked = set()

        def ping(self):
            return True

        def exists(self, key):
            self.exists_calls += 1
            return 1 if key in self.blocked else 0

        def setex(self, key, ttl, val):
            self.blocked.add(key)

    fake_redis = _FakeRedis()
    app._redis = fake_redis

    async def _run():
        cur = app
        while hasattr(cur, "app"):
            if isinstance(cur, AuthMiddleware) and cur._spiffe_validator is not None:
                cur._spiffe_validator.allowed_callers = {"*"}
            cur = cur.app

        statuses = []

        async def _recv():
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def _send(msg):
            if msg["type"] == "http.response.start":
                statuses.append(msg["status"])

        await app(
            _make_scope(
                client=("127.0.0.1", 51002),
                headers={"x-forwarded-client-cert": "URI=spiffe://trulay.co/service/smsly-analytics-dashboard"},
            ),
            _recv,
            _send,
        )
        assert statuses == [200]
        assert "no_spiffe_id" not in warnings

        assert await app._is_blacklisted_async("198.51.100.44") is False
        assert await app._is_blacklisted_async("198.51.100.44") is False
        assert fake_redis.exists_calls == 1

        app._add_to_blacklist("198.51.100.44")
        assert await app._is_blacklisted_async("198.51.100.44") is True

    asyncio.run(_run())
