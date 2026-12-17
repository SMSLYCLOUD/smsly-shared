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
    # System-CA fallback keeps DNS hostname verification enabled
    assert ctx_default.check_hostname is True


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


def test_xfcc_none_or_empty_allowed_callers_fails_closed_in_all_envs(monkeypatch):
    from smsly_core.spiffe_auth import _spiffe_uri_matches_allowed

    uri = "spiffe://trulay.co/service/smsly-analytics-dashboard"
    xfcc = f"URI={uri}"
    req_loop = Request(_make_scope(client=("127.0.0.1", 50000), headers={"x-forwarded-client-cert": xfcc}))

    monkeypatch.setenv("TRUST_ENVOY_XFCC", "true")
    for env_name in ("development", "test", "local", "production", None):
        if env_name is None:
            monkeypatch.delenv("ENVIRONMENT", raising=False)
        else:
            monkeypatch.setenv("ENVIRONMENT", env_name)
        assert _spiffe_uri_matches_allowed(uri, None) is False
        assert _spiffe_uri_matches_allowed(uri, set()) is False
        assert extract_verified_xfcc_spiffe_id(xfcc, allowed_callers=None) is None
        assert extract_verified_xfcc_spiffe_id(xfcc, allowed_callers=set()) is None
        assert verify_envoy_loopback_xfcc(req_loop, allowed_callers=None) is None
        assert verify_envoy_loopback_xfcc(req_loop, allowed_callers=set()) is None


def test_verify_envoy_loopback_xfcc_peer_and_opt_out(monkeypatch):
    # Prod-like env (no ENVIRONMENT/APP_ENV/ENV) requires the explicit opt-in.
    monkeypatch.setenv("TRUST_ENVOY_XFCC", "true")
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
    # Mirror TRUST/communication_rules.json ("*") before middleware instances build,
    # because AuthMiddleware captures allowed_callers at construction time.
    monkeypatch.setattr(
        "smsly_core.auth_middleware.get_allowed_callers",
        lambda service_name: {"*"},
    )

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
    app = DirectAccessProtectionMiddleware(inner, max_warnings=0)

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
    # Non-empty allowlist must exist before AuthMiddleware instances are built.
    monkeypatch.setattr(
        "smsly_core.auth_middleware.get_allowed_callers",
        lambda service_name: {"*"},
    )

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


def test_attested_mesh_bare_vs_crypto_matrix(monkeypatch):
    import hashlib
    import hmac as _hmac
    import time as _time

    _SECRET_ENVS = (
        "GATEWAY_ATTESTATION_SECRET",
        "TRUST_ATTESTED_MESH_SECRET",
        "INTERNAL_API_SECRET",
        "GATEWAY_SIGNING_SECRET",
        "SERVICE_SECRET",
    )
    peer = "10.0.0.99"
    path = "/v1/audit/events"
    method = "POST"
    key_id = "key1"
    secret = "test-attestation-secret"

    def _headers(**extra):
        return Request(
            _make_scope(
                path=path,
                client=(peer, 50000),
                headers={"x-trulay-validated": "true", **extra},
            )
        ).headers

    def _clear_secrets():
        for _k in _SECRET_ENVS:
            monkeypatch.delenv(_k, raising=False)

    monkeypatch.setenv("TRUST_ATTESTED_MESH", "true")
    monkeypatch.setenv("GATEWAY_IPS", peer)
    monkeypatch.delenv("GATEWAY_ALLOWED_IPS", raising=False)

    # Prod-like bare (validated+pinned, no sig) rejected; no secret configured.
    _clear_secrets()
    monkeypatch.setenv("ENVIRONMENT", "production")
    assert (
        AuthMiddleware._verify_attested_mesh_headers(
            _headers(), peer, method=method, path=path
        )
        is False
    )

    # Unset env (prod-like) bare rejected.
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    assert (
        AuthMiddleware._verify_attested_mesh_headers(
            _headers(), peer, method=method, path=path
        )
        is False
    )

    # Secret-configured bare rejected even in explicit test env.
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("GATEWAY_ATTESTATION_SECRET", secret)
    assert (
        AuthMiddleware._verify_attested_mesh_headers(
            _headers(), peer, method=method, path=path
        )
        is False
    )

    # Signed valid passes in production.
    monkeypatch.setenv("ENVIRONMENT", "production")
    ts_raw = str(int(_time.time()))
    canonical = "\n".join([method.upper(), path, key_id, "true", ts_raw])
    sig = _hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    signed = _headers(
        **{
            "x-trulay-attestation": sig,
            "x-trulay-attestation-timestamp": ts_raw,
            "x-trulay-key-id": key_id,
        }
    )
    assert (
        AuthMiddleware._verify_attested_mesh_headers(
            signed, peer, method=method, path=path
        )
        is True
    )

    # DAP delegation (path, method=...) agrees with canonical result.
    dap = DirectAccessProtectionMiddleware(Starlette(routes=[]), max_warnings=0)
    assert dap._verify_attested_mesh_headers(signed, peer, path, method=method) is True
    assert dap._verify_attested_mesh_headers(_headers(), peer, path, method=method) is False

    # Explicit test env, no secret configured: bare may pass (compat fallback).
    _clear_secrets()
    monkeypatch.setenv("ENVIRONMENT", "test")
    assert (
        AuthMiddleware._verify_attested_mesh_headers(
            _headers(), peer, method=method, path=path
        )
        is True
    )


def test_verify_envoy_loopback_xfcc_rejects_duplicate_headers(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("TRUST_ENVOY_XFCC", "true")
    monkeypatch.delenv("TRUST_ATTESTED_MESH", raising=False)

    allowed = {
        "spiffe://trulay.co/service/smsly-security-gateway",
        "spiffe://trulay.co/service/attacker",
    }

    dup_scope = _make_scope(client=("127.0.0.1", 52000), headers={})
    dup_scope["headers"] = [
        (b"x-forwarded-client-cert", b"URI=spiffe://trulay.co/service/smsly-security-gateway"),
        (b"x-forwarded-client-cert", b"URI=spiffe://trulay.co/service/attacker"),
    ]
    assert verify_envoy_loopback_xfcc(dup_scope, allowed_callers=allowed) is None
    assert verify_envoy_loopback_xfcc(Request(dup_scope), allowed_callers=allowed) is None

    dup_empty_second = _make_scope(client=("127.0.0.1", 52001), headers={})
    dup_empty_second["headers"] = [
        (b"x-forwarded-client-cert", b"URI=spiffe://trulay.co/service/smsly-security-gateway"),
        (b"x-forwarded-client-cert", b""),
    ]
    assert verify_envoy_loopback_xfcc(dup_empty_second, allowed_callers=allowed) is None
    assert verify_envoy_loopback_xfcc(Request(dup_empty_second), allowed_callers=allowed) is None

    single_scope = _make_scope(
        client=("127.0.0.1", 52002),
        headers={"x-forwarded-client-cert": "URI=spiffe://trulay.co/service/smsly-security-gateway"},
    )
    assert (
        verify_envoy_loopback_xfcc(single_scope, allowed_callers=allowed)
        == "spiffe://trulay.co/service/smsly-security-gateway"
    )
    assert (
        verify_envoy_loopback_xfcc(Request(single_scope), allowed_callers=allowed)
        == "spiffe://trulay.co/service/smsly-security-gateway"
    )


def test_direct_access_protection_resolves_and_enforces_xfcc_allowed_callers(monkeypatch, tmp_path):
    import smsly_core.direct_access_protection as dap

    monkeypatch.setattr(dap, "WHITELIST_LOOPBACK", False)
    monkeypatch.setattr(dap, "WHITELIST_NETS", [])
    monkeypatch.setattr(dap, "GATEWAY_IPS", {"10.0.0.99"})
    monkeypatch.setenv("TRUST_ATTESTED_MESH", "false")
    monkeypatch.setenv("TRUST_ENVOY_XFCC", "true")
    monkeypatch.delenv("ENVOY_XFCC_ALLOWED_CALLERS", raising=False)
    monkeypatch.delenv("COMMUNICATION_RULES_PATH", raising=False)
    monkeypatch.delenv("SERVICE_NAME", raising=False)

    async def _inner_app(scope, receive, send):
        resp = JSONResponse({"ok": True})
        await resp(scope, receive, send)

    async def _call_asgi(mw: DirectAccessProtectionMiddleware, scope: dict) -> int:
        statuses: list[int] = []

        async def _recv():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg):
            if msg["type"] == "http.response.start":
                statuses.append(msg["status"])

        await mw(scope, _recv, _send)
        return statuses[0]

    async def _call_dispatch(mw: DirectAccessProtectionMiddleware, scope: dict) -> int:
        async def _recv():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _next(_req: Request):
            return JSONResponse({"ok": True})

        resp = await mw.dispatch(Request(scope, _recv), _next)
        return resp.status_code

    def _xfcc_scope(spiffe_id: str) -> dict:
        return _make_scope(
            client=("127.0.0.1", 53000),
            headers={"x-forwarded-client-cert": f"URI={spiffe_id}"},
        )

    async def _exercise():
        # 1. Explicit allowed_callers on DirectAccessProtectionMiddleware (prod env)
        monkeypatch.setenv("ENVIRONMENT", "production")
        mw_explicit = DirectAccessProtectionMiddleware(
            _inner_app,
            max_warnings=0,
            allowed_callers={"spiffe://trulay.co/service/explicit-caller"},
        )
        mw_explicit._redis = None
        assert await _call_asgi(mw_explicit, _xfcc_scope("spiffe://trulay.co/service/explicit-caller")) == 200
        assert await _call_dispatch(mw_explicit, _xfcc_scope("spiffe://trulay.co/service/explicit-caller")) == 200
        assert await _call_asgi(mw_explicit, _xfcc_scope("spiffe://trulay.co/service/untrusted")) == 403
        assert await _call_dispatch(mw_explicit, _xfcc_scope("spiffe://trulay.co/service/untrusted")) == 403

        # Duplicate XFCC headers rejected through both __call__ and dispatch
        dup_scope = _make_scope(client=("127.0.0.1", 53001), headers={})
        dup_scope["headers"] = [
            (b"x-forwarded-client-cert", b"URI=spiffe://trulay.co/service/explicit-caller"),
            (b"x-forwarded-client-cert", b"URI=spiffe://trulay.co/service/untrusted"),
        ]
        assert await _call_asgi(mw_explicit, dup_scope) == 403
        assert await _call_dispatch(mw_explicit, dup_scope) == 403

        # 2. ENVOY_XFCC_ALLOWED_CALLERS CSV env var
        monkeypatch.setenv(
            "ENVOY_XFCC_ALLOWED_CALLERS",
            "spiffe://trulay.co/service/envoy-a, spiffe://trulay.co/service/envoy-b",
        )
        mw_env = DirectAccessProtectionMiddleware(_inner_app, max_warnings=0)
        mw_env._redis = None
        assert await _call_asgi(mw_env, _xfcc_scope("spiffe://trulay.co/service/envoy-b")) == 200
        assert await _call_dispatch(mw_env, _xfcc_scope("spiffe://trulay.co/service/envoy-b")) == 200
        assert await _call_asgi(mw_env, _xfcc_scope("spiffe://trulay.co/service/untrusted")) == 403
        assert await _call_dispatch(mw_env, _xfcc_scope("spiffe://trulay.co/service/untrusted")) == 403

        # 3. communication_rules.json via service_name (both production and development!)
        monkeypatch.delenv("ENVOY_XFCC_ALLOWED_CALLERS", raising=False)
        rules_file = tmp_path / "communication_rules.json"
        rules_file.write_text(
            '{"rules": {"smsly-audit-log-service": {"allowed_callers": ["spiffe://{trust_domain}/service/smsly-security-gateway"]}}}',
            encoding="utf-8",
        )
        monkeypatch.setenv("COMMUNICATION_RULES_PATH", str(rules_file))

        mw_rules = DirectAccessProtectionMiddleware(
            _inner_app,
            service_name="smsly-audit-log-service",
            max_warnings=0,
        )
        mw_rules._redis = None

        for env_name in ("production", "development"):
            monkeypatch.setenv("ENVIRONMENT", env_name)
            assert await _call_asgi(mw_rules, _xfcc_scope("spiffe://trulay.co/service/smsly-security-gateway")) == 200
            assert await _call_dispatch(mw_rules, _xfcc_scope("spiffe://trulay.co/service/smsly-security-gateway")) == 200
            # Must NEVER bypass communication_rules.json with allowed_callers=None, even in development
            assert await _call_asgi(mw_rules, _xfcc_scope("spiffe://trulay.co/service/attacker")) == 403
            assert await _call_dispatch(mw_rules, _xfcc_scope("spiffe://trulay.co/service/attacker")) == 403

        # Default communication_rules.json (without COMMUNICATION_RULES_PATH) also enforces service_name rules
        monkeypatch.delenv("COMMUNICATION_RULES_PATH", raising=False)
        monkeypatch.setenv("ENVIRONMENT", "development")
        assert await _call_asgi(mw_rules, _xfcc_scope("spiffe://trulay.co/service/smsly-security-gateway")) == 200
        assert await _call_dispatch(mw_rules, _xfcc_scope("spiffe://trulay.co/service/smsly-security-gateway")) == 200
        assert await _call_asgi(mw_rules, _xfcc_scope("spiffe://trulay.co/service/attacker")) == 403
        assert await _call_dispatch(mw_rules, _xfcc_scope("spiffe://trulay.co/service/attacker")) == 403

    asyncio.run(_exercise())
