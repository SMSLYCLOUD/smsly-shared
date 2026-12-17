"""TI-F-21/22/24: sslmode=require verifying ctx, prefer rejected prod-like, limiter fail-closed + tenant prefix."""
import os as _os
import ssl
import pytest
from smsly_core.database import prepare_asyncpg_url_and_ssl
from smsly_core.rate_limit.redis_limiter import RedisRateLimiter

PG = _os.getenv("TEST_DATABASE_URL", "postgresql://user@db.example.com:5432/app")  # credential-free synthetic default

def test_require_is_verifying(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False); monkeypatch.delenv("ENV", raising=False)
    monkeypatch.delenv("APP_ENV", raising=False); monkeypatch.delenv("TESTING", raising=False)
    _, ctx = prepare_asyncpg_url_and_ssl(PG + "?sslmode=require")
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

def test_prefer_rejected_prod_like(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    with pytest.raises(ValueError):
        prepare_asyncpg_url_and_ssl(PG + "?sslmode=prefer")

def test_disable_rejected_prod_like(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "staging")
    with pytest.raises(ValueError):
        prepare_asyncpg_url_and_ssl(PG + "?sslmode=disable")

def test_require_dev_compat_still_verifying_or_insecure_only_with_override(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test"); monkeypatch.delenv("DATABASE_SSL_INSECURE_DEV", raising=False)
    _, ctx = prepare_asyncpg_url_and_ssl(PG + "?sslmode=prefer")
    assert ctx.verify_mode == ssl.CERT_REQUIRED

def test_limiter_fail_closed_forced_prod(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production"); monkeypatch.setenv("RATE_LIMIT_FAIL_CLOSED", "0")
    rl = RedisRateLimiter.__new__(RedisRateLimiter)
    # construct via __init__ with dummy client
    rl2 = RedisRateLimiter(object(), fail_closed=False)
    assert rl2.fail_closed is True

def test_limiter_fail_closed_unset(monkeypatch):
    for k in ("ENVIRONMENT", "ENV", "APP_ENV", "TESTING"): monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("RATE_LIMIT_FAIL_CLOSED", "0")
    assert RedisRateLimiter(object()).fail_closed is True

def test_get_key_tenant_prefix():
    rl = RedisRateLimiter(object())
    assert rl.get_key("email", "key1", tenant_id="t1") == "ratelimit:t1:email:key1"
    assert rl.get_key("email", "key1") == "ratelimit:email:key1"
