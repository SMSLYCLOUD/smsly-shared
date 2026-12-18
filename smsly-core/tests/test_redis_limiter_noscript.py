"""Regression tests for RedisRateLimiter NoScriptError recovery."""

import asyncio
import importlib.util
from pathlib import Path
import pytest

from smsly_core.rate_limit import redis_limiter as pkg_redis_limiter

_STANDALONE_PATH = Path(__file__).resolve().parent.parent / "smsly_core" / "rate_limit.py"
_SPEC = importlib.util.spec_from_file_location("smsly_core_standalone_rate_limit", _STANDALONE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
standalone_rate_limit = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(standalone_rate_limit)


class NoScriptError(Exception):
    """Mirrors redis.exceptions.NoScriptError where 'NOSCRIPT ' is stripped."""


class SubclassedNoScriptError(NoScriptError):
    """Subclass of NoScriptError to verify MRO-based classification."""


class ResponseError(Exception):
    """Mirrors redis.exceptions.ResponseError."""


class FakeRedis:
    """Fake async Redis client simulating Lua script cache flushes."""

    def __init__(self, fail_sequence, success_result=None):
        self.fail_sequence = list(fail_sequence)
        self.success_result = success_result or [1, 99, 100, 1700000060, 0]
        self.script_load_calls = 0
        self.evalsha_calls = []

    async def script_load(self, script: str) -> str:
        self.script_load_calls += 1
        return f"sha_v{self.script_load_calls}"

    async def evalsha(self, sha: str, numkeys: int, *args):
        self.evalsha_calls.append((sha, numkeys, args))
        if self.fail_sequence:
            exc = self.fail_sequence.pop(0)
            if exc is not None:
                raise exc
        return self.success_result


MODULES = [
    pytest.param(pkg_redis_limiter, id="rate_limit.redis_limiter"),
    pytest.param(standalone_rate_limit, id="rate_limit.py"),
]


@pytest.mark.parametrize("mod", MODULES)
def test_is_noscript_error_classification(mod):
    fn = mod._is_noscript_error
    assert fn(NoScriptError("No matching script. Please use EVAL.")) is True
    assert fn(NoScriptError("")) is True
    assert fn(SubclassedNoScriptError("cache flushed")) is True
    assert fn(ResponseError("NOSCRIPT No matching script. Please use EVAL.")) is True
    assert fn(ResponseError("No matching script. Please use EVAL.")) is True
    assert fn(ResponseError("no matching script")) is True
    assert fn(ResponseError("WRONGTYPE Operation against a key")) is False
    assert fn(ConnectionError("connection reset")) is False


@pytest.mark.parametrize("mod", MODULES)
@pytest.mark.parametrize(
    "noscript_exc",
    [
        NoScriptError("No matching script. Please use EVAL."),
        ResponseError("NOSCRIPT No matching script. Please use EVAL."),
        ResponseError("No matching script. Please use EVAL."),
    ],
    ids=["NoScriptError-stripped", "ResponseError-NOSCRIPT", "ResponseError-no-matching"],
)
def test_check_reloads_and_retries_once_on_noscript(mod, noscript_exc, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    fake_redis = FakeRedis(
        fail_sequence=[noscript_exc],
        success_result=[1, 9, 10, 1700000060, 0],
    )
    limiter = mod.RedisRateLimiter(fake_redis, rate=10, window=60)
    assert limiter.fail_closed is True

    info = asyncio.run(limiter.check("ratelimit:t1:sms:k1"))

    assert info.allowed is True
    assert info.remaining == 9
    assert info.limit == 10
    assert info.reset_at == 1700000060
    assert info.retry_after is None
    assert fake_redis.script_load_calls == 2
    assert len(fake_redis.evalsha_calls) == 2
    assert fake_redis.evalsha_calls[0][0] == "sha_v1"
    assert fake_redis.evalsha_calls[1][0] == "sha_v2"
    assert limiter._script_sha == "sha_v2"


@pytest.mark.parametrize("mod", MODULES)
def test_check_falls_back_to_fail_closed_when_noscript_persists(mod, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    fake_redis = FakeRedis(
        fail_sequence=[
            NoScriptError("No matching script. Please use EVAL."),
            NoScriptError("No matching script. Please use EVAL."),
        ]
    )
    limiter = mod.RedisRateLimiter(fake_redis, rate=10, window=60)

    info = asyncio.run(limiter.check("ratelimit:t1:sms:k1"))

    assert info.allowed is False
    assert info.remaining == 0
    assert info.limit == 10
    assert info.retry_after == 60
    assert fake_redis.script_load_calls == 2
    assert len(fake_redis.evalsha_calls) == 2


@pytest.mark.parametrize("mod", MODULES)
def test_check_does_not_reload_on_unrelated_error_fail_closed(mod, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    fake_redis = FakeRedis(fail_sequence=[ConnectionError("redis down")])
    limiter = mod.RedisRateLimiter(fake_redis, rate=10, window=60)

    info = asyncio.run(limiter.check("ratelimit:t1:sms:k1"))

    assert info.allowed is False
    assert info.remaining == 0
    assert fake_redis.script_load_calls == 1
    assert len(fake_redis.evalsha_calls) == 1
    assert limiter._script_sha == "sha_v1"


@pytest.mark.parametrize("mod", MODULES)
def test_check_does_not_reload_on_unrelated_error_fail_open_in_test_env(mod, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.delenv("RATE_LIMIT_FAIL_CLOSED", raising=False)
    fake_redis = FakeRedis(fail_sequence=[ResponseError("WRONGTYPE wrong kind of value")])
    limiter = mod.RedisRateLimiter(fake_redis, rate=10, window=60, fail_closed=False)

    info = asyncio.run(limiter.check("ratelimit:t1:sms:k1"))

    assert info.allowed is True
    assert info.remaining == 10
    assert fake_redis.script_load_calls == 1
    assert len(fake_redis.evalsha_calls) == 1
    assert limiter._script_sha == "sha_v1"
