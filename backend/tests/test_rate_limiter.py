"""Tests for Redis and In-Memory sliding-window rate limiter."""

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.auth.rate_limiter import RateLimitExceededError, SlidingWindowRateLimiter
from app.core.config import EnvironmentType, settings
from app.core.exceptions import AgentShieldError


@pytest.mark.asyncio
async def test_rate_limiter_allows_under_quota():
    """Verifies that requests within the quota window are permitted."""
    limiter = SlidingWindowRateLimiter()
    identifier = "test-agent-ip-1"

    for _ in range(5):
        allowed = await limiter.check_rate_limit(
            identifier=identifier,
            scope="auth",
            max_requests=10,
            window_seconds=60,
        )
        assert allowed is True


@pytest.mark.asyncio
async def test_rate_limiter_blocks_above_quota():
    """Verifies that exceeding the quota triggers a 429 RateLimitExceededError."""
    limiter = SlidingWindowRateLimiter()
    identifier = "abusive-caller"

    # Fill quota
    for _ in range(3):
        await limiter.check_rate_limit(
            identifier=identifier,
            scope="login",
            max_requests=3,
            window_seconds=60,
        )

    # 4th request must be rejected
    with pytest.raises(RateLimitExceededError) as exc:
        await limiter.check_rate_limit(
            identifier=identifier,
            scope="login",
            max_requests=3,
            window_seconds=60,
        )
    assert exc.value.status_code == 429
    assert "Too many requests" in exc.value.message


async def test_redis_batch_keeps_a_bounded_window_and_does_not_fall_back_in_production(monkeypatch):
    module = importlib.import_module("app.auth.rate_limiter")
    transaction = MagicMock()
    transaction.execute = AsyncMock(side_effect=[(0, 1, 2, 0, True), (0, 1, 3, 1, True), OSError])
    redis = MagicMock()
    redis.pipeline.return_value.__aenter__.return_value = transaction
    monkeypatch.setattr(module, "get_redis_client", AsyncMock(return_value=redis))
    monkeypatch.setattr(module, "time", SimpleNamespace(time=lambda: 100.0))
    monkeypatch.setattr(settings, "ENVIRONMENT", EnvironmentType.PRODUCTION)
    limiter = SlidingWindowRateLimiter()

    assert await limiter.check_rate_limit("fixture-account", "fixture-resource", 2, 10)
    redis.pipeline.assert_called_once_with(transaction=True)
    key, events = transaction.zadd.call_args.args
    assert key.startswith("ratelimit:") and "fixture-account" not in key
    assert list(events.values()) == [100.0]
    transaction.zremrangebyscore.assert_called_once_with(key, "-inf", 90.0)
    transaction.zcard.assert_called_once_with(key)
    transaction.zremrangebyrank.assert_called_once_with(key, 0, -4)
    transaction.expire.assert_called_once_with(key, 15)

    with pytest.raises(RateLimitExceededError) as limited:
        await limiter.check_rate_limit("fixture-account", "fixture-resource", 2, 10)
    assert limited.value.details == {"retry_after_seconds": 10}
    with pytest.raises(AgentShieldError) as unavailable:
        await limiter.check_rate_limit("fixture-account", "fixture-resource", 2, 10)
    assert unavailable.value.status_code == 503
    assert limiter._memory_cache == {}


async def test_memory_window_evicts_expired_entries_without_exceeding_capacity(monkeypatch):
    module = importlib.import_module("app.auth.rate_limiter")
    now = 100.0
    monkeypatch.setattr(module, "get_redis_client", AsyncMock(return_value=None))
    monkeypatch.setattr(module, "time", SimpleNamespace(time=lambda: now, monotonic=lambda: now))
    limiter = SlidingWindowRateLimiter()
    for identity in range(4096):
        assert await limiter.check_rate_limit(f"fixture-{identity}", max_requests=1, window_seconds=10)
    with pytest.raises(RateLimitExceededError):
        await limiter.check_rate_limit("fixture-extra", max_requests=1, window_seconds=10)
    assert len(limiter._memory_cache) == 4096
    now = 110.0
    assert await limiter.check_rate_limit("fixture-0", max_requests=1, window_seconds=10)
    assert await limiter.check_rate_limit("fixture-extra", max_requests=1, window_seconds=10)
    assert len(limiter._memory_cache) == 2
