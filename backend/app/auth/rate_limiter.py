"""Bounded rate limits shared across gateway replicas through Redis."""

import hashlib
import math
import time
import uuid
from collections import deque

from fastapi import Request

from app.core.config import EnvironmentType, settings
from app.core.exceptions import AgentShieldError
from app.core.logging import logger
from app.core.redis import get_redis_client


class RateLimitExceededError(AgentShieldError):
    def __init__(self, retry_after_seconds: int = 60) -> None:
        super().__init__(
            message=f"Too many requests. Please retry in {retry_after_seconds} seconds.",
            code="RATE_LIMIT_EXCEEDED",
            status_code=429,
            details={"retry_after_seconds": retry_after_seconds},
        )


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._memory_cache: dict[str, tuple[float, deque[float]]] = {}

    async def check_rate_limit(
        self, identifier: str, scope: str = "default", max_requests: int = 100, window_seconds: int = 60,
    ) -> bool:
        digest = hashlib.sha256(f"{scope}\0{identifier}".encode()).hexdigest()
        key = f"ratelimit:{digest}"
        now = time.time()
        try:
            redis = await get_redis_client()
            if redis is not None:
                async with redis.pipeline(transaction=True) as pipe:
                    pipe.zremrangebyscore(key, "-inf", now - window_seconds)
                    pipe.zadd(key, {uuid.uuid4().hex: now})
                    pipe.zcard(key)
                    pipe.zremrangebyrank(key, 0, -max_requests - 2)
                    pipe.expire(key, window_seconds + 5)
                    result = await pipe.execute()
                if result[2] > max_requests:
                    raise RateLimitExceededError(window_seconds)
                return True
        except RateLimitExceededError:
            raise
        except Exception as exc:
            logger.warning("Redis rate limiter failed (%s)", type(exc).__name__)

        if settings.ENVIRONMENT not in (EnvironmentType.DEVELOPMENT, EnvironmentType.TEST):
            raise AgentShieldError("Request security checks are unavailable", "RATE_LIMIT_UNAVAILABLE", 503)

        now = time.monotonic()
        if key not in self._memory_cache and len(self._memory_cache) >= 4096:
            self._memory_cache = {
                item: entry for item, entry in self._memory_cache.items() if entry[0] > now
            }
            if len(self._memory_cache) >= 4096:
                raise RateLimitExceededError(window_seconds)
        _, timestamps = self._memory_cache.get(key, (0, deque()))
        while timestamps and timestamps[0] <= now - window_seconds:
            timestamps.popleft()
        if len(timestamps) >= max_requests:
            raise RateLimitExceededError(max(1, math.ceil(timestamps[0] + window_seconds - now)))
        timestamps.append(now)
        self._memory_cache[key] = (now + window_seconds, timestamps)
        return True


rate_limiter = SlidingWindowRateLimiter()


async def limit_authentication(request: Request, *, login: bool = False) -> None:
    source = request.client.host if request.client else "unknown"
    await rate_limiter.check_rate_limit(
        source, "browser-login" if login else "authenticate",
        settings.AUTH_REQUESTS_PER_MINUTE if login else settings.IDENTITY_REQUESTS_PER_MINUTE,
    )


async def limit_identity(request: Request, tenant_id: uuid.UUID, identity: str) -> None:
    route = getattr(request.scope.get("route"), "path", "")
    for prefix in sorted((settings.API_V1_STR, "/api/v1"), key=len, reverse=True):
        if route.startswith(f"{prefix}/"):
            route = route[len(prefix):]
            break
    await rate_limiter.check_rate_limit(identity, "identity", settings.IDENTITY_REQUESTS_PER_MINUTE)
    await rate_limiter.check_rate_limit(str(tenant_id), "tenant", settings.TENANT_REQUESTS_PER_MINUTE)
    await rate_limiter.check_rate_limit(identity, f"endpoint:{request.method}:{route}", settings.ENDPOINT_REQUESTS_PER_MINUTE)
