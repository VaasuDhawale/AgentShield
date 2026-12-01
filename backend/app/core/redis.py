"""Redis connection management, connection pooling, and health verification.

Provides:
- Async Redis client singleton with automatic reconnection
- Lazy client initialization to allow startup prior to driver installation
- Fail-closed error handling on connection timeouts
- Redis health check utility for readiness probes
"""

from typing import Any, Optional

from app.core.config import settings
from app.core.logging import logger

_redis_client: Optional[Any] = None


async def get_redis_client() -> Optional[Any]:
    """Returns singleton Async Redis client with connection pooling."""
    if settings.ENVIRONMENT.value == "test":
        return None
    global _redis_client
    if _redis_client is None:
        try:
            import redis.asyncio as aioredis
            _redis_client = aioredis.from_url(  # type: ignore[no-untyped-call]
                settings.redis_url,
                max_connections=settings.REDIS_POOL_MAX_CONNECTIONS,
                decode_responses=True,
                socket_timeout=3.0,
                socket_connect_timeout=3.0,
                **({"ssl_cert_reqs": "required", "ssl_check_hostname": True, "ssl_ca_certs": settings.REDIS_CA_CERT}
                   if settings.REDIS_SSL else {}),
            )
        except (ImportError, ModuleNotFoundError) as exc:
            logger.warning(f"Redis package not installed on host: {exc}")
            return None
        except Exception:
            logger.error("Failed to initialize Redis client")
            raise
    return _redis_client


async def close_redis() -> None:
    """Gracefully closes Redis connection pool during shutdown."""
    global _redis_client
    if _redis_client is not None:
        try:
            await _redis_client.close()
        except Exception:
            logger.warning("Error closing Redis connection")
        finally:
            _redis_client = None
            logger.info("Redis connection pool closed.")


async def check_redis_health() -> bool:
    """Verifies active Redis connectivity using PING."""
    try:
        client = await get_redis_client()
        if client is None:
            return False
        result = await client.ping()
        return bool(result)
    except Exception:
        logger.warning("Redis health check failed")
        return False
