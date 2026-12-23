"""Fixed-window rate limits in Redis.

If Redis is down the limiter lets requests through and logs it: account
lockout still guards sign-in, and an outage of the counter must not stop the product.
"""

import logging
import time
from collections import defaultdict
from typing import Protocol

from redis.asyncio import Redis
from redis.exceptions import RedisError

from agentsec.core.errors import RateLimitedError

log = logging.getLogger(__name__)


class Limiter(Protocol):
    async def hit(self, key: str, limit: int, window_seconds: int) -> None: ...

    async def close(self) -> None: ...


class RedisLimiter:
    def __init__(self, url: str) -> None:
        self.redis = Redis.from_url(url)

    async def hit(self, key: str, limit: int, window_seconds: int) -> None:
        bucket = f"agentsec:rate:{key}:{int(time.time() // window_seconds)}"
        try:
            async with self.redis.pipeline(transaction=True) as pipe:
                pipe.incr(bucket)
                pipe.expire(bucket, window_seconds)
                count, _ = await pipe.execute()
        except (RedisError, OSError):
            log.warning("rate limiter unavailable; request allowed")
            return
        if count > limit:
            raise RateLimitedError("too many requests; slow down and try again shortly")

    async def close(self) -> None:
        await self.redis.aclose()


class MemoryLimiter:
    """For tests and single-process development."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = defaultdict(int)

    async def hit(self, key: str, limit: int, window_seconds: int) -> None:
        bucket = f"{key}:{int(time.time() // window_seconds)}"
        self.counts[bucket] += 1
        if self.counts[bucket] > limit:
            raise RateLimitedError("too many requests; slow down and try again shortly")

    async def close(self) -> None:
        self.counts.clear()
