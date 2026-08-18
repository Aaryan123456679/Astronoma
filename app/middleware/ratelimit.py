from pathlib import Path

import redis.asyncio as aioredis
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.middleware.auth import EXEMPT_EXACT
from core.errors import RateLimited
from observability.metrics import RATE_LIMIT_REJECTIONS_TOTAL

_LUA_PATH = Path(__file__).parent / "lua" / "token_bucket.lua"


class TokenBucketRateLimiter:
    def __init__(self, redis_client: aioredis.Redis, *, capacity: int, refill_per_s: float) -> None:
        self._redis = redis_client
        self._capacity = capacity
        self._refill_per_s = refill_per_s
        self._sha: str | None = None

    async def load_script(self) -> None:
        self._sha = await self._redis.script_load(_LUA_PATH.read_text())

    async def check(self, principal_id: str, now_ms: int) -> tuple[bool, int]:
        assert self._sha is not None, "call load_script() during startup"
        allowed, retry_after = await self._redis.evalsha(
            self._sha, 1, f"rl:{principal_id}", now_ms, self._capacity, self._refill_per_s
        )
        return bool(allowed), int(retry_after)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Reads container.rate_limiter lazily from app.state (see AuthMiddleware
    docstring for why: the container is built during lifespan startup)."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        principal_id = getattr(request.state, "principal_id", None)
        if request.url.path in EXEMPT_EXACT or principal_id is None:
            return await call_next(request)

        container = request.app.state.container
        allowed, retry_after = await container.rate_limiter.check(
            principal_id, container.clock.now_ms()
        )
        if not allowed:
            from app.middleware.errors import astronoma_error_handler

            RATE_LIMIT_REJECTIONS_TOTAL.inc()
            return await astronoma_error_handler(request, RateLimited(retry_after=retry_after))

        return await call_next(request)
