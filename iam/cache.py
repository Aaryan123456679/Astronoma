import redis.asyncio as redis
from pydantic import ValidationError

from iam.models import ResolvedPermissions

_TTL_S = 300


def _key(pid: str) -> str:
    return f"iamcache:{pid}"


class RedisIamCache:
    def __init__(self, client: redis.Redis) -> None:
        self._r = client

    async def get(self, pid: str) -> ResolvedPermissions | None:
        raw = await self._r.get(_key(pid))
        if raw is None:
            return None
        try:
            return ResolvedPermissions.model_validate_json(raw)
        except ValidationError:
            # Stale cache entry from a previous ResolvedPermissions shape
            # (e.g. a schema version bump) — treat as a miss rather than
            # crashing the request; the caller resolves fresh and re-caches.
            return None

    async def set(self, pid: str, perms: ResolvedPermissions) -> None:
        await self._r.set(_key(pid), perms.model_dump_json(), ex=_TTL_S)

    async def invalidate(self, pid: str) -> None:
        await self._r.delete(_key(pid))

    async def invalidate_many(self, pids: list[str]) -> None:
        if not pids:
            return
        await self._r.delete(*[_key(p) for p in pids])
