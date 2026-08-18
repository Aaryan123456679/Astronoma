import redis.asyncio as aioredis

from storage.models import ObjectMeta
from storage.ports import TOMBSTONE, CacheResult

_TTL_S = 300
_TOMBSTONE_MARKER = "__deleted__"


def _key(org: str, bucket: str, key: str) -> str:
    return f"objcache:{org}:{bucket}:{key}"


class RedisObjectCache:
    """Read cache for storage/service.py's write-behind path. Deletes write a
    tombstone rather than just clearing the key: a plain miss means "check
    PG", but a just-deleted object must read as gone immediately even though
    the async delete hasn't reached PG yet (LLD §9.3's write-behind window)."""

    def __init__(self, client: aioredis.Redis) -> None:
        self._r = client

    async def get(self, org: str, bucket: str, key: str) -> CacheResult:
        raw = await self._r.get(_key(org, bucket, key))
        if raw is None:
            return None
        if raw == _TOMBSTONE_MARKER:
            return TOMBSTONE
        return ObjectMeta.model_validate_json(raw)

    def stage_set(self, pipe: aioredis.client.Pipeline, obj: ObjectMeta) -> None:
        pipe.set(_key(obj.org, obj.bucket, obj.key), obj.model_dump_json(), ex=_TTL_S)

    def stage_tombstone(
        self, pipe: aioredis.client.Pipeline, org: str, bucket: str, key: str
    ) -> None:
        pipe.set(_key(org, bucket, key), _TOMBSTONE_MARKER, ex=_TTL_S)

    async def set_from_pg(self, obj: ObjectMeta) -> None:
        await self._r.set(_key(obj.org, obj.bucket, obj.key), obj.model_dump_json(), ex=_TTL_S)
