import json

import redis.asyncio as aioredis

from core.ids import ulid_new

STREAM_KEY = "wb:stream"
GROUP = "pg"


class RedisWriteBehindBus:
    """Enqueues write-behind ops. Callers stage the op onto an existing
    pipeline alongside their own cache mutation so both land in one Redis
    MULTI (LLD §9.3) — the client gets a 2xx as soon as that MULTI/EXEC
    returns, well before Postgres has seen the write."""

    def stage_enqueue(
        self, pipe: aioredis.client.Pipeline, op: str, payload: dict, *, request_id: str
    ) -> str:
        op_id = ulid_new()
        pipe.xadd(
            STREAM_KEY,
            {"op": op, "id": op_id, "payload": json.dumps(payload), "request_id": request_id},
        )
        return op_id

    async def ensure_group(self, client: aioredis.Redis) -> None:
        try:
            await client.xgroup_create(STREAM_KEY, GROUP, id="0", mkstream=True)
        except aioredis.ResponseError as e:
            if "BUSYGROUP" not in str(e):
                raise
