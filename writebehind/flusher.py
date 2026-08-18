import asyncio
import json
import time

import asyncpg
import redis.asyncio as aioredis
import structlog

from observability.metrics import WB_FLUSH_BATCH_SIZE, WB_FLUSH_FAILURES_TOTAL
from writebehind.bus_redis import GROUP, STREAM_KEY
from writebehind.ops import OP_REGISTRY

logger = structlog.get_logger()

CONSUMER_NAME = "flusher-1"


async def apply_batch(pool: asyncpg.Pool, entries: list[tuple[str, dict]]) -> int:
    """Applies one batch in a single PG transaction, skipping ops already
    recorded in applied_ops (exactly-once across crash/replay)."""
    applied = 0
    async with pool.acquire() as con, con.transaction():
        for _msg_id, fields in entries:
            op_id = fields["id"]
            row = await con.fetchrow(
                """
                INSERT INTO applied_ops (op_id) VALUES ($1)
                ON CONFLICT DO NOTHING RETURNING op_id
                """,
                op_id,
            )
            if row is None:
                continue  # already applied in a previous run
            op = OP_REGISTRY[fields["op"]]
            payload = json.loads(fields["payload"])
            await op.apply(con, payload)
            applied += 1
    return applied


class WriteBehindFlusher:
    def __init__(
        self,
        redis_client: aioredis.Redis,
        pool: asyncpg.Pool,
        *,
        flush_interval_s: float,
        max_batch: int,
    ) -> None:
        self._redis = redis_client
        self._pool = pool
        self._interval_s = flush_interval_s
        self._max_batch = max_batch
        self._stop = asyncio.Event()
        self.batches_flushed = 0
        self.ops_applied = 0
        self.flush_failures = 0
        self.last_flush_at: float | None = None

    async def run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                await self._flush_once()
            except Exception:
                self.flush_failures += 1
                WB_FLUSH_FAILURES_TOTAL.inc()
                logger.error("wb_flush_failed", exc_info=True)
                await asyncio.sleep(min(self._interval_s * 2, 10))

    async def _flush_once(self) -> None:
        resp = await self._redis.xreadgroup(
            GROUP, CONSUMER_NAME, {STREAM_KEY: ">"},
            count=self._max_batch, block=int(self._interval_s * 1000),
        )
        if not resp:
            return
        entries = resp[0][1]
        if not entries:
            return

        applied = await apply_batch(self._pool, entries)
        msg_ids = [msg_id for msg_id, _ in entries]
        await self._redis.xack(STREAM_KEY, GROUP, *msg_ids)
        await self._redis.xtrim(STREAM_KEY, minid=msg_ids[-1])

        self.batches_flushed += 1
        self.ops_applied += applied
        self.last_flush_at = time.monotonic()
        WB_FLUSH_BATCH_SIZE.observe(applied)

    def stop(self) -> None:
        self._stop.set()
