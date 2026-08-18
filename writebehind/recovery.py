import asyncpg
import redis.asyncio as aioredis
import structlog

from writebehind.bus_redis import GROUP, STREAM_KEY
from writebehind.flusher import CONSUMER_NAME, apply_batch

logger = structlog.get_logger()


async def replay_pending(redis_client: aioredis.Redis, pool: asyncpg.Pool) -> int:
    """Reclaims and re-applies any wb:stream entries left pending by a prior
    crash (delivered to a consumer but never XACKed) before /readyz can go
    green (LLD §9.5, boot-to-ready gate)."""
    total = 0
    cursor = "0-0"
    while True:
        next_cursor, claimed, _deleted = await redis_client.xautoclaim(
            STREAM_KEY, GROUP, CONSUMER_NAME, min_idle_time=0, start_id=cursor, count=500
        )
        if not claimed:
            break
        applied = await apply_batch(pool, claimed)
        msg_ids = [msg_id for msg_id, _ in claimed]
        await redis_client.xack(STREAM_KEY, GROUP, *msg_ids)
        total += applied
        cursor = next_cursor
        if cursor == "0-0":
            break
    if total:
        logger.info("wb_recovery_replayed", ops_applied=total)
    return total
