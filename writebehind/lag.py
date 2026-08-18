import time

import redis.asyncio as aioredis

from writebehind.bus_redis import GROUP, STREAM_KEY


async def lag_info(redis_client: aioredis.Redis) -> tuple[int, float]:
    """Returns (pending_msg_count, oldest_pending_age_seconds) for the /readyz
    gate (LLD §9.4): lag > 5000 msgs or oldest > 60s means Postgres isn't
    keeping up with the write-behind stream."""
    try:
        summary = await redis_client.xpending(STREAM_KEY, GROUP)
    except aioredis.ResponseError:
        return 0, 0.0  # group doesn't exist yet (e.g. before first boot's ensure_group)

    count = summary["pending"] if summary else 0
    if not count:
        return 0, 0.0

    min_id = summary["min"]
    oldest_ms = int(min_id.split("-")[0])
    age_s = max(0.0, time.time() - oldest_ms / 1000.0)
    return count, age_s
