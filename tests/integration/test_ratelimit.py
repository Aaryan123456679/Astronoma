import asyncio

import pytest

from app.middleware.ratelimit import TokenBucketRateLimiter

pytestmark = pytest.mark.asyncio


async def _limiter(redis_client, *, capacity=5, refill_per_s=1.0) -> TokenBucketRateLimiter:
    limiter = TokenBucketRateLimiter(redis_client, capacity=capacity, refill_per_s=refill_per_s)
    await limiter.load_script()
    return limiter


async def test_burst_allows_exactly_capacity_then_rejects(redis_client):
    limiter = await _limiter(redis_client, capacity=5, refill_per_s=1.0)
    now_ms = 1_000_000

    results = [await limiter.check("p1", now_ms) for _ in range(6)]
    allowed = [ok for ok, _ in results]
    assert allowed == [True, True, True, True, True, False]

    _, retry_after = results[-1]
    assert retry_after == 1  # ceil((1 - 0) / 1.0)


async def test_tokens_refill_linearly_over_time(redis_client):
    limiter = await _limiter(redis_client, capacity=5, refill_per_s=1.0)
    now_ms = 2_000_000

    # drain the bucket
    for _ in range(5):
        ok, _ = await limiter.check("p2", now_ms)
        assert ok
    ok, _ = await limiter.check("p2", now_ms)
    assert not ok

    # 2.5s later, ~2 tokens should have refilled
    ok1, _ = await limiter.check("p2", now_ms + 2500)
    ok2, _ = await limiter.check("p2", now_ms + 2500)
    ok3, _ = await limiter.check("p2", now_ms + 2500)
    assert [ok1, ok2, ok3] == [True, True, False]


async def test_principals_have_independent_buckets(redis_client):
    limiter = await _limiter(redis_client, capacity=2, refill_per_s=1.0)
    now_ms = 3_000_000

    assert (await limiter.check("alice", now_ms))[0] is True
    assert (await limiter.check("alice", now_ms))[0] is True
    assert (await limiter.check("alice", now_ms))[0] is False

    # bob's bucket is untouched by alice's usage
    assert (await limiter.check("bob", now_ms))[0] is True
    assert (await limiter.check("bob", now_ms))[0] is True
    assert (await limiter.check("bob", now_ms))[0] is False


async def test_never_exceeds_capacity_after_long_idle(redis_client):
    limiter = await _limiter(redis_client, capacity=5, refill_per_s=1.0)
    now_ms = 4_000_000

    await limiter.check("p3", now_ms)  # tokens: 5 -> 4, ts=now_ms

    # a huge elapsed time shouldn't let tokens exceed capacity
    far_future = now_ms + 1_000_000_000
    results = [await limiter.check("p3", far_future) for _ in range(6)]
    allowed = [ok for ok, _ in results]
    assert allowed == [True, True, True, True, True, False]


async def test_concurrent_checks_never_overadmit(redis_client):
    """The Lua script is atomic server-side, so N concurrent callers racing
    the same bucket must still see exactly `capacity` admissions."""
    limiter = await _limiter(redis_client, capacity=5, refill_per_s=0.0001)
    now_ms = 5_000_000

    results = await asyncio.gather(*[limiter.check("racer", now_ms) for _ in range(20)])
    allowed_count = sum(1 for ok, _ in results if ok)
    assert allowed_count == 5
