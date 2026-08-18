import json

import pytest

from core.ids import ulid_new
from writebehind.bus_redis import GROUP, STREAM_KEY, RedisWriteBehindBus
from writebehind.flusher import CONSUMER_NAME, apply_batch
from writebehind.recovery import replay_pending

pytestmark = pytest.mark.asyncio

ORG = "acme"


async def _make_org(pg_pool, slug: str = ORG) -> str:
    await pg_pool.execute(
        "INSERT INTO organizations (slug, display_name) VALUES ($1,$2) "
        "ON CONFLICT (slug) DO NOTHING",
        slug, slug.title(),
    )
    return slug


async def _make_principal_and_bucket(pg_pool, redis_client, email: str, bucket: str) -> str:
    await _make_org(pg_pool)
    pid = ulid_new()
    await pg_pool.execute(
        "INSERT INTO principals (id, kind, email, display_name, org_id) "
        "VALUES ($1,'user',$2,$3,$4)",
        pid, email, email, ORG,
    )
    await pg_pool.execute(
        "INSERT INTO buckets (org_id, name, owner_id) VALUES ($1,$2,$3)", ORG, bucket, pid
    )
    return pid


async def test_pending_message_survives_a_simulated_flusher_crash(pg_pool, redis_client):
    """A message XREADGROUP-delivered but never applied+ACKed (as if the
    flusher process died between delivery and commit) must be reclaimed and
    applied exactly once by replay_pending on the next boot (LLD §9.5)."""
    await _make_principal_and_bucket(pg_pool, redis_client, "crash@example.com", "crash-bucket")
    await pg_pool.execute(
        """
        INSERT INTO objects
            (id, org_id, bucket, key, size_bytes, content_type, whole_sha256, manifest)
        VALUES
            ($1, $2, 'crash-bucket', 'crash.txt', 5, 'text/plain', 'deadbeef',
             '["deadbeef"]'::jsonb)
        """,
        ulid_new(), ORG,
    )

    bus = RedisWriteBehindBus()
    await bus.ensure_group(redis_client)

    op_id = ulid_new()
    payload = {"org": ORG, "bucket": "crash-bucket", "key": "crash.txt"}
    await redis_client.xadd(
        STREAM_KEY,
        {"op": "object_delete", "id": op_id, "payload": json.dumps(payload), "request_id": "r1"},
    )
    # simulate delivery to a consumer that then "crashes" before apply+ack
    delivered = await redis_client.xreadgroup(GROUP, CONSUMER_NAME, {STREAM_KEY: ">"}, count=10)
    assert delivered and delivered[0][1]

    before = await pg_pool.fetchval(
        "SELECT count(*) FROM objects "
        "WHERE org_id=$1 AND bucket='crash-bucket' AND key='crash.txt'",
        ORG,
    )
    assert before == 1

    applied = await replay_pending(redis_client, pg_pool)
    assert applied == 1

    after = await pg_pool.fetchval(
        "SELECT count(*) FROM objects "
        "WHERE org_id=$1 AND bucket='crash-bucket' AND key='crash.txt'",
        ORG,
    )
    assert after == 0

    ledger = await pg_pool.fetchval("SELECT count(*) FROM applied_ops WHERE op_id=$1", op_id)
    assert ledger == 1

    # idempotent: a second replay finds nothing pending
    assert await replay_pending(redis_client, pg_pool) == 0


async def test_apply_batch_skips_ops_already_in_applied_ops(pg_pool, redis_client):
    """Exactly-once: if applied_ops already has this op_id (e.g. the flusher
    applied it, crashed before XACK, and recovery re-delivers it), the op
    body must not run a second time."""
    await _make_principal_and_bucket(pg_pool, redis_client, "idem@example.com", "idem-bucket")
    op_id = ulid_new()
    await pg_pool.execute("INSERT INTO applied_ops (op_id) VALUES ($1)", op_id)

    fields = {
        "id": op_id,
        "op": "object_put",
        "payload": json.dumps(
            {
                "org": ORG, "bucket": "idem-bucket", "key": "x.txt", "size_bytes": 3,
                "content_type": "text/plain", "whole_sha256": "abc",
                "manifest": [["abc", 3]],
            }
        ),
    }
    applied = await apply_batch(pg_pool, [("1-0", fields)])
    assert applied == 0  # skipped: op_id already in the ledger

    row = await pg_pool.fetchrow(
        "SELECT 1 FROM objects WHERE org_id=$1 AND bucket='idem-bucket' AND key='x.txt'", ORG
    )
    assert row is None  # the (already-applied-elsewhere) op body never ran here
