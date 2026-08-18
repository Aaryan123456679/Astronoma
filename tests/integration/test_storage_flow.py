import hashlib

import pytest

from core.errors import ChecksumMismatch, Conflict, NotFound

pytestmark = pytest.mark.asyncio

ORG = "acme"


async def _make_org(pg_pool, slug: str = ORG) -> str:
    await pg_pool.execute(
        "INSERT INTO organizations (slug, display_name) VALUES ($1,$2) "
        "ON CONFLICT (slug) DO NOTHING",
        slug, slug.title(),
    )
    return slug


async def _make_principal(pg_pool, email: str, org: str = ORG) -> str:
    from core.ids import ulid_new

    await _make_org(pg_pool, org)
    pid = ulid_new()
    await pg_pool.execute(
        "INSERT INTO principals (id, kind, email, display_name, org_id) "
        "VALUES ($1,'user',$2,$3,$4)",
        pid, email, email, org,
    )
    return pid


async def _abytes(data: bytes):
    yield data


async def test_bucket_crud(storage):
    owner = await _make_principal(storage.pg_pool, "owner1@example.com")
    bucket = await storage.bucket_service.create_bucket(ORG, "test-bucket", owner)
    assert bucket.name == "test-bucket"
    assert bucket.org == ORG
    assert bucket.object_count == 0

    with pytest.raises(Conflict):
        await storage.bucket_service.create_bucket(ORG, "test-bucket", owner)

    buckets = await storage.bucket_service.list_buckets(ORG)
    assert any(b.name == "test-bucket" for b in buckets)

    with pytest.raises(NotFound):
        await storage.bucket_service.delete_bucket(ORG, "does-not-exist")

    await storage.bucket_service.delete_bucket(ORG, "test-bucket")
    with pytest.raises(NotFound):
        await storage.bucket_service.get_bucket(ORG, "test-bucket")


async def test_bucket_names_are_isolated_per_org(storage):
    """The same bucket name is independently usable in two different orgs —
    the whole point of the (org, name) composite key."""
    owner1 = await _make_principal(storage.pg_pool, "owner-a@example.com", "acme")
    owner2 = await _make_principal(storage.pg_pool, "owner-b@example.com", "beta")

    b1 = await storage.bucket_service.create_bucket("acme", "photos", owner1)
    b2 = await storage.bucket_service.create_bucket("beta", "photos", owner2)
    assert b1.org == "acme"
    assert b2.org == "beta"

    acme_buckets = await storage.bucket_service.list_buckets("acme")
    beta_buckets = await storage.bucket_service.list_buckets("beta")
    assert [b.name for b in acme_buckets] == ["photos"]
    assert [b.name for b in beta_buckets] == ["photos"]

    # deleting one org's bucket doesn't touch the other's
    await storage.bucket_service.delete_bucket("acme", "photos")
    with pytest.raises(NotFound):
        await storage.bucket_service.get_bucket("acme", "photos")
    still_there = await storage.bucket_service.get_bucket("beta", "photos")
    assert still_there.org == "beta"


async def test_simple_put_get_delete_with_write_behind_convergence(storage):
    owner = await _make_principal(storage.pg_pool, "owner2@example.com")
    await storage.bucket_service.create_bucket(ORG, "wb-bucket", owner)

    body = b"hello write-behind world"
    obj = await storage.object_service.put_simple(
        ORG, "wb-bucket", "hello.txt", "text/plain", _abytes(body)
    )
    assert obj.whole_sha256 == hashlib.sha256(body).hexdigest()
    assert obj.org == ORG

    # immediate GET must succeed from cache, before PG has necessarily caught up
    got, stream = await storage.object_service.get_object(ORG, "wb-bucket", "hello.txt")
    data = b"".join([chunk async for chunk in stream])
    assert data == body
    assert got.id == obj.id

    # PG converges once the flusher processes the queued op
    row = await storage.pg_pool.fetchrow(
        "SELECT * FROM objects WHERE org_id=$1 AND bucket='wb-bucket' AND key='hello.txt'", ORG
    )
    if row is None:
        await storage.flush_once()
        row = await storage.pg_pool.fetchrow(
            "SELECT * FROM objects WHERE org_id=$1 AND bucket='wb-bucket' AND key='hello.txt'", ORG
        )
    assert row is not None
    assert row["whole_sha256"] == obj.whole_sha256
    # The id PG settles on must be the exact id already shown to the client
    # in the PUT response / cache — regression test for a bug where
    # put_object_tx used to mint its own independent id for a fresh insert,
    # silently diverging from what the client was told the moment the
    # object cache entry expired.
    assert row["id"] == obj.id

    # delete: tombstone makes it read as gone immediately
    await storage.object_service.delete_object(ORG, "wb-bucket", "hello.txt")
    with pytest.raises(NotFound):
        await storage.object_service.get_object(ORG, "wb-bucket", "hello.txt")

    await storage.flush_once()
    row_after = await storage.pg_pool.fetchrow(
        "SELECT * FROM objects WHERE org_id=$1 AND bucket='wb-bucket' AND key='hello.txt'", ORG
    )
    assert row_after is None


async def test_object_id_stable_across_cache_expiry(storage):
    """Once the objcache TTL expires (or the entry is otherwise evicted), a
    GET falls through to Postgres — the id it returns must be identical to
    the id the original PUT returned, not a second, independently-minted
    one (see the write-behind convergence test's regression comment)."""
    owner = await _make_principal(storage.pg_pool, "owner7@example.com")
    await storage.bucket_service.create_bucket(ORG, "id-stable-bucket", owner)

    body = b"id stability check"
    obj = await storage.object_service.put_simple(
        ORG, "id-stable-bucket", "f.txt", "text/plain", _abytes(body)
    )
    await storage.flush_once()

    # simulate cache-entry expiry: drop the objcache key directly so the
    # next read is forced through to Postgres, exactly like a natural
    # 300s-TTL expiry would.
    await storage.redis_client.delete(f"objcache:{ORG}:id-stable-bucket:f.txt")

    got, stream = await storage.object_service.get_object(ORG, "id-stable-bucket", "f.txt")
    _ = b"".join([chunk async for chunk in stream])
    assert got.id == obj.id


async def test_simple_put_dedup_reuses_chunk(storage):
    owner = await _make_principal(storage.pg_pool, "owner3@example.com")
    await storage.bucket_service.create_bucket(ORG, "dedup-bucket", owner)

    body = b"identical content"
    await storage.object_service.put_simple(
        ORG, "dedup-bucket", "a.txt", "text/plain", _abytes(body)
    )
    await storage.flush_once()
    await storage.object_service.put_simple(
        ORG, "dedup-bucket", "b.txt", "text/plain", _abytes(body)
    )
    await storage.flush_once()

    sha = hashlib.sha256(body).hexdigest()
    row = await storage.pg_pool.fetchrow("SELECT refcount FROM chunks WHERE sha256=$1", sha)
    assert row["refcount"] == 2  # two objects reference the same content-addressed chunk


async def test_chunk_dedup_happens_across_org_boundaries(storage):
    """Deliberate design choice (see plan): chunks are content-addressed and
    org-agnostic, so two different orgs uploading byte-identical content
    share the same on-disk chunk and refcount."""
    owner1 = await _make_principal(storage.pg_pool, "cross-a@example.com", "acme")
    owner2 = await _make_principal(storage.pg_pool, "cross-b@example.com", "beta")
    await storage.bucket_service.create_bucket("acme", "bk", owner1)
    await storage.bucket_service.create_bucket("beta", "bk", owner2)

    body = b"shared bytes across two unrelated orgs"
    await storage.object_service.put_simple("acme", "bk", "x.txt", "text/plain", _abytes(body))
    await storage.flush_once()
    await storage.object_service.put_simple("beta", "bk", "y.txt", "text/plain", _abytes(body))
    await storage.flush_once()

    sha = hashlib.sha256(body).hexdigest()
    row = await storage.pg_pool.fetchrow("SELECT refcount FROM chunks WHERE sha256=$1", sha)
    assert row["refcount"] == 2


async def test_multipart_upload_resume_and_idempotency(storage):
    owner = await _make_principal(storage.pg_pool, "owner4@example.com")
    await storage.bucket_service.create_bucket(ORG, "mp-bucket", owner)

    part_a = b"A" * (1024 * 1024)
    part_b = b"B" * (1024 * 1024)
    part_c = b"C" * 512
    whole = part_a + part_b + part_c
    sha_a, sha_b, sha_c = (hashlib.sha256(p).hexdigest() for p in (part_a, part_b, part_c))

    session = await storage.upload_service.create_upload(
        org=ORG, bucket="mp-bucket", key="video.bin", size=len(whole),
        content_type="application/octet-stream",
        chunk_size=1024 * 1024, principal_id=owner,
    )
    assert session.parts_total == 3
    assert session.org == ORG

    status = await storage.upload_service.put_part(session.id, 1, sha_a, _abytes(part_a))
    assert status == "STORED"

    manifest = await storage.upload_service.get_manifest(session.id)
    assert manifest.parts_received == [1]
    assert manifest.parts_missing == [2, 3]

    # idempotent re-PUT of the same part/sha
    status2 = await storage.upload_service.put_part(session.id, 1, sha_a, _abytes(part_a))
    assert status2 == "DUP_OK"

    # wrong sha claimed for an already-stored part number -> checksum mismatch
    with pytest.raises(ChecksumMismatch):
        await storage.upload_service.put_part(session.id, 1, "0" * 64, _abytes(part_a))

    await storage.upload_service.put_part(session.id, 2, sha_b, _abytes(part_b))
    await storage.upload_service.put_part(session.id, 3, sha_c, _abytes(part_c))

    manifest2 = await storage.upload_service.get_manifest(session.id)
    assert manifest2.parts_missing == []

    obj = await storage.upload_service.complete(session.id)
    assert obj.size_bytes == len(whole)
    assert obj.org == ORG

    got, stream = await storage.object_service.get_object(ORG, "mp-bucket", "video.bin")
    assert b"".join([c async for c in stream]) == whole

    # one-shot: completing again fails
    with pytest.raises(Conflict):
        await storage.upload_service.complete(session.id)


async def test_multipart_abort_is_one_shot(storage):
    owner = await _make_principal(storage.pg_pool, "owner5@example.com")
    await storage.bucket_service.create_bucket(ORG, "abort-bucket", owner)
    session = await storage.upload_service.create_upload(
        org=ORG, bucket="abort-bucket", key="x.bin", size=100,
        content_type="application/octet-stream", chunk_size=100, principal_id=owner,
    )
    await storage.upload_service.abort(session.id)
    with pytest.raises(Conflict):
        await storage.upload_service.abort(session.id)


async def test_peek_org_bucket_used_by_router_for_scoping(storage):
    owner = await _make_principal(storage.pg_pool, "owner8@example.com")
    await storage.bucket_service.create_bucket(ORG, "peek-bucket", owner)
    session = await storage.upload_service.create_upload(
        org=ORG, bucket="peek-bucket", key="x.bin", size=10,
        content_type="application/octet-stream", chunk_size=10, principal_id=owner,
    )
    org, bucket = await storage.upload_service.peek_org_bucket(session.id)
    assert org == ORG
    assert bucket == "peek-bucket"


async def test_gc_reclaims_zero_ref_chunks_but_not_referenced_ones(storage):
    owner = await _make_principal(storage.pg_pool, "owner6@example.com")
    await storage.bucket_service.create_bucket(ORG, "gc-bucket", owner)

    keep_body = b"keep me around"
    delete_body = b"delete me please"
    await storage.object_service.put_simple(
        ORG, "gc-bucket", "keep.txt", "text/plain", _abytes(keep_body)
    )
    await storage.flush_once()
    await storage.object_service.put_simple(
        ORG, "gc-bucket", "gone.txt", "text/plain", _abytes(delete_body)
    )
    await storage.flush_once()

    await storage.object_service.delete_object(ORG, "gc-bucket", "gone.txt")
    await storage.flush_once()

    keep_sha = hashlib.sha256(keep_body).hexdigest()
    gone_sha = hashlib.sha256(delete_body).hexdigest()

    result = await storage.gc.run()
    assert result["deleted_rows"] == 1

    assert await storage.pg_pool.fetchrow("SELECT 1 FROM chunks WHERE sha256=$1", gone_sha) is None
    keep_row = await storage.pg_pool.fetchrow(
        "SELECT refcount FROM chunks WHERE sha256=$1", keep_sha
    )
    assert keep_row["refcount"] == 1
