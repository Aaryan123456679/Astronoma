import re
from collections.abc import AsyncIterator
from typing import Any

from core.clock import Clock
from core.errors import Conflict, NotFound, PayloadTooLarge
from core.hashing import sha256_hex
from core.ids import ulid_new
from storage.disk import DiskWatermark
from storage.models import Bucket, ObjectMeta, UploadManifest, UploadSession
from storage.ports import (
    TOMBSTONE,
    BucketRepo,
    ChunkBlobStore,
    ObjectCachePort,
    ObjectRepo,
    UploadSessionStore,
)
from writebehind.ports import WriteBehindBus

_BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")

_ACCEPT_STATUS_ERROR = {
    "CONFLICT": lambda n: Conflict(f"part {n} already uploaded with a different checksum"),
    "NOT_PENDING": lambda n: Conflict("upload session is not in a state that accepts parts"),
}


class BucketService:
    def __init__(self, *, buckets: BucketRepo, clock: Clock) -> None:
        self._buckets = buckets
        self._clock = clock

    async def create_bucket(self, org: str, name: str, owner_id: str) -> Bucket:
        if not _BUCKET_NAME_RE.match(name):
            raise Conflict(f"invalid bucket name {name!r}")
        if await self._buckets.get(org, name) is not None:
            raise Conflict(f"bucket {name!r} already exists")
        bucket = Bucket(
            org=org, name=name, owner_id=owner_id,
            created_at=self._clock.now_utc(), object_count=0,
        )
        await self._buckets.create(bucket)
        return bucket

    async def get_bucket(self, org: str, name: str) -> Bucket:
        bucket = await self._buckets.get(org, name)
        if bucket is None:
            raise NotFound(f"bucket {name!r} not found")
        return bucket

    async def list_buckets(self, org: str) -> list[Bucket]:
        return await self._buckets.list_by_org(org)

    async def delete_bucket(self, org: str, name: str) -> None:
        bucket = await self.get_bucket(org, name)
        if bucket.object_count > 0:
            raise Conflict(f"bucket {name!r} is not empty")
        await self._buckets.delete(org, name)


class ObjectService:
    def __init__(
        self,
        *,
        buckets: BucketRepo,
        objects: ObjectRepo,
        blobs: ChunkBlobStore,
        disk: DiskWatermark,
        simple_put_max_bytes: int,
        redis_client: Any,
        cache: ObjectCachePort,
        bus: WriteBehindBus,
        clock: Clock,
    ) -> None:
        self._buckets = buckets
        self._objects = objects
        self._blobs = blobs
        self._disk = disk
        self._max_bytes = simple_put_max_bytes
        self._redis = redis_client
        self._cache = cache
        self._bus = bus
        self._clock = clock

    async def _require_bucket(self, org: str, bucket: str) -> None:
        if await self._buckets.get(org, bucket) is None:
            raise NotFound(f"bucket {bucket!r} not found")

    async def _lookup(self, org: str, bucket: str, key: str) -> ObjectMeta | None:
        """Cache-first read: a tombstone (recent delete not yet flushed to
        PG) reads as absent; a plain cache miss falls through to PG and
        backfills the cache (LLD §7.4/§9.3 write-behind read path)."""
        cached = await self._cache.get(org, bucket, key)
        if cached is TOMBSTONE:
            return None
        if cached is not None:
            return cached  # type: ignore[return-value]
        obj = await self._objects.get(org, bucket, key)
        if obj is not None:
            await self._cache.set_from_pg(obj)
        return obj

    async def put_simple(
        self, org: str, bucket: str, key: str, content_type: str, body: AsyncIterator[bytes]
    ) -> ObjectMeta:
        self._disk.check_writable()
        await self._require_bucket(org, bucket)

        async def _bounded() -> AsyncIterator[bytes]:
            seen = 0
            async for block in body:
                seen += len(block)
                if seen > self._max_bytes:
                    raise PayloadTooLarge(
                        f"object exceeds simple-PUT limit of {self._max_bytes} bytes; "
                        "use multipart upload instead"
                    )
                yield block

        # Two passes: hash while buffering, since the chunk's own sha is
        # both its content address and the whole-object hash for a
        # single-chunk object. We don't know the sha in advance for a
        # simple PUT, so we write to a sha computed on the fly.
        sha, size = await self._blobs_put_unknown_sha(_bounded())

        # Reuse the existing object's id on overwrite so the id returned
        # here matches what put_object_tx resolves to once the flusher
        # applies it — the applier itself always re-derives object_id from
        # PG state, this lookup just keeps the immediate response honest.
        existing = await self._lookup(org, bucket, key)
        object_id = existing.id if existing is not None else ulid_new()
        now = self._clock.now_utc()
        obj = ObjectMeta(
            id=object_id, org=org, bucket=bucket, key=key, size_bytes=size,
            content_type=content_type, whole_sha256=sha, manifest=[sha],
            created_at=existing.created_at if existing else now, updated_at=now,
        )

        pipe = self._redis.pipeline(transaction=True)
        self._cache.stage_set(pipe, obj)
        self._bus.stage_enqueue(
            pipe, "object_put",
            {
                "id": object_id, "org": org,
                "bucket": bucket, "key": key, "size_bytes": size, "content_type": content_type,
                "whole_sha256": sha, "manifest": [[sha, size]],
            },
            request_id=ulid_new(),
        )
        await pipe.execute()
        return obj

    async def _blobs_put_unknown_sha(self, body: AsyncIterator[bytes]) -> tuple[str, int]:
        # FsChunkStore.put verifies against an *expected* sha; for a simple
        # PUT we don't have one yet, so buffer once to compute it, then
        # store (dedup still applies on the second, real put()).
        chunks: list[bytes] = []
        async for block in body:
            chunks.append(block)
        data = b"".join(chunks)
        sha = sha256_hex(data)

        async def _one() -> AsyncIterator[bytes]:
            yield data

        result = await self._blobs.put(sha, _one())
        return result.sha256, result.size_bytes

    async def get_object(
        self, org: str, bucket: str, key: str
    ) -> tuple[ObjectMeta, AsyncIterator[bytes]]:
        obj = await self._lookup(org, bucket, key)
        if obj is None:
            raise NotFound(f"object {bucket}/{key} not found")

        async def _stream() -> AsyncIterator[bytes]:
            for sha in obj.manifest:
                async for block in self._blobs.open_read(sha):
                    yield block

        return obj, _stream()

    async def delete_object(self, org: str, bucket: str, key: str) -> None:
        obj = await self._lookup(org, bucket, key)
        if obj is None:
            raise NotFound(f"object {bucket}/{key} not found")

        pipe = self._redis.pipeline(transaction=True)
        self._cache.stage_tombstone(pipe, org, bucket, key)
        self._bus.stage_enqueue(
            pipe, "object_delete", {"org": org, "bucket": bucket, "key": key},
            request_id=ulid_new(),
        )
        await pipe.execute()

    async def list_objects(
        self, org: str, bucket: str, *, prefix: str, cursor: str | None, limit: int
    ) -> tuple[list[ObjectMeta], str | None]:
        await self._require_bucket(org, bucket)
        return await self._objects.list_objects(
            org, bucket, prefix=prefix, cursor=cursor, limit=limit
        )


class UploadService:
    def __init__(
        self,
        *,
        buckets: BucketRepo,
        objects: ObjectRepo,
        sessions: UploadSessionStore,
        blobs: ChunkBlobStore,
        disk: DiskWatermark,
        clock: Clock,
    ) -> None:
        self._buckets = buckets
        self._objects = objects
        self._sessions = sessions
        self._blobs = blobs
        self._disk = disk
        self._clock = clock

    async def create_upload(
        self,
        *,
        org: str,
        bucket: str,
        key: str,
        size: int,
        content_type: str,
        chunk_size: int,
        principal_id: str,
    ) -> UploadSession:
        if await self._buckets.get(org, bucket) is None:
            raise NotFound(f"bucket {bucket!r} not found")
        self._disk.check_writable()

        parts_total = (size + chunk_size - 1) // chunk_size
        now = self._clock.now_utc()
        session = UploadSession(
            id=ulid_new(), org=org, bucket=bucket, key=key, principal_id=principal_id,
            size_bytes=size, chunk_size=chunk_size, content_type=content_type,
            parts_total=parts_total, status="PENDING", created_at=now, last_activity=now,
        )
        await self._sessions.create(session)
        return session

    async def _require_session(self, upload_id: str) -> UploadSession:
        session = await self._sessions.get(upload_id)
        if session is None:
            raise NotFound(f"upload session {upload_id!r} not found or expired")
        return session

    async def peek_org_bucket(self, upload_id: str) -> tuple[str, str]:
        """(org, bucket) of an existing session, for scoped permission
        checks before the rest of the operation runs."""
        session = await self._require_session(upload_id)
        return session.org, session.bucket

    async def get_manifest(self, upload_id: str) -> UploadManifest:
        await self._require_session(upload_id)
        manifest = await self._sessions.get_manifest(upload_id)
        assert manifest is not None
        return manifest

    async def put_part(
        self, upload_id: str, part_n: int, expected_sha: str, body: AsyncIterator[bytes]
    ) -> str:
        session = await self._require_session(upload_id)
        if session.status != "PENDING":
            raise Conflict("upload session is not in a state that accepts parts")
        if not (1 <= part_n <= session.parts_total):
            raise Conflict(f"part {part_n} out of range 1..{session.parts_total}")
        self._disk.check_writable()

        await self._blobs.put(expected_sha, body)  # raises ChecksumMismatch on mismatch
        status = await self._sessions.accept_part(upload_id, part_n, expected_sha)
        if status in _ACCEPT_STATUS_ERROR:
            raise _ACCEPT_STATUS_ERROR[status](part_n)
        return status

    async def complete(self, upload_id: str) -> ObjectMeta:
        session = await self._require_session(upload_id)
        if not await self._sessions.begin_complete(upload_id):
            raise Conflict("upload session is not PENDING; cannot complete")

        try:
            parts = await self._sessions.get_part_shas(upload_id)
            missing = [n for n in range(1, session.parts_total + 1) if n not in parts]
            if missing:
                raise Conflict(f"missing parts: {missing[:20]}{'...' if len(missing) > 20 else ''}")

            ordered_shas = [parts[n] for n in range(1, session.parts_total + 1)]
            manifest = [(sha, self._blobs.size_of(sha)) for sha in ordered_shas]
            total_size = sum(size for _, size in manifest)
            if total_size != session.size_bytes:
                raise Conflict(
                    f"assembled size {total_size} != declared size {session.size_bytes}"
                )

            # Merkle-style whole-object tag over the ordered, already
            # per-part-sha256-verified chunks (LLD §15.2) — avoids a full
            # re-hash of a multi-GB object on a 2-core box.
            whole_sha256 = sha256_hex("".join(ordered_shas).encode("utf-8"))

            obj = await self._objects.put_object(
                org=session.org, bucket=session.bucket, key=session.key, size_bytes=total_size,
                content_type=session.content_type, whole_sha256=whole_sha256, manifest=manifest,
            )
        except Exception:
            await self._sessions.rollback_complete(upload_id)
            raise

        await self._sessions.finalize_complete(upload_id)
        return obj

    async def abort(self, upload_id: str) -> None:
        await self._require_session(upload_id)
        if not await self._sessions.abort(upload_id):
            raise Conflict("upload session is not PENDING; cannot abort")

    async def sweep_idle(self, idle_seconds: int) -> int:
        """Marks sessions whose last_activity exceeds idle_seconds as
        EXPIRED. Chunk files written under them become file-orphans,
        reclaimed by GC's orphan pass."""
        now = self._clock.now_utc()
        expired = 0
        for upload_id in await self._sessions.active_session_ids():
            session = await self._sessions.get(upload_id)
            if session is None:
                await self._sessions.forget(upload_id)
                continue
            age = (now - session.last_activity).total_seconds()
            if age > idle_seconds and await self._sessions.expire(upload_id):
                expired += 1
        return expired

    async def count_active(self) -> int:
        return len(await self._sessions.active_session_ids())
