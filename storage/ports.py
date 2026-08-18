from collections.abc import AsyncIterator
from typing import Any, Protocol

from storage.models import Bucket, Chunk, ObjectMeta, UploadManifest, UploadSession


class BucketRepo(Protocol):
    async def create(self, b: Bucket) -> None: ...
    async def get(self, org: str, name: str) -> Bucket | None: ...
    async def list_by_org(self, org: str) -> list[Bucket]: ...
    async def delete(self, org: str, name: str) -> None: ...  # caller ensures object_count == 0


class ObjectRepo(Protocol):
    async def get(self, org: str, bucket: str, key: str) -> ObjectMeta | None: ...

    async def list_objects(
        self, org: str, bucket: str, *, prefix: str, cursor: str | None, limit: int
    ) -> tuple[list[ObjectMeta], str | None]: ...

    async def put_object(
        self,
        *,
        org: str,
        bucket: str,
        key: str,
        size_bytes: int,
        content_type: str,
        whole_sha256: str,
        manifest: list[tuple[str, int]],  # (sha256, size_bytes) per part, in order
        object_id: str | None = None,
    ) -> ObjectMeta:
        """Atomic: upserts the object row, ref-counts new chunks up and any
        overwritten object's old chunks down, and adjusts bucket.object_count.
        `object_id` is used only when inserting a genuinely new row; an
        overwrite always keeps the existing row's id.
        """
        ...

    async def delete_object(self, org: str, bucket: str, key: str) -> None:
        """Atomic: deletes the object row, ref-counts its chunks down, and
        decrements bucket.object_count."""
        ...


class ChunkRepo(Protocol):
    """Content-addressed, deliberately org-agnostic — see LLD/plan note on
    chunk dedup happening across org boundaries."""

    async def get(self, sha256: str) -> Chunk | None: ...
    async def zero_ref_batch(self, limit: int) -> list[str]: ...
    async def delete_if_zero(self, sha256: str) -> bool: ...


class ChunkWriteResult:
    def __init__(self, sha256: str, size_bytes: int, deduped: bool) -> None:
        self.sha256 = sha256
        self.size_bytes = size_bytes
        self.deduped = deduped


class ChunkBlobStore(Protocol):
    """Also deliberately org-agnostic (content-addressed on disk)."""

    async def put(self, expected_sha: str, data: AsyncIterator[bytes]) -> ChunkWriteResult: ...
    def exists(self, sha256: str) -> bool: ...
    def size_of(self, sha256: str) -> int: ...
    async def open_read(self, sha256: str) -> AsyncIterator[bytes]: ...
    def unlink(self, sha256: str) -> None: ...
    def iter_all_files(self) -> AsyncIterator[tuple[str, float]]:
        """Yields (sha256, mtime) for every file on disk, for GC's orphan pass."""
        ...


class _Tombstone:
    def __repr__(self) -> str:
        return "TOMBSTONE"


TOMBSTONE = _Tombstone()
CacheResult = ObjectMeta | _Tombstone | None


class ObjectCachePort(Protocol):
    """Read cache for ObjectService's write-behind path (LLD §9.3); TOMBSTONE
    is a distinct sentinel from None so a just-deleted object reads as gone
    immediately, not as a plain cache miss that falls through to stale PG."""

    async def get(self, org: str, bucket: str, key: str) -> Any: ...  # ObjectMeta|Tombstone|None
    def stage_set(self, pipe: Any, obj: ObjectMeta) -> None: ...
    def stage_tombstone(self, pipe: Any, org: str, bucket: str, key: str) -> None: ...
    async def set_from_pg(self, obj: ObjectMeta) -> None: ...


class UploadSessionStore(Protocol):
    async def create(self, session: UploadSession) -> None: ...
    async def get(self, upload_id: str) -> UploadSession | None: ...
    async def accept_part(self, upload_id: str, part_n: int, sha256: str) -> str:
        """Returns one of STORED, DUP_OK, CONFLICT, NOT_PENDING."""
        ...

    async def get_manifest(self, upload_id: str) -> UploadManifest | None: ...
    async def get_part_shas(self, upload_id: str) -> dict[int, str]: ...
    async def begin_complete(self, upload_id: str) -> bool: ...  # PENDING -> COMPLETING
    async def finalize_complete(self, upload_id: str) -> None: ...  # -> COMPLETED
    async def rollback_complete(self, upload_id: str) -> None: ...  # COMPLETING -> PENDING
    async def abort(self, upload_id: str) -> bool: ...  # PENDING -> ABORTED
    async def active_session_ids(self) -> list[str]: ...
    async def expire(self, upload_id: str) -> bool: ...  # PENDING -> EXPIRED
    async def forget(self, upload_id: str) -> None: ...  # drop from the active index
