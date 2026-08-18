import time

import asyncpg

from db.advisory import AdvisoryLock, advisory_lock
from observability.metrics import CHUNK_GC_DELETED_TOTAL
from storage.chunkstore import FsChunkStore
from storage.repo_pg import PgChunkRepo

_ORPHAN_FILE_GRACE_S = 3600  # don't unlink files younger than this: an in-flight
# part write's PG row may not have landed yet (complete() commits after all
# parts are already on disk).


class ChunkGc:
    def __init__(self, pool: asyncpg.Pool, blobs: FsChunkStore) -> None:
        self._pool = pool
        self._chunks = PgChunkRepo(pool)
        self._blobs = blobs

    async def run(self, *, batch_size: int = 1000) -> dict[str, int]:
        deleted_rows = 0
        deleted_files = 0

        async with self._pool.acquire() as con, advisory_lock(con, AdvisoryLock.GC):
            # Pass A: dead rows (refcount == 0). Row deleted before file
            # unlink — an orphan file is re-adoptable on a future
            # identical upload; an orphan row (file gone, row remains)
            # would be a dangling reference that breaks GET.
            candidates = await self._chunks.zero_ref_batch(batch_size)
            for sha in candidates:
                if await self._chunks.delete_if_zero(sha):
                    self._blobs.unlink(sha)
                    deleted_rows += 1

            # Pass B: file orphans — files with no chunk row at all
            # (aborted/expired multipart parts). Grace period avoids
            # racing an in-flight write.
            now = time.time()
            async for sha, mtime in self._blobs.iter_all_files():
                if now - mtime < _ORPHAN_FILE_GRACE_S:
                    continue
                if await self._chunks.get(sha) is None:
                    self._blobs.unlink(sha)
                    deleted_files += 1

        CHUNK_GC_DELETED_TOTAL.labels(kind="zero_ref_row").inc(deleted_rows)
        CHUNK_GC_DELETED_TOTAL.labels(kind="orphan_file").inc(deleted_files)
        return {"deleted_rows": deleted_rows, "deleted_orphan_files": deleted_files}


async def _main() -> None:
    from app.config import get_settings
    from db.pool import create_pool

    settings = get_settings()
    pool = await create_pool(settings.pg_dsn)
    blobs = FsChunkStore(settings.chunk_store_root)
    result = await ChunkGc(pool, blobs).run()
    print(result)
    await pool.close()


if __name__ == "__main__":
    import asyncio

    asyncio.run(_main())
