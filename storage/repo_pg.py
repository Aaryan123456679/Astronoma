import json

import asyncpg

from core.ids import ulid_new
from storage.models import Bucket, Chunk, ObjectMeta


def _row_to_bucket(row: asyncpg.Record) -> Bucket:
    return Bucket(
        org=row["org_id"], name=row["name"], owner_id=row["owner_id"],
        created_at=row["created_at"], object_count=row["object_count"],
    )


def _row_to_object(row: asyncpg.Record) -> ObjectMeta:
    manifest = row["manifest"]
    if isinstance(manifest, str):
        manifest = json.loads(manifest)
    return ObjectMeta(
        id=row["id"], org=row["org_id"], bucket=row["bucket"], key=row["key"],
        size_bytes=row["size_bytes"], content_type=row["content_type"],
        whole_sha256=row["whole_sha256"], manifest=manifest,
        created_at=row["created_at"], updated_at=row["updated_at"],
    )


def _row_to_chunk(row: asyncpg.Record) -> Chunk:
    return Chunk(
        sha256=row["sha256"], size_bytes=row["size_bytes"],
        refcount=row["refcount"], created_at=row["created_at"],
    )


async def put_object_tx(
    con: asyncpg.Connection,
    *,
    org: str,
    bucket: str,
    key: str,
    size_bytes: int,
    content_type: str,
    whole_sha256: str,
    manifest: list[tuple[str, int]],
    object_id: str | None = None,
) -> ObjectMeta:
    """Atomic upsert given an already-open connection/transaction. Shared by
    PgObjectRepo.put_object (which owns its own transaction) and the
    write-behind flusher (which batches many ops into one transaction).

    `object_id` is used only for a genuinely new row (an overwrite always
    keeps the existing row's id regardless of what's passed). Callers on the
    write-behind path must pass the same id they already showed the client
    via the read cache at enqueue time — otherwise the id PG eventually
    settles on can silently diverge from the one returned by the original
    PUT, becoming wrong the moment the cache entry expires. If omitted, a
    fresh id is minted here (fine for callers with no earlier client-facing
    id to keep consistent, e.g. multipart complete()).

    Chunks stay org-agnostic (content-addressed) by design — only the
    objects/buckets rows are org-scoped.
    """
    existing = await con.fetchrow(
        "SELECT id, manifest FROM objects WHERE org_id=$1 AND bucket=$2 AND key=$3 FOR UPDATE",
        org, bucket, key,
    )

    for sha, size in manifest:
        await con.execute(
            """
            INSERT INTO chunks (sha256, size_bytes, refcount) VALUES ($1,$2,1)
            ON CONFLICT (sha256) DO UPDATE SET refcount = chunks.refcount + 1
            """,
            sha, size,
        )

    if existing is not None:
        old_manifest = existing["manifest"]
        if isinstance(old_manifest, str):
            old_manifest = json.loads(old_manifest)
        if old_manifest:
            await con.execute(
                "UPDATE chunks SET refcount = refcount - 1 WHERE sha256 = ANY($1::text[])",
                old_manifest,
            )
        resolved_id = existing["id"]
    else:
        resolved_id = object_id or ulid_new()

    manifest_shas = [sha for sha, _ in manifest]
    row = await con.fetchrow(
        """
        INSERT INTO objects
            (id, org_id, bucket, key, size_bytes, content_type, whole_sha256, manifest)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
        ON CONFLICT (org_id, bucket, key) DO UPDATE SET
            size_bytes = EXCLUDED.size_bytes,
            content_type = EXCLUDED.content_type,
            whole_sha256 = EXCLUDED.whole_sha256,
            manifest = EXCLUDED.manifest,
            updated_at = now()
        RETURNING *
        """,
        resolved_id, org, bucket, key, size_bytes, content_type,
        whole_sha256, json.dumps(manifest_shas),
    )

    if existing is None:
        await con.execute(
            "UPDATE buckets SET object_count = object_count + 1 WHERE org_id=$1 AND name=$2",
            org, bucket,
        )

    return _row_to_object(row)


async def delete_object_tx(con: asyncpg.Connection, org: str, bucket: str, key: str) -> None:
    row = await con.fetchrow(
        "DELETE FROM objects WHERE org_id=$1 AND bucket=$2 AND key=$3 RETURNING manifest",
        org, bucket, key,
    )
    if row is None:
        return
    manifest = row["manifest"]
    if isinstance(manifest, str):
        manifest = json.loads(manifest)
    if manifest:
        await con.execute(
            "UPDATE chunks SET refcount = refcount - 1 WHERE sha256 = ANY($1::text[])",
            manifest,
        )
    await con.execute(
        "UPDATE buckets SET object_count = object_count - 1 WHERE org_id=$1 AND name=$2",
        org, bucket,
    )


class PgBucketRepo:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def create(self, b: Bucket) -> None:
        await self._pool.execute(
            "INSERT INTO buckets (org_id, name, owner_id) VALUES ($1,$2,$3)",
            b.org, b.name, b.owner_id,
        )

    async def get(self, org: str, name: str) -> Bucket | None:
        row = await self._pool.fetchrow(
            "SELECT * FROM buckets WHERE org_id=$1 AND name=$2", org, name
        )
        return _row_to_bucket(row) if row else None

    async def list_by_org(self, org: str) -> list[Bucket]:
        rows = await self._pool.fetch(
            "SELECT * FROM buckets WHERE org_id=$1 ORDER BY created_at", org
        )
        return [_row_to_bucket(r) for r in rows]

    async def delete(self, org: str, name: str) -> None:
        await self._pool.execute(
            "DELETE FROM buckets WHERE org_id=$1 AND name=$2", org, name
        )


class PgObjectRepo:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def get(self, org: str, bucket: str, key: str) -> ObjectMeta | None:
        row = await self._pool.fetchrow(
            "SELECT * FROM objects WHERE org_id=$1 AND bucket=$2 AND key=$3", org, bucket, key
        )
        return _row_to_object(row) if row else None

    async def list_objects(
        self, org: str, bucket: str, *, prefix: str, cursor: str | None, limit: int
    ) -> tuple[list[ObjectMeta], str | None]:
        cursor_key = cursor or ""
        rows = await self._pool.fetch(
            """
            SELECT * FROM objects
            WHERE org_id=$1 AND bucket=$2 AND key > $3 AND key LIKE $4 || '%'
            ORDER BY key ASC LIMIT $5
            """,
            org, bucket, cursor_key, prefix, limit + 1,
        )
        has_more = len(rows) > limit
        page = rows[:limit]
        next_cursor = page[-1]["key"] if has_more and page else None
        return [_row_to_object(r) for r in page], next_cursor

    async def put_object(
        self,
        *,
        org: str,
        bucket: str,
        key: str,
        size_bytes: int,
        content_type: str,
        whole_sha256: str,
        manifest: list[tuple[str, int]],
        object_id: str | None = None,
    ) -> ObjectMeta:
        async with self._pool.acquire() as con, con.transaction():
            return await put_object_tx(
                con, org=org, bucket=bucket, key=key, size_bytes=size_bytes,
                content_type=content_type, whole_sha256=whole_sha256, manifest=manifest,
                object_id=object_id,
            )

    async def delete_object(self, org: str, bucket: str, key: str) -> None:
        async with self._pool.acquire() as con, con.transaction():
            await delete_object_tx(con, org, bucket, key)


class PgChunkRepo:
    """Content-addressed, deliberately org-agnostic (see plan note)."""

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def get(self, sha256: str) -> Chunk | None:
        row = await self._pool.fetchrow("SELECT * FROM chunks WHERE sha256=$1", sha256)
        return _row_to_chunk(row) if row else None

    async def zero_ref_batch(self, limit: int) -> list[str]:
        rows = await self._pool.fetch(
            "SELECT sha256 FROM chunks WHERE refcount = 0 LIMIT $1", limit
        )
        return [r["sha256"] for r in rows]

    async def delete_if_zero(self, sha256: str) -> bool:
        result = await self._pool.execute(
            "DELETE FROM chunks WHERE sha256=$1 AND refcount=0", sha256
        )
        return result.endswith(" 1")
