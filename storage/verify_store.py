"""DR spot-check (LLD §12/§15.2): re-hashes chunk files on disk and verifies
them against their own content-addressed filename and each object's
manifest. Normal operation only ever verifies a chunk's hash once, at PUT
time; `whole_sha256` afterwards is a cheap Merkle-style tag over already-
verified part hashes, not a re-hash of live bytes. This tool does the
expensive full re-hash offline, so a restore (or periodic sweep) can catch
silent disk corruption before a user's GET does.

Usage:
    uv run python -m storage.verify_store [--sample N]
"""

import argparse
import asyncio
import hashlib
import json
import random

import asyncpg

from app.config import get_settings
from db.pool import create_pool
from storage.chunkstore import FsChunkStore


async def verify_object(blobs: FsChunkStore, row: asyncpg.Record) -> list[str]:
    """Returns problem descriptions for one object; empty list means OK."""
    problems: list[str] = []
    manifest = row["manifest"]
    if isinstance(manifest, str):
        manifest = json.loads(manifest)

    total_size = 0
    for sha in manifest:
        path = blobs.path(sha)
        if not path.exists():
            problems.append(f"MISSING chunk {sha}")
            continue
        hasher = hashlib.sha256()
        size = 0
        async for block in blobs.open_read(sha):
            hasher.update(block)
            size += len(block)
        actual = hasher.hexdigest()
        if actual != sha:
            problems.append(f"CORRUPT chunk {sha}: on-disk content hashes to {actual}")
        total_size += size

    if total_size != row["size_bytes"]:
        problems.append(
            f"SIZE_MISMATCH: manifest bytes={total_size} but "
            f"objects.size_bytes={row['size_bytes']}"
        )
    return problems


async def run(sample: int | None) -> int:
    settings = get_settings()
    pool = await create_pool(settings.pg_dsn)
    blobs = FsChunkStore(settings.chunk_store_root)

    rows = await pool.fetch("SELECT id, bucket, key, size_bytes, manifest FROM objects")
    if sample is not None and sample < len(rows):
        rows = random.sample(rows, sample)

    checked = 0
    failed = 0
    for row in rows:
        checked += 1
        problems = await verify_object(blobs, row)
        if problems:
            failed += 1
            print(f"FAIL {row['bucket']}/{row['key']} (id={row['id']}):")
            for p in problems:
                print(f"    {p}")

    print(f"\nchecked {checked} objects, {failed} failed, {checked - failed} OK")
    await pool.close()
    return 1 if failed else 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sample", type=int, default=None,
        help="verify a random sample of N objects instead of all of them",
    )
    args = parser.parse_args()
    raise SystemExit(asyncio.run(run(args.sample)))


if __name__ == "__main__":
    main()
