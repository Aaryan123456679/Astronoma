import contextlib
import os
from collections.abc import AsyncIterator
from pathlib import Path

import aiofiles
import aiofiles.os

from core.errors import ChecksumMismatch
from core.hashing import StreamingSha256
from core.ids import ulid_new
from storage.ports import ChunkWriteResult


class FsChunkStore:
    """Content-addressed chunk store: chunks/<sha[0:2]>/<sha[2:4]>/<sha>.
    Writes go tmp -> fsync -> atomic rename so a crash mid-write never leaves
    a partial file at the final path (LLD §7.1, §9.3)."""

    def __init__(self, root: str) -> None:
        self._root = Path(root)
        self._tmp = self._root / "_tmp"
        self._root.mkdir(parents=True, exist_ok=True)
        self._tmp.mkdir(parents=True, exist_ok=True)

    def path(self, sha256: str) -> Path:
        return self._root / sha256[0:2] / sha256[2:4] / sha256

    def exists(self, sha256: str) -> bool:
        return self.path(sha256).exists()

    def size_of(self, sha256: str) -> int:
        return self.path(sha256).stat().st_size

    async def put(self, expected_sha: str, data: AsyncIterator[bytes]) -> ChunkWriteResult:
        final = self.path(expected_sha)
        if final.exists():
            size = final.stat().st_size
            return ChunkWriteResult(sha256=expected_sha, size_bytes=size, deduped=True)

        tmp_path = self._tmp / f"{ulid_new()}.part"
        hasher = StreamingSha256()
        size = 0
        async with aiofiles.open(tmp_path, "wb") as f:
            async for block in data:
                hasher.update(block)
                size += len(block)
                await f.write(block)
            await f.flush()
            os.fsync(f.fileno())

        actual = hasher.hexdigest()
        if actual != expected_sha:
            await aiofiles.os.remove(tmp_path)
            raise ChecksumMismatch(expected_sha, actual)

        final.parent.mkdir(parents=True, exist_ok=True)
        os.rename(tmp_path, final)  # atomic on the same filesystem
        return ChunkWriteResult(sha256=actual, size_bytes=size, deduped=False)

    async def open_read(self, sha256: str) -> AsyncIterator[bytes]:
        path = self.path(sha256)
        async with aiofiles.open(path, "rb") as f:
            while True:
                block = await f.read(1024 * 1024)
                if not block:
                    break
                yield block

    def unlink(self, sha256: str) -> None:
        with contextlib.suppress(FileNotFoundError):
            self.path(sha256).unlink()

    async def iter_all_files(self) -> AsyncIterator[tuple[str, float]]:
        for dir1 in self._root.iterdir():
            if dir1 == self._tmp or not dir1.is_dir():
                continue
            for dir2 in dir1.iterdir():
                if not dir2.is_dir():
                    continue
                for file in dir2.iterdir():
                    if file.is_file():
                        yield file.name, file.stat().st_mtime
