import os
import time

from core.errors import StorageFull


class DiskWatermark:
    """Cached statvfs check (LLD §9.5): writes are refused above the
    watermark before the OS actually starves; GET/DELETE are never gated."""

    def __init__(self, path: str, *, watermark: float, ttl_s: int) -> None:
        self._path = path
        self._watermark = watermark
        self._ttl_s = ttl_s
        self._cached_ratio: float | None = None
        self._cached_at: float = 0.0

    def used_ratio(self) -> float:
        now = time.monotonic()
        if self._cached_ratio is None or (now - self._cached_at) > self._ttl_s:
            st = os.statvfs(self._path)
            total = st.f_blocks * st.f_frsize
            free = st.f_bavail * st.f_frsize
            self._cached_ratio = (total - free) / total if total else 0.0
            self._cached_at = now
        return self._cached_ratio

    def check_writable(self) -> None:
        if self.used_ratio() > self._watermark:
            raise StorageFull("disk usage above watermark; deletes are the cure")
