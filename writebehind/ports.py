from typing import Any, Protocol

import asyncpg


class WriteBehindOp(Protocol):
    name: str

    async def apply(self, con: asyncpg.Connection, payload: dict) -> None:
        """Idempotent: the flusher only calls this after winning the
        applied_ops INSERT ... ON CONFLICT DO NOTHING race, but the op body
        itself should still be safe to re-run (defense in depth)."""
        ...


class WriteBehindBus(Protocol):
    """Enqueues a write-behind op onto an existing pipeline so callers can
    batch it with their own cache mutation into one atomic MULTI."""

    def stage_enqueue(
        self, pipe: Any, op: str, payload: dict, *, request_id: str
    ) -> str: ...
