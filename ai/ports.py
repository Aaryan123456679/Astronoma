from collections.abc import AsyncIterator
from typing import Any, Protocol


class InferenceBackend(Protocol):
    async def generate_stream(
        self, model: str, prompt: str, options: dict[str, Any]
    ) -> AsyncIterator[dict[str, Any]]:
        """Yields raw ndjson-decoded chunks from the backend, in order,
        terminated by a chunk with done=True."""
        ...

    async def list_tags(self) -> set[str]:
        """Model names currently available on the backend."""
        ...
