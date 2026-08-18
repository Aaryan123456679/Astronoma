import json
import time
from collections.abc import AsyncIterator
from typing import Any

from ai.ports import InferenceBackend
from ai.schemas import ModelInfo
from core.errors import Conflict
from observability.metrics import OLLAMA_TOKENS_PER_SECOND

DEFAULT_ALIAS = "smart"


class AiService:
    def __init__(self, *, backend: InferenceBackend, model_map: dict[str, str]) -> None:
        self._backend = backend
        self._model_map = model_map

    def _resolve(self, alias: str) -> str:
        model = self._model_map.get(alias)
        if model is None:
            raise Conflict(f"unknown model alias {alias!r}; choices: {sorted(self._model_map)}")
        return model

    async def list_models(self) -> list[ModelInfo]:
        available = await self._backend.list_tags()
        return [
            ModelInfo(alias=alias, backend=backend, available=backend in available)
            for alias, backend in self._model_map.items()
        ]

    async def generate_sse(
        self, prompt: str, alias: str, options: dict[str, Any] | None
    ) -> AsyncIterator[dict[str, str]]:
        """Yields sse-starlette-shaped {"event", "data"} dicts. Cancellation
        of the client connection unwinds this generator's aclose(), which
        propagates through the backend's async-with stream and cancels the
        upstream Ollama request — no orphaned inference (LLD §5.5/§10.2)."""
        model = self._resolve(alias)
        start = time.monotonic()
        token_count = 0

        async for chunk in self._backend.generate_stream(model, prompt, options or {}):
            if chunk.get("done"):
                duration_s = time.monotonic() - start
                if duration_s > 0 and token_count > 0:
                    OLLAMA_TOKENS_PER_SECOND.set(token_count / duration_s)
                yield {
                    "event": "done",
                    "data": _json(
                        {
                            "usage": {"tokens": token_count},
                            "duration_ms": round(duration_s * 1000, 1),
                        }
                    ),
                }
                return
            token = chunk.get("response", "")
            token_count += 1
            yield {"event": "data", "data": _json({"token": token})}


def _json(d: dict[str, Any]) -> str:
    return json.dumps(d)
