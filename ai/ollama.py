import json
from collections.abc import AsyncIterator
from typing import Any

import httpx

from core.errors import UpstreamUnavailable


class OllamaBackend:
    def __init__(self, base_url: str, *, request_timeout_s: float = 120.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = httpx.Timeout(connect=5.0, read=request_timeout_s, write=10.0, pool=5.0)

    async def generate_stream(
        self, model: str, prompt: str, options: dict[str, Any]
    ) -> AsyncIterator[dict[str, Any]]:
        body = {"model": model, "prompt": prompt, "stream": True, "options": options}
        try:
            async with (
                httpx.AsyncClient(timeout=self._timeout) as client,
                client.stream("POST", f"{self._base_url}/api/generate", json=body) as response,
            ):
                if response.status_code != 200:
                    detail = (await response.aread()).decode(errors="replace")
                    raise UpstreamUnavailable(
                        f"ollama returned {response.status_code}: {detail}"
                    )
                async for line in response.aiter_lines():
                    if not line.strip():
                        continue
                    yield json.loads(line)
        except httpx.HTTPError as e:
            raise UpstreamUnavailable(f"ollama unreachable: {e}") from e

    async def list_tags(self) -> set[str]:
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(5.0)) as client:
                r = await client.get(f"{self._base_url}/api/tags")
                r.raise_for_status()
                data = r.json()
        except httpx.HTTPError:
            return set()
        return {m["name"] for m in data.get("models", [])}
