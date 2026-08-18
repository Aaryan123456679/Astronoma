from typing import Any, Literal

from pydantic import BaseModel


class GenerateReq(BaseModel):
    prompt: str
    model: Literal["fast", "smart"] = "smart"
    options: dict[str, Any] | None = None


class ModelInfo(BaseModel):
    alias: str
    backend: str
    available: bool


class ModelsResp(BaseModel):
    models: list[ModelInfo]
