from fastapi import APIRouter, Depends, Request
from sse_starlette.sse import EventSourceResponse

from ai.schemas import GenerateReq, ModelsResp
from app.deps import get_container, require_perm

router = APIRouter(prefix="/ai", tags=["ai"])


@router.post("/generate", dependencies=[Depends(require_perm("ai.generate"))])
async def generate(body: GenerateReq, request: Request):
    c = get_container(request)
    stream = c.ai_service.generate_sse(body.prompt, body.model, body.options)
    return EventSourceResponse(stream)


@router.get(
    "/models", response_model=ModelsResp,
    dependencies=[Depends(require_perm("ai.models.read"))],
)
async def list_models(request: Request):
    c = get_container(request)
    models = await c.ai_service.list_models()
    return ModelsResp(models=models)
