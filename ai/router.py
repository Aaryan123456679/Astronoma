from fastapi import APIRouter, Depends, Request
from sse_starlette.sse import EventSourceResponse

from ai.schemas import GenerateReq, ModelsResp
from app.deps import get_container, require_perm

# Org-scoped for consistency with iam/storage (AiService itself has no org
# state — this only gates authorization: caller must belong to {org}, or be
# the owner, same as every other org-scoped route).
router = APIRouter(prefix="/orgs/{org}/ai", tags=["ai"])


@router.post("/generate", dependencies=[Depends(require_perm("ai.generate"))])
async def generate(org: str, body: GenerateReq, request: Request):
    c = get_container(request)
    stream = c.ai_service.generate_sse(body.prompt, body.model, body.options)
    return EventSourceResponse(stream)


@router.get(
    "/models", response_model=ModelsResp,
    dependencies=[Depends(require_perm("ai.models.read"))],
)
async def list_models(org: str, request: Request) -> ModelsResp:
    c = get_container(request)
    models = await c.ai_service.list_models()
    return ModelsResp(models=models)
