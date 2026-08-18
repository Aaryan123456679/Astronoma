from fastapi import APIRouter, Depends

from app.deps import get_iam_service, require_owner
from iam.models import Organization
from iam.schemas import CreateOrgReq, OrgOut, PatchOrgReq
from iam.service import IamService

router = APIRouter(prefix="/orgs", tags=["orgs"])


def _org_out(o: Organization) -> OrgOut:
    return OrgOut(
        slug=o.slug, display_name=o.display_name, disabled=o.disabled,
        created_at=o.created_at, updated_at=o.updated_at,
    )


@router.post(
    "", response_model=OrgOut, status_code=201, dependencies=[Depends(require_owner)]
)
async def create_org(body: CreateOrgReq, iam: IamService = Depends(get_iam_service)) -> OrgOut:
    org = await iam.create_org(slug=body.slug, display_name=body.display_name)
    return _org_out(org)


@router.get("", response_model=list[OrgOut], dependencies=[Depends(require_owner)])
async def list_orgs(iam: IamService = Depends(get_iam_service)) -> list[OrgOut]:
    return [_org_out(o) for o in await iam.list_orgs()]


@router.get("/{org}", response_model=OrgOut, dependencies=[Depends(require_owner)])
async def get_org(org: str, iam: IamService = Depends(get_iam_service)) -> OrgOut:
    return _org_out(await iam.get_org(org))


@router.patch("/{org}", response_model=OrgOut, dependencies=[Depends(require_owner)])
async def patch_org(
    org: str, body: PatchOrgReq, iam: IamService = Depends(get_iam_service)
) -> OrgOut:
    await iam.set_org_disabled(org, body.disabled)
    return _org_out(await iam.get_org(org))
