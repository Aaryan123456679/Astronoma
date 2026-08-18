from fastapi import APIRouter, Depends

from app.deps import get_auth_service, get_iam_service, get_principal_id, require_perm
from iam.schemas import (
    ApiKeyCreated,
    ApiKeyOut,
    BindingOut,
    CreateBindingReq,
    CreateKeyReq,
    CreateRoleReq,
    LoginReq,
    LogoutReq,
    PatchPrincipalReq,
    PrincipalOut,
    RefreshReq,
    RoleOut,
    SignupReq,
    SignupResp,
    TokenResp,
    UpdateRoleReq,
)
from iam.service import AuthService, IamService

router = APIRouter(prefix="/iam", tags=["iam"])


def _principal_out(p) -> PrincipalOut:
    return PrincipalOut(
        id=p.id, kind=p.kind, email=p.email, display_name=p.display_name,
        disabled=p.disabled, created_at=p.created_at, updated_at=p.updated_at,
    )


def _key_out(k) -> ApiKeyOut:
    return ApiKeyOut(
        id=k.id, name=k.name, status=k.status,
        created_at=k.created_at, last_used_at=k.last_used_at,
    )


def _role_out(role, perms: set[str]) -> RoleOut:
    return RoleOut(
        id=role.id, name=role.name, description=role.description, is_system=role.is_system,
        permissions=sorted(perms), created_at=role.created_at, updated_at=role.updated_at,
    )


def _binding_out(b) -> BindingOut:
    return BindingOut(
        id=b.id, principal_id=b.principal_id, role_id=b.role_id,
        scope_type=b.scope_type, scope_bucket=b.scope_bucket, created_at=b.created_at,
    )


# ── auth ──────────────────────────────────────────────────────────

@router.post("/auth/signup", response_model=SignupResp, status_code=201)
async def signup(body: SignupReq, auth: AuthService = Depends(get_auth_service)):
    principal, key, secret = await auth.signup(
        email=body.email, password=body.password,
        display_name=body.display_name, key_name=body.key_name,
    )
    return SignupResp(
        principal=_principal_out(principal),
        api_key=ApiKeyCreated(id=key.id, name=key.name, secret=secret),
    )


@router.post("/auth/login", response_model=TokenResp)
async def login(body: LoginReq, auth: AuthService = Depends(get_auth_service)):
    access, refresh = await auth.login(email=body.email, password=body.password)
    return TokenResp(access_token=access, refresh_token=refresh)


@router.post("/auth/refresh", response_model=TokenResp)
async def refresh(body: RefreshReq, auth: AuthService = Depends(get_auth_service)):
    access, new_refresh = await auth.refresh(body.refresh_token)
    return TokenResp(access_token=access, refresh_token=new_refresh)


@router.post("/auth/logout", status_code=204)
async def logout(body: LogoutReq, auth: AuthService = Depends(get_auth_service)):
    await auth.logout(body.refresh_token)


# ── principals ────────────────────────────────────────────────────

@router.get(
    "/principals", response_model=list[PrincipalOut],
    dependencies=[Depends(require_perm("iam.principals.read"))],
)
async def list_principals(iam: IamService = Depends(get_iam_service)):
    return [_principal_out(p) for p in await iam.list_principals()]


@router.get(
    "/principals/{principal_id}", response_model=PrincipalOut,
    dependencies=[Depends(require_perm("iam.principals.read"))],
)
async def get_principal(principal_id: str, iam: IamService = Depends(get_iam_service)):
    return _principal_out(await iam.get_principal(principal_id))


@router.patch(
    "/principals/{principal_id}", response_model=PrincipalOut,
    dependencies=[Depends(require_perm("iam.principals.manage"))],
)
async def patch_principal(
    principal_id: str, body: PatchPrincipalReq, iam: IamService = Depends(get_iam_service)
):
    await iam.set_principal_disabled(principal_id, body.disabled)
    return _principal_out(await iam.get_principal(principal_id))


# ── api keys (act on the caller's own principal) ────────────────────

@router.post(
    "/keys", response_model=ApiKeyCreated, status_code=201,
    dependencies=[Depends(require_perm("iam.keys.manage"))],
)
async def create_key(
    body: CreateKeyReq,
    principal_id: str = Depends(get_principal_id),
    auth: AuthService = Depends(get_auth_service),
):
    key, secret = await auth.create_key(principal_id, body.name)
    return ApiKeyCreated(id=key.id, name=key.name, secret=secret)


@router.get(
    "/keys", response_model=list[ApiKeyOut],
    dependencies=[Depends(require_perm("iam.keys.manage"))],
)
async def list_keys(
    principal_id: str = Depends(get_principal_id),
    auth: AuthService = Depends(get_auth_service),
):
    return [_key_out(k) for k in await auth.list_keys(principal_id)]


@router.post(
    "/keys/{key_id}/revoke", status_code=204,
    dependencies=[Depends(require_perm("iam.keys.manage"))],
)
async def revoke_key(key_id: str, auth: AuthService = Depends(get_auth_service)):
    await auth.revoke_key(key_id)


# ── permission catalog ───────────────────────────────────────────

@router.get(
    "/permissions", response_model=dict[str, str],
    dependencies=[Depends(require_perm("iam.roles.read"))],
)
async def list_permissions(iam: IamService = Depends(get_iam_service)):
    return iam.permission_catalog()


# ── roles ─────────────────────────────────────────────────────────

@router.post(
    "/roles", response_model=RoleOut, status_code=201,
    dependencies=[Depends(require_perm("iam.roles.manage"))],
)
async def create_role(
    body: CreateRoleReq,
    principal_id: str = Depends(get_principal_id),
    iam: IamService = Depends(get_iam_service),
):
    role = await iam.create_role(
        name=body.name, description=body.description,
        permissions=body.permissions, created_by=principal_id,
    )
    return _role_out(role, body.permissions)


@router.get(
    "/roles", response_model=list[RoleOut],
    dependencies=[Depends(require_perm("iam.roles.read"))],
)
async def list_roles(iam: IamService = Depends(get_iam_service)):
    out = []
    for role in await iam.list_roles():
        _, perms = await iam.get_role(role.id)
        out.append(_role_out(role, perms))
    return out


@router.get(
    "/roles/{role_id}", response_model=RoleOut,
    dependencies=[Depends(require_perm("iam.roles.read"))],
)
async def get_role(role_id: str, iam: IamService = Depends(get_iam_service)):
    role, perms = await iam.get_role(role_id)
    return _role_out(role, perms)


@router.patch(
    "/roles/{role_id}", response_model=RoleOut,
    dependencies=[Depends(require_perm("iam.roles.manage"))],
)
async def update_role(
    role_id: str, body: UpdateRoleReq, iam: IamService = Depends(get_iam_service)
):
    await iam.update_role(
        role_id, name=body.name, description=body.description, permissions=body.permissions
    )
    role, perms = await iam.get_role(role_id)
    return _role_out(role, perms)


@router.delete(
    "/roles/{role_id}", status_code=204,
    dependencies=[Depends(require_perm("iam.roles.manage"))],
)
async def delete_role(role_id: str, iam: IamService = Depends(get_iam_service)):
    await iam.delete_role(role_id)


# ── bindings ──────────────────────────────────────────────────────

@router.post(
    "/bindings", response_model=BindingOut, status_code=201,
    dependencies=[Depends(require_perm("iam.bindings.manage"))],
)
async def create_binding(body: CreateBindingReq, iam: IamService = Depends(get_iam_service)):
    binding = await iam.create_binding(
        principal_id=body.principal_id, role_id=body.role_id,
        scope_type=body.scope_type, scope_bucket=body.scope_bucket,
    )
    return _binding_out(binding)


@router.get(
    "/bindings", response_model=list[BindingOut],
    dependencies=[Depends(require_perm("iam.bindings.manage"))],
)
async def list_bindings(iam: IamService = Depends(get_iam_service)):
    return [_binding_out(b) for b in await iam.list_bindings()]


@router.delete(
    "/bindings/{binding_id}", status_code=204,
    dependencies=[Depends(require_perm("iam.bindings.manage"))],
)
async def delete_binding(binding_id: str, iam: IamService = Depends(get_iam_service)):
    await iam.delete_binding(binding_id)
