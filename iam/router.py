from fastapi import APIRouter, Depends

from app.deps import get_auth_service, get_iam_service, get_perms, get_principal_id, require_perm
from iam.models import ApiKey, Binding, Principal, ResolvedPermissions, Role
from iam.schemas import (
    ApiKeyCreated,
    ApiKeyOut,
    BindingOut,
    CreateBindingReq,
    CreateKeyReq,
    CreatePrincipalReq,
    CreateRoleReq,
    LoginReq,
    LogoutReq,
    PatchPrincipalReq,
    PrincipalCreated,
    PrincipalOut,
    RefreshReq,
    RoleOut,
    TokenResp,
    UpdateRoleReq,
)
from iam.service import AuthService, IamService

# Unscoped: you need to authenticate before you have an org context.
auth_router = APIRouter(prefix="/iam/auth", tags=["iam"])

# Org-scoped: everything else. require_perm's default org_path_param="org"
# means every dependency below already enforces "caller belongs to {org},
# or is the owner" before the specific permission is even checked.
router = APIRouter(prefix="/orgs/{org}/iam", tags=["iam"])


def _principal_out(p: Principal) -> PrincipalOut:
    return PrincipalOut(
        id=p.id, kind=p.kind, email=p.email, display_name=p.display_name,
        disabled=p.disabled, org_id=p.org_id, is_owner=p.is_owner,
        created_at=p.created_at, updated_at=p.updated_at,
    )


def _key_out(k: ApiKey) -> ApiKeyOut:
    return ApiKeyOut(
        id=k.id, name=k.name, status=k.status,
        created_at=k.created_at, last_used_at=k.last_used_at,
    )


def _role_out(role: Role, perms: set[str]) -> RoleOut:
    return RoleOut(
        id=role.id, name=role.name, description=role.description, is_system=role.is_system,
        org_id=role.org_id, permissions=sorted(perms),
        created_at=role.created_at, updated_at=role.updated_at,
    )


def _binding_out(b: Binding) -> BindingOut:
    return BindingOut(
        id=b.id, principal_id=b.principal_id, role_id=b.role_id,
        scope_type=b.scope_type, scope_bucket=b.scope_bucket, created_at=b.created_at,
    )


# ── auth (unscoped, public) ─────────────────────────────────────────

@auth_router.post("/login", response_model=TokenResp)
async def login(body: LoginReq, auth: AuthService = Depends(get_auth_service)) -> TokenResp:
    access, refresh = await auth.login(email=body.email, password=body.password)
    return TokenResp(access_token=access, refresh_token=refresh)


@auth_router.post("/refresh", response_model=TokenResp)
async def refresh(body: RefreshReq, auth: AuthService = Depends(get_auth_service)) -> TokenResp:
    access, new_refresh = await auth.refresh(body.refresh_token)
    return TokenResp(access_token=access, refresh_token=new_refresh)


@auth_router.post("/logout", status_code=204)
async def logout(body: LogoutReq, auth: AuthService = Depends(get_auth_service)) -> None:
    await auth.logout(body.refresh_token)


# ── principals (org-scoped; no more public signup) ──────────────────

@router.post(
    "/principals", response_model=PrincipalCreated, status_code=201,
    dependencies=[Depends(require_perm("iam.principals.create"))],
)
async def create_principal(
    org: str, body: CreatePrincipalReq, auth: AuthService = Depends(get_auth_service)
) -> PrincipalCreated:
    principal, key, secret = await auth.create_principal_in_org(
        org_id=org, email=body.email, password=body.password,
        display_name=body.display_name, key_name=body.key_name,
    )
    return PrincipalCreated(
        principal=_principal_out(principal),
        api_key=ApiKeyCreated(id=key.id, name=key.name, secret=secret),
    )


@router.get(
    "/principals", response_model=list[PrincipalOut],
    dependencies=[Depends(require_perm("iam.principals.read"))],
)
async def list_principals(
    org: str, iam: IamService = Depends(get_iam_service)
) -> list[PrincipalOut]:
    return [_principal_out(p) for p in await iam.list_principals(org)]


@router.get(
    "/principals/{principal_id}", response_model=PrincipalOut,
    dependencies=[Depends(require_perm("iam.principals.read"))],
)
async def get_principal(
    org: str,
    principal_id: str,
    perms: ResolvedPermissions = Depends(get_perms),
    iam: IamService = Depends(get_iam_service),
) -> PrincipalOut:
    p = await iam.get_principal(principal_id, caller_org_id=org, caller_is_owner=perms.is_owner)
    return _principal_out(p)


@router.patch(
    "/principals/{principal_id}", response_model=PrincipalOut,
    dependencies=[Depends(require_perm("iam.principals.manage"))],
)
async def patch_principal(
    org: str,
    principal_id: str,
    body: PatchPrincipalReq,
    perms: ResolvedPermissions = Depends(get_perms),
    iam: IamService = Depends(get_iam_service),
) -> PrincipalOut:
    await iam.set_principal_disabled(
        principal_id, body.disabled, caller_org_id=org, caller_is_owner=perms.is_owner
    )
    p = await iam.get_principal(principal_id, caller_org_id=org, caller_is_owner=perms.is_owner)
    return _principal_out(p)


# ── api keys (act on the caller's own principal) ────────────────────

@router.post(
    "/keys", response_model=ApiKeyCreated, status_code=201,
    dependencies=[Depends(require_perm("iam.keys.manage"))],
)
async def create_key(
    org: str,
    body: CreateKeyReq,
    principal_id: str = Depends(get_principal_id),
    auth: AuthService = Depends(get_auth_service),
) -> ApiKeyCreated:
    key, secret = await auth.create_key(principal_id, body.name)
    return ApiKeyCreated(id=key.id, name=key.name, secret=secret)


@router.get(
    "/keys", response_model=list[ApiKeyOut],
    dependencies=[Depends(require_perm("iam.keys.manage"))],
)
async def list_keys(
    org: str,
    principal_id: str = Depends(get_principal_id),
    auth: AuthService = Depends(get_auth_service),
) -> list[ApiKeyOut]:
    return [_key_out(k) for k in await auth.list_keys(principal_id)]


@router.post(
    "/keys/{key_id}/revoke", status_code=204,
    dependencies=[Depends(require_perm("iam.keys.manage"))],
)
async def revoke_key(
    org: str, key_id: str, auth: AuthService = Depends(get_auth_service)
) -> None:
    await auth.revoke_key(key_id)


# ── permission catalog ───────────────────────────────────────────

@router.get(
    "/permissions", response_model=dict[str, str],
    dependencies=[Depends(require_perm("iam.roles.read"))],
)
async def list_permissions(org: str, iam: IamService = Depends(get_iam_service)) -> dict[str, str]:
    return iam.permission_catalog()


# ── roles (system roles shared + this org's own custom roles) ───────

@router.post(
    "/roles", response_model=RoleOut, status_code=201,
    dependencies=[Depends(require_perm("iam.roles.manage"))],
)
async def create_role(
    org: str,
    body: CreateRoleReq,
    principal_id: str = Depends(get_principal_id),
    iam: IamService = Depends(get_iam_service),
) -> RoleOut:
    role = await iam.create_role(
        org_id=org, name=body.name, description=body.description,
        permissions=body.permissions, created_by=principal_id,
    )
    return _role_out(role, body.permissions)


@router.get(
    "/roles", response_model=list[RoleOut],
    dependencies=[Depends(require_perm("iam.roles.read"))],
)
async def list_roles(
    org: str,
    perms: ResolvedPermissions = Depends(get_perms),
    iam: IamService = Depends(get_iam_service),
) -> list[RoleOut]:
    out = []
    for role in await iam.list_roles(org):
        _, role_perms = await iam.get_role(
            role.id, caller_org_id=org, caller_is_owner=perms.is_owner
        )
        out.append(_role_out(role, role_perms))
    return out


@router.get(
    "/roles/{role_id}", response_model=RoleOut,
    dependencies=[Depends(require_perm("iam.roles.read"))],
)
async def get_role(
    org: str,
    role_id: str,
    perms: ResolvedPermissions = Depends(get_perms),
    iam: IamService = Depends(get_iam_service),
) -> RoleOut:
    role, role_perms = await iam.get_role(
        role_id, caller_org_id=org, caller_is_owner=perms.is_owner
    )
    return _role_out(role, role_perms)


@router.patch(
    "/roles/{role_id}", response_model=RoleOut,
    dependencies=[Depends(require_perm("iam.roles.manage"))],
)
async def update_role(
    org: str,
    role_id: str,
    body: UpdateRoleReq,
    perms: ResolvedPermissions = Depends(get_perms),
    iam: IamService = Depends(get_iam_service),
) -> RoleOut:
    await iam.update_role(
        role_id, caller_org_id=org, caller_is_owner=perms.is_owner,
        name=body.name, description=body.description, permissions=body.permissions,
    )
    role, role_perms = await iam.get_role(
        role_id, caller_org_id=org, caller_is_owner=perms.is_owner
    )
    return _role_out(role, role_perms)


@router.delete(
    "/roles/{role_id}", status_code=204,
    dependencies=[Depends(require_perm("iam.roles.manage"))],
)
async def delete_role(
    org: str,
    role_id: str,
    perms: ResolvedPermissions = Depends(get_perms),
    iam: IamService = Depends(get_iam_service),
) -> None:
    await iam.delete_role(role_id, caller_org_id=org, caller_is_owner=perms.is_owner)


# ── bindings ──────────────────────────────────────────────────────

@router.post(
    "/bindings", response_model=BindingOut, status_code=201,
    dependencies=[Depends(require_perm("iam.bindings.manage"))],
)
async def create_binding(
    org: str,
    body: CreateBindingReq,
    perms: ResolvedPermissions = Depends(get_perms),
    iam: IamService = Depends(get_iam_service),
) -> BindingOut:
    binding = await iam.create_binding(
        principal_id=body.principal_id, role_id=body.role_id,
        scope_type=body.scope_type, scope_bucket=body.scope_bucket,
        caller_org_id=org, caller_is_owner=perms.is_owner,
    )
    return _binding_out(binding)


@router.get(
    "/bindings", response_model=list[BindingOut],
    dependencies=[Depends(require_perm("iam.bindings.manage"))],
)
async def list_bindings(org: str, iam: IamService = Depends(get_iam_service)) -> list[BindingOut]:
    return [_binding_out(b) for b in await iam.list_bindings(org)]


@router.delete(
    "/bindings/{binding_id}", status_code=204,
    dependencies=[Depends(require_perm("iam.bindings.manage"))],
)
async def delete_binding(
    org: str,
    binding_id: str,
    perms: ResolvedPermissions = Depends(get_perms),
    iam: IamService = Depends(get_iam_service),
) -> None:
    await iam.delete_binding(binding_id, caller_org_id=org, caller_is_owner=perms.is_owner)
