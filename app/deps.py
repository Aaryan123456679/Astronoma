from collections.abc import Callable

from fastapi import Depends, Request

from app.container import Container
from core.errors import PermissionDenied, Unauthenticated
from iam.models import ResolvedPermissions
from iam.service import AuthService, IamService


def get_container(request: Request) -> Container:
    return request.app.state.container


def get_auth_service(request: Request) -> AuthService:
    return get_container(request).auth_service


def get_iam_service(request: Request) -> IamService:
    return get_container(request).iam_service


def get_principal_id(request: Request) -> str:
    pid = getattr(request.state, "principal_id", None)
    if pid is None:
        raise Unauthenticated("no authenticated principal on request")
    return pid


def get_perms(request: Request) -> ResolvedPermissions:
    perms = getattr(request.state, "perms", None)
    if perms is None:
        raise Unauthenticated("no resolved permissions on request")
    return perms


def check_permission(
    perms: ResolvedPermissions,
    permission: str,
    *,
    org: str | None = None,
    bucket: str | None = None,
) -> None:
    """org, if given, is checked first: the caller must belong to that org
    (or be the instance owner) before their permission grants even apply —
    this is what makes org isolation hold even when a caller legitimately
    has `permission` within their own org but is trying to use it against a
    different org's resource."""
    if org is not None and not perms.is_owner and perms.org_id != org:
        raise PermissionDenied(f"not a member of organization {org!r}")
    if not perms.allows(permission, bucket=bucket):
        raise PermissionDenied(f"missing permission {permission!r}")


def require_owner(request: Request, perms: ResolvedPermissions = Depends(get_perms)) -> None:
    """For the owner-only org-lifecycle routes (create/list/disable orgs) —
    deliberately outside the delegable RBAC system entirely, matching
    'controlled by the host' rather than being grantable via a role."""
    if not perms.is_owner:
        raise PermissionDenied("owner-only operation")


def require_perm(
    permission: str,
    *,
    org_path_param: str | None = "org",
    bucket_path_param: str | None = None,
) -> Callable:
    """FastAPI dependency factory: 403s unless the caller belongs to the
    URL's {org} (or is the owner) AND their resolved permission set grants
    `permission`, either org-globally or (if bucket_path_param names a path
    parameter) scoped to that bucket within the org.

    Only usable when the org/bucket are known from the URL path. Endpoints
    where either comes from the request body (e.g. multipart upload
    creation) or from looked-up state (e.g. an existing upload session) must
    call check_permission() directly in the handler instead — pass
    org_path_param=None here in that case to skip the automatic org check
    and do it explicitly in the handler alongside the permission check.
    """

    def _dep(
        request: Request,
        perms: ResolvedPermissions = Depends(get_perms),
    ) -> None:
        org = request.path_params.get(org_path_param) if org_path_param is not None else None
        bucket = None
        if bucket_path_param is not None:
            bucket = request.path_params.get(bucket_path_param)
        check_permission(perms, permission, org=org, bucket=bucket)

    return _dep
