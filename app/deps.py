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
    perms: ResolvedPermissions, permission: str, *, bucket: str | None = None
) -> None:
    if not perms.allows(permission, bucket=bucket):
        raise PermissionDenied(f"missing permission {permission!r}")


def require_perm(permission: str, *, bucket_path_param: str | None = None) -> Callable:
    """FastAPI dependency factory: 403s unless the caller's resolved
    permission set grants `permission`, either globally or (if
    bucket_path_param names a path parameter) scoped to that bucket.

    Only usable when the bucket is known from the URL path. Endpoints where
    the bucket comes from the request body (e.g. multipart upload creation)
    or from looked-up state (e.g. an existing upload session) must call
    check_permission() directly in the handler instead."""

    def _dep(
        request: Request,
        perms: ResolvedPermissions = Depends(get_perms),
    ) -> None:
        bucket = None
        if bucket_path_param is not None:
            bucket = request.path_params.get(bucket_path_param)
        check_permission(perms, permission, bucket=bucket)

    return _dep
