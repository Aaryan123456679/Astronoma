from datetime import datetime
from typing import Literal

from pydantic import BaseModel

PrincipalKind = Literal["user", "service_account"]
ApiKeyStatus = Literal["ACTIVE", "REVOKED"]
RefreshStatus = Literal["ACTIVE", "ROTATED", "REVOKED"]
ScopeType = Literal["global", "bucket"]


class Organization(BaseModel):
    slug: str
    display_name: str
    disabled: bool
    created_at: datetime
    updated_at: datetime


class Principal(BaseModel):
    id: str
    kind: PrincipalKind
    email: str | None
    display_name: str
    password_hash: str | None
    disabled: bool
    org_id: str | None
    is_owner: bool
    created_at: datetime
    updated_at: datetime


class ApiKey(BaseModel):
    id: str
    principal_id: str
    name: str
    secret_enc: bytes
    status: ApiKeyStatus
    created_at: datetime
    revoked_at: datetime | None
    last_used_at: datetime | None


class Role(BaseModel):
    id: str
    name: str
    description: str
    is_system: bool
    org_id: str | None
    created_by: str | None
    created_at: datetime
    updated_at: datetime


class Binding(BaseModel):
    id: str
    principal_id: str
    role_id: str
    scope_type: ScopeType
    scope_bucket: str | None
    created_at: datetime


class RefreshToken(BaseModel):
    id: str
    principal_id: str
    token_hash: str
    rotated_from: str | None
    chain_id: str
    status: RefreshStatus
    expires_at: datetime
    created_at: datetime


class RotateResult(BaseModel):
    ok: bool
    principal_id: str | None = None
    chain_id: str | None = None
    old_token_id: str | None = None
    reused: bool = False


class ResolvedPermissions(BaseModel):
    """Cached shape stored verbatim as JSON in iamcache:{principal_id}."""

    v: int = 2
    disabled: bool
    org_id: str | None
    is_owner: bool
    global_: frozenset[str]
    buckets: dict[str, frozenset[str]]

    def allows(self, need: str, *, bucket: str | None = None) -> bool:
        if self.disabled:
            return False
        if self.is_owner:
            return True
        if need in self.global_:
            return True
        return bool(bucket and need in self.buckets.get(bucket, frozenset()))
