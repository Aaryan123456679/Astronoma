from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field


class OrgOut(BaseModel):
    slug: str
    display_name: str
    disabled: bool
    created_at: datetime
    updated_at: datetime


class CreateOrgReq(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    display_name: str


class PatchOrgReq(BaseModel):
    disabled: bool


class CreatePrincipalReq(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)
    display_name: str
    key_name: str = "default"


class PrincipalOut(BaseModel):
    id: str
    kind: str
    email: str | None
    display_name: str
    disabled: bool
    org_id: str | None
    is_owner: bool
    created_at: datetime
    updated_at: datetime


class ApiKeyCreated(BaseModel):
    id: str
    name: str
    secret: str  # shown once


class PrincipalCreated(BaseModel):
    principal: PrincipalOut
    api_key: ApiKeyCreated


class LoginReq(BaseModel):
    email: EmailStr
    password: str


class TokenResp(BaseModel):
    access_token: str
    refresh_token: str
    expires_in: int = 1800


class RefreshReq(BaseModel):
    refresh_token: str


class LogoutReq(BaseModel):
    refresh_token: str


class CreateKeyReq(BaseModel):
    name: str


class ApiKeyOut(BaseModel):
    id: str
    name: str
    status: str
    created_at: datetime
    last_used_at: datetime | None


class PatchPrincipalReq(BaseModel):
    disabled: bool


class RoleOut(BaseModel):
    id: str
    name: str
    description: str
    is_system: bool
    org_id: str | None
    permissions: list[str]
    created_at: datetime
    updated_at: datetime


class CreateRoleReq(BaseModel):
    name: str
    description: str = ""
    permissions: set[str]


class UpdateRoleReq(BaseModel):
    name: str | None = None
    description: str | None = None
    permissions: set[str] | None = None


class BindingOut(BaseModel):
    id: str
    principal_id: str
    role_id: str
    scope_type: str
    scope_bucket: str | None
    created_at: datetime


class CreateBindingReq(BaseModel):
    principal_id: str
    role_id: str
    scope_type: Literal["global", "bucket"]
    scope_bucket: str | None = None
