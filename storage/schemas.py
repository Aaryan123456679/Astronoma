from datetime import datetime

from pydantic import BaseModel, Field


class CreateBucketReq(BaseModel):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")


class BucketOut(BaseModel):
    org: str
    name: str
    owner_id: str
    created_at: datetime
    object_count: int


class ObjectOut(BaseModel):
    id: str
    org: str
    bucket: str
    key: str
    size_bytes: int
    content_type: str
    whole_sha256: str
    created_at: datetime
    updated_at: datetime


class ObjectListOut(BaseModel):
    objects: list[ObjectOut]
    next_cursor: str | None


class CreateUploadReq(BaseModel):
    bucket: str
    key: str
    size: int = Field(gt=0)
    content_type: str = "application/octet-stream"
    chunk_size: int = Field(default=8 * 1024 * 1024, gt=0)


class UploadCreated(BaseModel):
    upload_id: str
    parts_total: int
    chunk_size: int
    expires_at: datetime


class UploadManifestOut(BaseModel):
    status: str
    parts_total: int
    parts_received: list[int]
    parts_missing: list[int]
    expires_at: datetime


class PartAccepted(BaseModel):
    status: str
