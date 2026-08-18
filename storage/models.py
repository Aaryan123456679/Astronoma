from datetime import datetime
from typing import Literal

from pydantic import BaseModel

UploadStatus = Literal["PENDING", "COMPLETING", "COMPLETED", "ABORTED", "EXPIRED"]


class Bucket(BaseModel):
    org: str
    name: str
    owner_id: str
    created_at: datetime
    object_count: int


class ObjectMeta(BaseModel):
    id: str
    org: str
    bucket: str
    key: str
    size_bytes: int
    content_type: str
    whole_sha256: str
    manifest: list[str]  # ordered part shas
    created_at: datetime
    updated_at: datetime


class Chunk(BaseModel):
    sha256: str
    size_bytes: int
    refcount: int
    created_at: datetime


class UploadSession(BaseModel):
    id: str
    org: str
    bucket: str
    key: str
    principal_id: str
    size_bytes: int
    chunk_size: int
    content_type: str
    parts_total: int
    status: UploadStatus
    created_at: datetime
    last_activity: datetime


class UploadManifest(BaseModel):
    status: UploadStatus
    parts_total: int
    parts_received: list[int]
    parts_missing: list[int]
    expires_at: datetime
