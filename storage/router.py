from fastapi import APIRouter, Depends, Request
from starlette.responses import StreamingResponse

from app.deps import check_permission, get_container, get_perms, get_principal_id, require_perm
from core.errors import Conflict, NotFound
from iam.models import ResolvedPermissions
from storage.models import ObjectMeta
from storage.schemas import (
    BucketOut,
    CreateBucketReq,
    CreateUploadReq,
    ObjectListOut,
    ObjectOut,
    PartAccepted,
    UploadCreated,
    UploadManifestOut,
)

router = APIRouter(prefix="/orgs/{org}/storage", tags=["storage"])


def _bucket_out(b) -> BucketOut:
    return BucketOut(
        org=b.org, name=b.name, owner_id=b.owner_id,
        created_at=b.created_at, object_count=b.object_count,
    )


def _object_out(o: ObjectMeta) -> ObjectOut:
    return ObjectOut(
        id=o.id, org=o.org, bucket=o.bucket, key=o.key, size_bytes=o.size_bytes,
        content_type=o.content_type, whole_sha256=o.whole_sha256,
        created_at=o.created_at, updated_at=o.updated_at,
    )


# ── buckets ──────────────────────────────────────────────────────

@router.post(
    "/buckets", response_model=BucketOut, status_code=201,
    dependencies=[Depends(require_perm("storage.buckets.create"))],
)
async def create_bucket(
    org: str,
    body: CreateBucketReq,
    request: Request,
    principal_id: str = Depends(get_principal_id),
):
    c = get_container(request)
    bucket = await c.bucket_service.create_bucket(org, body.name, principal_id)
    return _bucket_out(bucket)


@router.get(
    "/buckets", response_model=list[BucketOut],
    dependencies=[Depends(require_perm("storage.buckets.list"))],
)
async def list_buckets(org: str, request: Request):
    c = get_container(request)
    return [_bucket_out(b) for b in await c.bucket_service.list_buckets(org)]


@router.delete(
    "/buckets/{bucket}", status_code=204,
    dependencies=[Depends(require_perm("storage.buckets.delete", bucket_path_param="bucket"))],
)
async def delete_bucket(org: str, bucket: str, request: Request):
    c = get_container(request)
    await c.bucket_service.delete_bucket(org, bucket)


# ── objects ──────────────────────────────────────────────────────

@router.put(
    "/buckets/{bucket}/objects/{key:path}", response_model=ObjectOut,
    dependencies=[Depends(require_perm("storage.objects.write", bucket_path_param="bucket"))],
)
async def put_object(org: str, bucket: str, key: str, request: Request):
    c = get_container(request)
    content_type = request.headers.get("content-type", "application/octet-stream")
    obj = await c.object_service.put_simple(org, bucket, key, content_type, request.stream())
    return _object_out(obj)


@router.get(
    "/buckets/{bucket}/objects/{key:path}",
    dependencies=[Depends(require_perm("storage.objects.get", bucket_path_param="bucket"))],
)
async def get_object(org: str, bucket: str, key: str, request: Request):
    c = get_container(request)
    obj, stream = await c.object_service.get_object(org, bucket, key)
    return StreamingResponse(
        stream,
        media_type=obj.content_type,
        headers={
            "Content-Length": str(obj.size_bytes),
            "ETag": obj.whole_sha256,
        },
    )


@router.delete(
    "/buckets/{bucket}/objects/{key:path}", status_code=204,
    dependencies=[Depends(require_perm("storage.objects.delete", bucket_path_param="bucket"))],
)
async def delete_object(org: str, bucket: str, key: str, request: Request):
    c = get_container(request)
    await c.object_service.delete_object(org, bucket, key)


@router.get(
    "/buckets/{bucket}/objects", response_model=ObjectListOut,
    dependencies=[Depends(require_perm("storage.objects.list", bucket_path_param="bucket"))],
)
async def list_objects(
    org: str,
    bucket: str,
    request: Request,
    prefix: str = "",
    cursor: str | None = None,
    limit: int = 100,
):
    c = get_container(request)
    limit = max(1, min(limit, 1000))
    objects, next_cursor = await c.object_service.list_objects(
        org, bucket, prefix=prefix, cursor=cursor, limit=limit
    )
    return ObjectListOut(objects=[_object_out(o) for o in objects], next_cursor=next_cursor)


# ── multipart uploads ───────────────────────────────────────────

@router.post("/uploads", response_model=UploadCreated, status_code=201)
async def create_upload(
    org: str,
    body: CreateUploadReq,
    request: Request,
    principal_id: str = Depends(get_principal_id),
    perms: ResolvedPermissions = Depends(get_perms),
):
    # Bucket comes from the body, not the path, so require_perm's path-param
    # scoping can't apply here — check explicitly once we've parsed it.
    check_permission(perms, "storage.uploads.create", org=org, bucket=body.bucket)
    c = get_container(request)
    session = await c.upload_service.create_upload(
        org=org, bucket=body.bucket, key=body.key, size=body.size,
        content_type=body.content_type, chunk_size=body.chunk_size, principal_id=principal_id,
    )
    manifest = await c.upload_service.get_manifest(session.id)
    return UploadCreated(
        upload_id=session.id, parts_total=session.parts_total,
        chunk_size=session.chunk_size, expires_at=manifest.expires_at,
    )


async def _check_session_scope(
    request: Request, org: str, upload_id: str, perms: ResolvedPermissions
) -> None:
    c = get_container(request)
    session_org, bucket = await c.upload_service.peek_org_bucket(upload_id)
    if session_org != org:
        # Treat a real session belonging to a different org as absent from
        # this org's perspective, rather than leaking that the upload_id
        # exists elsewhere.
        raise NotFound(f"upload session {upload_id!r} not found or expired")
    check_permission(perms, "storage.uploads.create", org=org, bucket=bucket)


@router.put("/uploads/{upload_id}/parts/{part_n}", response_model=PartAccepted)
async def put_part(
    org: str,
    upload_id: str,
    part_n: int,
    request: Request,
    perms: ResolvedPermissions = Depends(get_perms),
):
    await _check_session_scope(request, org, upload_id, perms)
    c = get_container(request)
    expected_sha = request.headers.get("x-part-sha256")
    if not expected_sha:
        raise Conflict("missing X-Part-Sha256 header")
    status = await c.upload_service.put_part(upload_id, part_n, expected_sha, request.stream())
    return PartAccepted(status=status)


@router.get("/uploads/{upload_id}", response_model=UploadManifestOut)
async def get_upload_manifest(
    org: str, upload_id: str, request: Request, perms: ResolvedPermissions = Depends(get_perms)
):
    await _check_session_scope(request, org, upload_id, perms)
    c = get_container(request)
    m = await c.upload_service.get_manifest(upload_id)
    return UploadManifestOut(
        status=m.status, parts_total=m.parts_total,
        parts_received=m.parts_received, parts_missing=m.parts_missing, expires_at=m.expires_at,
    )


@router.post("/uploads/{upload_id}/complete", response_model=ObjectOut)
async def complete_upload(
    org: str, upload_id: str, request: Request, perms: ResolvedPermissions = Depends(get_perms)
):
    await _check_session_scope(request, org, upload_id, perms)
    c = get_container(request)
    obj = await c.upload_service.complete(upload_id)
    return _object_out(obj)


@router.post("/uploads/{upload_id}/abort", status_code=204)
async def abort_upload(
    org: str, upload_id: str, request: Request, perms: ResolvedPermissions = Depends(get_perms)
):
    await _check_session_scope(request, org, upload_id, perms)
    c = get_container(request)
    await c.upload_service.abort(upload_id)
