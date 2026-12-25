"""Anonymous, read-only access to the buckets named in PUBLIC_BUCKETS.

Kept apart from storage/router.py so the authenticated routes stay exactly as
strict as before: nothing here writes, lists, or reaches any other bucket."""

from fastapi import APIRouter, Request
from starlette.responses import Response, StreamingResponse

from app.deps import get_container
from core.errors import NotFound, RateLimited

PREFIX = "/public"
router = APIRouter(prefix=PREFIX, tags=["public"])

_BASE_HEADERS = {
    # Keys must be content-addressed (or never reused): caches keep a file for a year.
    "Cache-Control": "public, max-age=31536000, immutable",
    "Access-Control-Allow-Origin": "*",
    "Cross-Origin-Resource-Policy": "cross-origin",
    # A stored HTML/SVG file must not run as a page on this domain.
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox",
}


@router.api_route("/{org}/{bucket}/{key:path}", methods=["GET", "HEAD"])
async def get_public_object(org: str, bucket: str, key: str, request: Request) -> Response:
    c = get_container(request)
    # One shared budget: behind a tunnel every visitor has the same address, and
    # the CDN in front answers repeats, so only first reads get here.
    allowed, retry_after = await c.public_rate_limiter.check("public", c.clock.now_ms())
    if not allowed:
        raise RateLimited(retry_after=retry_after)
    if f"{org}/{bucket}" not in c.settings.public_bucket_set:
        raise NotFound("not found")  # same answer whether or not the bucket exists

    obj, stream = await c.object_service.get_object(org, bucket, key)
    etag = f'"{obj.whole_sha256}"'
    headers = {**_BASE_HEADERS, "ETag": etag}
    if request.headers.get("if-none-match") in (etag, f"W/{etag}"):
        return Response(status_code=304, headers=headers)
    headers["Content-Length"] = str(obj.size_bytes)
    if request.method == "HEAD":
        return Response(media_type=obj.content_type, headers=headers)
    return StreamingResponse(stream, media_type=obj.content_type, headers=headers)
