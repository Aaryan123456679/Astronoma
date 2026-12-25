import re
from datetime import datetime

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from core.errors import Unauthenticated
from core.hashing import sha256_hex

# Paths reachable with no credential at all.
EXEMPT_EXACT = {
    "/healthz",
    "/readyz",
    "/metrics",
    "/docs",
    "/openapi.json",
    "/redoc",
    "/iam/auth/login",
    "/iam/auth/refresh",
    "/iam/auth/logout",
}

# Anonymous reads. storage/public_router.py decides which buckets are open;
# other methods still need a credential.
PUBLIC_PREFIX = "/public/"
PUBLIC_METHODS = {"GET", "HEAD"}

_HMAC_RE = re.compile(
    r"^ASTRONOMA-HMAC-SHA256\s+Credential=(?P<cred>[^,]+),\s*Signature=(?P<sig>[0-9a-f]+)$"
)


class AuthMiddleware(BaseHTTPMiddleware):
    """Reads its dependencies from request.app.state.container lazily (rather
    than via __init__) because the container is built during the lifespan
    startup, which runs after Starlette constructs the middleware stack."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path in EXEMPT_EXACT or request.method == "OPTIONS":
            return await call_next(request)

        if request.url.path.startswith(PUBLIC_PREFIX) and request.method in PUBLIC_METHODS:
            return await call_next(request)

        container = request.app.state.container
        auth_header = request.headers.get("authorization", "")
        try:
            if auth_header.startswith("Bearer "):
                principal_id = container.auth_service.verify_access_jwt(
                    auth_header[len("Bearer ") :]
                )
            elif auth_header.startswith("ASTRONOMA-HMAC-SHA256"):
                principal_id = await self._verify_hmac_request(request, auth_header, container)
            else:
                raise Unauthenticated("missing or unrecognized Authorization header")

            perms = await container.auth_service.get_permissions(principal_id)
        except Unauthenticated as e:
            from app.middleware.errors import astronoma_error_handler

            return await astronoma_error_handler(request, e)

        request.state.principal_id = principal_id
        request.state.perms = perms
        return await call_next(request)

    async def _verify_hmac_request(self, request: Request, auth_header: str, container) -> str:
        m = _HMAC_RE.match(auth_header)
        if not m:
            raise Unauthenticated("malformed HMAC Authorization header")
        key_id, signature = m.group("cred"), m.group("sig")

        date_header = request.headers.get("x-astronoma-date")
        nonce = request.headers.get("x-astronoma-nonce")
        if not date_header or not nonce:
            raise Unauthenticated("missing X-Astronoma-Date / X-Astronoma-Nonce")

        try:
            req_time = datetime.fromisoformat(date_header.replace("Z", "+00:00"))
        except ValueError as e:
            raise Unauthenticated("invalid X-Astronoma-Date") from e
        skew = abs((container.clock.now_utc() - req_time).total_seconds())
        if skew > container.settings.hmac_skew_s:
            raise Unauthenticated("request timestamp outside allowed skew")

        nonce_key = f"nonce:{nonce}"
        first_use = await container.redis.set(
            nonce_key, "1", ex=container.settings.nonce_ttl_s, nx=True
        )
        if not first_use:
            raise Unauthenticated("nonce already used (replay)")

        body = await request.body()
        body_sha = sha256_hex(body)
        string_to_sign = f"{request.method}\n{request.url.path}\n{body_sha}\n{date_header}\n{nonce}"

        principal_id = await container.auth_service.verify_hmac(key_id, signature, string_to_sign)
        await container.auth_service.touch_key_last_used(key_id)
        return principal_id
