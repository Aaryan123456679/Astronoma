import structlog
from starlette.requests import Request
from starlette.responses import JSONResponse

from core.errors import AstronomaError

logger = structlog.get_logger()


async def astronoma_error_handler(request: Request, exc: AstronomaError) -> JSONResponse:
    request_id = getattr(request.state, "request_id", None)
    body: dict = {
        "error": {
            "code": exc.code,
            "message": exc.message,
            "request_id": request_id,
        }
    }
    headers = {}
    if exc.retry_after is not None:
        body["error"]["retry_after"] = exc.retry_after
        headers["Retry-After"] = str(exc.retry_after)

    logger.info(
        "request_error",
        code=exc.code,
        path=request.url.path,
        request_id=request_id,
    )
    return JSONResponse(status_code=exc.http_status, content=body, headers=headers)


async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = getattr(request.state, "request_id", None)
    logger.error(
        "unhandled_error",
        error=str(exc),
        path=request.url.path,
        request_id=request_id,
        exc_info=True,
    )
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "INTERNAL",
                "message": "internal server error",
                "request_id": request_id,
            }
        },
    )
