import time

import structlog
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from observability.metrics import REQUEST_DURATION, REQUESTS_TOTAL


def configure_logging() -> None:
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.TimeStamper(fmt="iso", utc=True, key="ts"),
            structlog.processors.add_log_level,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(20),  # INFO
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


class AccessLogMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        start = time.monotonic()
        request_id = getattr(request.state, "request_id", None)
        structlog.contextvars.bind_contextvars(request_id=request_id)
        response: Response | None = None
        try:
            response = await call_next(request)
            return response
        finally:
            duration_s = time.monotonic() - start
            principal_id = getattr(request.state, "principal_id", None)
            path = request.url.path
            code = response.status_code if response is not None else 500

            # Route template (e.g. "/storage/buckets/{bucket}") keeps the
            # metric label's cardinality bounded; falls back to the raw path
            # for unmatched routes (404s), which are rare.
            route = request.scope.get("route")
            metric_path = route.path if route is not None else path

            REQUESTS_TOTAL.labels(path=metric_path, method=request.method, code=code).inc()
            REQUEST_DURATION.labels(path=metric_path).observe(duration_s)

            structlog.get_logger().info(
                "request",
                path=path,
                method=request.method,
                code=code,
                dur_ms=round(duration_s * 1000, 2),
                principal_id=principal_id,
                module=path.split("/")[1] if len(path) > 1 else "root",
            )
            structlog.contextvars.clear_contextvars()
