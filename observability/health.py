from fastapi import APIRouter, Request
from starlette.responses import JSONResponse, Response

from observability.metrics import (
    DISK_USED_RATIO,
    UPLOAD_SESSIONS_ACTIVE,
    WB_STREAM_LAG,
    render_latest,
)
from writebehind.lag import lag_info

router = APIRouter(tags=["observability"])


@router.get("/healthz")
async def healthz() -> dict:
    return {"status": "ok"}


@router.get("/readyz")
async def readyz(request: Request) -> JSONResponse:
    container = request.app.state.container
    checks: dict[str, bool] = {}

    try:
        await container.pg_pool.fetchval("SELECT 1")
        checks["postgres"] = True
    except Exception:
        checks["postgres"] = False

    try:
        checks["redis"] = bool(await container.redis.ping())
    except Exception:
        checks["redis"] = False

    wb_lag_msgs, wb_oldest_age_s = 0, 0.0
    try:
        wb_lag_msgs, wb_oldest_age_s = await lag_info(container.redis)
        checks["write_behind"] = (
            wb_lag_msgs <= container.settings.wb_lag_msgs_threshold
            and wb_oldest_age_s <= container.settings.wb_lag_age_s_threshold
        )
    except Exception:
        checks["write_behind"] = False

    ready = all(checks.values())
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "ready": ready,
            "checks": checks,
            "wb_lag_msgs": wb_lag_msgs,
            "wb_oldest_pending_age_s": round(wb_oldest_age_s, 2),
        },
    )


@router.get("/metrics")
async def metrics(request: Request) -> Response:
    container = request.app.state.container

    wb_lag_msgs, _ = await lag_info(container.redis)
    WB_STREAM_LAG.set(wb_lag_msgs)
    UPLOAD_SESSIONS_ACTIVE.set(await container.upload_service.count_active())
    DISK_USED_RATIO.set(container.disk.used_ratio())

    body, content_type = render_latest()
    return Response(content=body, media_type=content_type)
