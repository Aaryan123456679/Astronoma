import asyncio
import contextlib
from contextlib import asynccontextmanager

import asyncpg
import structlog
from fastapi import FastAPI

from ai.router import router as ai_router
from app.config import get_settings
from app.container import build_container, close_container
from app.middleware.auth import AuthMiddleware
from app.middleware.errors import astronoma_error_handler, unhandled_error_handler
from app.middleware.logging import AccessLogMiddleware, configure_logging
from app.middleware.ratelimit import RateLimitMiddleware
from app.middleware.request_id import RequestIdMiddleware
from core.errors import AstronomaError
from db.advisory import AdvisoryLock, advisory_lock
from db.migrate import run_migrations
from iam.orgs_router import router as orgs_router
from iam.router import auth_router
from iam.router import router as iam_router
from iam.seed import seed_permissions_and_system_roles
from observability.health import router as health_router
from storage.public_router import router as public_router
from storage.router import router as storage_router
from writebehind.recovery import replay_pending

logger = structlog.get_logger()

_GC_INTERVAL_S = 900  # 15 min
_IDLE_SWEEP_INTERVAL_S = 300  # 5 min


async def _periodic(interval_s: float, name: str, fn) -> None:
    while True:
        await asyncio.sleep(interval_s)
        try:
            result = await fn()
            logger.info(f"{name}_tick", result=result)
        except Exception:
            logger.error(f"{name}_failed", exc_info=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    settings = get_settings()

    lock_con = await asyncpg.connect(settings.pg_dsn)
    try:
        async with advisory_lock(lock_con, AdvisoryLock.MIGRATE):
            await run_migrations()
    finally:
        await lock_con.close()
    logger.info("migrations_complete")

    container = await build_container(settings)
    await seed_permissions_and_system_roles(container.pg_pool)
    app.state.container = container

    # Reclaim and re-apply any write-behind ops left pending by a prior
    # crash before /readyz can go green (LLD §9.5 boot-to-ready gate).
    replayed = await replay_pending(container.redis, container.pg_pool)
    background_tasks = [
        asyncio.create_task(container.wb_flusher.run_forever()),
        asyncio.create_task(_periodic(_GC_INTERVAL_S, "gc", container.gc.run)),
        asyncio.create_task(
            _periodic(
                _IDLE_SWEEP_INTERVAL_S, "idle_sweep",
                lambda: container.upload_service.sweep_idle(settings.session_idle_ttl_s),
            )
        ),
    ]

    logger.info(
        "boot_complete", bind_host=settings.bind_host, bind_port=settings.bind_port,
        wb_ops_replayed=replayed,
    )

    yield

    container.wb_flusher.stop()
    for task in background_tasks:
        task.cancel()
    for task in background_tasks:
        with contextlib.suppress(asyncio.CancelledError):
            await task
    await close_container(container)


def create_app() -> FastAPI:
    app = FastAPI(
        title="Astronoma",
        version="0.1.0",
        lifespan=lifespan,
        exception_handlers={
            AstronomaError: astronoma_error_handler,
            Exception: unhandled_error_handler,
        },
    )

    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(orgs_router)
    app.include_router(iam_router)
    app.include_router(storage_router)
    app.include_router(public_router)
    app.include_router(ai_router)

    # Starlette applies middleware outer-to-inner in the REVERSE of
    # add_middleware() call order (each call inserts at the front of the
    # stack), so the desired pipeline RequestID -> Logging -> Auth ->
    # RateLimit -> router means adding RateLimit first and RequestID last.
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(AuthMiddleware)
    app.add_middleware(AccessLogMiddleware)
    app.add_middleware(RequestIdMiddleware)

    return app


app = create_app()
