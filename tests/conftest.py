import os

import pytest
import pytest_asyncio
from testcontainers.community.postgres import PostgresContainer
from testcontainers.community.redis import RedisContainer

# Ryuk's own startup has a port-mapping query race on Docker Desktop for Mac
# (the container is up, docker ps shows the mapping, but testcontainers'
# client queries it a beat too early and raises ConnectionError). Ryuk is a
# crash-cleanup safety net, not required for correctness here, so disable it
# rather than let laptop-only Docker networking timing flake the suite. This
# only needs to land before a container fixture actually starts one, which
# happens well after import time.
os.environ.setdefault("TESTCONTAINERS_RYUK_DISABLED", "true")


@pytest.fixture(scope="session")
def postgres_container():
    with PostgresContainer("postgres:16-alpine") as pg:
        yield pg


@pytest.fixture(scope="session")
def redis_container():
    with RedisContainer("redis:7-alpine") as r:
        yield r


@pytest.fixture(scope="session")
def pg_dsn(postgres_container) -> str:
    raw = postgres_container.get_connection_url()  # postgresql+psycopg2://...
    # asyncpg wants a plain postgresql:// URL
    return raw.replace("postgresql+psycopg2://", "postgresql://")


@pytest.fixture(scope="session")
def redis_url(redis_container) -> str:
    host = redis_container.get_container_host_ip()
    port = redis_container.get_exposed_port(6379)
    return f"redis://{host}:{port}/0"


@pytest.fixture(scope="session")
def _settings_env(pg_dsn, redis_url):
    """Sets env vars for app.config.get_settings() before any test imports
    settings-dependent modules; get_settings() itself is lru_cache'd so this
    must happen once, early, per session."""
    os.environ["ASTRONOMA_ENV"] = "dev"
    os.environ["PG_DSN"] = pg_dsn
    os.environ["REDIS_URL"] = redis_url
    os.environ["JWT_SECRET"] = "test-jwt-secret-" + "x" * 40
    os.environ["API_KEY_ENC_SECRET"] = "test-api-key-enc-secret-" + "x" * 40
    os.environ["ARGON2_TIME_COST"] = "1"
    os.environ["ARGON2_MEMORY_KIB"] = "8192"
    os.environ["RL_CAPACITY"] = "5"
    os.environ["RL_REFILL"] = "1.0"
    os.environ["CHUNK_STORE_ROOT"] = "/tmp/astronoma-test-chunks"
    yield


@pytest_asyncio.fixture(scope="session")
async def migrated_pool(_settings_env, pg_dsn):
    """Runs Alembic + seeds the permission catalog/system roles once per
    test session against the container DB."""
    import asyncpg

    from db.migrate import run_migrations
    from iam.seed import seed_permissions_and_system_roles

    await run_migrations()
    pool = await asyncpg.create_pool(dsn=pg_dsn, min_size=1, max_size=4)
    await seed_permissions_and_system_roles(pool)
    yield pool
    await pool.close()


@pytest_asyncio.fixture
async def pg_pool(migrated_pool):
    """Cleans per-test mutable data between tests, in FK-safe order, while
    keeping the session-seeded permission catalog and system roles intact.

    Order matters: TRUNCATE ... CASCADE cascades on FK *constraint*
    existence, not row content, so `TRUNCATE principals CASCADE` would wipe
    the whole `roles` table too (roles.created_by references principals)
    even though system roles have created_by=NULL. Deleting custom roles
    first, then plain-DELETEing principals (which only cascades to rows
    that actually reference them) avoids that trap. buckets/objects
    reference both principals and organizations, so they're cleared before
    either; organizations is cleared last since principals/buckets/roles
    all reference it.
    """
    yield migrated_pool
    await migrated_pool.execute("DELETE FROM roles WHERE is_system = FALSE")
    await migrated_pool.execute("TRUNCATE TABLE objects, upload_sessions, chunks CASCADE")
    await migrated_pool.execute("TRUNCATE TABLE buckets CASCADE")
    await migrated_pool.execute("DELETE FROM principals")
    await migrated_pool.execute("TRUNCATE TABLE applied_ops, audit_log CASCADE")
    await migrated_pool.execute("DELETE FROM organizations")


@pytest_asyncio.fixture
async def redis_client(_settings_env, redis_url):
    import redis.asyncio as aioredis

    client = aioredis.from_url(redis_url, decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()
