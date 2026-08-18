from dataclasses import dataclass

import pytest_asyncio
from argon2 import PasswordHasher

from app.config import get_settings
from core.clock import SYSTEM_CLOCK
from core.threadpool import CPU_POOL
from iam.cache import RedisIamCache
from iam.crypto import ApiKeySecretCrypto
from iam.repo_pg import (
    PgBindingRepo,
    PgKeyRepo,
    PgOrgRepo,
    PgPrincipalRepo,
    PgRoleRepo,
    PgTokenStore,
)
from iam.service import AuthService, IamService
from storage.chunkstore import FsChunkStore
from storage.disk import DiskWatermark
from storage.gc import ChunkGc
from storage.objcache import RedisObjectCache
from storage.repo_pg import PgBucketRepo, PgObjectRepo
from storage.service import BucketService, ObjectService, UploadService
from storage.sessions_redis import RedisUploadSessionStore
from writebehind.bus_redis import RedisWriteBehindBus
from writebehind.flusher import WriteBehindFlusher


@pytest_asyncio.fixture
async def iam(pg_pool, redis_client):
    """Real AuthService/IamService wired against the testcontainer PG+Redis,
    same construction as app/container.py's composition root."""
    settings = get_settings()
    principals = PgPrincipalRepo(pg_pool)
    keys = PgKeyRepo(pg_pool)
    roles = PgRoleRepo(pg_pool)
    bindings = PgBindingRepo(pg_pool)
    orgs = PgOrgRepo(pg_pool)
    tokens = PgTokenStore(pg_pool, ttl_s=settings.refresh_ttl_s)
    cache = RedisIamCache(redis_client)
    hasher = PasswordHasher(
        time_cost=settings.argon2_time_cost,
        memory_cost=settings.argon2_memory_kib,
        parallelism=settings.argon2_parallelism,
    )
    key_crypto = ApiKeySecretCrypto(settings.api_key_enc_secret)

    auth_service = AuthService(
        principals=principals, keys=keys, bindings=bindings, orgs=orgs, tokens=tokens,
        cache=cache, hasher=hasher, cpu_pool=CPU_POOL, key_crypto=key_crypto,
        jwt_secret=settings.jwt_secret, jwt_access_ttl_s=settings.jwt_access_ttl_s,
        clock=SYSTEM_CLOCK,
    )
    iam_service = IamService(
        principals=principals, roles=roles, bindings=bindings, orgs=orgs,
        cache=cache, clock=SYSTEM_CLOCK,
    )
    return auth_service, iam_service


@dataclass
class StorageStack:
    bucket_service: BucketService
    object_service: ObjectService
    upload_service: UploadService
    gc: ChunkGc
    flusher: WriteBehindFlusher
    pg_pool: object
    redis_client: object

    async def flush_once(self) -> None:
        """Drives one write-behind flush cycle synchronously, instead of
        running the flusher's background loop, so tests can assert PG state
        deterministically right after a write."""
        await self.flusher._flush_once()  # noqa: SLF001


@pytest_asyncio.fixture
async def storage(pg_pool, redis_client, tmp_path):
    settings = get_settings()
    buckets_repo = PgBucketRepo(pg_pool)
    objects_repo = PgObjectRepo(pg_pool)
    chunk_blobs = FsChunkStore(str(tmp_path / "chunks"))
    upload_sessions = RedisUploadSessionStore(redis_client, idle_ttl_s=settings.session_idle_ttl_s)
    await upload_sessions.load_scripts()
    disk = DiskWatermark(str(tmp_path), watermark=0.999, ttl_s=1)

    object_cache = RedisObjectCache(redis_client)
    wb_bus = RedisWriteBehindBus()
    await wb_bus.ensure_group(redis_client)
    flusher = WriteBehindFlusher(
        redis_client, pg_pool, flush_interval_s=settings.wb_flush_interval_s, max_batch=500
    )

    bucket_service = BucketService(buckets=buckets_repo, clock=SYSTEM_CLOCK)
    object_service = ObjectService(
        buckets=buckets_repo, objects=objects_repo, blobs=chunk_blobs, disk=disk,
        simple_put_max_bytes=8 * 1024 * 1024,
        redis_client=redis_client, cache=object_cache, bus=wb_bus, clock=SYSTEM_CLOCK,
    )
    upload_service = UploadService(
        buckets=buckets_repo, objects=objects_repo, sessions=upload_sessions,
        blobs=chunk_blobs, disk=disk, clock=SYSTEM_CLOCK,
    )
    gc = ChunkGc(pg_pool, chunk_blobs)

    return StorageStack(
        bucket_service=bucket_service, object_service=object_service,
        upload_service=upload_service, gc=gc, flusher=flusher,
        pg_pool=pg_pool, redis_client=redis_client,
    )
