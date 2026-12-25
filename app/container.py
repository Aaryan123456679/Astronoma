"""Composition root: builds concrete adapters and injects them behind ports.
Nothing outside this module (and main.py's lifespan) should construct a
repo_pg/*, cache, or crypto instance directly."""

from dataclasses import dataclass

import asyncpg
import redis.asyncio as aioredis
from argon2 import PasswordHasher

from ai.ollama import OllamaBackend
from ai.service import AiService
from app.config import Settings
from app.middleware.ratelimit import TokenBucketRateLimiter
from core.clock import SYSTEM_CLOCK, Clock
from core.threadpool import CPU_POOL, BoundedCpuPool
from db.pool import create_pool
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


@dataclass
class Container:
    settings: Settings
    pg_pool: asyncpg.Pool
    redis: aioredis.Redis
    clock: Clock
    cpu_pool: BoundedCpuPool

    auth_service: AuthService
    iam_service: IamService
    rate_limiter: TokenBucketRateLimiter
    public_rate_limiter: TokenBucketRateLimiter

    bucket_service: BucketService
    object_service: ObjectService
    upload_service: UploadService
    chunk_blobs: FsChunkStore
    disk: DiskWatermark
    gc: ChunkGc

    wb_bus: RedisWriteBehindBus
    wb_flusher: WriteBehindFlusher

    ai_service: AiService


async def build_container(settings: Settings) -> Container:
    pg_pool = await create_pool(settings.pg_dsn)
    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)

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
        principals=principals,
        keys=keys,
        bindings=bindings,
        orgs=orgs,
        tokens=tokens,
        cache=cache,
        hasher=hasher,
        cpu_pool=CPU_POOL,
        key_crypto=key_crypto,
        jwt_secret=settings.jwt_secret,
        jwt_access_ttl_s=settings.jwt_access_ttl_s,
        clock=SYSTEM_CLOCK,
    )
    iam_service = IamService(
        principals=principals, roles=roles, bindings=bindings, orgs=orgs,
        cache=cache, clock=SYSTEM_CLOCK,
    )

    rate_limiter = TokenBucketRateLimiter(
        redis_client, capacity=settings.rl_capacity, refill_per_s=settings.rl_refill_per_s
    )
    await rate_limiter.load_script()
    public_rate_limiter = TokenBucketRateLimiter(
        redis_client,
        capacity=settings.public_rl_capacity,
        refill_per_s=settings.public_rl_refill_per_s,
    )
    await public_rate_limiter.load_script()

    buckets_repo = PgBucketRepo(pg_pool)
    objects_repo = PgObjectRepo(pg_pool)
    chunk_blobs = FsChunkStore(settings.chunk_store_root)
    upload_sessions = RedisUploadSessionStore(
        redis_client, idle_ttl_s=settings.session_idle_ttl_s
    )
    await upload_sessions.load_scripts()
    disk = DiskWatermark(
        settings.chunk_store_root,
        watermark=settings.disk_watermark,
        ttl_s=settings.statvfs_ttl_s,
    )

    object_cache = RedisObjectCache(redis_client)
    wb_bus = RedisWriteBehindBus()
    await wb_bus.ensure_group(redis_client)
    wb_flusher = WriteBehindFlusher(
        redis_client, pg_pool,
        flush_interval_s=settings.wb_flush_interval_s, max_batch=settings.wb_flush_max_batch,
    )

    bucket_service = BucketService(buckets=buckets_repo, clock=SYSTEM_CLOCK)
    object_service = ObjectService(
        buckets=buckets_repo, objects=objects_repo, blobs=chunk_blobs, disk=disk,
        simple_put_max_bytes=settings.simple_put_max_bytes,
        redis_client=redis_client, cache=object_cache, bus=wb_bus, clock=SYSTEM_CLOCK,
    )
    upload_service = UploadService(
        buckets=buckets_repo, objects=objects_repo, sessions=upload_sessions,
        blobs=chunk_blobs, disk=disk, clock=SYSTEM_CLOCK,
    )
    gc = ChunkGc(pg_pool, chunk_blobs)

    ollama_backend = OllamaBackend(
        settings.ollama_url, request_timeout_s=settings.ai_request_timeout_s
    )
    ai_service = AiService(
        backend=ollama_backend,
        model_map={"fast": settings.ai_model_fast, "smart": settings.ai_model_smart},
    )

    return Container(
        settings=settings,
        pg_pool=pg_pool,
        redis=redis_client,
        clock=SYSTEM_CLOCK,
        cpu_pool=CPU_POOL,
        auth_service=auth_service,
        iam_service=iam_service,
        rate_limiter=rate_limiter,
        public_rate_limiter=public_rate_limiter,
        bucket_service=bucket_service,
        object_service=object_service,
        upload_service=upload_service,
        chunk_blobs=chunk_blobs,
        disk=disk,
        gc=gc,
        wb_bus=wb_bus,
        wb_flusher=wb_flusher,
        ai_service=ai_service,
    )


async def close_container(c: Container) -> None:
    await c.pg_pool.close()
    await c.redis.aclose()
