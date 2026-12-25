import shutil
import subprocess
from functools import lru_cache
from typing import Literal

import structlog
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from core.container_detect import running_in_container

logger = structlog.get_logger()

_WEAK_SECRETS = {"", "changeme", "secret", "astronoma", "password"}

BindGuard = Literal["host", "container", "off"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    astronoma_env: Literal["dev", "prod"] = "dev"

    # How BIND_HOST is enforced when astronoma_env=prod (inert in dev, which
    # always binds 127.0.0.1 regardless):
    #   host      - bare metal: BIND_HOST must equal `tailscale ip -4`.
    #   container - containerized: bind 0.0.0.0 inside the container: the
    #               compose port mapping (host-side, bound to the tailnet
    #               IP) is what actually restricts exposure. Refuses to
    #               boot if the process isn't verifiably in a container, so
    #               this mode can't be used to silently weaken a bare-metal
    #               deployment.
    #   off       - no bind enforcement at all. Dev-only; refuses to boot
    #               under prod.
    bind_guard: BindGuard = "host"

    bind_host: str = ""
    bind_port: int = Field(default=8000, ge=1, le=65535)

    pg_dsn: str
    redis_url: str
    ollama_url: str = "http://localhost:11434"
    ai_model_fast: str = "qwen2.5:0.5b"
    ai_model_smart: str = "llama3.2:1b"
    ai_request_timeout_s: float = 120.0

    jwt_secret: str
    jwt_access_ttl_s: int = 1800
    refresh_ttl_s: int = 2592000

    api_key_enc_secret: str

    argon2_time_cost: int = 2
    argon2_memory_kib: int = 65536
    argon2_parallelism: int = 1

    rl_capacity: int = 5
    rl_refill_per_s: float = 1.0

    # Buckets anyone may read at /public/<org>/<bucket>/<key>, comma-separated
    # as <org>/<bucket>. Empty (the default) means nothing is public.
    public_buckets: str = ""
    # Shared by all anonymous readers together.
    public_rl_capacity: int = 120
    public_rl_refill_per_s: float = 30.0

    wb_flush_interval_s: float = 2.0
    wb_flush_max_batch: int = 500
    wb_lag_msgs_threshold: int = 5000
    wb_lag_age_s_threshold: int = 60

    disk_watermark: float = 0.80
    statvfs_ttl_s: int = 10

    hmac_skew_s: int = 300
    nonce_ttl_s: int = 600

    simple_put_max_bytes: int = 8 * 1024 * 1024
    default_chunk_size: int = 8 * 1024 * 1024
    session_idle_ttl_s: int = 86400

    cpu_threadpool_workers: int = 2

    chunk_store_root: str = "./data/chunks"

    @property
    def public_bucket_set(self) -> frozenset[str]:
        return frozenset(b.strip() for b in self.public_buckets.split(",") if b.strip())

    @field_validator("jwt_secret", "api_key_enc_secret")
    @classmethod
    def _reject_weak_secret(cls, v: str) -> str:
        if v.strip().lower() in _WEAK_SECRETS or len(v) < 32:
            raise ValueError(
                "secret is missing, default, or too short (need >= 32 chars); "
                "generate with: python -c \"import secrets; print(secrets.token_urlsafe(48))\""
            )
        return v

    @model_validator(mode="after")
    def _resolve_bind_host(self) -> "Settings":
        if self.astronoma_env == "dev":
            if not self.bind_host:
                object.__setattr__(self, "bind_host", "127.0.0.1")
            return self

        # prod: every BIND_GUARD mode has a refusal condition — none of them
        # fall through to "just boot" without either a verified tailnet
        # address or a verified container boundary.
        if self.bind_guard == "off":
            raise RuntimeError(
                "ASTRONOMA_ENV=prod with BIND_GUARD=off is refused: off is a "
                "dev-only escape hatch with no bind enforcement at all"
            )

        if self.bind_guard == "container":
            self._resolve_bind_host_container()
            return self

        self._resolve_bind_host_host()
        return self

    def _resolve_bind_host_host(self) -> None:
        # bare metal: BIND_HOST must equal `tailscale ip -4` output.
        tailscale = shutil.which("tailscale")
        if tailscale is None:
            raise RuntimeError(
                "ASTRONOMA_ENV=prod with BIND_GUARD=host requires tailscale on "
                "PATH to verify BIND_HOST (fail-closed: refusing to guess a "
                "bind address)"
            )
        result = subprocess.run(
            [tailscale, "ip", "-4"], capture_output=True, text=True, timeout=5
        )
        tailscale_ip = result.stdout.strip()
        if result.returncode != 0 or not tailscale_ip:
            raise RuntimeError(
                "ASTRONOMA_ENV=prod: `tailscale ip -4` failed or returned nothing; "
                "refusing to boot without a verified tailnet address"
            )
        if not self.bind_host:
            object.__setattr__(self, "bind_host", tailscale_ip)
        elif self.bind_host != tailscale_ip:
            raise RuntimeError(
                f"ASTRONOMA_ENV=prod: BIND_HOST={self.bind_host!r} does not match "
                f"tailscale ip -4 ({tailscale_ip!r}); refusing to boot "
                "(never bind an interface other than the tailnet)"
            )
        if self.bind_host in ("0.0.0.0", ""):
            raise RuntimeError("refusing to bind 0.0.0.0 in prod")

    def _resolve_bind_host_container(self) -> None:
        # containerized: exposure is enforced by the host-side compose port
        # mapping (bound to the tailnet IP), not by the process itself —
        # there's no tailscale binary or tailnet interface inside the
        # container to check against. Still fail-closed: refuse to boot if
        # this process isn't verifiably inside a container, so this mode
        # can't be used to accidentally bind 0.0.0.0 on bare metal.
        if not running_in_container():
            raise RuntimeError(
                "BIND_GUARD=container requires the process to actually be "
                "running inside a container (found neither /.dockerenv nor a "
                "docker/containerd marker in /proc/1/cgroup); refusing to "
                "boot rather than silently weaken a bare-metal deployment"
            )
        object.__setattr__(self, "bind_host", "0.0.0.0")
        logger.info(
            "bind_guard_container_mode",
            detail=(
                "binding 0.0.0.0 inside the container; Tailscale-only exposure "
                "is enforced by the host's compose port mapping, not this process"
            ),
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
