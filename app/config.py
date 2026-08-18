import shutil
import subprocess
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_WEAK_SECRETS = {"", "changeme", "secret", "astronoma", "password"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    astronoma_env: Literal["dev", "prod"] = "dev"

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

        # prod: fail-closed — BIND_HOST must equal `tailscale ip -4` output.
        tailscale = shutil.which("tailscale")
        if tailscale is None:
            raise RuntimeError(
                "ASTRONOMA_ENV=prod requires tailscale on PATH to verify BIND_HOST "
                "(fail-closed: refusing to guess a bind address)"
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
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
