from datetime import UTC, datetime
from pathlib import Path

import redis.asyncio as aioredis

from storage.models import UploadManifest, UploadSession

_LUA_DIR = Path(__file__).parent / "lua"
_ACTIVE_INDEX = "sess:active"


def _sess_key(upload_id: str) -> str:
    return f"sess:{upload_id}"


def _parts_key(upload_id: str) -> str:
    return f"sess:{upload_id}:parts"


def _ms(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def _from_ms(ms: str | int) -> datetime:
    return datetime.fromtimestamp(int(ms) / 1000, tz=UTC)


class RedisUploadSessionStore:
    def __init__(self, client: aioredis.Redis, *, idle_ttl_s: int) -> None:
        self._r = client
        self._ttl_ms = idle_ttl_s * 1000
        self._accept_part_sha: str | None = None
        self._cas_status_sha: str | None = None

    async def load_scripts(self) -> None:
        self._accept_part_sha = await self._r.script_load(
            (_LUA_DIR / "accept_part.lua").read_text()
        )
        self._cas_status_sha = await self._r.script_load(
            (_LUA_DIR / "cas_status.lua").read_text()
        )

    async def create(self, session: UploadSession) -> None:
        key = _sess_key(session.id)
        async with self._r.pipeline(transaction=True) as pipe:
            pipe.hset(
                key,
                mapping={
                    "org": session.org,
                    "bucket": session.bucket,
                    "key": session.key,
                    "principal_id": session.principal_id,
                    "size_bytes": session.size_bytes,
                    "chunk_size": session.chunk_size,
                    "content_type": session.content_type,
                    "parts_total": session.parts_total,
                    "status": session.status,
                    "created_at": _ms(session.created_at),
                    "last_activity": _ms(session.last_activity),
                },
            )
            pipe.pexpire(key, self._ttl_ms)
            pipe.sadd(_ACTIVE_INDEX, session.id)
            await pipe.execute()

    async def get(self, upload_id: str) -> UploadSession | None:
        raw = await self._r.hgetall(_sess_key(upload_id))
        if not raw:
            return None
        return UploadSession(
            id=upload_id,
            org=raw["org"],
            bucket=raw["bucket"],
            key=raw["key"],
            principal_id=raw["principal_id"],
            size_bytes=int(raw["size_bytes"]),
            chunk_size=int(raw["chunk_size"]),
            content_type=raw["content_type"],
            parts_total=int(raw["parts_total"]),
            status=raw["status"],  # type: ignore[arg-type]
            created_at=_from_ms(raw["created_at"]),
            last_activity=_from_ms(raw["last_activity"]),
        )

    async def accept_part(self, upload_id: str, part_n: int, sha256: str) -> str:
        assert self._accept_part_sha is not None, "call load_scripts() during startup"
        now_ms = int(datetime.now(UTC).timestamp() * 1000)
        result = await self._r.evalsha(
            self._accept_part_sha,
            2,
            _sess_key(upload_id),
            _parts_key(upload_id),
            part_n,
            sha256,
            now_ms,
            self._ttl_ms,
        )
        return result

    async def get_part_shas(self, upload_id: str) -> dict[int, str]:
        raw = await self._r.hgetall(_parts_key(upload_id))
        return {int(k): v for k, v in raw.items()}

    async def get_manifest(self, upload_id: str) -> UploadManifest | None:
        session = await self.get(upload_id)
        if session is None:
            return None
        parts = await self.get_part_shas(upload_id)
        received = sorted(parts.keys())
        received_set = set(received)
        missing = [n for n in range(1, session.parts_total + 1) if n not in received_set]
        ttl_s = await self._r.pttl(_sess_key(upload_id))
        expires_at = datetime.now(UTC)
        if ttl_s and ttl_s > 0:
            from datetime import timedelta

            expires_at = datetime.now(UTC) + timedelta(milliseconds=ttl_s)
        return UploadManifest(
            status=session.status,
            parts_total=session.parts_total,
            parts_received=received,
            parts_missing=missing,
            expires_at=expires_at,
        )

    async def _cas(self, upload_id: str, from_status: str, to_status: str) -> bool:
        assert self._cas_status_sha is not None, "call load_scripts() during startup"
        result = await self._r.evalsha(
            self._cas_status_sha, 1, _sess_key(upload_id), from_status, to_status
        )
        return bool(result)

    async def begin_complete(self, upload_id: str) -> bool:
        return await self._cas(upload_id, "PENDING", "COMPLETING")

    async def finalize_complete(self, upload_id: str) -> None:
        await self._cas(upload_id, "COMPLETING", "COMPLETED")
        await self._r.srem(_ACTIVE_INDEX, upload_id)

    async def rollback_complete(self, upload_id: str) -> None:
        await self._cas(upload_id, "COMPLETING", "PENDING")

    async def abort(self, upload_id: str) -> bool:
        ok = await self._cas(upload_id, "PENDING", "ABORTED")
        if ok:
            await self._r.srem(_ACTIVE_INDEX, upload_id)
        return ok

    async def expire(self, upload_id: str) -> bool:
        ok = await self._cas(upload_id, "PENDING", "EXPIRED")
        if ok:
            await self._r.srem(_ACTIVE_INDEX, upload_id)
        return ok

    async def active_session_ids(self) -> list[str]:
        return list(await self._r.smembers(_ACTIVE_INDEX))

    async def forget(self, upload_id: str) -> None:
        await self._r.srem(_ACTIVE_INDEX, upload_id)
