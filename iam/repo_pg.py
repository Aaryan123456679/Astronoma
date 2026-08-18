from collections import defaultdict
from datetime import datetime

import asyncpg

from core.hashing import sha256_hex
from core.ids import ulid_new
from iam.models import (
    ApiKey,
    Binding,
    Organization,
    Principal,
    ResolvedPermissions,
    Role,
    RotateResult,
)


def _row_to_org(row: asyncpg.Record) -> Organization:
    return Organization(
        slug=row["slug"], display_name=row["display_name"], disabled=row["disabled"],
        created_at=row["created_at"], updated_at=row["updated_at"],
    )


def _row_to_principal(row: asyncpg.Record) -> Principal:
    return Principal(
        id=row["id"],
        kind=row["kind"],
        email=row["email"],
        display_name=row["display_name"],
        password_hash=row["password_hash"],
        disabled=row["disabled"],
        org_id=row["org_id"],
        is_owner=row["is_owner"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_apikey(row: asyncpg.Record) -> ApiKey:
    return ApiKey(
        id=row["id"],
        principal_id=row["principal_id"],
        name=row["name"],
        secret_enc=bytes(row["secret_enc"]),
        status=row["status"],
        created_at=row["created_at"],
        revoked_at=row["revoked_at"],
        last_used_at=row["last_used_at"],
    )


def _row_to_role(row: asyncpg.Record) -> Role:
    return Role(
        id=row["id"],
        name=row["name"],
        description=row["description"],
        is_system=row["is_system"],
        org_id=row["org_id"],
        created_by=row["created_by"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_binding(row: asyncpg.Record) -> Binding:
    return Binding(
        id=row["id"],
        principal_id=row["principal_id"],
        role_id=row["role_id"],
        scope_type=row["scope_type"],
        scope_bucket=row["scope_bucket"],
        created_at=row["created_at"],
    )


class PgOrgRepo:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def create(self, org: Organization) -> None:
        await self._pool.execute(
            "INSERT INTO organizations (slug, display_name) VALUES ($1,$2)",
            org.slug, org.display_name,
        )

    async def get(self, slug: str) -> Organization | None:
        row = await self._pool.fetchrow("SELECT * FROM organizations WHERE slug=$1", slug)
        return _row_to_org(row) if row else None

    async def list_all(self) -> list[Organization]:
        rows = await self._pool.fetch("SELECT * FROM organizations ORDER BY created_at")
        return [_row_to_org(r) for r in rows]

    async def set_disabled(self, slug: str, disabled: bool) -> None:
        await self._pool.execute(
            "UPDATE organizations SET disabled=$2 WHERE slug=$1", slug, disabled
        )


class PgPrincipalRepo:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def create(self, p: Principal) -> None:
        await self._pool.execute(
            """
            INSERT INTO principals
                (id, kind, email, display_name, password_hash, disabled, org_id, is_owner)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
            """,
            p.id, p.kind, p.email, p.display_name, p.password_hash, p.disabled,
            p.org_id, p.is_owner,
        )

    async def get(self, pid: str) -> Principal | None:
        row = await self._pool.fetchrow("SELECT * FROM principals WHERE id=$1", pid)
        return _row_to_principal(row) if row else None

    async def get_by_email(self, email: str) -> Principal | None:
        row = await self._pool.fetchrow("SELECT * FROM principals WHERE email=$1", email)
        return _row_to_principal(row) if row else None

    async def list_by_org(self, org_id: str) -> list[Principal]:
        rows = await self._pool.fetch(
            "SELECT * FROM principals WHERE org_id=$1 ORDER BY created_at", org_id
        )
        return [_row_to_principal(r) for r in rows]

    async def set_disabled(self, pid: str, disabled: bool) -> None:
        await self._pool.execute(
            "UPDATE principals SET disabled=$2 WHERE id=$1", pid, disabled
        )


class PgKeyRepo:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def create(self, k: ApiKey) -> None:
        await self._pool.execute(
            """
            INSERT INTO api_keys (id, principal_id, name, secret_enc, status)
            VALUES ($1,$2,$3,$4,$5)
            """,
            k.id, k.principal_id, k.name, k.secret_enc, k.status,
        )

    async def get(self, key_id: str) -> ApiKey | None:
        row = await self._pool.fetchrow("SELECT * FROM api_keys WHERE id=$1", key_id)
        return _row_to_apikey(row) if row else None

    async def list_for(self, pid: str) -> list[ApiKey]:
        rows = await self._pool.fetch(
            "SELECT * FROM api_keys WHERE principal_id=$1 ORDER BY created_at", pid
        )
        return [_row_to_apikey(r) for r in rows]

    async def revoke(self, key_id: str) -> None:
        await self._pool.execute(
            "UPDATE api_keys SET status='REVOKED', revoked_at=now() WHERE id=$1",
            key_id,
        )

    async def touch_last_used(self, key_id: str) -> None:
        await self._pool.execute(
            "UPDATE api_keys SET last_used_at=now() WHERE id=$1", key_id
        )


class PgRoleRepo:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def create(self, r: Role, perms: set[str]) -> None:
        async with self._pool.acquire() as con, con.transaction():
            await con.execute(
                """
                INSERT INTO roles (id, name, description, is_system, org_id, created_by)
                VALUES ($1,$2,$3,$4,$5,$6)
                """,
                r.id, r.name, r.description, r.is_system, r.org_id, r.created_by,
            )
            if perms:
                await con.executemany(
                    "INSERT INTO role_permissions (role_id, permission) VALUES ($1,$2)",
                    [(r.id, p) for p in perms],
                )

    async def get(self, role_id: str) -> Role | None:
        row = await self._pool.fetchrow("SELECT * FROM roles WHERE id=$1", role_id)
        return _row_to_role(row) if row else None

    async def get_by_name(self, name: str, org_id: str | None) -> Role | None:
        if org_id is None:
            row = await self._pool.fetchrow(
                "SELECT * FROM roles WHERE name=$1 AND is_system", name
            )
        else:
            row = await self._pool.fetchrow(
                "SELECT * FROM roles WHERE name=$1 AND org_id=$2", name, org_id
            )
        return _row_to_role(row) if row else None

    async def list_visible_to_org(self, org_id: str) -> list[Role]:
        rows = await self._pool.fetch(
            "SELECT * FROM roles WHERE is_system OR org_id=$1 ORDER BY created_at", org_id
        )
        return [_row_to_role(r) for r in rows]

    async def get_permissions(self, role_id: str) -> set[str]:
        rows = await self._pool.fetch(
            "SELECT permission FROM role_permissions WHERE role_id=$1", role_id
        )
        return {r["permission"] for r in rows}

    async def update_perms(self, role_id: str, perms: set[str]) -> None:
        async with self._pool.acquire() as con, con.transaction():
            await con.execute("DELETE FROM role_permissions WHERE role_id=$1", role_id)
            if perms:
                await con.executemany(
                    "INSERT INTO role_permissions (role_id, permission) VALUES ($1,$2)",
                    [(role_id, p) for p in perms],
                )
            await con.execute("UPDATE roles SET updated_at=now() WHERE id=$1", role_id)

    async def update_meta(
        self, role_id: str, *, name: str | None, description: str | None
    ) -> None:
        if name is not None:
            await self._pool.execute("UPDATE roles SET name=$2 WHERE id=$1", role_id, name)
        if description is not None:
            await self._pool.execute(
                "UPDATE roles SET description=$2 WHERE id=$1", role_id, description
            )

    async def delete(self, role_id: str) -> None:
        await self._pool.execute("DELETE FROM roles WHERE id=$1", role_id)

    async def is_bound(self, role_id: str) -> bool:
        v = await self._pool.fetchval(
            "SELECT EXISTS(SELECT 1 FROM role_bindings WHERE role_id=$1)", role_id
        )
        return bool(v)

    async def principals_bound_to(self, role_id: str) -> list[str]:
        rows = await self._pool.fetch(
            "SELECT DISTINCT principal_id FROM role_bindings WHERE role_id=$1", role_id
        )
        return [r["principal_id"] for r in rows]


class PgBindingRepo:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def create(self, b: Binding) -> None:
        await self._pool.execute(
            """
            INSERT INTO role_bindings (id, principal_id, role_id, scope_type, scope_bucket)
            VALUES ($1,$2,$3,$4,$5)
            """,
            b.id, b.principal_id, b.role_id, b.scope_type, b.scope_bucket,
        )

    async def get(self, binding_id: str) -> Binding | None:
        row = await self._pool.fetchrow(
            "SELECT * FROM role_bindings WHERE id=$1", binding_id
        )
        return _row_to_binding(row) if row else None

    async def list_by_org(self, org_id: str) -> list[Binding]:
        rows = await self._pool.fetch(
            """
            SELECT rb.* FROM role_bindings rb
            JOIN principals p ON p.id = rb.principal_id
            WHERE p.org_id = $1
            ORDER BY rb.created_at
            """,
            org_id,
        )
        return [_row_to_binding(r) for r in rows]

    async def delete(self, binding_id: str) -> None:
        await self._pool.execute("DELETE FROM role_bindings WHERE id=$1", binding_id)

    async def resolve_permissions(self, pid: str) -> ResolvedPermissions:
        principal = await self._pool.fetchrow(
            "SELECT disabled, org_id, is_owner FROM principals WHERE id=$1", pid
        )
        disabled = bool(principal["disabled"]) if principal else True
        org_id = principal["org_id"] if principal else None
        is_owner = bool(principal["is_owner"]) if principal else False

        rows = await self._pool.fetch(
            """
            SELECT rb.scope_type, rb.scope_bucket, rp.permission
            FROM role_bindings rb
            JOIN role_permissions rp ON rp.role_id = rb.role_id
            WHERE rb.principal_id = $1
            """,
            pid,
        )
        global_perms: set[str] = set()
        bucket_perms: dict[str, set[str]] = defaultdict(set)
        for r in rows:
            if r["scope_type"] == "global":
                global_perms.add(r["permission"])
            else:
                bucket_perms[r["scope_bucket"]].add(r["permission"])

        return ResolvedPermissions(
            disabled=disabled,
            org_id=org_id,
            is_owner=is_owner,
            global_=frozenset(global_perms),
            buckets={k: frozenset(v) for k, v in bucket_perms.items()},
        )


class PgTokenStore:
    """Refresh-token chain: issue -> rotate (CAS) -> reuse detection -> revoke_chain."""

    def __init__(self, pool: asyncpg.Pool, *, ttl_s: int) -> None:
        self._pool = pool
        self._ttl_s = ttl_s

    async def issue(
        self, pid: str, chain_id: str | None, rotated_from: str | None = None
    ) -> tuple[str, str]:
        token = ulid_new() + ulid_new()  # 52-char opaque token
        token_id = ulid_new()
        chain = chain_id or ulid_new()
        await self._pool.execute(
            """
            INSERT INTO refresh_tokens
                (id, principal_id, token_hash, chain_id, rotated_from, expires_at)
            VALUES ($1,$2,$3,$4,$5, now() + make_interval(secs => $6))
            """,
            token_id, pid, sha256_hex(token.encode()), chain, rotated_from, self._ttl_s,
        )
        return token, token_id

    async def rotate(self, presented_token: str) -> RotateResult:
        token_hash = sha256_hex(presented_token.encode())
        async with self._pool.acquire() as con, con.transaction():
            row = await con.fetchrow(
                "SELECT * FROM refresh_tokens WHERE token_hash=$1 FOR UPDATE",
                token_hash,
            )
            if row is None:
                return RotateResult(ok=False)

            if row["status"] != "ACTIVE":
                # Reuse of a rotated/revoked token: theft signal, kill the chain.
                await con.execute(
                    "UPDATE refresh_tokens SET status='REVOKED' WHERE chain_id=$1",
                    row["chain_id"],
                )
                return RotateResult(ok=False, reused=True, chain_id=row["chain_id"])

            if row["expires_at"] < datetime.now(row["expires_at"].tzinfo):
                return RotateResult(ok=False)

            await con.execute(
                "UPDATE refresh_tokens SET status='ROTATED' WHERE id=$1", row["id"]
            )
            return RotateResult(
                ok=True,
                principal_id=row["principal_id"],
                chain_id=row["chain_id"],
                old_token_id=row["id"],
            )

    async def revoke_chain(self, chain_id: str) -> None:
        await self._pool.execute(
            "UPDATE refresh_tokens SET status='REVOKED' WHERE chain_id=$1 AND status != 'REVOKED'",
            chain_id,
        )
