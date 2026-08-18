import asyncpg

from iam.permissions import PERMISSION_CATALOG, SYSTEM_ROLES


async def seed_permissions_and_system_roles(pool: asyncpg.Pool) -> None:
    async with pool.acquire() as con, con.transaction():
        await con.executemany(
            """
            INSERT INTO permissions (name, description) VALUES ($1, $2)
            ON CONFLICT (name) DO UPDATE SET description = EXCLUDED.description
            """,
            list(PERMISSION_CATALOG.items()),
        )
        for role_id, (name, description, perms) in SYSTEM_ROLES.items():
            await con.execute(
                """
                INSERT INTO roles (id, name, description, is_system)
                VALUES ($1, $2, $3, TRUE)
                ON CONFLICT (id) DO UPDATE SET description = EXCLUDED.description
                """,
                role_id, name, description,
            )
            await con.execute("DELETE FROM role_permissions WHERE role_id = $1", role_id)
            if perms:
                await con.executemany(
                    "INSERT INTO role_permissions (role_id, permission) VALUES ($1, $2)",
                    [(role_id, p) for p in perms],
                )
