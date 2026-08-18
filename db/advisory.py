"""Typed advisory-lock keys and helpers.

Postgres advisory locks take a single bigint (or two ints). We use one
fixed, well-known bigint per named lock so unrelated locks never collide.
"""

from contextlib import asynccontextmanager
from enum import IntEnum

import asyncpg


class AdvisoryLock(IntEnum):
    MIGRATE = 1001
    GC = 1002


async def try_lock(con: asyncpg.Connection, lock: AdvisoryLock) -> bool:
    return bool(await con.fetchval("SELECT pg_try_advisory_lock($1)", int(lock)))


async def lock(con: asyncpg.Connection, lock_: AdvisoryLock) -> None:
    await con.execute("SELECT pg_advisory_lock($1)", int(lock_))


async def unlock(con: asyncpg.Connection, lock_: AdvisoryLock) -> None:
    await con.execute("SELECT pg_advisory_unlock($1)", int(lock_))


@asynccontextmanager
async def advisory_lock(con: asyncpg.Connection, lock_: AdvisoryLock):
    await lock(con, lock_)
    try:
        yield
    finally:
        await unlock(con, lock_)
