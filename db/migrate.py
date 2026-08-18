import asyncio
from pathlib import Path

from alembic import command
from alembic.config import Config

_ALEMBIC_INI = str(Path(__file__).parent / "alembic.ini")


def _upgrade_sync() -> None:
    # alembic's env.py drives its own asyncio.run(); it must execute in a
    # thread with no event loop of its own, hence run_in_executor below
    # rather than calling this directly from an async context.
    command.upgrade(Config(_ALEMBIC_INI), "head")


async def run_migrations() -> None:
    await asyncio.get_running_loop().run_in_executor(None, _upgrade_sync)
