"""Alembic environment. Migrations run as the schema owner, never as a runtime role."""

import asyncio
import os

from alembic import context
from sqlalchemy import Connection
from sqlalchemy.ext.asyncio import create_async_engine

from agentsec.db.models import Base

target_metadata = Base.metadata


def _url() -> str:
    url = os.environ.get("AGENTSEC_MIGRATION_DATABASE_URL")
    if not url:
        raise RuntimeError("set AGENTSEC_MIGRATION_DATABASE_URL to the schema owner's connection URL")
    return url


def run_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def _run(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_online() -> None:
    engine = create_async_engine(_url())
    async with engine.connect() as connection:
        await connection.run_sync(_run)
    await engine.dispose()


if context.is_offline_mode():
    run_offline()
else:
    asyncio.run(run_online())
