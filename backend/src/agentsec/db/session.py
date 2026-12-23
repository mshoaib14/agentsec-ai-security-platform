"""Database engine and scoped sessions.

Every unit of work is one transaction that first sets who it acts for:
``app.current_organization`` for tenant rows and ``app.current_user`` for a
person's own rows (sessions, memberships). Row security compares each row with
these settings, so a missing filter in code still cannot reach another
organization's data.
"""

from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from agentsec.core.errors import UnavailableError

ORGANIZATION_SETTING = "app.current_organization"
USER_SETTING = "app.current_user"


class Database:
    def __init__(self, url: str, *, pool: bool = True) -> None:
        # Workers run each task on a fresh event loop, so they do not keep connections between tasks.
        options = {"pool_size": 10, "pool_pre_ping": True} if pool else {"poolclass": NullPool}
        self.engine: AsyncEngine = create_async_engine(url, **options)
        self._sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    @asynccontextmanager
    async def _transaction(self, settings: dict[str, str]) -> AsyncIterator[AsyncSession]:
        async with self._sessions() as session:
            try:
                async with session.begin():
                    for name, value in settings.items():
                        await session.execute(
                            text("SELECT set_config(:name, :value, true)"), {"name": name, "value": value}
                        )
                    yield session
            except (OSError, ConnectionError) as exc:
                raise UnavailableError("database unavailable") from exc

    def tenant(self, organization_id: UUID, user_id: UUID | None = None) -> AbstractAsyncContextManager[AsyncSession]:
        """A transaction bound to one organization. Commits on success, rolls back on error."""
        settings = {ORGANIZATION_SETTING: str(organization_id)}
        if user_id is not None:
            settings[USER_SETTING] = str(user_id)
        return self._transaction(settings)

    def personal(self, user_id: UUID) -> AbstractAsyncContextManager[AsyncSession]:
        """A transaction that sees one person's own rows and no tenant data."""
        return self._transaction({USER_SETTING: str(user_id)})

    def anonymous(self) -> AbstractAsyncContextManager[AsyncSession]:
        """No identity: row security hides every tenant row. Used for sign-in and worker bookkeeping."""
        return self._transaction({})

    async def ping(self) -> bool:
        try:
            async with self.engine.connect() as connection:
                await connection.execute(text("SELECT 1"))
        except Exception:
            return False
        return True

    async def dispose(self) -> None:
        await self.engine.dispose()
