"""What every request can reach: settings, the database, the keyring, the queue and the rate limiter."""

from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.api.ratelimit import Limiter
from agentsec.auth.principal import Principal
from agentsec.core.config import Settings
from agentsec.core.crypto import Keyring
from agentsec.db.session import Database
from agentsec.workers.dispatch import Dispatcher


@dataclass(frozen=True)
class AppState:
    settings: Settings
    db: Database
    keyring: Keyring
    dispatch: Dispatcher
    limiter: Limiter

    @property
    def signing_key(self) -> str:
        return self.settings.jwt_secret.get_secret_value()


def app_state(request: Request) -> AppState:
    state: AppState = request.app.state.agentsec
    return state


@dataclass(frozen=True)
class Context:
    """An authenticated caller. ``session()`` opens one transaction bound to their organization."""

    principal: Principal
    state: AppState

    def session(self) -> AbstractAsyncContextManager[AsyncSession]:
        return self.state.db.tenant(self.principal.organization_id, self.principal.user_id)

    @property
    def dispatch(self) -> Dispatcher:
        return self.state.dispatch
