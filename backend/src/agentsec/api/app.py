"""The FastAPI application. Routes are thin; the rules live in ``agentsec.domains``."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from agentsec import __version__
from agentsec.api import errors
from agentsec.api.middleware import RequestContext
from agentsec.api.ratelimit import Limiter, MemoryLimiter, RedisLimiter
from agentsec.api.routes import (
    assessments,
    auth,
    catalog,
    dashboard,
    findings,
    organizations,
    projects,
    reports,
    system,
)
from agentsec.api.state import AppState
from agentsec.core.config import Settings, get_settings
from agentsec.core.constants import SESSIONS
from agentsec.core.crypto import Keyring
from agentsec.core.logging import configure_logging
from agentsec.core.tracing import configure_tracing
from agentsec.db.session import Database
from agentsec.workers.dispatch import CeleryDispatcher, Dispatcher

API_PREFIX = "/api/v1"


def build_state(settings: Settings, dispatch: Dispatcher | None, limiter: Limiter | None) -> AppState:
    return AppState(
        settings=settings,
        db=Database(settings.database_url),
        keyring=Keyring(settings.master_keys, settings.active_key_id),
        dispatch=dispatch or CeleryDispatcher(),
        limiter=limiter or (MemoryLimiter() if settings.environment == "test" else RedisLimiter(settings.redis_url)),
    )


def create_app(
    settings: Settings | None = None, dispatch: Dispatcher | None = None, limiter: Limiter | None = None
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    configure_tracing(settings, "api")
    state = build_state(settings, dispatch, limiter)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        await state.limiter.close()
        await state.db.dispose()

    app = FastAPI(
        title="AgentSec API",
        version=__version__,
        lifespan=lifespan,
        openapi_url=f"{API_PREFIX}/openapi.json",
        docs_url=f"{API_PREFIX}/docs",
        redoc_url=None,
    )
    app.state.agentsec = state
    errors.install(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "Authorization", "Idempotency-Key", SESSIONS.csrf_header],
    )
    app.add_middleware(RequestContext)
    api = APIRouter(prefix=API_PREFIX)
    for module in (auth, organizations, projects, assessments, findings, reports, catalog, dashboard, system):
        api.include_router(module.router)
    app.include_router(api)
    return app
