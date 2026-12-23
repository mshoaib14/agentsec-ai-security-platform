import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from agentsec.api.app import create_app
from agentsec.api.ratelimit import MemoryLimiter
from agentsec.core.config import Settings, get_settings
from agentsec.core.crypto import Keyring
from agentsec.db.models import TENANT_TABLES
from agentsec.db.session import Database
from agentsec.domains import identity
from agentsec.domains.identity import Registration, SignedIn
from tests.conftest import migrate, url

OTHER_TABLES = ("organizations", "users", "organization_members", "user_sessions", "worker_heartbeats")


@pytest.fixture(scope="session", autouse=True)
def schema() -> None:
    migrate()


@pytest.fixture(scope="session")
def settings() -> Settings:
    return get_settings()


@pytest.fixture(scope="session")
def keyring(settings: Settings) -> Keyring:
    return Keyring(settings.master_keys, settings.active_key_id)


@pytest.fixture(scope="session")
async def owner() -> AsyncIterator[Database]:
    db = Database(url("agentsec_owner"))
    yield db
    await db.dispose()


@pytest.fixture(scope="session")
async def db(settings: Settings) -> AsyncIterator[Database]:
    database = Database(settings.database_url)
    yield database
    await database.dispose()


@pytest.fixture(scope="session")
async def worker_db(settings: Settings) -> AsyncIterator[Database]:
    database = Database(settings.worker_database_url or settings.database_url, pool=False)
    yield database
    await database.dispose()


@pytest.fixture(autouse=True)
async def clean(owner: Database) -> None:
    tables = ", ".join((*TENANT_TABLES, *OTHER_TABLES))
    async with owner.anonymous() as session:
        await session.execute(text(f"TRUNCATE {tables} CASCADE"))


async def sign_up(db: Database, settings: Settings, name: str = "Acme") -> SignedIn:
    form = Registration(f"{name.lower()}-{uuid.uuid4().hex[:6]}@example.com", "a long enough password", name, name)
    return await identity.register(db, settings.jwt_secret.get_secret_value(), form)


class QueueRecorder:
    """Stands in for Celery: remembers what the API queued so the test can run it with the real worker code."""

    def __init__(self) -> None:
        self.assessments: list[tuple[uuid.UUID, uuid.UUID]] = []
        self.reports: list[tuple[uuid.UUID, uuid.UUID]] = []

    def assessment(self, organization_id: uuid.UUID, assessment_id: uuid.UUID) -> None:
        self.assessments.append((organization_id, assessment_id))

    def report(self, organization_id: uuid.UUID, report_id: uuid.UUID) -> None:
        self.reports.append((organization_id, report_id))


@pytest.fixture
def queue() -> QueueRecorder:
    return QueueRecorder()


@pytest.fixture
async def app(settings: Settings, queue: QueueRecorder) -> AsyncIterator[Any]:
    application = create_app(settings, dispatch=queue, limiter=MemoryLimiter())
    yield application
    await application.state.agentsec.db.dispose()


def client_for(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver/api/v1")


async def signed_up_client(app: Any, name: str = "Acme") -> httpx.AsyncClient:
    client = client_for(app)
    body = {
        "email": f"{name.lower()}-{uuid.uuid4().hex[:6]}@example.com",
        "password": "a long enough password",
        "display_name": name,
        "organization_name": name,
    }
    response = await client.post("/auth/register", json=body)
    assert response.status_code == 201, response.text
    client.headers["X-CSRF-Token"] = response.json()["csrf_token"]
    return client
