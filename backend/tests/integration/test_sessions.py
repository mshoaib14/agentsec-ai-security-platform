"""Sign-in, lockout, refresh rotation and the stale-run sweep: the paths that read through definer functions."""

import uuid
from datetime import timedelta

from sqlalchemy import update

from agentsec.db.models import Assessment
from agentsec.workers.execution import stale_assessments
from tests.integration.conftest import client_for, signed_up_client

PASSWORD = "a long enough password"


async def register(app) -> tuple[str, object]:  # type: ignore[no-untyped-def]
    email = f"sam-{uuid.uuid4().hex[:6]}@example.com"
    client = client_for(app)
    body = {"email": email, "password": PASSWORD, "display_name": "Sam", "organization_name": "Sam's team"}
    assert (await client.post("/auth/register", json=body)).status_code == 201
    return email, client


async def test_login_and_lockout(app) -> None:
    email, _ = await register(app)
    fresh = client_for(app)
    assert (await fresh.post("/auth/login", json={"email": email, "password": PASSWORD})).status_code == 200
    for _ in range(5):
        assert (await fresh.post("/auth/login", json={"email": email, "password": "wrong"})).status_code == 401
    locked = await fresh.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert locked.status_code == 429  # even the right password waits out the lockout


async def test_a_reused_refresh_token_ends_the_session(app) -> None:
    _, client = await register(app)
    old = client.cookies.get("agentsec_refresh", path="/api/v1/auth")  # type: ignore[attr-defined]
    assert (await client.post("/auth/refresh")).status_code == 200  # type: ignore[attr-defined]
    thief = client_for(app)
    thief.cookies.set("agentsec_refresh", old, path="/api/v1/auth")
    assert (await thief.post("/auth/refresh")).status_code == 401
    # The reuse revoked the whole family, including the legitimate new token.
    assert (await client.post("/auth/refresh")).status_code == 401  # type: ignore[attr-defined]
    assert (await client.get("/projects")).status_code == 401  # type: ignore[attr-defined]


async def test_sweep_finds_runs_whose_worker_went_quiet(app, owner, worker_db) -> None:
    client = await signed_up_client(app)
    project = (await client.post("/projects", json={"name": "Bot"})).json()
    target = (await client.post(f"/projects/{project['id']}/demo", json={"scenario": "prompt-injection"})).json()
    created = await client.post(
        f"/projects/{project['id']}/assessments",
        json={"name": "A", "target_id": target["id"], "suites": ["prompt_injection"]},
    )
    assessment_id = uuid.UUID(created.json()["id"])
    assert assessment_id not in {a for a, _ in await stale_assessments(worker_db)}
    async with owner.anonymous() as session:
        await session.execute(
            update(Assessment)
            .where(Assessment.id == assessment_id)
            .values(queued_at=Assessment.queued_at - timedelta(hours=1))
        )
    assert assessment_id in {a for a, _ in await stale_assessments(worker_db)}
