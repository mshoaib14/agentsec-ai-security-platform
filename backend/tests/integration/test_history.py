"""History cannot be rewritten: evidence is append-only and a finished assessment is frozen, in the database itself."""

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.exc import DBAPIError

from agentsec.db.models import Assessment, FindingEvidence
from tests.integration.conftest import sign_up
from tests.integration.test_lifecycle import demo_project, owner_of, queue, work


async def finished_run(db, worker_db, settings, keyring):  # type: ignore[no-untyped-def]
    principal = owner_of(await sign_up(db, settings))
    project_id, target_id = await demo_project(db, principal)
    assessment = await queue(db, principal, project_id, target_id)
    assert await work(worker_db, settings, keyring, assessment) == "completed"
    return principal, assessment


def changes(evidence_id: object) -> tuple[object, ...]:
    return (
        update(FindingEvidence).where(FindingEvidence.id == evidence_id).values(confidence=0.1),
        delete(FindingEvidence).where(FindingEvidence.id == evidence_id),
    )


async def test_evidence_cannot_be_edited_or_deleted(db, owner, worker_db, settings, keyring) -> None:
    principal, _ = await finished_run(db, worker_db, settings, keyring)
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        evidence_id = await session.scalar(select(FindingEvidence.id).limit(1))
    assert evidence_id is not None
    # The API's role has no grant to change evidence; the schema owner, which has one, hits the trigger.
    for database, refusal in ((db, "permission denied"), (owner, "append-only")):
        for change in changes(evidence_id):
            with pytest.raises(DBAPIError, match=refusal):
                async with database.tenant(principal.organization_id, principal.user_id) as session:
                    await session.execute(change)


async def test_a_finished_assessment_is_frozen(db, worker_db, settings, keyring) -> None:
    principal, assessment = await finished_run(db, worker_db, settings, keyring)
    with pytest.raises(DBAPIError):
        async with db.tenant(principal.organization_id, principal.user_id) as session:
            await session.execute(update(Assessment).where(Assessment.id == assessment.id).values(name="rewritten"))
