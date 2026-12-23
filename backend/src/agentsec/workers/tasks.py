"""Celery tasks. Each one opens its own database connection on a fresh event loop."""

import asyncio
import logging
import os
import socket
import uuid
from collections.abc import Awaitable, Callable

from sqlalchemy.dialects.postgresql import insert

from agentsec.core.config import Settings, get_settings
from agentsec.core.crypto import Keyring
from agentsec.core.tracing import configure_tracing, tracer
from agentsec.db.models import WorkerHeartbeat
from agentsec.db.session import Database
from agentsec.domains import reports
from agentsec.domains.common import now
from agentsec.workers.celery_app import celery
from agentsec.workers.execution import AssessmentRun, stale_assessments

log = logging.getLogger(__name__)
WORKER_ID = f"{socket.gethostname()}:{os.getpid()}"
STARTED = now()


def worker_database(settings: Settings) -> Database:
    return Database(settings.worker_database_url or settings.database_url, pool=False)


async def with_database[T](work: Callable[[Database], Awaitable[T]]) -> T:
    db = worker_database(get_settings())
    try:
        return await work(db)
    finally:
        await db.dispose()


async def beat(db: Database, processed: int = 0) -> None:
    async with db.anonymous() as session:
        values = {
            "worker_id": WORKER_ID,
            "hostname": socket.gethostname(),
            "started_at": STARTED,
            "seen_at": now(),
            "processed": processed,
        }
        await session.execute(
            insert(WorkerHeartbeat)
            .values(values)
            .on_conflict_do_update(
                index_elements=["worker_id"],
                set_={"seen_at": now(), "processed": WorkerHeartbeat.processed + processed},
            )
        )


async def run_assessment_async(organization_id: str, assessment_id: str) -> str:
    settings = get_settings()
    configure_tracing(settings, "worker")

    async def work(db: Database) -> str:
        await beat(db)
        keyring = Keyring(settings.master_keys, settings.active_key_id)
        run = AssessmentRun(db, settings, keyring, uuid.UUID(organization_id), uuid.UUID(assessment_id), WORKER_ID)
        with tracer.start_as_current_span("assessment run") as span:
            span.set_attribute("agentsec.assessment_id", assessment_id)
            status = await run.run()
            span.set_attribute("agentsec.status", status)
        await beat(db, processed=1)
        return status

    return await with_database(work)


async def generate_report_async(organization_id: str, report_id: str) -> None:
    async def work(db: Database) -> None:
        try:
            async with db.tenant(uuid.UUID(organization_id)) as session:
                await reports.generate(session, uuid.UUID(report_id))
        except Exception:
            log.exception("report generation failed", extra={"report_id": report_id})
            async with db.tenant(uuid.UUID(organization_id)) as session:
                await reports.mark_failed(session, uuid.UUID(report_id), "the report could not be rendered")

    await with_database(work)


async def sweep_async() -> int:
    async def work(db: Database) -> int:
        await beat(db)
        stale = await stale_assessments(db)
        for assessment_id, organization_id in stale:
            run_assessment.delay(str(organization_id), str(assessment_id))
        return len(stale)

    return await with_database(work)


@celery.task(name="agentsec.run_assessment")
def run_assessment(organization_id: str, assessment_id: str) -> str:
    return asyncio.run(run_assessment_async(organization_id, assessment_id))


@celery.task(name="agentsec.generate_report")
def generate_report(organization_id: str, report_id: str) -> None:
    asyncio.run(generate_report_async(organization_id, report_id))


@celery.task(name="agentsec.sweep_stale")
def sweep_stale() -> int:
    return asyncio.run(sweep_async())
