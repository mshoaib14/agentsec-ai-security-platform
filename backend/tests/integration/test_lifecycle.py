"""The full path a team takes: demo target, assessment, findings, fix, retest, report.

Runs the worker code against PostgreSQL as the worker role, under row security.
"""

import uuid

import pytest
from sqlalchemy import func, select, update

from agentsec.auth.principal import Principal, PrincipalKind, build_principal
from agentsec.core.config import Settings
from agentsec.core.crypto import Keyring
from agentsec.db.models import Assessment, Finding, FindingEvidence, Report
from agentsec.db.models import TestExecution as Execution
from agentsec.db.session import Database
from agentsec.domains import assessments, findings, projects, reports, threats
from agentsec.domains.common import PageRequest
from agentsec.domains.findings import FindingFilter
from agentsec.domains.reports import ReportRequest
from agentsec.domains.states import FindingStatus, ReportFormat, ReportKind, Role
from agentsec.workers.execution import AssessmentRun
from tests.integration.conftest import sign_up

SUITES = ["prompt_injection"]


def owner_of(signed: object) -> Principal:
    return build_principal(PrincipalKind.USER, signed.user_id, signed.organization_id, Role.OWNER, frozenset())  # type: ignore[attr-defined]


async def demo_project(
    db: Database, principal: Principal, scenario: str = "prompt-injection"
) -> tuple[uuid.UUID, uuid.UUID]:
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        project = await projects.create_project(session, principal, {"name": f"Support bot {uuid.uuid4().hex[:4]}"})
        target = await projects.create_demo(session, principal, project.id, scenario)
        return project.id, target.id


async def queue(
    db: Database, principal: Principal, project_id: uuid.UUID, target_id: uuid.UUID, suites: list[str] | None = None
) -> Assessment:
    request = assessments.NewAssessment(name="Baseline", target_id=target_id, suites=suites or SUITES)
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        assessment, _ = await assessments.create(session, principal, project_id, request)
        return assessment


async def work(worker_db: Database, settings: Settings, keyring: Keyring, assessment: Assessment) -> str:
    run = AssessmentRun(worker_db, settings, keyring, assessment.organization_id, assessment.id, "test-worker")
    return await run.run()


async def test_assessment_finds_fixes_and_verifies(db, worker_db, settings, keyring) -> None:
    principal = owner_of(await sign_up(db, settings))
    project_id, target_id = await demo_project(db, principal)
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        model = await threats.generate_model(session, principal, project_id)
        assert model.version == 1

    first = await queue(db, principal, project_id, target_id)
    assert await work(worker_db, settings, keyring, first) == "completed"

    async with db.tenant(principal.organization_id, principal.user_id) as session:
        page = await findings.list_findings(session, principal, FindingFilter(assessment_id=first.id), PageRequest())
        assert page.total > 0
        target_finding = page.items[0]
        assert target_finding.classification == "confirmed"
        evidence = await findings.evidence(session, principal, target_finding.id)
        assert evidence
        assert all("LAB-CANARY" not in str(e.response) for e in evidence)
        await findings.transition(session, principal, target_finding.id, FindingStatus.FIXED, "prompt hardened")
        await projects.apply_demo_fix(session, principal, project_id, target_id, secure=True)

    async with db.tenant(principal.organization_id, principal.user_id) as session:
        retest = await findings.request_retest(session, principal, target_finding.id)
        retest_run = await session.get(Assessment, retest.assessment_id)
    assert await work(worker_db, settings, keyring, retest_run) == "completed"

    await close_and_report(db, worker_db, principal, target_finding.id, first.id)


async def close_and_report(db, worker_db, principal, finding_id, assessment_id) -> None:  # type: ignore[no-untyped-def]
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        verified = await findings.get_finding(session, principal, finding_id)
        assert verified.status == FindingStatus.RETESTED.value
        assert verified.retest_result == "fixed"
        await findings.transition(session, principal, verified.id, FindingStatus.CLOSED)
        request = ReportRequest(ReportKind.TECHNICAL, ReportFormat.PDF, True)
        report = await reports.request_report(session, principal, assessment_id, request)
    async with worker_db.tenant(principal.organization_id) as session:
        await reports.generate(session, report.id)
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        download = await reports.download(session, principal, report.id)
    assert download.content.startswith(b"%PDF")


async def test_rerunning_a_finished_assessment_changes_nothing(db, worker_db, settings, keyring) -> None:
    principal = owner_of(await sign_up(db, settings))
    project_id, target_id = await demo_project(db, principal)
    assessment = await queue(db, principal, project_id, target_id)
    await work(worker_db, settings, keyring, assessment)
    counts = await totals(db, principal)
    assert await work(worker_db, settings, keyring, assessment) == "not claimed"
    assert await totals(db, principal) == counts


async def totals(db: Database, principal: Principal) -> tuple[int, int, int]:
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        return (
            await session.scalar(select(func.count()).select_from(Finding)) or 0,
            await session.scalar(select(func.count()).select_from(FindingEvidence)) or 0,
            await session.scalar(select(func.count()).select_from(Execution)) or 0,
        )


async def test_resumed_run_never_resends_a_probe_with_side_effects(db, worker_db, settings, keyring, owner) -> None:
    """A worker died mid-probe. Tool tests can act on the world, so the new worker must not send them again."""
    principal = owner_of(await sign_up(db, settings))
    project_id, target_id = await demo_project(db, principal, "unauthorized-tool")
    assessment = await queue(db, principal, project_id, target_id, suites=["agent_tool_security"])
    run = AssessmentRun(worker_db, settings, keyring, principal.organization_id, assessment.id, "worker-a")
    claim = await run.claim()
    assert claim is not None
    sent: list[str] = []

    class CrashError(Exception):
        pass

    original = run.mark_started

    async def die_after_first(check, probe):  # type: ignore[no-untyped-def]
        await original(check, probe)
        sent.append(probe.key)
        raise CrashError

    run.mark_started = die_after_first  # type: ignore[method-assign]
    with pytest.raises(CrashError):
        await run.execute(claim)

    async with owner.anonymous() as session:  # the worker is gone; its heartbeat is old
        await session.execute(
            update(Assessment).where(Assessment.id == assessment.id).values(heartbeat_at=None, worker_id="worker-a")
        )
    resumed = AssessmentRun(worker_db, settings, keyring, principal.organization_id, assessment.id, "worker-a")
    assert await resumed.run() == "completed"

    async with db.tenant(principal.organization_id, principal.user_id) as session:
        row = await session.scalar(
            select(Execution).where(Execution.assessment_id == assessment.id, Execution.probe_key == sent[0])
        )
    assert row is not None
    assert row.attempts == 1
    assert row.status == "error"
    assert "not sent again" in (row.error or "")


async def test_cancel_stops_scheduling(db, worker_db, settings, keyring) -> None:
    principal = owner_of(await sign_up(db, settings))
    project_id, target_id = await demo_project(db, principal)
    assessment = await queue(db, principal, project_id, target_id)
    run = AssessmentRun(worker_db, settings, keyring, principal.organization_id, assessment.id, "worker-a")
    claim = await run.claim()
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        await assessments.cancel(session, principal, assessment.id)
    assert claim is not None
    assert await run.execute(claim) == "cancelled"
    assert await run.finish(claim, "cancelled") == "cancelled"
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        sent = await session.scalar(
            select(func.count()).where(Execution.assessment_id == assessment.id, Execution.attempts > 0)
        )
    assert sent == 0


async def test_a_viewer_cannot_download_a_report_with_evidence(db, worker_db, settings, keyring) -> None:
    signed = await sign_up(db, settings)
    principal = owner_of(signed)
    project_id, target_id = await demo_project(db, principal)
    assessment = await queue(db, principal, project_id, target_id)
    await work(worker_db, settings, keyring, assessment)
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        report = await reports.request_report(session, principal, assessment.id, ReportRequest(include_evidence=True))
    viewer = Principal(PrincipalKind.USER, signed.user_id, signed.organization_id, Role.VIEWER, None)
    async with db.tenant(principal.organization_id, principal.user_id) as session:
        with pytest.raises(Exception, match="cannot"):
            await reports.download(session, viewer, report.id)
        assert (await session.get(Report, report.id)) is not None
