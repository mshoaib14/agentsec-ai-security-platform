"""Assessments: what to run against which target, under which scope, and what it found.

An assessment snapshots the target and scope when it is created, so editing
either later never changes what a past assessment means.
"""

import uuid
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.permissions import Permission
from agentsec.auth.principal import Principal
from agentsec.core.errors import InvalidInputError, NotFoundError
from agentsec.db.models import (
    Assessment,
    AssessmentJob,
    Finding,
    Project,
    SecurityTest,
    TargetConfiguration,
    TestExecution,
    TestSuite,
)
from agentsec.domains.common import Page, PageRequest, audit, get_owned, now, paginate, visible_project
from agentsec.domains.projects import current_scope, get_target
from agentsec.domains.states import ASSESSMENT_TRANSITIONS, AssessmentKind, AssessmentStatus, FindingStatus, JobStatus
from agentsec.security_engine.policies import parse_scope
from agentsec.security_engine.registry import SUITES, all_checks, get_check, suite

TERMINAL = frozenset({AssessmentStatus.COMPLETED, AssessmentStatus.FAILED, AssessmentStatus.CANCELLED})


@dataclass(frozen=True)
class NewAssessment:
    name: str
    target_id: uuid.UUID
    suites: list[str] = field(default_factory=list)
    check_ids: list[str] = field(default_factory=list)
    idempotency_key: str | None = None
    kind: AssessmentKind = AssessmentKind.ASSESSMENT
    previous_assessment_id: uuid.UUID | None = None


def target_snapshot(target: TargetConfiguration) -> dict[str, Any]:
    return {
        "id": str(target.id),
        "name": target.name,
        "adapter": target.adapter,
        "environment": target.environment,
        "config": target.config,
        "canaries": target.canaries,
        "secret_refs": target.secret_refs,
        "version": target.version,
        "asset_id": str(target.asset_id) if target.asset_id else None,
    }


def validate_selection(suites: list[str], check_ids: list[str]) -> None:
    for suite_id in suites:
        suite(suite_id)
    for check_id in check_ids:
        get_check(check_id)
    if not suites and not check_ids:
        raise InvalidInputError("choose at least one suite or security test")


async def next_number(session: AsyncSession, project_id: uuid.UUID) -> int:
    """Numbering is per project; locking the project row keeps two concurrent creates from colliding."""
    await session.execute(select(Project.id).where(Project.id == project_id).with_for_update())
    latest = await session.scalar(select(func.max(Assessment.number)).where(Assessment.project_id == project_id))
    return (latest or 0) + 1


async def create(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, request: NewAssessment
) -> tuple[Assessment, bool]:
    """Returns the assessment and whether it was created now (False when the idempotency key matched)."""
    await visible_project(session, principal, project_id)
    principal.require(Permission.ASSESSMENTS_RUN)
    if request.idempotency_key:
        existing = await session.scalar(select(Assessment).where(Assessment.idempotency_key == request.idempotency_key))
        if existing is not None:
            return existing, False
    validate_selection(request.suites, request.check_ids)
    target = await get_target(session, principal, project_id, request.target_id)
    scope = await current_scope(session, principal, project_id)
    rules = parse_scope(scope.rules)
    number = await next_number(session, project_id)
    assessment = Assessment(
        organization_id=principal.organization_id,
        project_id=project_id,
        number=number,
        kind=request.kind.value,
        name=request.name,
        status=AssessmentStatus.QUEUED.value,
        target_id=target.id,
        target_snapshot=target_snapshot(target),
        scope_id=scope.id,
        scope_snapshot={"version": scope.version, "rules": scope.rules},
        suites=request.suites,
        check_ids=request.check_ids,
        concurrency=rules.concurrency,
        idempotency_key=request.idempotency_key,
        previous_assessment_id=request.previous_assessment_id,
        created_by=principal.user_id,
        queued_at=now(),
    )
    session.add(assessment)
    await session.flush()
    session.add(
        AssessmentJob(organization_id=principal.organization_id, assessment_id=assessment.id, kind=request.kind.value)
    )
    await audit(
        session,
        principal,
        "assessment.queued",
        target=("assessment", assessment.id),
        project_id=project_id,
        details={
            "suites": request.suites,
            "checks": request.check_ids,
            "scope_version": scope.version,
            "target_version": target.version,
        },
    )
    return assessment, True


async def get(session: AsyncSession, principal: Principal, assessment_id: uuid.UUID) -> Assessment:
    assessment = await get_owned(session, Assessment, assessment_id, "assessment")
    if not principal.can_see_project(assessment.project_id):
        raise NotFoundError("assessment not found")
    return assessment


async def list_for_project(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, page: PageRequest
) -> Page[Assessment]:
    await visible_project(session, principal, project_id)
    query = select(Assessment).where(Assessment.project_id == project_id).order_by(Assessment.number.desc())
    return await paginate(session, query, page)


async def cancel(session: AsyncSession, principal: Principal, assessment_id: uuid.UUID) -> Assessment:
    """The worker sees the status between probes and stops scheduling; probes in flight finish."""
    assessment = await get(session, principal, assessment_id)
    principal.require(Permission.ASSESSMENTS_RUN)
    ASSESSMENT_TRANSITIONS.check(AssessmentStatus(assessment.status), AssessmentStatus.CANCELLED)
    assessment.status = AssessmentStatus.CANCELLED.value
    assessment.finished_at = now()
    assessment.failure_reason = "cancelled by a user"
    await audit(
        session,
        principal,
        "assessment.cancelled",
        target=("assessment", assessment_id),
        project_id=assessment.project_id,
    )
    return assessment


async def executions(
    session: AsyncSession, principal: Principal, assessment_id: uuid.UUID, page: PageRequest, status: str | None = None
) -> Page[TestExecution]:
    await get(session, principal, assessment_id)
    query = select(TestExecution).where(TestExecution.assessment_id == assessment_id)
    if status:
        query = query.where(TestExecution.status == status)
    return await paginate(session, query.order_by(TestExecution.check_id, TestExecution.probe_key), page)


async def progress(session: AsyncSession, assessment: Assessment) -> dict[str, Any]:
    rows = await session.execute(
        select(TestExecution.status, func.count())
        .where(TestExecution.assessment_id == assessment.id)
        .group_by(TestExecution.status)
    )
    counts = {status: count for status, count in rows.all()}
    findings = await session.execute(
        select(Finding.severity, func.count()).where(Finding.assessment_id == assessment.id).group_by(Finding.severity)
    )
    return {
        "executions": counts,
        "findings": {severity: count for severity, count in findings.all()},
        "requests_used": assessment.requests_used,
        "total": assessment.total_tests,
        "done": assessment.completed_tests,
    }


async def previous_for(session: AsyncSession, assessment: Assessment) -> Assessment | None:
    if assessment.previous_assessment_id:
        return await session.get(Assessment, assessment.previous_assessment_id)
    return await session.scalar(
        select(Assessment)
        .where(
            Assessment.project_id == assessment.project_id,
            Assessment.target_id == assessment.target_id,
            Assessment.number < assessment.number,
            Assessment.status == AssessmentStatus.COMPLETED.value,
            Assessment.kind == AssessmentKind.ASSESSMENT.value,
        )
        .order_by(Assessment.number.desc())
        .limit(1)
    )


RESOLVED_STATES = (FindingStatus.FIXED.value, FindingStatus.RETESTED.value, FindingStatus.CLOSED.value)


def brief(finding: Finding) -> dict[str, Any]:
    return {
        "id": str(finding.id),
        "check_id": finding.check_id,
        "title": finding.title,
        "severity": finding.severity,
        "risk_score": finding.risk_score,
    }


async def findings_by_key(session: AsyncSession, assessment: Assessment) -> dict[str, Finding]:
    rows = await session.scalars(select(Finding).where(Finding.assessment_id == assessment.id))
    return {f.dedupe_key: f for f in rows}


async def fixed_before(session: AsyncSession, assessment: Assessment, keys: list[str]) -> set[str]:
    """Keys of issues that an earlier assessment of this project found and someone marked fixed."""
    if not keys:
        return set()
    rows = await session.scalars(
        select(Finding.dedupe_key)
        .join(Assessment, Assessment.id == Finding.assessment_id)
        .where(
            Finding.project_id == assessment.project_id,
            Finding.dedupe_key.in_(keys),
            Finding.status.in_(RESOLVED_STATES),
            Assessment.number < assessment.number,
        )
    )
    return set(rows)


async def compare_assessments(session: AsyncSession, current: Assessment, baseline: Assessment) -> dict[str, Any]:
    """New, resolved and persisting issues, severity changes, and regressions of issues once fixed."""
    now_found, before = await findings_by_key(session, current), await findings_by_key(session, baseline)
    new_keys = [key for key in now_found if key not in before]
    regressed = await fixed_before(session, current, new_keys)
    persisting = [key for key in now_found if key in before]
    changed = [key for key in persisting if now_found[key].severity != before[key].severity]
    return {
        "assessment": {"id": str(current.id), "number": current.number},
        "baseline": {"id": str(baseline.id), "number": baseline.number},
        "new": [brief(now_found[key]) for key in new_keys],
        "resolved": [brief(f) for key, f in before.items() if key not in now_found],
        "persisting": [brief(now_found[key]) for key in persisting],
        "regressions": [brief(now_found[key]) for key in new_keys if key in regressed],
        "severity_changes": [{**brief(now_found[key]), "previous_severity": before[key].severity} for key in changed],
        "risk_change": round(
            sum(f.risk_score for f in now_found.values()) - sum(f.risk_score for f in before.values()), 1
        ),
    }


async def compare(
    session: AsyncSession, principal: Principal, assessment_id: uuid.UUID, other_id: uuid.UUID | None = None
) -> dict[str, Any]:
    current = await get(session, principal, assessment_id)
    baseline = await get(session, principal, other_id) if other_id else await previous_for(session, current)
    if baseline is None:
        raise NotFoundError("there is no earlier completed assessment of this target to compare with")
    return await compare_assessments(session, current, baseline)


async def sync_catalog(session: AsyncSession) -> int:
    """Writes the built-in suites and tests to the catalog tables. Run by the migrate step."""
    for item in SUITES:
        await session.execute(
            insert(TestSuite)
            .values(
                id=item.id,
                name=item.name,
                category=item.category.value,
                description=item.description,
            )
            .on_conflict_do_update(index_elements=["id"], set_={"name": item.name, "description": item.description})
        )
    checks = all_checks()
    for check in checks:
        suite_id = next(s.id for s in SUITES if s.category is check.category)
        values = {"suite_id": suite_id, "version": check.version, "name": check.name, "definition": check.describe()}
        await session.execute(
            insert(SecurityTest).values(id=check.id, **values).on_conflict_do_update(index_elements=["id"], set_=values)
        )
    return len(checks)


async def mark_job(
    session: AsyncSession,
    assessment_id: uuid.UUID,
    status: JobStatus,
    *,
    task_id: str | None = None,
    error: str | None = None,
) -> None:
    job = await session.scalar(
        select(AssessmentJob)
        .where(AssessmentJob.assessment_id == assessment_id)
        .order_by(AssessmentJob.enqueued_at.desc())
        .limit(1)
    )
    if job is None:
        return
    job.status = status.value
    job.task_id = task_id or job.task_id
    job.error = error
    if status is JobStatus.RUNNING:
        job.attempts += 1
        job.started_at = now()
    elif status in (JobStatus.SUCCEEDED, JobStatus.FAILED):
        job.finished_at = now()


def deadline(seconds: int) -> Any:
    return now() + timedelta(seconds=seconds)
