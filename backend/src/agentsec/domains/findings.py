"""Findings and their lifecycle: triage, assignment, comments, evidence access and retests.

Every change is written to the finding's history (append-only). A retest is
the only way a fixed finding becomes verified.
"""

import uuid
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.permissions import Permission
from agentsec.auth.principal import Principal
from agentsec.core.errors import InvalidInputError, NotFoundError
from agentsec.db.models import Assessment, Finding, FindingComment, FindingEvidence, RemediationAction, Retest
from agentsec.domains import assessments
from agentsec.domains.common import Page, PageRequest, audit, get_owned, latest_findings, paginate, visible_project
from agentsec.domains.states import FINDING_TRANSITIONS, AssessmentKind, FindingStatus

MIN_JUSTIFICATION = 20
SYSTEM_ONLY = frozenset({FindingStatus.RETESTED})
RETESTABLE = frozenset({FindingStatus.FIXED, FindingStatus.CLOSED})


@dataclass(frozen=True)
class FindingFilter:
    project_id: uuid.UUID | None = None
    assessment_id: uuid.UUID | None = None
    status: str | None = None
    severity: str | None = None
    category: str | None = None


def filtered(query: Select[Finding], model: Any, filters: FindingFilter) -> Select[Finding]:
    conditions = {
        "project_id": filters.project_id,
        "assessment_id": filters.assessment_id,
        "status": filters.status,
        "severity": filters.severity,
        "category": filters.category,
    }
    for name, value in conditions.items():
        if value is not None:
            query = query.where(getattr(model, name) == value)
    return query


async def list_findings(
    session: AsyncSession, principal: Principal, filters: FindingFilter, page: PageRequest
) -> Page[Finding]:
    """Within one assessment, every finding. Across a project, the latest observation of each issue."""
    if filters.project_id:
        await visible_project(session, principal, filters.project_id)
    if filters.assessment_id:
        await assessments.get(session, principal, filters.assessment_id)
        query = filtered(select(Finding), Finding, filters)
        return await paginate(session, query.order_by(Finding.risk_score.desc()), page)
    row = latest_findings(principal)
    query = filtered(select(row), row, filters)
    return await paginate(session, query.order_by(row.risk_score.desc(), row.check_id), page)


async def get_finding(session: AsyncSession, principal: Principal, finding_id: uuid.UUID) -> Finding:
    finding = await get_owned(session, Finding, finding_id, "finding")
    if not principal.can_see_project(finding.project_id):
        raise NotFoundError("finding not found")
    return finding


@dataclass(frozen=True)
class Entry:
    """One line of a finding's history."""

    action: str
    before: str | None = None
    note: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


def record(session: AsyncSession, principal: Principal, finding: Finding, entry: Entry) -> None:
    session.add(
        RemediationAction(
            organization_id=finding.organization_id,
            finding_id=finding.id,
            action=entry.action,
            from_status=entry.before,
            to_status=finding.status,
            actor_id=principal.user_id,
            note=entry.note,
            details=entry.details,
        )
    )


def check_justification(target: FindingStatus, note: str | None, principal: Principal) -> None:
    if target is FindingStatus.RISK_ACCEPTED:
        principal.require(Permission.RISK_ACCEPT)
    if (
        target in (FindingStatus.RISK_ACCEPTED, FindingStatus.FALSE_POSITIVE)
        and len((note or "").strip()) < MIN_JUSTIFICATION
    ):
        raise InvalidInputError("explain why, in at least a sentence; it stays in the finding's history")


async def transition(
    session: AsyncSession,
    principal: Principal,
    finding_id: uuid.UUID,
    target: FindingStatus,
    note: str | None = None,
    accepted_until: date | None = None,
) -> Finding:
    finding = await get_finding(session, principal, finding_id)
    principal.require(Permission.FINDINGS_TRIAGE)
    if target in SYSTEM_ONLY:
        raise InvalidInputError("a finding becomes retested only through a retest")
    current = FindingStatus(finding.status)
    FINDING_TRANSITIONS.check(current, target)
    check_justification(target, note, principal)
    finding.status = target.value
    if target is FindingStatus.RISK_ACCEPTED:
        finding.resolution = {
            "accepted_by": str(principal.subject_id),
            "reason": note,
            "until": accepted_until.isoformat() if accepted_until else None,
        }
    record(session, principal, finding, Entry("status_changed", current.value, note))
    await audit(
        session,
        principal,
        "finding.status_changed",
        target=("finding", finding_id),
        project_id=finding.project_id,
        details={"from": current.value, "to": target.value},
    )
    return finding


async def assign(
    session: AsyncSession,
    principal: Principal,
    finding_id: uuid.UUID,
    assignee_id: uuid.UUID | None,
    due_date: date | None,
) -> Finding:
    finding = await get_finding(session, principal, finding_id)
    principal.require(Permission.FINDINGS_TRIAGE)
    finding.assignee_id, finding.due_date = assignee_id, due_date
    details = {
        "assignee_id": str(assignee_id) if assignee_id else None,
        "due_date": due_date.isoformat() if due_date else None,
    }
    record(session, principal, finding, Entry("assigned", finding.status, details=details))
    return finding


async def add_comment(session: AsyncSession, principal: Principal, finding_id: uuid.UUID, body: str) -> FindingComment:
    finding = await get_finding(session, principal, finding_id)
    principal.require(Permission.FINDINGS_TRIAGE)
    comment = FindingComment(
        organization_id=finding.organization_id, finding_id=finding.id, author_id=principal.user_id, body=body.strip()
    )
    session.add(comment)
    await session.flush()
    return comment


async def comments(session: AsyncSession, principal: Principal, finding_id: uuid.UUID) -> list[FindingComment]:
    await get_finding(session, principal, finding_id)
    query = select(FindingComment).where(FindingComment.finding_id == finding_id).order_by(FindingComment.created_at)
    return list((await session.scalars(query)).all())


async def history(session: AsyncSession, principal: Principal, finding_id: uuid.UUID) -> list[RemediationAction]:
    await get_finding(session, principal, finding_id)
    query = select(RemediationAction).where(RemediationAction.finding_id == finding_id)
    return list((await session.scalars(query.order_by(RemediationAction.created_at))).all())


async def evidence(session: AsyncSession, principal: Principal, finding_id: uuid.UUID) -> list[FindingEvidence]:
    """Evidence can hold the target's responses, so reading it needs its own permission and is audited."""
    finding = await get_finding(session, principal, finding_id)
    principal.require(Permission.EVIDENCE_READ)
    rows = await session.scalars(
        select(FindingEvidence).where(FindingEvidence.finding_id == finding_id).order_by(FindingEvidence.captured_at)
    )
    await audit(session, principal, "evidence.viewed", target=("finding", finding_id), project_id=finding.project_id)
    return list(rows.all())


async def request_retest(session: AsyncSession, principal: Principal, finding_id: uuid.UUID) -> Retest:
    finding = await get_finding(session, principal, finding_id)
    principal.require(Permission.ASSESSMENTS_RUN)
    if FindingStatus(finding.status) not in RETESTABLE:
        raise InvalidInputError("mark the finding fixed before asking for a retest")
    if finding.check_id.startswith("IMPORT-"):
        raise InvalidInputError("imported findings have no AgentSec test to rerun; run an assessment instead")
    origin = await session.get(Assessment, finding.assessment_id)
    if origin is None:
        raise NotFoundError("the finding's assessment is missing")
    retest_run, _ = await assessments.create(
        session,
        principal,
        finding.project_id,
        assessments.NewAssessment(
            name=f"Retest: {finding.title}"[:200],
            target_id=origin.target_id,
            check_ids=[finding.check_id],
            kind=AssessmentKind.RETEST,
            previous_assessment_id=origin.id,
        ),
    )
    retest = Retest(
        organization_id=finding.organization_id,
        finding_id=finding.id,
        assessment_id=retest_run.id,
        requested_by=principal.user_id,
    )
    session.add(retest)
    await session.flush()
    details = {"assessment_id": str(retest_run.id)}
    record(session, principal, finding, Entry("retest_requested", finding.status, details=details))
    return retest


async def retests(session: AsyncSession, principal: Principal, finding_id: uuid.UUID) -> list[Retest]:
    await get_finding(session, principal, finding_id)
    query = select(Retest).where(Retest.finding_id == finding_id).order_by(Retest.created_at.desc())
    return list((await session.scalars(query)).all())
