"""The organization at a glance: posture, open risk and recent work, scoped to what the caller may see."""

from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.permissions import Permission, allows
from agentsec.auth.principal import Principal
from agentsec.db.models import Assessment, AuditEvent, Finding, Project, Retest
from agentsec.domains.common import latest_findings, project_filter
from agentsec.domains.states import AssessmentStatus, FindingStatus

OPEN = (FindingStatus.OPEN.value, FindingStatus.ACKNOWLEDGED.value, FindingStatus.IN_PROGRESS.value)
RESOLVED = (FindingStatus.FIXED.value, FindingStatus.RETESTED.value, FindingStatus.CLOSED.value)
TREND_POINTS = 12
RECENT = 8


async def count(session: AsyncSession, query: Select[Any]) -> int:
    return await session.scalar(select(func.count()).select_from(query.subquery())) or 0


async def totals(session: AsyncSession, principal: Principal) -> dict[str, int]:
    row = latest_findings(principal)
    issues = select(row.id)
    return {
        "projects": await count(
            session, select(Project.id).where(Project.deleted_at.is_(None), project_filter(principal, Project.id))
        ),
        "assessments": await count(
            session,
            select(Assessment.id).where(
                Assessment.status == AssessmentStatus.COMPLETED.value, project_filter(principal, Assessment.project_id)
            ),
        ),
        "open_findings": await count(session, issues.where(row.status.in_(OPEN))),
        "critical_high": await count(
            session, issues.where(row.status.in_(OPEN), row.severity.in_(("critical", "high")))
        ),
        "resolved": await count(session, issues.where(row.status.in_(RESOLVED))),
    }


async def trend(session: AsyncSession, principal: Principal) -> list[dict[str, Any]]:
    rows = await session.execute(
        select(
            Assessment.id,
            Assessment.number,
            Assessment.name,
            Assessment.finished_at,
            func.count(Finding.id),
            func.coalesce(func.sum(Finding.risk_score), 0),
        )
        .outerjoin(Finding, Finding.assessment_id == Assessment.id)
        .where(
            Assessment.status == AssessmentStatus.COMPLETED.value,
            Assessment.kind == "assessment",
            project_filter(principal, Assessment.project_id),
        )
        .group_by(Assessment.id)
        .order_by(Assessment.finished_at.desc())
        .limit(TREND_POINTS)
    )
    points = [
        {"id": str(i), "number": n, "name": name, "finished_at": done, "findings": total, "risk": round(risk, 1)}
        for i, n, name, done, total, risk in rows.all()
    ]
    return list(reversed(points))


async def summary(session: AsyncSession, principal: Principal) -> dict[str, Any]:
    recent = await session.scalars(
        select(Assessment)
        .where(project_filter(principal, Assessment.project_id))
        .order_by(Assessment.created_at.desc())
        .limit(RECENT)
    )
    activity: list[Any] = []
    if allows(principal.role, Permission.AUDIT_READ):
        activity = list(await session.scalars(select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(RECENT)))
    return {
        "totals": await totals(session, principal),
        "trend": await trend(session, principal),
        "recent_assessments": list(recent),
        "activity": activity,
    }


async def retest_queue(session: AsyncSession, principal: Principal) -> list[dict[str, Any]]:
    rows = await session.execute(
        select(Retest, Finding.title, Finding.severity, Finding.status, Finding.project_id)
        .join(Finding, Finding.id == Retest.finding_id)
        .where(project_filter(principal, Finding.project_id))
        .order_by(Retest.created_at.desc())
        .limit(100)
    )
    return [
        {
            "id": r.id,
            "finding_id": r.finding_id,
            "assessment_id": r.assessment_id,
            "status": r.status,
            "outcome": r.outcome,
            "comparison": r.comparison,
            "created_at": r.created_at,
            "completed_at": r.completed_at,
            "title": title,
            "severity": severity,
            "finding_status": status,
            "project_id": project_id,
        }
        for r, title, severity, status, project_id in rows.all()
    ]
