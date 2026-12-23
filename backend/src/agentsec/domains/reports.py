"""Reports: requested by a person, rendered by a worker, stored with their digest.

A report that carries raw evidence needs the evidence permission both to
request and to download, and every download is audited.
"""

import hashlib
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.permissions import Permission
from agentsec.auth.principal import Principal
from agentsec.core.errors import InvalidInputError, NotFoundError
from agentsec.db.models import (
    ApplicationAsset,
    Assessment,
    AssessmentScope,
    Finding,
    FindingEvidence,
    Organization,
    Project,
    Report,
    Retest,
    TestExecution,
)
from agentsec.domains import assessments
from agentsec.domains.common import Page, PageRequest, audit, get_owned, now, paginate, project_filter
from agentsec.domains.states import AssessmentKind, ReportFormat, ReportKind, ReportStatus
from agentsec.domains.threats import latest_model, threats_of
from agentsec.reporting import MEDIA_TYPES, render
from agentsec.reporting.content import ReportData

FINDING_FIELDS = (
    "check_id",
    "category",
    "title",
    "description",
    "affected_component",
    "severity",
    "risk_score",
    "risk",
    "cvss",
    "confidence",
    "classification",
    "reproduction_steps",
    "expected_behavior",
    "actual_behavior",
    "business_impact",
    "remediation",
    "frameworks",
    "status",
)
EVIDENCE_FIELDS = ("request", "response", "detection", "verification", "sha256")


@dataclass(frozen=True)
class ReportRequest:
    kind: ReportKind = ReportKind.TECHNICAL
    format: ReportFormat = ReportFormat.PDF
    include_evidence: bool = False


@dataclass(frozen=True)
class Download:
    content: bytes
    media_type: str
    filename: str


def stamp(value: datetime | None) -> str | None:
    return value.strftime("%d %b %Y %H:%M UTC") if value else None


async def request_report(
    session: AsyncSession, principal: Principal, assessment_id: uuid.UUID, request: ReportRequest
) -> Report:
    assessment = await assessments.get(session, principal, assessment_id)
    principal.require(Permission.REPORTS_GENERATE)
    if request.include_evidence:
        principal.require(Permission.EVIDENCE_READ)
    if assessment.status not in {s.value for s in assessments.TERMINAL}:
        raise InvalidInputError("a report can be generated once the assessment has finished")
    report = Report(
        organization_id=assessment.organization_id,
        project_id=assessment.project_id,
        assessment_id=assessment.id,
        kind=request.kind.value,
        format=request.format.value,
        options={"include_evidence": request.include_evidence},
        generated_by=principal.user_id,
    )
    session.add(report)
    await session.flush()
    await audit(
        session,
        principal,
        "report.requested",
        target=("report", report.id),
        project_id=report.project_id,
        details={"kind": report.kind, "format": report.format, "include_evidence": request.include_evidence},
    )
    return report


def assessment_facts(assessment: Assessment) -> dict[str, Any]:
    target = assessment.target_snapshot
    return {
        "id": str(assessment.id),
        "number": assessment.number,
        "name": assessment.name,
        "kind": assessment.kind,
        "status": assessment.status,
        "started_at": stamp(assessment.started_at),
        "finished_at": stamp(assessment.finished_at),
        "requests_used": assessment.requests_used,
        "suites": assessment.suites,
        "check_ids": assessment.check_ids,
        "target": {key: target.get(key) for key in ("name", "adapter", "environment", "version")},
    }


async def asset_rows(session: AsyncSession, project_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = list(
        await session.scalars(
            select(ApplicationAsset).where(
                ApplicationAsset.project_id == project_id, ApplicationAsset.deleted_at.is_(None)
            )
        )
    )
    names = {str(a.id): a.name for a in rows}
    return [
        {"kind": a.kind, "name": a.name, "connects_to": [names.get(str(i), str(i)) for i in a.connects_to]}
        for a in rows
    ]


async def threat_rows(session: AsyncSession, project_id: uuid.UUID) -> list[dict[str, Any]]:
    model = await latest_model(session, project_id)
    if model is None:
        return []
    fields = (
        "code",
        "category",
        "title",
        "affected_asset",
        "likelihood",
        "impact_level",
        "status",
        "recommended_tests",
        "frameworks",
    )
    return [{name: getattr(t, name) for name in fields} for t in await threats_of(session, model.id)]


async def execution_rows(session: AsyncSession, assessment_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = await session.execute(
        select(TestExecution.check_id, TestExecution.category, TestExecution.status, TestExecution.skip_reason).where(
            TestExecution.assessment_id == assessment_id
        )
    )
    return [dict(row._mapping) for row in rows]


async def evidence_by_finding(session: AsyncSession, finding_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[Any]]:
    grouped: dict[uuid.UUID, list[Any]] = defaultdict(list)
    rows = await session.scalars(
        select(FindingEvidence).where(FindingEvidence.finding_id.in_(finding_ids)).order_by(FindingEvidence.captured_at)
    )
    for item in rows:
        entry = {name: getattr(item, name) for name in EVIDENCE_FIELDS}
        grouped[item.finding_id].append({**entry, "captured_at": stamp(item.captured_at)})
    return grouped


async def finding_rows(session: AsyncSession, assessment_id: uuid.UUID, with_evidence: bool) -> list[dict[str, Any]]:
    findings = list(await session.scalars(select(Finding).where(Finding.assessment_id == assessment_id)))
    evidence = await evidence_by_finding(session, [f.id for f in findings]) if with_evidence else {}
    return [
        {**{name: getattr(f, name) for name in FINDING_FIELDS}, "evidence": evidence.get(f.id, [])} for f in findings
    ]


async def retest_rows(session: AsyncSession, assessment: Assessment) -> list[dict[str, Any]]:
    finding_ids = select(Finding.id).where(Finding.assessment_id == assessment.id)
    rows = await session.execute(
        select(Retest, Finding.title)
        .join(Finding, Finding.id == Retest.finding_id)
        .where(or_(Retest.assessment_id == assessment.id, Retest.finding_id.in_(finding_ids)))
        .order_by(Retest.created_at)
    )
    return [
        {"finding": title, "status": r.status, "outcome": r.outcome, "completed_at": stamp(r.completed_at)}
        for r, title in rows.all()
    ]


async def comparison_for(session: AsyncSession, assessment: Assessment) -> dict[str, Any] | None:
    if assessment.kind != AssessmentKind.ASSESSMENT.value:
        return None
    baseline = await assessments.previous_for(session, assessment)
    return await assessments.compare_assessments(session, assessment, baseline) if baseline else None


async def load_data(session: AsyncSession, assessment: Assessment, include_evidence: bool) -> ReportData:
    """Everything a report shows, read in one transaction so the parts agree with each other."""
    organization = await get_owned(session, Organization, assessment.organization_id, "organization")
    project = await get_owned(session, Project, assessment.project_id, "project")
    scope = await get_owned(session, AssessmentScope, assessment.scope_id, "scope")
    return ReportData(
        organization={"name": organization.name, "branding": organization.settings.get("branding") or {}},
        project={
            "name": project.name,
            "description": project.description,
            "business_criticality": project.business_criticality,
            "data_sensitivity": project.data_sensitivity,
        },
        assessment=assessment_facts(assessment),
        scope={
            "version": scope.version,
            "rules": scope.rules,
            "authorization_statement": scope.authorization_statement,
            "authorized_at": stamp(scope.authorized_at),
        },
        generated_at=stamp(now()) or "",
        assets=await asset_rows(session, project.id),
        threats=await threat_rows(session, project.id),
        executions=await execution_rows(session, assessment.id),
        findings=await finding_rows(session, assessment.id, include_evidence),
        retests=await retest_rows(session, assessment),
        comparison=await comparison_for(session, assessment),
        include_evidence=include_evidence,
    )


async def generate(session: AsyncSession, report_id: uuid.UUID) -> Report:
    """Worker side: renders a queued report and stores it. Running it twice gives the same stored state."""
    report = await get_owned(session, Report, report_id, "report")
    if report.status != ReportStatus.QUEUED.value:
        return report
    assessment = await get_owned(session, Assessment, report.assessment_id, "assessment")
    data = await load_data(session, assessment, bool(report.options.get("include_evidence")))
    rendered = render(data, ReportKind(report.kind), ReportFormat(report.format))
    report.content = rendered.content
    report.size_bytes = len(rendered.content)
    report.sha256 = hashlib.sha256(rendered.content).hexdigest()
    report.status = ReportStatus.COMPLETED.value
    report.completed_at = now()
    return report


async def mark_failed(session: AsyncSession, report_id: uuid.UUID, reason: str) -> None:
    report = await session.get(Report, report_id)
    if report is not None:
        report.status, report.error, report.completed_at = ReportStatus.FAILED.value, reason[:500], now()


async def list_reports(
    session: AsyncSession, principal: Principal, page: PageRequest, assessment_id: uuid.UUID | None = None
) -> Page[Report]:
    query = select(Report).where(project_filter(principal, Report.project_id))
    if assessment_id:
        query = query.where(Report.assessment_id == assessment_id)
    return await paginate(session, query.order_by(Report.created_at.desc()), page)


async def get_report(session: AsyncSession, principal: Principal, report_id: uuid.UUID) -> Report:
    report = await get_owned(session, Report, report_id, "report")
    if not principal.can_see_project(report.project_id):
        raise NotFoundError("report not found")
    return report


async def download(session: AsyncSession, principal: Principal, report_id: uuid.UUID) -> Download:
    report = await get_report(session, principal, report_id)
    if report.options.get("include_evidence"):
        principal.require(Permission.EVIDENCE_READ)
    if report.status != ReportStatus.COMPLETED.value:
        raise InvalidInputError("the report is not ready yet")
    content = await session.scalar(select(Report.content).where(Report.id == report.id))
    output = ReportFormat(report.format)
    await audit(session, principal, "report.downloaded", target=("report", report.id), project_id=report.project_id)
    return Download(content or b"", MEDIA_TYPES[output], f"agentsec-{report.kind}-{report.id}.{output.value}")
