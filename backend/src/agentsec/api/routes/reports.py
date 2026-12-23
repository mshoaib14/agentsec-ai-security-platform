"""Reports: request one, follow it, download it."""

import uuid
from typing import Any

from fastapi import APIRouter, Query, Response, status

from agentsec.api.deps import Ctx
from agentsec.api.schemas import PageOut, ReportIn, ReportOut, page_of
from agentsec.domains import reports
from agentsec.domains.common import PageRequest
from agentsec.domains.reports import ReportRequest

router = APIRouter(tags=["reports"])
# Downloaded HTML reports open in a browser; they may style themselves but never run scripts.
HTML_POLICY = "default-src 'none'; style-src 'unsafe-inline'; sandbox"


@router.post("/assessments/{assessment_id}/reports", status_code=status.HTTP_202_ACCEPTED, response_model=ReportOut)
async def request_report(assessment_id: uuid.UUID, body: ReportIn, ctx: Ctx) -> Any:
    request = ReportRequest(body.kind, body.format, body.include_evidence)
    async with ctx.session() as session:
        report = await reports.request_report(session, ctx.principal, assessment_id, request)
    ctx.dispatch.report(report.organization_id, report.id)
    return report


@router.get("/reports", response_model=PageOut[ReportOut])
async def list_reports(
    ctx: Ctx, assessment_id: uuid.UUID | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)
) -> Any:
    async with ctx.session() as session:
        page = await reports.list_reports(session, ctx.principal, PageRequest(limit, offset), assessment_id)
        return page_of(ReportOut, page)


@router.get("/reports/{report_id}", response_model=ReportOut)
async def get(report_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await reports.get_report(session, ctx.principal, report_id)


@router.get("/reports/{report_id}/download")
async def download(report_id: uuid.UUID, ctx: Ctx) -> Response:
    async with ctx.session() as session:
        found = await reports.download(session, ctx.principal, report_id)
    headers = {"Content-Disposition": f'attachment; filename="{found.filename}"'}
    if found.media_type.startswith("text/html"):
        headers["Content-Security-Policy"] = HTML_POLICY
    return Response(found.content, media_type=found.media_type, headers=headers)
