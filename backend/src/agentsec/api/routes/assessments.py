"""Assessments: queue, follow, cancel, compare. The worker does the testing."""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Header, Query, Response, status

from agentsec.api.deps import Ctx
from agentsec.api.schemas import AssessmentIn, AssessmentOut, ExecutionOut, FindingOut, PageOut, page_of
from agentsec.domains import assessments, findings
from agentsec.domains.common import PageRequest
from agentsec.domains.findings import FindingFilter

router = APIRouter(tags=["assessments"])
IdempotencyKey = Annotated[str | None, Header(alias="Idempotency-Key", max_length=128)]


@router.post("/projects/{project_id}/assessments", status_code=status.HTTP_201_CREATED, response_model=AssessmentOut)
async def create(
    project_id: uuid.UUID, body: AssessmentIn, response: Response, ctx: Ctx, idempotency_key: IdempotencyKey = None
) -> Any:
    request = assessments.NewAssessment(
        name=body.name,
        target_id=body.target_id,
        suites=body.suites,
        check_ids=body.check_ids,
        idempotency_key=idempotency_key,
    )
    async with ctx.session() as session:
        assessment, created = await assessments.create(session, ctx.principal, project_id, request)
    # Queued only after the commit, so a worker never looks for a row that is not there yet.
    if created:
        ctx.dispatch.assessment(assessment.organization_id, assessment.id)
    else:
        response.status_code = status.HTTP_200_OK
    return assessment


@router.get("/projects/{project_id}/assessments", response_model=PageOut[AssessmentOut])
async def list_for_project(
    project_id: uuid.UUID, ctx: Ctx, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)
) -> Any:
    async with ctx.session() as session:
        page = await assessments.list_for_project(session, ctx.principal, project_id, PageRequest(limit, offset))
        return page_of(AssessmentOut, page)


@router.get("/assessments/{assessment_id}", response_model=AssessmentOut)
async def get(assessment_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await assessments.get(session, ctx.principal, assessment_id)


@router.get("/assessments/{assessment_id}/progress")
async def progress(assessment_id: uuid.UUID, ctx: Ctx) -> dict[str, Any]:
    async with ctx.session() as session:
        assessment = await assessments.get(session, ctx.principal, assessment_id)
        return {"status": assessment.status, **await assessments.progress(session, assessment)}


@router.post("/assessments/{assessment_id}/cancel", response_model=AssessmentOut)
async def cancel(assessment_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await assessments.cancel(session, ctx.principal, assessment_id)


@router.get("/assessments/{assessment_id}/executions", response_model=PageOut[ExecutionOut])
async def executions(
    assessment_id: uuid.UUID,
    ctx: Ctx,
    status_filter: str | None = Query(None, alias="status"),
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> Any:
    async with ctx.session() as session:
        page = await assessments.executions(
            session, ctx.principal, assessment_id, PageRequest(limit, offset), status_filter
        )
        return page_of(ExecutionOut, page)


@router.get("/assessments/{assessment_id}/findings", response_model=PageOut[FindingOut])
async def assessment_findings(
    assessment_id: uuid.UUID, ctx: Ctx, limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0)
) -> Any:
    async with ctx.session() as session:
        page = await findings.list_findings(
            session, ctx.principal, FindingFilter(assessment_id=assessment_id), PageRequest(limit, offset)
        )
        return page_of(FindingOut, page)


@router.get("/assessments/{assessment_id}/comparison")
async def comparison(assessment_id: uuid.UUID, ctx: Ctx, baseline: uuid.UUID | None = None) -> dict[str, Any]:
    async with ctx.session() as session:
        return await assessments.compare(session, ctx.principal, assessment_id, baseline)
