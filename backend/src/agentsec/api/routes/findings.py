"""Findings: triage, assignment, comments, evidence, history and retests."""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Query, status

from agentsec.api.deps import Ctx
from agentsec.api.schemas import (
    ActionOut,
    AssignIn,
    CommentIn,
    CommentOut,
    EvidenceOut,
    FindingDetailOut,
    FindingOut,
    FindingQuery,
    PageOut,
    RetestOut,
    TransitionIn,
    page_of,
)
from agentsec.domains import findings
from agentsec.domains.common import PageRequest
from agentsec.domains.findings import FindingFilter

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=PageOut[FindingOut])
async def list_findings(ctx: Ctx, query: Annotated[FindingQuery, Query()]) -> Any:
    filters = FindingFilter(
        query.project_id,
        query.assessment_id,
        query.status.value if query.status else None,
        query.severity.value if query.severity else None,
        query.category,
    )
    async with ctx.session() as session:
        page = await findings.list_findings(session, ctx.principal, filters, PageRequest(query.limit, query.offset))
        return page_of(FindingOut, page)


@router.get("/{finding_id}", response_model=FindingDetailOut)
async def get(finding_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await findings.get_finding(session, ctx.principal, finding_id)


@router.post("/{finding_id}/status", response_model=FindingDetailOut)
async def transition(finding_id: uuid.UUID, body: TransitionIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await findings.transition(
            session, ctx.principal, finding_id, body.status, body.note, body.accepted_until
        )


@router.post("/{finding_id}/assignment", response_model=FindingDetailOut)
async def assign(finding_id: uuid.UUID, body: AssignIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await findings.assign(session, ctx.principal, finding_id, body.assignee_id, body.due_date)


@router.get("/{finding_id}/comments", response_model=list[CommentOut])
async def comments(finding_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await findings.comments(session, ctx.principal, finding_id)


@router.post("/{finding_id}/comments", status_code=status.HTTP_201_CREATED, response_model=CommentOut)
async def add_comment(finding_id: uuid.UUID, body: CommentIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await findings.add_comment(session, ctx.principal, finding_id, body.body)


@router.get("/{finding_id}/evidence", response_model=list[EvidenceOut])
async def evidence(finding_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await findings.evidence(session, ctx.principal, finding_id)


@router.get("/{finding_id}/remediation", response_model=list[ActionOut])
async def history(finding_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await findings.history(session, ctx.principal, finding_id)


@router.get("/{finding_id}/retests", response_model=list[RetestOut])
async def retests(finding_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await findings.retests(session, ctx.principal, finding_id)


@router.post("/{finding_id}/retest", status_code=status.HTTP_201_CREATED, response_model=RetestOut)
async def retest(finding_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        created = await findings.request_retest(session, ctx.principal, finding_id)
    ctx.dispatch.assessment(ctx.principal.organization_id, created.assessment_id)
    return created
