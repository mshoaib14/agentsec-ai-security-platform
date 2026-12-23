"""Dashboard summary and the organization-wide retest queue."""

from typing import Any

from fastapi import APIRouter

from agentsec.api.deps import Ctx
from agentsec.api.schemas import AssessmentOut, AuditOut
from agentsec.domains import dashboard

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard")
async def summary(ctx: Ctx) -> dict[str, Any]:
    async with ctx.session() as session:
        data = await dashboard.summary(session, ctx.principal)
        data["recent_assessments"] = [AssessmentOut.model_validate(a) for a in data["recent_assessments"]]
        data["activity"] = [AuditOut.model_validate(a) for a in data["activity"]]
        return data


@router.get("/retests")
async def retests(ctx: Ctx) -> list[dict[str, Any]]:
    async with ctx.session() as session:
        return await dashboard.retest_queue(session, ctx.principal)
