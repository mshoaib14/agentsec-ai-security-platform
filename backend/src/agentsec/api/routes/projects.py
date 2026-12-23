"""Projects and what they describe: components, targets, scope, threat model, demo lab and imports."""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Query, Request, status

from agentsec.api.deps import Ctx
from agentsec.api.schemas import (
    AssessmentOut,
    AssetIn,
    AssetOut,
    DemoFixIn,
    DemoIn,
    PageOut,
    ProjectIn,
    ProjectOut,
    ProjectPatch,
    ScopeIn,
    ScopeOut,
    TargetIn,
    TargetOut,
    ThreatModelOut,
    ThreatOut,
    ThreatPatch,
    ValidateIn,
    page_of,
)
from agentsec.domains import imports, projects, threats
from agentsec.domains.common import PageRequest, visible_project
from agentsec.security_engine.adapters.registry import build_adapter
from agentsec.security_engine.policies import parse_scope
from agentsec.security_engine.runner import adapter_context

router = APIRouter(prefix="/projects", tags=["projects"])


@router.get("", response_model=PageOut[ProjectOut])
async def list_projects(ctx: Ctx, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)) -> Any:
    async with ctx.session() as session:
        return page_of(ProjectOut, await projects.list_projects(session, ctx.principal, PageRequest(limit, offset)))


@router.post("", status_code=status.HTTP_201_CREATED, response_model=ProjectOut)
async def create_project(body: ProjectIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.create_project(session, ctx.principal, body.model_dump())


@router.get("/{project_id}", response_model=ProjectOut)
async def get_project(project_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await visible_project(session, ctx.principal, project_id)


@router.patch("/{project_id}", response_model=ProjectOut)
async def update_project(project_id: uuid.UUID, body: ProjectPatch, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.update_project(session, ctx.principal, project_id, body.model_dump(exclude_unset=True))


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(project_id: uuid.UUID, ctx: Ctx) -> None:
    async with ctx.session() as session:
        await projects.delete_project(session, ctx.principal, project_id)


@router.post("/{project_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def add_member(project_id: uuid.UUID, user_id: uuid.UUID, ctx: Ctx) -> None:
    async with ctx.session() as session:
        await projects.add_project_member(session, ctx.principal, project_id, user_id)


@router.get("/{project_id}/assets", response_model=list[AssetOut])
async def list_assets(project_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.list_assets(session, ctx.principal, project_id)


@router.post("/{project_id}/assets", status_code=status.HTTP_201_CREATED, response_model=AssetOut)
async def create_asset(project_id: uuid.UUID, body: AssetIn, ctx: Ctx) -> Any:
    data = body.model_dump(mode="json")
    async with ctx.session() as session:
        return await projects.save_asset(session, ctx.principal, project_id, data)


@router.put("/{project_id}/assets/{asset_id}", response_model=AssetOut)
async def update_asset(project_id: uuid.UUID, asset_id: uuid.UUID, body: AssetIn, ctx: Ctx) -> Any:
    data = body.model_dump(mode="json")
    async with ctx.session() as session:
        return await projects.save_asset(session, ctx.principal, project_id, data, asset_id)


@router.delete("/{project_id}/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(project_id: uuid.UUID, asset_id: uuid.UUID, ctx: Ctx) -> None:
    async with ctx.session() as session:
        await projects.delete_asset(session, ctx.principal, project_id, asset_id)


@router.get("/{project_id}/targets", response_model=list[TargetOut])
async def list_targets(project_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.list_targets(session, ctx.principal, project_id)


@router.post("/{project_id}/targets", status_code=status.HTTP_201_CREATED, response_model=TargetOut)
async def create_target(project_id: uuid.UUID, body: TargetIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.save_target(session, ctx.principal, project_id, body.model_dump(mode="json"))


@router.put("/{project_id}/targets/{target_id}", response_model=TargetOut)
async def update_target(project_id: uuid.UUID, target_id: uuid.UUID, body: TargetIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.save_target(session, ctx.principal, project_id, body.model_dump(mode="json"), target_id)


@router.post("/{project_id}/targets/{target_id}/health")
async def target_health(project_id: uuid.UUID, target_id: uuid.UUID, ctx: Ctx) -> dict[str, Any]:
    """Checks the target answers, within the current scope. Sends one harmless request."""
    async with ctx.session() as session:
        target = await projects.get_target(session, ctx.principal, project_id, target_id)
        rules = parse_scope((await projects.current_scope(session, ctx.principal, project_id)).rules)
    spec = projects.target_spec(target)
    adapter = build_adapter(spec.adapter, spec.config, adapter_context(rules, ctx.state.settings, {}))
    try:
        return {"healthy": await adapter.health(), "simulated": adapter.simulated}
    finally:
        await adapter.aclose()


@router.get("/{project_id}/scope", response_model=ScopeOut)
async def current_scope(project_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.current_scope(session, ctx.principal, project_id)


@router.put("/{project_id}/scope", response_model=ScopeOut)
async def save_scope(project_id: uuid.UUID, body: ScopeIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.save_scope(session, ctx.principal, project_id, body.rules, body.authorization_statement)


@router.get("/{project_id}/scope/versions", response_model=list[ScopeOut])
async def scope_versions(project_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.scope_versions(session, ctx.principal, project_id)


@router.post("/{project_id}/scope/validate")
async def validate_scope(project_id: uuid.UUID, body: ValidateIn, ctx: Ctx) -> dict[str, Any]:
    async with ctx.session() as session:
        return await projects.validate_scope(
            session, ctx.principal, ctx.state.settings, project_id, body.target_id, body.suites
        )


def model_out(found: dict[str, Any]) -> ThreatModelOut:
    model = found["model"]
    return ThreatModelOut(
        id=model.id,
        version=model.version,
        summary=model.summary,
        created_at=model.created_at,
        threats=[ThreatOut.model_validate(t) for t in found["threats"]],
    )


@router.get("/{project_id}/threat-model", response_model=ThreatModelOut)
async def threat_model(project_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return model_out(await threats.current_model(session, ctx.principal, project_id))


@router.post("/{project_id}/threat-model", status_code=status.HTTP_201_CREATED, response_model=ThreatModelOut)
async def generate_threat_model(project_id: uuid.UUID, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        await threats.generate_model(session, ctx.principal, project_id)
        return model_out(await threats.current_model(session, ctx.principal, project_id))


@router.patch("/{project_id}/threats/{threat_id}", response_model=ThreatOut)
async def update_threat(project_id: uuid.UUID, threat_id: uuid.UUID, body: ThreatPatch, ctx: Ctx) -> Any:
    changes = body.model_dump(exclude_unset=True)
    async with ctx.session() as session:
        return await threats.update_threat(session, ctx.principal, project_id, threat_id, changes)


@router.post("/{project_id}/demo", status_code=status.HTTP_201_CREATED, response_model=TargetOut, tags=["demo"])
async def create_demo(project_id: uuid.UUID, body: DemoIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.create_demo(session, ctx.principal, project_id, body.scenario)


@router.post("/{project_id}/demo/fix", response_model=TargetOut, tags=["demo"])
async def demo_fix(project_id: uuid.UUID, body: DemoFixIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await projects.apply_demo_fix(session, ctx.principal, project_id, body.target_id, body.secure)


@router.post(
    "/{project_id}/imports", status_code=status.HTTP_201_CREATED, response_model=AssessmentOut, tags=["integrations"]
)
async def import_results(
    project_id: uuid.UUID,
    request: Request,
    ctx: Ctx,
    source: Annotated[str, Query(pattern="^(garak|promptfoo|evalops|mcp_hub)$")],
    target_id: Annotated[uuid.UUID, Query()],
) -> Any:
    raw = await request.body()
    async with ctx.session() as session:
        return await imports.import_results(session, ctx.principal, project_id, target_id, source, raw)
