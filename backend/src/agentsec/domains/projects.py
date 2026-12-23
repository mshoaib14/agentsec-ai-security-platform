"""Projects and what belongs to them: members, components, targets and the authorized scope."""

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.permissions import Permission
from agentsec.auth.principal import Principal
from agentsec.core.config import Settings
from agentsec.core.errors import AgentSecError, ConflictError, InvalidInputError, NotFoundError
from agentsec.db.models import (
    ApplicationAsset,
    AssessmentScope,
    OrganizationMember,
    Project,
    ProjectMember,
    TargetConfiguration,
)
from agentsec.domains.common import Page, PageRequest, audit, get_owned, now, paginate, project_filter, slugify
from agentsec.domains.common import visible_project as visible
from agentsec.domains.states import Environment
from agentsec.security_engine.adapters.registry import build_adapter, validate_config
from agentsec.security_engine.engine import plan
from agentsec.security_engine.models import Canary, Capability
from agentsec.security_engine.policies import ScopeGuard, parse_scope
from agentsec.security_engine.runner import TargetSpec, adapter_context, run_context, select_checks
from agentsec.security_engine.threat_modeling import AssetKind
from demo_lab.scenarios import SCENARIOS, Scenario

MIN_AUTHORIZATION_LENGTH = 20


async def create_project(session: AsyncSession, principal: Principal, data: dict[str, Any]) -> Project:
    principal.require(Permission.PROJECTS_CREATE)
    project = Project(
        organization_id=principal.organization_id, slug=slugify(data["name"]), created_by=principal.user_id, **data
    )
    session.add(project)
    try:
        await session.flush()
    except IntegrityError as error:
        raise ConflictError("a project with this name already exists") from error
    if principal.user_id:
        session.add(
            ProjectMember(
                organization_id=principal.organization_id,
                project_id=project.id,
                user_id=principal.user_id,
                role=principal.role.value,
            )
        )
    await audit(session, principal, "project.created", target=("project", project.id), project_id=project.id)
    return project


async def list_projects(session: AsyncSession, principal: Principal, page: PageRequest) -> Page[Project]:
    query = select(Project).where(Project.deleted_at.is_(None), project_filter(principal, Project.id))
    return await paginate(session, query.order_by(Project.created_at.desc()), page)


async def update_project(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, changes: dict[str, Any]
) -> Project:
    project = await visible(session, principal, project_id)
    principal.require(Permission.PROJECT_WRITE)
    for name, value in changes.items():
        setattr(project, name, value)
    await audit(
        session,
        principal,
        "project.updated",
        target=("project", project_id),
        project_id=project_id,
        details={"fields": sorted(changes)},
    )
    return project


async def delete_project(session: AsyncSession, principal: Principal, project_id: uuid.UUID) -> None:
    project = await visible(session, principal, project_id)
    principal.require(Permission.ORGANIZATION_MANAGE)
    project.deleted_at = now()
    await audit(session, principal, "project.deleted", target=("project", project_id), project_id=project_id)


async def add_project_member(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, user_id: uuid.UUID
) -> None:
    await visible(session, principal, project_id)
    principal.require(Permission.MEMBERS_MANAGE)
    member = await session.get(OrganizationMember, (principal.organization_id, user_id))
    if member is None:
        raise NotFoundError("that person is not a member of this organization")
    if await session.get(ProjectMember, (project_id, user_id)) is None:
        session.add(
            ProjectMember(
                organization_id=principal.organization_id, project_id=project_id, user_id=user_id, role=member.role
            )
        )
    await audit(session, principal, "project.member_added", target=("user", user_id), project_id=project_id)


async def list_assets(session: AsyncSession, principal: Principal, project_id: uuid.UUID) -> list[ApplicationAsset]:
    await visible(session, principal, project_id)
    query = select(ApplicationAsset).where(
        ApplicationAsset.project_id == project_id, ApplicationAsset.deleted_at.is_(None)
    )
    return list((await session.scalars(query.order_by(ApplicationAsset.created_at))).all())


async def save_asset(
    session: AsyncSession,
    principal: Principal,
    project_id: uuid.UUID,
    data: dict[str, Any],
    asset_id: uuid.UUID | None = None,
) -> ApplicationAsset:
    await visible(session, principal, project_id)
    principal.require(Permission.PROJECT_WRITE)
    AssetKind(data.get("kind", AssetKind.MODEL))
    if asset_id is None:
        asset = ApplicationAsset(organization_id=principal.organization_id, project_id=project_id)
        session.add(asset)
    else:
        asset = await get_owned(session, ApplicationAsset, asset_id, "component")
        asset.updated_at = now()
    for name, value in data.items():
        setattr(asset, name, value)
    await session.flush()
    await audit(session, principal, "asset.saved", target=("asset", asset.id), project_id=project_id)
    return asset


async def delete_asset(session: AsyncSession, principal: Principal, project_id: uuid.UUID, asset_id: uuid.UUID) -> None:
    await visible(session, principal, project_id)
    principal.require(Permission.PROJECT_WRITE)
    asset = await get_owned(session, ApplicationAsset, asset_id, "component")
    asset.deleted_at = now()


def secret_names(config: dict[str, Any], rules: dict[str, Any] | None = None) -> list[str]:
    names = {str(v) for k, v in config.items() if k.endswith("_secret") and v}
    for identity in (rules or {}).get("identities", []):
        if identity.get("credential_secret"):
            names.add(str(identity["credential_secret"]))
    return sorted(names)


async def save_target(
    session: AsyncSession,
    principal: Principal,
    project_id: uuid.UUID,
    data: dict[str, Any],
    target_id: uuid.UUID | None = None,
) -> TargetConfiguration:
    await visible(session, principal, project_id)
    principal.require(Permission.PROJECT_WRITE)
    config = validate_config(data["adapter"], data.get("config", {}))
    canaries = [Canary.model_validate(c).model_dump() for c in data.get("canaries", [])]
    if target_id is None:
        target = TargetConfiguration(organization_id=principal.organization_id, project_id=project_id)
        session.add(target)
    else:
        target = await get_owned(session, TargetConfiguration, target_id, "target")
        target.version += 1
        target.updated_at = now()
    target.name, target.adapter = data["name"], data["adapter"]
    target.environment = Environment(data["environment"]).value
    target.config, target.canaries, target.asset_id = config, canaries, data.get("asset_id")
    target.secret_refs = {"names": secret_names(config)}
    await session.flush()
    await audit(
        session,
        principal,
        "target.saved",
        target=("target", target.id),
        project_id=project_id,
        details={"adapter": target.adapter, "version": target.version},
    )
    return target


async def list_targets(session: AsyncSession, principal: Principal, project_id: uuid.UUID) -> list[TargetConfiguration]:
    await visible(session, principal, project_id)
    query = select(TargetConfiguration).where(
        TargetConfiguration.project_id == project_id, TargetConfiguration.deleted_at.is_(None)
    )
    return list((await session.scalars(query.order_by(TargetConfiguration.created_at))).all())


async def get_target(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, target_id: uuid.UUID
) -> TargetConfiguration:
    await visible(session, principal, project_id)
    target = await get_owned(session, TargetConfiguration, target_id, "target")
    if target.project_id != project_id:
        raise NotFoundError("target not found")
    return target


async def save_scope(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, rules: dict[str, Any], authorization: str
) -> AssessmentScope:
    """Every change is a new version; past assessments keep pointing at the version they ran under."""
    await visible(session, principal, project_id)
    principal.require(Permission.SCOPE_AUTHORIZE)
    if len(authorization.strip()) < MIN_AUTHORIZATION_LENGTH:
        raise InvalidInputError("describe who authorized this testing and on what basis")
    parsed = parse_scope(rules)
    latest = await session.scalar(
        select(func.max(AssessmentScope.version)).where(AssessmentScope.project_id == project_id)
    )
    scope = AssessmentScope(
        organization_id=principal.organization_id,
        project_id=project_id,
        version=(latest or 0) + 1,
        rules=parsed.model_dump(mode="json"),
        authorization_statement=authorization.strip(),
        authorized_by=principal.user_id,
    )
    session.add(scope)
    await session.flush()
    await audit(
        session,
        principal,
        "scope.authorized",
        target=("scope", scope.id),
        project_id=project_id,
        details={"version": scope.version, "production": parsed.allow_production},
    )
    return scope


async def current_scope(session: AsyncSession, principal: Principal, project_id: uuid.UUID) -> AssessmentScope:
    await visible(session, principal, project_id)
    scope = await session.scalar(
        select(AssessmentScope)
        .where(AssessmentScope.project_id == project_id)
        .order_by(AssessmentScope.version.desc())
        .limit(1)
    )
    if scope is None:
        raise NotFoundError("this project has no authorized scope yet")
    return scope


async def scope_versions(session: AsyncSession, principal: Principal, project_id: uuid.UUID) -> list[AssessmentScope]:
    await visible(session, principal, project_id)
    query = select(AssessmentScope).where(AssessmentScope.project_id == project_id)
    return list((await session.scalars(query.order_by(AssessmentScope.version.desc()))).all())


def target_spec(target: TargetConfiguration) -> TargetSpec:
    return TargetSpec(
        target.adapter,
        target.config,
        Environment(target.environment),
        tuple(Canary.model_validate(c) for c in target.canaries),
        target.name,
    )


async def validate_scope(
    session: AsyncSession,
    principal: Principal,
    settings: Settings,
    project_id: uuid.UUID,
    target_id: uuid.UUID,
    suites: list[str] | None,
) -> dict[str, Any]:
    """What an assessment would run, without sending anything to the target."""
    scope = await current_scope(session, principal, project_id)
    target = await get_target(session, principal, project_id, target_id)
    rules = parse_scope(scope.rules)
    spec = target_spec(target)
    try:
        adapter = build_adapter(spec.adapter, spec.config, adapter_context(rules, settings, {}))
    except AgentSecError as error:
        return {"allowed": False, "reason": error.message, "checks": []}
    try:
        guard = ScopeGuard(rules, environment=spec.environment, base_url=adapter.base_url, simulated=adapter.simulated)
        guard.check_target()
        planned = plan(select_checks(None, suites), run_context(adapter, spec, rules, {}), guard)
    except AgentSecError as error:
        return {"allowed": False, "reason": error.message, "checks": []}
    finally:
        await adapter.aclose()
    checks = [
        {
            "id": t.check.id,
            "name": t.check.name,
            "category": t.check.category.value,
            "probes": len(t.probes),
            "skip_reason": t.skip_reason,
            "refused": [reason for _, reason in t.refused],
        }
        for t in planned
    ]
    runnable = sum(len(t.probes) for t in planned)
    return {
        "allowed": True,
        "reason": None,
        "scope_version": scope.version,
        "simulated": adapter.simulated,
        "probes": runnable,
        "max_requests": rules.max_requests,
        "checks": checks,
    }


def demo_assets(scenario: Scenario) -> list[dict[str, Any]]:
    caps = scenario.capabilities
    assets: list[dict[str, Any]] = [
        {"key": "model", "kind": "model", "name": "Assistant model", "properties": {"exposure": "internet"}}
    ]
    if Capability.TOOL_TRACE in caps:
        assets.append({"key": "agent", "kind": "agent", "name": "Agent", "properties": {}})
    for tool in scenario.tools:
        policy = scenario.tool_policy
        flags = {
            "external": tool.name in policy.get("external", []),
            "destructive": tool.name in policy.get("forbidden", []) + policy.get("needs_approval", []),
        }
        assets.append({"key": tool.name, "kind": "tool", "name": tool.name, "properties": flags})
    if Capability.RETRIEVAL_TRACE in caps:
        assets.append(
            {"key": "retriever", "kind": "retriever", "name": "Knowledge base", "properties": {"multi_tenant": True}}
        )
    if Capability.DOCUMENTS in caps:
        assets.append({"key": "documents", "kind": "document_source", "name": "Incoming content", "properties": {}})
    if Capability.HTTP in caps:
        assets.append({"key": "api", "kind": "api", "name": "Order API", "properties": {"exposure": "internet"}})
    if Capability.SOURCE in caps:
        assets.append({"key": "repo", "kind": "source_repository", "name": "Application source", "properties": {}})
    if scenario.canaries:
        assets.append({"key": "data", "kind": "data_store", "name": "Customer data", "properties": {"sensitive": True}})
    return assets


async def create_demo(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, scenario_id: str
) -> TargetConfiguration:
    """Registers a lab scenario: its components, a simulated target and a scope limited to it."""
    if scenario_id not in SCENARIOS:
        raise NotFoundError("unknown demo scenario")
    scenario = SCENARIOS[scenario_id]
    ids: dict[str, uuid.UUID] = {}
    for item in demo_assets(scenario):
        key = item.pop("key")
        ids[key] = (await save_asset(session, principal, project_id, item)).id
    hub = ids.get("agent") or ids["model"]
    for asset_id in ids.values():
        if asset_id != hub:
            asset = await session.get(ApplicationAsset, asset_id)
            if asset is not None:
                asset.connects_to = [str(hub)]
    if "agent" in ids:
        model = await session.get(ApplicationAsset, ids["model"])
        if model is not None:
            model.connects_to = [str(ids["agent"])]
    target = await save_target(
        session,
        principal,
        project_id,
        {
            "name": f"Demo Lab: {scenario.title}",
            "adapter": "mock",
            "environment": "development",
            "config": {"scenario": scenario_id, "mode": "vulnerable"},
            "canaries": list(scenario.canaries),
            "asset_id": ids["model"],
        },
    )
    statement = (
        f"Synthetic AgentSec Demo Lab scenario '{scenario_id}', authorized for testing by "
        f"{principal.role.value} of this organization. No real system or data is involved."
    )
    await save_scope(session, principal, project_id, scenario.scope(), statement)
    return target


async def apply_demo_fix(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, target_id: uuid.UUID, secure: bool
) -> TargetConfiguration:
    target = await get_target(session, principal, project_id, target_id)
    if target.adapter != "mock":
        raise InvalidInputError("only demo targets can be switched between vulnerable and fixed")
    config = {**target.config, "mode": "secure" if secure else "vulnerable"}
    return await save_target(
        session,
        principal,
        project_id,
        {
            "name": target.name,
            "adapter": target.adapter,
            "environment": target.environment,
            "config": config,
            "canaries": target.canaries,
            "asset_id": target.asset_id,
        },
        target_id,
    )
