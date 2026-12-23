"""Threat models: generated from the project's components, then reviewed and edited by people."""

import uuid
from collections import Counter
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.permissions import Permission
from agentsec.auth.principal import Principal
from agentsec.core.errors import NotFoundError
from agentsec.db.models import ApplicationAsset, Threat, ThreatModel
from agentsec.domains.common import audit, get_owned, visible_project
from agentsec.domains.states import ThreatStatus
from agentsec.security_engine.threat_modeling import Asset, AssetKind, Inventory, generate, recommended_checks

EDITABLE = frozenset({"status", "notes", "likelihood", "impact_level", "existing_controls", "title", "description"})


def inventory_of(assets: list[ApplicationAsset]) -> Inventory:
    return Inventory(
        tuple(
            Asset(str(a.id), AssetKind(a.kind), a.name, dict(a.properties), tuple(str(c) for c in a.connects_to))
            for a in assets
        )
    )


async def latest_model(session: AsyncSession, project_id: uuid.UUID) -> ThreatModel | None:
    return await session.scalar(
        select(ThreatModel).where(ThreatModel.project_id == project_id).order_by(ThreatModel.version.desc()).limit(1)
    )


async def threats_of(session: AsyncSession, model_id: uuid.UUID) -> list[Threat]:
    query = select(Threat).where(Threat.threat_model_id == model_id)
    return list((await session.scalars(query.order_by(Threat.likelihood.desc(), Threat.code))).all())


async def generate_model(session: AsyncSession, principal: Principal, project_id: uuid.UUID) -> ThreatModel:
    """A new version. Reviews of threats that still apply (same rule, same component) are carried over."""
    await visible_project(session, principal, project_id)
    principal.require(Permission.PROJECT_WRITE)
    assets = list(
        (
            await session.scalars(
                select(ApplicationAsset).where(
                    ApplicationAsset.project_id == project_id, ApplicationAsset.deleted_at.is_(None)
                )
            )
        ).all()
    )
    inventory = inventory_of(assets)
    generated = generate(inventory)
    previous = await latest_model(session, project_id)
    reviewed = (
        {(t.code, str(t.affected_asset_id)): t for t in await threats_of(session, previous.id)} if previous else {}
    )
    version = (
        await session.scalar(select(func.max(ThreatModel.version)).where(ThreatModel.project_id == project_id)) or 0
    ) + 1
    summary = {
        "threats": len(generated),
        "components": len(assets),
        "by_category": dict(Counter(t.category for t in generated)),
        "recommended_checks": recommended_checks(generated),
        "untested": sorted({t.code for t in generated if not t.recommended_tests}),
    }
    model = ThreatModel(
        organization_id=principal.organization_id,
        project_id=project_id,
        version=version,
        inventory_digest=inventory.digest(),
        summary=summary,
        created_by=principal.user_id,
    )
    session.add(model)
    await session.flush()
    for item in generated:
        before = reviewed.get((item.code, item.asset_id))
        session.add(
            Threat(
                organization_id=principal.organization_id,
                threat_model_id=model.id,
                code=item.code,
                category=item.category,
                title=before.title if before else item.title,
                description=before.description if before else item.description,
                affected_asset_id=uuid.UUID(item.asset_id),
                affected_asset=item.asset_name,
                preconditions=item.preconditions,
                impact=item.impact,
                likelihood=before.likelihood if before else item.likelihood,
                impact_level=before.impact_level if before else item.impact_level,
                existing_controls=before.existing_controls if before else item.existing_controls,
                recommended_tests=item.recommended_tests,
                confidence=item.confidence,
                frameworks=item.frameworks,
                status=before.status if before else ThreatStatus.OPEN.value,
                notes=before.notes if before else None,
                source="edited" if before and before.source == "edited" else "generated",
            )
        )
    await audit(
        session,
        principal,
        "threat_model.generated",
        target=("threat_model", model.id),
        project_id=project_id,
        details={"version": version, "threats": len(generated)},
    )
    return model


async def current_model(session: AsyncSession, principal: Principal, project_id: uuid.UUID) -> dict[str, Any]:
    await visible_project(session, principal, project_id)
    model = await latest_model(session, project_id)
    if model is None:
        raise NotFoundError("no threat model yet; generate one from the project's components")
    return {"model": model, "threats": await threats_of(session, model.id)}


async def update_threat(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, threat_id: uuid.UUID, changes: dict[str, Any]
) -> Threat:
    await visible_project(session, principal, project_id)
    principal.require(Permission.PROJECT_WRITE)
    threat = await get_owned(session, Threat, threat_id, "threat")
    model = await session.get(ThreatModel, threat.threat_model_id)
    if model is None or model.project_id != project_id:
        raise NotFoundError("threat not found")
    for name, value in changes.items():
        if name in EDITABLE:
            setattr(threat, name, ThreatStatus(value).value if name == "status" else value)
    threat.source = "edited"
    await audit(
        session,
        principal,
        "threat.updated",
        target=("threat", threat_id),
        project_id=project_id,
        details={"fields": sorted(set(changes) & EDITABLE)},
    )
    return threat
