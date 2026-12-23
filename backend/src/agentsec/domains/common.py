"""Helpers every domain service uses: time, paging, project visibility and the audit trail."""

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from agentsec.auth.principal import Principal
from agentsec.core.constants import LIMITS
from agentsec.core.errors import NotFoundError
from agentsec.core.logging import request_id_var
from agentsec.db.models import AuditEvent, Base, Finding, Project


def now() -> datetime:
    return datetime.now(UTC)


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:60] or "item"


@dataclass(frozen=True)
class PageRequest:
    limit: int = LIMITS.page_size_default
    offset: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "limit", max(1, min(self.limit, LIMITS.page_size_max)))
        object.__setattr__(self, "offset", max(0, self.offset))


@dataclass(frozen=True)
class Page[T]:
    items: Sequence[T]
    total: int
    limit: int
    offset: int


async def paginate[M: Base](session: AsyncSession, query: Select[M], page: PageRequest) -> Page[M]:
    total = await session.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
    rows = (await session.scalars(query.limit(page.limit).offset(page.offset))).all()
    return Page(rows, total, page.limit, page.offset)


async def get_owned[M: Base](session: AsyncSession, model: type[M], item_id: uuid.UUID, label: str) -> M:
    """Load a tenant row by id. Row security already hides other organizations; deleted rows count as missing."""
    item = await session.get(model, item_id)
    if item is None or getattr(item, "deleted_at", None) is not None:
        raise NotFoundError(f"{label} not found")
    return item


async def visible_project(session: AsyncSession, principal: Principal, project_id: uuid.UUID) -> Project:
    principal.require_project(project_id)
    return await get_owned(session, Project, project_id, "project")


def project_filter(principal: Principal, column: Any) -> Any:
    """A WHERE clause limiting rows to projects the caller can see, or True for all-project roles."""
    if principal.project_ids is None:
        return True
    return column.in_(principal.project_ids)


def latest_findings(principal: Principal) -> Any:
    """Each issue once: its most recent observation across the caller's projects."""
    latest = (
        select(Finding)
        .where(project_filter(principal, Finding.project_id))
        .ext(distinct_on(Finding.project_id, Finding.dedupe_key))
        .order_by(Finding.project_id, Finding.dedupe_key, Finding.last_observed_at.desc())
        .subquery()
    )
    return aliased(Finding, latest)


async def audit(
    session: AsyncSession,
    principal: Principal,
    action: str,
    *,
    target: tuple[str, Any] | None = None,
    project_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    session.add(
        AuditEvent(
            organization_id=principal.organization_id,
            actor_type=principal.kind.value,
            actor_id=str(principal.subject_id),
            action=action,
            target_type=target[0] if target else None,
            target_id=str(target[1]) if target else None,
            project_id=project_id,
            details=details or {},
            request_id=request_id_var.get(),
        )
    )
