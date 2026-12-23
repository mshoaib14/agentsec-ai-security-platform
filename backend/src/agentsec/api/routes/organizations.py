"""The caller's organization: members, API keys, encrypted secrets and the audit log."""

import uuid
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Query, status

from agentsec.api.deps import Ctx
from agentsec.api.schemas import (
    ApiKeyIn,
    ApiKeyOut,
    AuditOut,
    CreatedKeyOut,
    MemberIn,
    OrganizationOut,
    OrganizationPatch,
    PageOut,
    RoleIn,
    SecretIn,
    SecretOut,
    page_of,
)
from agentsec.domains import organizations
from agentsec.domains.common import PageRequest, now

router = APIRouter(prefix="/organization", tags=["organization"])


@router.get("", response_model=OrganizationOut)
async def current(ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await organizations.current(session, ctx.principal)


@router.patch("", response_model=OrganizationOut)
async def update(body: OrganizationPatch, ctx: Ctx) -> Any:
    branding = {k: v for k, v in {"name": body.branding_name, "accent": body.accent}.items() if v}
    async with ctx.session() as session:
        return await organizations.update_organization(session, ctx.principal, body.name, branding)


@router.get("/members")
async def members(ctx: Ctx) -> list[dict[str, Any]]:
    async with ctx.session() as session:
        return await organizations.members(session, ctx.principal)


@router.post("/members", status_code=status.HTTP_201_CREATED)
async def add_member(body: MemberIn, ctx: Ctx) -> dict[str, Any]:
    async with ctx.session() as session:
        return await organizations.add_member(session, ctx.principal, body.email, body.role)


@router.patch("/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def change_role(user_id: uuid.UUID, body: RoleIn, ctx: Ctx) -> None:
    async with ctx.session() as session:
        await organizations.change_role(session, ctx.principal, user_id, body.role)


@router.get("/api-keys", response_model=list[ApiKeyOut])
async def api_keys(ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await organizations.list_api_keys(session, ctx.principal)


@router.post("/api-keys", status_code=status.HTTP_201_CREATED, response_model=CreatedKeyOut)
async def create_api_key(body: ApiKeyIn, ctx: Ctx) -> Any:
    expires = now() + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    async with ctx.session() as session:
        created = await organizations.create_api_key(session, ctx.principal, body.name, body.role, expires)
        return CreatedKeyOut(key=ApiKeyOut.model_validate(created.key), secret=created.plaintext)


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(key_id: uuid.UUID, ctx: Ctx) -> None:
    async with ctx.session() as session:
        await organizations.revoke_api_key(session, ctx.principal, key_id)


@router.get("/secrets", response_model=list[SecretOut])
async def secrets(ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await organizations.list_secrets(session, ctx.principal)


@router.put("/secrets", response_model=SecretOut)
async def put_secret(body: SecretIn, ctx: Ctx) -> Any:
    async with ctx.session() as session:
        return await organizations.put_secret(
            session, ctx.principal, ctx.state.keyring, body.name, body.value, body.description
        )


@router.delete("/secrets/{name}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_secret(name: str, ctx: Ctx) -> None:
    async with ctx.session() as session:
        await organizations.delete_secret(session, ctx.principal, name)


@router.get("/audit-events", response_model=PageOut[AuditOut])
async def audit_events(
    ctx: Ctx, action: str | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)
) -> Any:
    async with ctx.session() as session:
        page = await organizations.audit_events(session, ctx.principal, PageRequest(limit, offset), action)
        return page_of(AuditOut, page)
