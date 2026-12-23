"""Members, API keys and encrypted secrets of an organization."""

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.credentials import new_api_key
from agentsec.auth.permissions import Permission, can_grant
from agentsec.auth.principal import Principal
from agentsec.core.crypto import Keyring, Sealed
from agentsec.core.errors import AccessDeniedError, ConflictError, InvalidInputError, NotFoundError
from agentsec.db.models import ApiKey, AuditEvent, EncryptedSecret, Organization, OrganizationMember, User
from agentsec.domains.common import Page, PageRequest, audit, now, paginate
from agentsec.domains.states import Role


async def current(session: AsyncSession, principal: Principal) -> Organization:
    organization = await session.get(Organization, principal.organization_id)
    if organization is None:
        raise NotFoundError("organization not found")
    return organization


async def members(session: AsyncSession, principal: Principal) -> list[dict[str, Any]]:
    rows = await session.execute(
        select(User.id, User.email, User.display_name, OrganizationMember.role, OrganizationMember.created_at)
        .join(OrganizationMember, OrganizationMember.user_id == User.id)
        .where(OrganizationMember.organization_id == principal.organization_id)
        .order_by(OrganizationMember.created_at)
    )
    return [dict(row._mapping) for row in rows]


async def add_member(session: AsyncSession, principal: Principal, email: str, role: Role) -> dict[str, Any]:
    """Adds an existing account. Accounts are created by registering; no invitation email is sent."""
    principal.require(Permission.MEMBERS_MANAGE)
    if not can_grant(principal.role, role):
        raise AccessDeniedError("you cannot grant a role above your own")
    found = (await session.execute(text("SELECT id FROM auth_find_user(:email)"), {"email": email.strip()})).first()
    if found is None:
        raise NotFoundError("no account with this email; ask them to register first")
    if await session.get(OrganizationMember, (principal.organization_id, found.id)):
        raise ConflictError("already a member")
    session.add(OrganizationMember(organization_id=principal.organization_id, user_id=found.id, role=role.value))
    await audit(session, principal, "member.added", target=("user", found.id), details={"role": role.value})
    return {"user_id": found.id, "role": role.value}


async def change_role(session: AsyncSession, principal: Principal, user_id: uuid.UUID, role: Role | None) -> None:
    """A role of None removes the member. The last owner cannot be removed or demoted."""
    principal.require(Permission.MEMBERS_MANAGE)
    member = await session.get(OrganizationMember, (principal.organization_id, user_id))
    if member is None:
        raise NotFoundError("member not found")
    if not can_grant(principal.role, Role(member.role)) or (role and not can_grant(principal.role, role)):
        raise AccessDeniedError("you cannot change a member whose role is above your own")
    if member.role == Role.OWNER and role != Role.OWNER:
        owners = await session.scalars(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == principal.organization_id, OrganizationMember.role == Role.OWNER
            )
        )
        if len(owners.all()) == 1:
            raise ConflictError("an organization needs at least one owner")
    if role is None:
        await session.delete(member)
    else:
        member.role = role.value
    await audit(
        session, principal, "member.changed", target=("user", user_id), details={"role": role.value if role else None}
    )


@dataclass(frozen=True)
class CreatedKey:
    key: ApiKey
    plaintext: str


async def create_api_key(
    session: AsyncSession, principal: Principal, name: str, role: Role, expires_at: datetime | None
) -> CreatedKey:
    principal.require(Permission.API_KEYS_MANAGE)
    if role is Role.OWNER or not can_grant(principal.role, role):
        raise AccessDeniedError("API keys cannot hold this role")
    generated = new_api_key()
    key = ApiKey(
        organization_id=principal.organization_id,
        name=name,
        lookup=generated.lookup,
        secret_hash=generated.secret_hash,
        role=role.value,
        created_by=principal.user_id,
        expires_at=expires_at,
    )
    session.add(key)
    await session.flush()
    await audit(session, principal, "api_key.created", target=("api_key", key.id), details={"role": role.value})
    return CreatedKey(key, generated.plaintext)


async def list_api_keys(session: AsyncSession, principal: Principal) -> list[ApiKey]:
    principal.require(Permission.API_KEYS_MANAGE)
    return list((await session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc()))).all())


async def revoke_api_key(session: AsyncSession, principal: Principal, key_id: uuid.UUID) -> None:
    principal.require(Permission.API_KEYS_MANAGE)
    key = await session.get(ApiKey, key_id)
    if key is None:
        raise NotFoundError("API key not found")
    key.revoked_at = key.revoked_at or now()
    await audit(session, principal, "api_key.revoked", target=("api_key", key_id))


def secret_aad(organization_id: uuid.UUID, name: str) -> bytes:
    """Binds a ciphertext to its organization and name, so it cannot be moved to another row."""
    return f"{organization_id}:{name}".encode()


async def put_secret(
    session: AsyncSession, principal: Principal, keyring: Keyring, name: str, value: str, description: str | None
) -> EncryptedSecret:
    principal.require(Permission.SECRETS_MANAGE)
    if not value:
        raise InvalidInputError("a secret needs a value")
    sealed = keyring.seal(value, secret_aad(principal.organization_id, name))
    existing = await session.scalar(select(EncryptedSecret).where(EncryptedSecret.name == name))
    secret = existing or EncryptedSecret(
        organization_id=principal.organization_id, name=name, created_by=principal.user_id
    )
    secret.key_id, secret.nonce, secret.ciphertext = sealed.key_id, sealed.nonce, sealed.ciphertext
    secret.description = description
    secret.rotated_at = now() if existing else None
    session.add(secret)
    await session.flush()
    await audit(session, principal, "secret.rotated" if existing else "secret.created", target=("secret", name))
    return secret


async def list_secrets(session: AsyncSession, principal: Principal) -> list[EncryptedSecret]:
    principal.require(Permission.SECRETS_MANAGE)
    return list((await session.scalars(select(EncryptedSecret).order_by(EncryptedSecret.name))).all())


async def delete_secret(session: AsyncSession, principal: Principal, name: str) -> None:
    principal.require(Permission.SECRETS_MANAGE)
    secret = await session.scalar(select(EncryptedSecret).where(EncryptedSecret.name == name))
    if secret is None:
        raise NotFoundError("secret not found")
    await session.delete(secret)
    await audit(session, principal, "secret.deleted", target=("secret", name))


async def open_secrets(
    session: AsyncSession, keyring: Keyring, organization_id: uuid.UUID, names: list[str]
) -> dict[str, str]:
    """Decrypts named secrets for a run. Used by the worker only; values never leave the process."""
    if not names:
        return {}
    rows = await session.scalars(select(EncryptedSecret).where(EncryptedSecret.name.in_(names)))
    found = {
        row.name: keyring.open(Sealed(row.key_id, row.nonce, row.ciphertext), secret_aad(organization_id, row.name))
        for row in rows
    }
    missing = sorted(set(names) - set(found))
    if missing:
        raise InvalidInputError("secrets referenced by the target are missing", details={"missing": missing})
    return found


async def update_organization(
    session: AsyncSession, principal: Principal, name: str | None, branding: dict[str, str]
) -> Organization:
    principal.require(Permission.ORGANIZATION_MANAGE)
    organization = await current(session, principal)
    if name:
        organization.name = name
    if branding:
        current_branding = organization.settings.get("branding") or {}
        organization.settings = {**organization.settings, "branding": {**current_branding, **branding}}
    await audit(session, principal, "organization.updated", details={"branding": sorted(branding)})
    return organization


async def audit_events(
    session: AsyncSession, principal: Principal, page: PageRequest, action: str | None = None
) -> Page[AuditEvent]:
    principal.require(Permission.AUDIT_READ)
    query = select(AuditEvent)
    if action:
        query = query.where(AuditEvent.action.startswith(action))
    return await paginate(session, query.order_by(AuditEvent.created_at.desc()), page)
