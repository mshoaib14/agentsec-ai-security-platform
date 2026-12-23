"""Accounts, sign-in and sessions.

Refresh tokens rotate on every use. Presenting a token that was already
rotated means it was copied, so the whole session family is revoked.
"""

import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.credentials import (
    AccessClaims,
    hash_password,
    issue_access_token,
    needs_rehash,
    new_csrf_token,
    new_refresh_token,
    parse_api_key,
    parse_refresh_token,
    read_access_token,
    secrets_match,
    verify_password,
)
from agentsec.auth.principal import Principal, PrincipalKind, build_principal
from agentsec.core.constants import SESSIONS
from agentsec.core.errors import AccessDeniedError, AuthenticationError, ConflictError, RateLimitedError
from agentsec.db.models import ApiKey, Organization, OrganizationMember, ProjectMember, User, UserSession
from agentsec.db.session import Database
from agentsec.domains.common import audit, now, slugify
from agentsec.domains.states import Role

WRONG_CREDENTIALS = "email or password is not correct"


@dataclass(frozen=True)
class SignedIn:
    access_token: str
    refresh_token: str
    csrf_token: str
    user_id: uuid.UUID
    organization_id: uuid.UUID


def normalize_email(email: str) -> str:
    return email.strip().lower()


async def find_user(session: AsyncSession, email: str) -> Any:
    result = await session.execute(text("SELECT * FROM auth_find_user(:email)"), {"email": normalize_email(email)})
    return result.first()


async def open_session(
    session: AsyncSession,
    signing_key: str,
    *,
    user_id: uuid.UUID,
    organization_id: uuid.UUID,
    family_id: uuid.UUID | None = None,
    user_agent: str | None = None,
) -> SignedIn:
    family = family_id or uuid.uuid4()
    token = new_refresh_token(user_id)
    session.add(
        UserSession(
            id=token.session_id,
            user_id=user_id,
            family_id=family,
            organization_id=organization_id,
            token_hash=token.secret_hash,
            expires_at=now() + timedelta(days=SESSIONS.refresh_token_days),
            user_agent=(user_agent or "")[:300] or None,
        )
    )
    access = issue_access_token(AccessClaims(user_id, organization_id, family), signing_key)
    return SignedIn(access, token.encode(), new_csrf_token(), user_id, organization_id)


@dataclass(frozen=True)
class Registration:
    email: str
    password: str
    display_name: str
    organization_name: str


async def register(db: Database, signing_key: str, form: Registration, user_agent: str | None = None) -> SignedIn:
    email, display_name, organization_name = form.email, form.display_name, form.organization_name
    password_hash = hash_password(form.password)
    user_id, organization_id = uuid.uuid4(), uuid.uuid4()
    try:
        async with db.tenant(organization_id, user_id) as session:
            if await find_user(session, email) is not None:
                raise ConflictError("an account with this email already exists")
            session.add(
                User(
                    id=user_id,
                    email=normalize_email(email),
                    display_name=display_name.strip(),
                    password_hash=password_hash,
                )
            )
            await session.flush()
            slug = f"{slugify(organization_name)[:50]}-{secrets.token_hex(3)}"
            session.add(Organization(id=organization_id, name=organization_name.strip(), slug=slug))
            await session.flush()
            session.add(OrganizationMember(organization_id=organization_id, user_id=user_id, role=Role.OWNER.value))
            principal = Principal(PrincipalKind.USER, user_id, organization_id, Role.OWNER)
            await audit(session, principal, "organization.created", target=("organization", organization_id))
            return await open_session(
                session, signing_key, user_id=user_id, organization_id=organization_id, user_agent=user_agent
            )
    except IntegrityError as error:
        raise ConflictError("an account with this email already exists") from error


async def login(
    db: Database,
    signing_key: str,
    *,
    email: str,
    password: str,
    organization_id: uuid.UUID | None = None,
    user_agent: str | None = None,
) -> SignedIn:
    async with db.anonymous() as session:
        row = await find_user(session, email)
    if row is None:
        verify_password(None, password)  # same work as a real check, so timing does not reveal accounts
        raise AuthenticationError(WRONG_CREDENTIALS)
    if row.locked_until is not None and row.locked_until > now():
        raise RateLimitedError("too many failed sign-ins; try again later")
    if not verify_password(row.password_hash, password):
        async with db.anonymous() as session:
            await session.execute(
                text("SELECT auth_record_failed_login(:id, :max, :minutes)"),
                {"id": row.id, "max": SESSIONS.max_failed_logins, "minutes": SESSIONS.lockout_minutes},
            )
        raise AuthenticationError(WRONG_CREDENTIALS)
    async with db.personal(row.id) as session:
        user = await session.get(User, row.id)
        if user is None:
            raise AuthenticationError(WRONG_CREDENTIALS)
        user.failed_logins, user.locked_until, user.last_login_at = 0, None, now()
        if needs_rehash(user.password_hash):
            user.password_hash = hash_password(password)
        chosen = await pick_organization(session, row.id, organization_id)
        return await open_session(session, signing_key, user_id=row.id, organization_id=chosen, user_agent=user_agent)


async def pick_organization(session: AsyncSession, user_id: uuid.UUID, wanted: uuid.UUID | None) -> uuid.UUID:
    query = select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user_id)
    memberships = list((await session.scalars(query.order_by(OrganizationMember.created_at))).all())
    if not memberships:
        raise AccessDeniedError("this account is not a member of any organization")
    if wanted is None:
        return memberships[0]
    if wanted not in memberships:
        raise AccessDeniedError("you are not a member of that organization")
    return wanted


async def refresh(db: Database, signing_key: str, raw_token: str, user_agent: str | None = None) -> SignedIn:
    token = parse_refresh_token(raw_token)
    async with db.personal(token.user_id) as session:
        row = await session.get(UserSession, token.session_id)
        if row is None or row.revoked_at is not None or not secrets_match(row.token_hash, token.secret):
            raise AuthenticationError("sign in again")
        if row.rotated_at is not None:
            await revoke_family(session, row.family_id)
        elif row.expires_at <= now() or row.organization_id is None:
            raise AuthenticationError("sign in again")
        else:
            organization_id = await pick_organization(session, token.user_id, row.organization_id)
            row.rotated_at = now()
            return await open_session(
                session,
                signing_key,
                user_id=token.user_id,
                organization_id=organization_id,
                family_id=row.family_id,
                user_agent=user_agent,
            )
    # Raised after the transaction commits, so the revocation is kept.
    raise AuthenticationError("this session was ended because an old token was used again; sign in again")


async def revoke_family(session: AsyncSession, family_id: uuid.UUID) -> None:
    await session.execute(
        update(UserSession)
        .where(UserSession.family_id == family_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now())
    )


async def logout(db: Database, raw_token: str) -> None:
    try:
        token = parse_refresh_token(raw_token)
    except AuthenticationError:
        return
    async with db.personal(token.user_id) as session:
        row = await session.get(UserSession, token.session_id)
        if row is not None and secrets_match(row.token_hash, token.secret):
            await revoke_family(session, row.family_id)


async def switch_organization(
    db: Database, signing_key: str, principal: Principal, raw_token: str, organization_id: uuid.UUID
) -> SignedIn:
    token = parse_refresh_token(raw_token)
    if token.user_id != principal.user_id:
        raise AuthenticationError("sign in again")
    async with db.personal(token.user_id) as session:
        row = await session.get(UserSession, token.session_id)
        if row is None or row.revoked_at is not None or row.rotated_at is not None:
            raise AuthenticationError("sign in again")
        chosen = await pick_organization(session, token.user_id, organization_id)
        row.rotated_at = now()
        return await open_session(
            session,
            signing_key,
            user_id=token.user_id,
            organization_id=chosen,
            family_id=row.family_id,
            user_agent=row.user_agent,
        )


async def principal_from_token(db: Database, signing_key: str, token: str) -> Principal:
    claims = read_access_token(token, signing_key)
    async with db.tenant(claims.organization_id, claims.user_id) as session:
        live = await session.scalar(
            select(UserSession.id)
            .where(UserSession.family_id == claims.session_family, UserSession.revoked_at.is_(None))
            .limit(1)
        )
        role = await session.scalar(
            select(OrganizationMember.role).where(
                OrganizationMember.organization_id == claims.organization_id,
                OrganizationMember.user_id == claims.user_id,
            )
        )
        if live is None or role is None:
            raise AuthenticationError("sign in again")
        projects = await session.scalars(
            select(ProjectMember.project_id).where(ProjectMember.user_id == claims.user_id)
        )
        return build_principal(
            PrincipalKind.USER, claims.user_id, claims.organization_id, Role(role), frozenset(projects.all())
        )


async def principal_from_api_key(db: Database, raw_key: str) -> Principal:
    lookup, secret = parse_api_key(raw_key)
    async with db.anonymous() as session:
        row = (await session.execute(text("SELECT * FROM api_key_by_lookup(:lookup)"), {"lookup": lookup})).first()
    if row is None or not secrets_match(row.secret_hash, secret):
        raise AuthenticationError("API key is not valid")
    if row.revoked_at is not None or (row.expires_at is not None and row.expires_at <= now()):
        raise AuthenticationError("API key is revoked or expired")
    async with db.tenant(row.organization_id) as session:
        await session.execute(update(ApiKey).where(ApiKey.id == row.id).values(last_used_at=now()))
    return build_principal(PrincipalKind.API_KEY, row.id, row.organization_id, Role(row.role), frozenset())


async def describe_user(db: Database, principal: Principal) -> dict[str, Any]:
    user_id = principal.user_id
    if user_id is None:
        return {
            "kind": principal.kind.value,
            "organization_id": str(principal.organization_id),
            "role": principal.role.value,
        }
    async with db.tenant(principal.organization_id, user_id) as session:
        user = await session.get(User, user_id)
        memberships = (
            await session.execute(
                select(Organization.id, Organization.name, OrganizationMember.role)
                .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
                .where(OrganizationMember.user_id == user_id)
            )
        ).all()
    if user is None:
        raise AuthenticationError("sign in again")
    return {
        "kind": "user",
        "id": str(user.id),
        "email": user.email,
        "display_name": user.display_name,
        "organization_id": str(principal.organization_id),
        "role": principal.role.value,
        "organizations": [{"id": str(m.id), "name": m.name, "role": m.role} for m in memberships],
    }
