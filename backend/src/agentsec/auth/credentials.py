"""Passwords (Argon2id), access tokens (short-lived JWT), refresh tokens and API keys.

Refresh tokens and API keys are random; only their SHA-256 is stored, so a
database read does not give anyone a working credential.
"""

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from agentsec.core.constants import API_KEYS, SESSIONS
from agentsec.core.errors import AuthenticationError, InvalidInputError

ACCESS_AUDIENCE = "agentsec-api"
ACCESS_ALGORITHM = "HS256"
_HASHER = PasswordHasher()
# Verifying against this keeps sign-in time the same whether or not the email exists.
_DUMMY_HASH = _HASHER.hash("agentsec-timing-equaliser")


def hash_password(password: str) -> str:
    if len(password) < SESSIONS.min_password_length:
        raise InvalidInputError(f"passwords need at least {SESSIONS.min_password_length} characters")
    return _HASHER.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _HASHER.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _HASHER.check_needs_rehash(password_hash)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass(frozen=True)
class AccessClaims:
    user_id: uuid.UUID
    organization_id: uuid.UUID
    session_family: uuid.UUID


def issue_access_token(claims: AccessClaims, signing_key: str, now: datetime | None = None) -> str:
    issued = now or datetime.now(UTC)
    payload = {
        "sub": str(claims.user_id),
        "org": str(claims.organization_id),
        "sfam": str(claims.session_family),
        "aud": ACCESS_AUDIENCE,
        "iat": int(issued.timestamp()),
        "exp": int((issued + timedelta(seconds=SESSIONS.access_token_seconds)).timestamp()),
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(payload, signing_key, algorithm=ACCESS_ALGORITHM)


def read_access_token(token: str, signing_key: str) -> AccessClaims:
    try:
        payload = jwt.decode(
            token,
            signing_key,
            algorithms=[ACCESS_ALGORITHM],
            audience=ACCESS_AUDIENCE,
            options={"require": ["exp", "iat", "sub", "org", "sfam"]},
        )
        return AccessClaims(uuid.UUID(payload["sub"]), uuid.UUID(payload["org"]), uuid.UUID(payload["sfam"]))
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise AuthenticationError("sign in again") from exc


@dataclass(frozen=True)
class RefreshToken:
    """``<user id>.<session id>.<secret>``. The ids only narrow the lookup; the secret proves possession."""

    user_id: uuid.UUID
    session_id: uuid.UUID
    secret: str

    def encode(self) -> str:
        return f"{self.user_id}.{self.session_id}.{self.secret}"

    @property
    def secret_hash(self) -> str:
        return digest(self.secret)


def new_refresh_token(user_id: uuid.UUID) -> RefreshToken:
    return RefreshToken(user_id, uuid.uuid4(), secrets.token_urlsafe(32))


def parse_refresh_token(raw: str) -> RefreshToken:
    try:
        user_part, session_part, secret = raw.split(".", 2)
        return RefreshToken(uuid.UUID(user_part), uuid.UUID(session_part), secret)
    except ValueError as exc:
        raise AuthenticationError("sign in again") from exc


def secrets_match(stored_hash: str, presented: str) -> bool:
    return hmac.compare_digest(stored_hash, digest(presented))


@dataclass(frozen=True)
class NewApiKey:
    lookup: str
    plaintext: str
    secret_hash: str


def new_api_key() -> NewApiKey:
    lookup = secrets.token_hex(API_KEYS.lookup_length // 2)
    secret = secrets.token_urlsafe(API_KEYS.secret_bytes)
    plaintext = f"{API_KEYS.prefix}{lookup}_{secret}"
    return NewApiKey(lookup, plaintext, digest(secret))


def parse_api_key(raw: str) -> tuple[str, str]:
    if not raw.startswith(API_KEYS.prefix):
        raise AuthenticationError("malformed API key")
    lookup, separator, secret = raw.removeprefix(API_KEYS.prefix).partition("_")
    if not separator or len(lookup) != API_KEYS.lookup_length or not secret:
        raise AuthenticationError("malformed API key")
    return lookup, secret


def new_csrf_token() -> str:
    return secrets.token_urlsafe(24)
