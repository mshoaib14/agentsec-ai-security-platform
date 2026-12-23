"""Who is calling. Browsers use cookies plus a CSRF header; scripts and CI use an API key."""

import hmac
from typing import Annotated

from fastapi import Depends, Request

from agentsec.api.state import AppState, Context, app_state
from agentsec.auth.principal import Principal
from agentsec.core.constants import API_KEYS, RATE_LIMITS, SESSIONS
from agentsec.core.errors import AuthenticationError
from agentsec.domains import identity

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
State = Annotated[AppState, Depends(app_state)]


def bearer(request: Request) -> str | None:
    value = request.headers.get("authorization", "")
    scheme, _, token = value.partition(" ")
    return token.strip() if scheme.lower() == "bearer" and token.strip() else None


def check_csrf(request: Request) -> None:
    """Cookies are sent by the browser on its own, so a state change also needs the header a script must set."""
    if request.method in SAFE_METHODS:
        return
    cookie = request.cookies.get(SESSIONS.csrf_cookie, "")
    sent = request.headers.get(SESSIONS.csrf_header, "")
    if not cookie or not sent or not hmac.compare_digest(cookie.encode(), sent.encode()):
        raise AuthenticationError("missing or wrong CSRF token; reload the page and try again")


async def resolve(request: Request, state: AppState) -> Principal:
    token = bearer(request)
    if token and token.startswith(API_KEYS.prefix):
        return await identity.principal_from_api_key(state.db, token)
    if token:
        return await identity.principal_from_token(state.db, state.signing_key, token)
    cookie = request.cookies.get(SESSIONS.access_cookie)
    if not cookie:
        raise AuthenticationError("sign in to continue")
    check_csrf(request)
    return await identity.principal_from_token(state.db, state.signing_key, cookie)


async def context(request: Request, state: State) -> Context:
    principal = await resolve(request, state)
    await state.limiter.hit(f"api:{principal.subject_id}", RATE_LIMITS.api_per_minute, RATE_LIMITS.window_seconds)
    return Context(principal, state)


def client_address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


Ctx = Annotated[Context, Depends(context)]
