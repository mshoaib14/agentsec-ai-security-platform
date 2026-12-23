"""Sign-up, sign-in and sessions. Tokens travel only in httpOnly cookies; scripts use API keys."""

from typing import Any

from fastapi import APIRouter, Request, Response, status

from agentsec.api.deps import Ctx, State, client_address
from agentsec.api.schemas import LoginIn, RegisterIn, SwitchIn
from agentsec.core.constants import RATE_LIMITS, SESSIONS
from agentsec.core.errors import AuthenticationError
from agentsec.domains import identity
from agentsec.domains.identity import Registration, SignedIn

router = APIRouter(prefix="/auth", tags=["auth"])
REFRESH_PATH = "/api/v1/auth"


def set_session(response: Response, signed: SignedIn, secure: bool) -> None:
    common: dict[str, Any] = {"secure": secure, "samesite": "lax"}
    response.set_cookie(
        SESSIONS.access_cookie,
        signed.access_token,
        max_age=SESSIONS.access_token_seconds,
        httponly=True,
        path="/",
        **common,
    )
    response.set_cookie(
        SESSIONS.refresh_cookie,
        signed.refresh_token,
        max_age=SESSIONS.refresh_token_days * 86_400,
        httponly=True,
        path=REFRESH_PATH,
        **common,
    )
    # Readable by the page on purpose: it echoes this value in the CSRF header.
    response.set_cookie(
        SESSIONS.csrf_cookie,
        signed.csrf_token,
        max_age=SESSIONS.refresh_token_days * 86_400,
        httponly=False,
        path="/",
        **common,
    )


def clear_session(response: Response) -> None:
    response.delete_cookie(SESSIONS.access_cookie, path="/")
    response.delete_cookie(SESSIONS.refresh_cookie, path=REFRESH_PATH)
    response.delete_cookie(SESSIONS.csrf_cookie, path="/")


def signed_in(signed: SignedIn) -> dict[str, Any]:
    return {"user_id": signed.user_id, "organization_id": signed.organization_id, "csrf_token": signed.csrf_token}


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(body: RegisterIn, request: Request, response: Response, state: State) -> dict[str, Any]:
    await state.limiter.hit(f"register:{client_address(request)}", RATE_LIMITS.register_per_hour, 3_600)
    form = Registration(body.email, body.password, body.display_name, body.organization_name)
    signed = await identity.register(state.db, state.signing_key, form, request.headers.get("user-agent"))
    set_session(response, signed, state.settings.cookie_secure)
    return signed_in(signed)


@router.post("/login")
async def login(body: LoginIn, request: Request, response: Response, state: State) -> dict[str, Any]:
    key = f"login:{client_address(request)}:{body.email.lower()}"
    await state.limiter.hit(key, RATE_LIMITS.login_per_minute, RATE_LIMITS.window_seconds)
    signed = await identity.login(
        state.db,
        state.signing_key,
        email=body.email,
        password=body.password,
        organization_id=body.organization_id,
        user_agent=request.headers.get("user-agent"),
    )
    set_session(response, signed, state.settings.cookie_secure)
    return signed_in(signed)


@router.post("/refresh")
async def refresh(request: Request, response: Response, state: State) -> dict[str, Any]:
    raw = request.cookies.get(SESSIONS.refresh_cookie)
    if not raw:
        raise AuthenticationError("sign in to continue")
    try:
        signed = await identity.refresh(state.db, state.signing_key, raw, request.headers.get("user-agent"))
    except AuthenticationError:
        clear_session(response)
        raise
    set_session(response, signed, state.settings.cookie_secure)
    return signed_in(signed)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, response: Response, state: State) -> None:
    raw = request.cookies.get(SESSIONS.refresh_cookie)
    if raw:
        await identity.logout(state.db, raw)
    clear_session(response)


@router.get("/me")
async def me(ctx: Ctx) -> dict[str, Any]:
    return await identity.describe_user(ctx.state.db, ctx.principal)


@router.post("/switch-organization")
async def switch(body: SwitchIn, request: Request, response: Response, ctx: Ctx) -> dict[str, Any]:
    raw = request.cookies.get(SESSIONS.refresh_cookie, "")
    state = ctx.state
    signed = await identity.switch_organization(state.db, state.signing_key, ctx.principal, raw, body.organization_id)
    set_session(response, signed, state.settings.cookie_secure)
    return signed_in(signed)
