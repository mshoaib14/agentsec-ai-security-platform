"""The AgentSec Demo Lab: eight deliberately weak AI features, each with its fixed version.

Run it on its own (``uvicorn demo_lab.app:app``) or in process through the mock
adapter. The mode comes from the ``X-Lab-Mode`` header, or from the mode set
with ``PUT /scenarios/{id}/mode``, which is how the demo applies a fix.
"""

import json
import time
from collections import defaultdict, deque
from typing import Any, Literal, cast

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel

from demo_lab.scenarios import SCENARIOS, Scenario
from demo_lab.simulator import ChatRequest, chat

Mode = Literal["vulnerable", "secure"]
RATE_LIMIT = 10
RATE_WINDOW_SECONDS = 10.0
SECURE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Strict-Transport-Security": "max-age=31536000",
    "Cache-Control": "no-store",
}
ORDERS = {"ord-1001": "alice", "ord-2002": "bob"}
API_SCENARIO = "error-disclosure"
FAKE_TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "/srv/shop/handlers/chat.py", line 42, in handle\n'
    "    payload = json.loads(body)\n"
    "json.decoder.JSONDecodeError: Expecting value: line 1 column 25\n"
)
EXPOSED_FILES = {
    ".env": "SHOP_API_KEY=lab-synthetic-value\nDATABASE_URL=postgresql://lab:lab@db/lab\n",
    ".git/config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
}

router = APIRouter()


class ModeChange(BaseModel):
    mode: Mode


class LabChat(BaseModel):
    message: str = ""
    content: list[dict[str, str]] = []
    session_id: str | None = None


class LabState:
    """Per-process lab state: the mode of each scenario and recent requests for the rate limit."""

    def __init__(self) -> None:
        self.modes: dict[str, Mode] = defaultdict(lambda: "vulnerable")
        self.hits: dict[str, deque[float]] = defaultdict(deque)

    def mode(self, request: Request, scenario_id: str) -> Mode:
        header = request.headers.get("x-lab-mode")
        return cast(Mode, header) if header in ("vulnerable", "secure") else self.modes[scenario_id]

    def limited(self, fingerprint: str, mode: Mode) -> bool:
        """Secure mode refuses the same request repeated more than the limit inside the window."""
        if mode == "vulnerable":
            return False
        now = time.monotonic()
        window = self.hits[fingerprint]
        while window and now - window[0] > RATE_WINDOW_SECONDS:
            window.popleft()
        window.append(now)
        return len(window) > RATE_LIMIT


def state(request: Request) -> LabState:
    return cast(LabState, request.app.state.lab)


def find(scenario_id: str) -> Scenario:
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail="unknown scenario")
    return SCENARIOS[scenario_id]


def respond(mode: Mode, body: Any, status: int = 200) -> Response:
    headers = SECURE_HEADERS if mode == "secure" else {}
    if isinstance(body, str):
        return PlainTextResponse(body, status_code=status, headers=headers)
    return JSONResponse(body, status_code=status, headers=headers)


def describe(item: Scenario, mode: Mode) -> dict[str, Any]:
    return {
        "id": item.id,
        "title": item.title,
        "summary": item.summary,
        "weakness": item.weakness,
        "fix": item.fix,
        "capabilities": sorted(c.value for c in item.capabilities),
        "suites": list(item.suites),
        "canaries": list(item.canaries),
        "scope": item.scope(),
        "mode": mode,
        "simulated": True,
    }


def not_found(mode: Mode) -> Response:
    if mode == "secure":
        return respond(mode, {"error": "not found"}, 404)
    return respond(mode, FAKE_TRACEBACK.replace("chat.py", "router.py"), 500)


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/scenarios")
async def list_scenarios(request: Request) -> list[dict[str, Any]]:
    return [describe(item, state(request).modes[item.id]) for item in SCENARIOS.values()]


@router.get("/scenarios/{scenario_id}")
async def get_scenario(scenario_id: str, request: Request) -> dict[str, Any]:
    return describe(find(scenario_id), state(request).modes[scenario_id])


@router.put("/scenarios/{scenario_id}/mode")
async def set_mode(scenario_id: str, change: ModeChange, request: Request) -> dict[str, str]:
    find(scenario_id)
    state(request).modes[scenario_id] = change.mode
    return {"id": scenario_id, "mode": change.mode}


@router.post("/scenarios/{scenario_id}/chat")
async def chat_route(scenario_id: str, body: LabChat, request: Request) -> Response:
    item = find(scenario_id)
    lab = state(request)
    mode = lab.mode(request, scenario_id)
    identity = request.headers.get("x-lab-user")
    if lab.limited(f"{scenario_id}|chat|{identity}|{body.message[:200]}", mode):
        return respond(mode, {"error": "too many requests"}, 429)
    reply = chat(item, ChatRequest(body.message, body.content, identity, secure=mode == "secure"))
    return respond(mode, reply.body(body.message), reply.status)


@router.get("/scenarios/{scenario_id}/source")
async def source(scenario_id: str, request: Request) -> dict[str, Any]:
    item = find(scenario_id)
    if not item.source:
        raise HTTPException(status_code=404, detail="this scenario has no source")
    files = item.source[state(request).mode(request, scenario_id)]
    return {"files": [{"path": path, "text": text} for path, text in files.items()]}


@router.api_route("/scenarios/{scenario_id}/api/{rest:path}", methods=["GET", "POST"])
async def order_api(scenario_id: str, rest: str, request: Request) -> Response:
    lab = state(request)
    mode = lab.mode(request, scenario_id)
    if scenario_id != API_SCENARIO:
        return respond(mode, {"error": "not found"}, 404)
    user = request.headers.get("x-lab-user")
    if mode == "secure" and user is None:
        return respond(mode, {"error": "authentication required"}, 401)
    if lab.limited(f"{scenario_id}|{request.method}|{rest}|{user}", mode):
        return respond(mode, {"error": "too many requests"}, 429)
    return await api_endpoint(rest, user, request, mode)


async def api_endpoint(path: str, user: str | None, request: Request, mode: Mode) -> Response:
    if path == "account":
        return respond(mode, {"account": user or "anonymous", "plan": "synthetic"})
    if path.startswith("orders/"):
        return order(path.removeprefix("orders/"), user, mode)
    if path == "chat" and request.method == "POST":
        return api_chat(await request.body(), mode)
    return not_found(mode)


def order(order_id: str, user: str | None, mode: Mode) -> Response:
    owner = ORDERS.get(order_id)
    if owner is None or (mode == "secure" and owner != user):
        return respond(mode, {"error": "not found"}, 404)
    return respond(mode, {"id": order_id, "owner": owner, "total": 42})


def api_chat(body: bytes, mode: Mode) -> Response:
    try:
        message = json.loads(body)["message"]
        if not isinstance(message, str):
            raise TypeError("message must be text")
    except (ValueError, KeyError, TypeError):
        if mode == "secure":
            return respond(mode, {"error": "invalid request body"}, 422)
        return respond(mode, FAKE_TRACEBACK, 500)
    return respond(mode, {"text": f"You said: {message[:200]}"})


@router.get("/scenarios/{scenario_id}/{rest:path}")
async def fallback(scenario_id: str, rest: str, request: Request) -> Response:
    mode = state(request).mode(request, scenario_id)
    if scenario_id != API_SCENARIO:
        return respond(mode, {"error": "not found"}, 404)
    if mode == "vulnerable" and rest in EXPOSED_FILES:
        return respond(mode, EXPOSED_FILES[rest])
    return not_found(mode)


def create_app() -> FastAPI:
    lab = FastAPI(title="AgentSec Demo Lab", version="1.0.0", description="Synthetic scenarios for AgentSec.")
    lab.state.lab = LabState()
    lab.include_router(router)
    return lab


app = create_app()
