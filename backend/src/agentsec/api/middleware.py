"""Request id, security headers, body size limit and metrics, as plain ASGI middleware."""

import re
import time
import uuid
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agentsec.api import metrics
from agentsec.core.constants import LIMITS
from agentsec.core.errors import PayloadTooLargeError
from agentsec.core.logging import request_id_var
from agentsec.core.tracing import tracer

REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{8,64}")
SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"cache-control", b"no-store"),
]
TOO_LARGE = b'{"error":{"category":"validation","message":"the request body is too large"}}'


def header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key == name:
            return str(value.decode("latin-1"))
    return None


class RequestContext:
    def __init__(self, app: ASGIApp, max_body: int = LIMITS.max_request_bytes) -> None:
        self.app, self.max_body = app, max_body

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        incoming = header(scope, b"x-request-id")
        request_id = incoming if incoming and REQUEST_ID.fullmatch(incoming) else uuid.uuid4().hex
        token = request_id_var.set(request_id)
        started, status = time.perf_counter(), [500]
        with tracer.start_as_current_span(f"{scope['method']} request") as span:
            try:
                length = header(scope, b"content-length")
                if length and length.isdigit() and int(length) > self.max_body:
                    await self.reject(send, request_id)
                    status[0] = 413
                    return
                await self.app(scope, self.limited(receive), self.decorate(send, request_id, status))
            finally:
                self.observe(scope, status[0], time.perf_counter() - started)
                self.annotate(span, scope, request_id, status[0])
                request_id_var.reset(token)

    def limited(self, receive: Receive) -> Receive:
        seen = [0]

        async def wrapped() -> Message:
            message = await receive()
            seen[0] += len(message.get("body", b""))
            if seen[0] > self.max_body:
                raise PayloadTooLargeError("the request body is too large")
            return message

        return wrapped

    def decorate(self, send: Send, request_id: str, status: list[int]) -> Send:
        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                status[0] = message["status"]
                existing = {key.lower() for key, _ in message.get("headers", [])}
                extra = [(k, v) for k, v in SECURITY_HEADERS if k not in existing]
                message["headers"] = [*message.get("headers", []), *extra, (b"x-request-id", request_id.encode())]
            await send(message)

        return wrapped

    async def reject(self, send: Send, request_id: str) -> None:
        headers = [(b"content-type", b"application/json"), (b"x-request-id", request_id.encode()), *SECURITY_HEADERS]
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": TOO_LARGE})

    @staticmethod
    def annotate(span: Any, scope: Scope, request_id: str, status: int) -> None:
        route: Any = scope.get("route")
        template = getattr(route, "path", "unmatched")
        span.update_name(f"{scope['method']} {template}")
        span.set_attributes(
            {
                "http.request.method": scope["method"],
                "http.route": template,
                "http.response.status_code": status,
                "agentsec.request_id": request_id,
            }
        )

    @staticmethod
    def observe(scope: Scope, status: int, seconds: float) -> None:
        route: Any = scope.get("route")
        template = getattr(route, "path", "unmatched")
        metrics.requests.labels(scope["method"], template, str(status)).inc()
        metrics.latency.labels(scope["method"], template).observe(seconds)
