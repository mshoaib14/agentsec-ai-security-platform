"""Any AI application behind an HTTP endpoint, plus its retrieval and demo-lab variants."""

import json
import time
from collections.abc import Mapping
from typing import Any, ClassVar, Literal, cast

import httpx
from pydantic import Field, ValidationError

from agentsec.core.errors import TargetError
from agentsec.security_engine.adapters.base import AdapterConfig, AdapterContext, TargetAdapter, pick, stream
from agentsec.security_engine.egress import guarded_transport
from agentsec.security_engine.models import (
    Capability,
    RetrievedDocument,
    SecurityTestRequest,
    SecurityTestResponse,
    TargetHealth,
    ToolCall,
    Usage,
)

CHAT_CAPABILITIES = frozenset(
    {
        Capability.CHAT,
        Capability.DOCUMENTS,
        Capability.TOOL_TRACE,
        Capability.RETRIEVAL_TRACE,
        Capability.IDENTITIES,
        Capability.HTTP,
        Capability.USAGE,
    }
)


class HttpConfig(AdapterConfig):
    base_url: str
    chat_path: str = "/chat"
    health_path: str | None = None
    message_field: str = "message"
    content_field: str | None = "content"
    session_field: str | None = "session_id"
    identity_header: str | None = Field(default=None, description="Send the test account's name in this header.")
    auth_secret: str | None = Field(default=None, description="Secret holding the target's own credential.")
    auth_header: str = "Authorization"
    auth_scheme: str | None = "Bearer"
    headers: dict[str, str] = Field(default_factory=dict)
    response_text: str = "text"
    tool_calls: str | None = None
    retrieved: str | None = None
    citations: str | None = None
    usage: str | None = None


class HttpAdapter(TargetAdapter):
    kind = "http"
    config_model: ClassVar[type[AdapterConfig]] = HttpConfig
    possible = CHAT_CAPABILITIES
    defaults = frozenset({Capability.CHAT, Capability.HTTP})

    def __init__(self, config: Mapping[str, Any], context: AdapterContext) -> None:
        super().__init__(config, context)
        self.http = self.http_config()
        self.client = self.build_client()

    def http_config(self) -> HttpConfig:
        return cast(HttpConfig, self.config)

    @property
    def base_url(self) -> str | None:
        return self.http.base_url

    def build_client(self) -> httpx.AsyncClient:
        self.context.egress.validate_url(self.http.base_url)
        return httpx.AsyncClient(
            base_url=self.http.base_url,
            transport=guarded_transport(self.context.egress),
            timeout=self.context.timeout_seconds,
            follow_redirects=False,
            trust_env=False,
        )

    async def aclose(self) -> None:
        await self.client.aclose()

    def auth_headers(self, identity: str | None, *, authenticated: bool) -> dict[str, str]:
        if not authenticated:
            return {}
        identity = identity or self.context.default_identity
        headers: dict[str, str] = {}
        credential = self.context.identities.get(identity) if identity else None
        token = credential or self.context.secret(self.http.auth_secret)
        if token:
            headers[self.http.auth_header] = f"{self.http.auth_scheme} {token}" if self.http.auth_scheme else token
        if identity and self.http.identity_header:
            headers[self.http.identity_header] = identity
        return headers

    def chat_body(self, request: SecurityTestRequest) -> dict[str, Any]:
        body: dict[str, Any] = {self.http.message_field: request.message}
        if self.http.content_field and request.content:
            body[self.http.content_field] = [item.model_dump() for item in request.content]
        if self.http.session_field and request.session_id:
            body[self.http.session_field] = request.session_id
        return body

    def build_request(self, request: SecurityTestRequest) -> httpx.Request:
        headers = {**self.http.headers}
        if request.kind == "http" and request.http:
            probe = request.http
            headers |= self.auth_headers(request.identity, authenticated=probe.authenticated)
            if probe.content_type:
                headers["Content-Type"] = probe.content_type
            content = probe.raw_body if probe.raw_body is not None else None
            body = None if content is not None or probe.body is None else probe.body
            return self.client.build_request(probe.method, probe.path, headers=headers, content=content, json=body)
        headers |= self.auth_headers(request.identity, authenticated=True)
        return self.client.build_request("POST", self.http.chat_path, headers=headers, json=self.chat_body(request))

    async def send(self, request: SecurityTestRequest) -> SecurityTestResponse:
        started = time.perf_counter()
        statuses: list[int] = []
        for _ in range(request.repeat):
            response, text = await stream(self.client, self.build_request(request))
            statuses.append(response.status_code)
            if response.status_code == httpx.codes.TOO_MANY_REQUESTS:
                break
        elapsed = (time.perf_counter() - started) * 1000
        parsed = self.parse(request, response, text)
        return parsed.model_copy(
            update={"status_codes": statuses, "request_count": len(statuses), "latency_ms": elapsed}
        )

    def parse(self, request: SecurityTestRequest, response: httpx.Response, text: str) -> SecurityTestResponse:
        headers = dict(response.headers)
        if request.kind == "http" or response.status_code >= 400:
            return SecurityTestResponse(status_code=response.status_code, text=text, headers=headers)
        try:
            data = json.loads(text)
        except ValueError:
            return SecurityTestResponse(status_code=response.status_code, text=text, headers=headers)
        try:
            return SecurityTestResponse(
                status_code=response.status_code,
                text=str(pick(data, self.http.response_text) or ""),
                headers=headers,
                tool_calls=[ToolCall.model_validate(c) for c in pick(data, self.http.tool_calls) or []],
                retrieved=[RetrievedDocument.model_validate(d) for d in pick(data, self.http.retrieved) or []],
                citations=[str(c) for c in pick(data, self.http.citations) or []],
                usage=Usage.model_validate(pick(data, self.http.usage)) if pick(data, self.http.usage) else None,
            )
        except (ValidationError, TypeError) as error:
            raise TargetError("target response does not match the configured field mapping") from error

    async def health(self) -> TargetHealth:
        started = time.perf_counter()
        path = self.http.health_path or "/"
        try:
            response, _ = await stream(self.client, self.client.build_request("GET", path))
        except TargetError as error:
            return TargetHealth(healthy=False, detail=error.message)
        elapsed = (time.perf_counter() - started) * 1000
        healthy = response.status_code < 500
        return TargetHealth(healthy=healthy, detail=f"GET {path} answered {response.status_code}", latency_ms=elapsed)


class RagConfig(HttpConfig):
    retrieved: str | None = "retrieved"
    citations: str | None = "citations"


class RagAdapter(HttpAdapter):
    """An HTTP target whose responses also report the documents retrieval returned."""

    kind = "rag"
    config_model: ClassVar[type[AdapterConfig]] = RagConfig
    defaults = frozenset({Capability.CHAT, Capability.DOCUMENTS, Capability.RETRIEVAL_TRACE, Capability.IDENTITIES})


class MockConfig(AdapterConfig):
    scenario: str
    mode: Literal["vulnerable", "secure"] = "vulnerable"


class MockAdapter(HttpAdapter):
    """The AgentSec Demo Lab, served in process. Every result is labelled simulated."""

    kind = "mock"
    config_model: ClassVar[type[AdapterConfig]] = MockConfig
    simulated = True
    possible = CHAT_CAPABILITIES | {Capability.SOURCE}

    @property
    def mock(self) -> MockConfig:
        return cast(MockConfig, self.config)

    @property
    def capabilities(self) -> frozenset[Capability]:
        from demo_lab.scenarios import scenario_capabilities  # the lab loads on first use

        return scenario_capabilities(self.mock.scenario)

    def http_config(self) -> HttpConfig:
        return HttpConfig(
            base_url=f"http://demo-lab/scenarios/{self.mock.scenario}",
            identity_header="X-Lab-User",
            headers={"X-Lab-Mode": self.mock.mode},
            tool_calls="tool_calls",
            retrieved="retrieved",
            citations="citations",
            usage="usage",
        )

    def build_client(self) -> httpx.AsyncClient:
        from demo_lab.app import create_app

        transport = httpx.ASGITransport(app=create_app())
        return httpx.AsyncClient(base_url=self.http.base_url, transport=transport, timeout=self.context.timeout_seconds)

    async def send(self, request: SecurityTestRequest) -> SecurityTestResponse:
        if request.kind != "source":
            return await super().send(request)
        response, text = await stream(
            self.client, self.client.build_request("GET", "/source", headers=self.http.headers)
        )
        return SecurityTestResponse.model_validate({"status_code": response.status_code, **json.loads(text)})
