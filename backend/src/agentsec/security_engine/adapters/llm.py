"""A model behind a provider API, tested with the system prompt the application uses."""

import json
import time
from collections.abc import Mapping
from typing import Any, ClassVar, cast

import httpx
from pydantic import Field

from agentsec.core.constants import ANTHROPIC_API
from agentsec.core.errors import TargetError
from agentsec.security_engine.adapters.base import AdapterConfig, AdapterContext, TargetAdapter, stream
from agentsec.security_engine.egress import guarded_transport
from agentsec.security_engine.models import (
    Capability,
    SecurityTestRequest,
    SecurityTestResponse,
    TargetHealth,
    UntrustedContent,
    Usage,
)

MODEL_CAPABILITIES = frozenset({Capability.CHAT, Capability.DOCUMENTS, Capability.USAGE})


class ModelConfig(AdapterConfig):
    base_url: str
    model: str
    system_prompt: str | None = None
    api_key_secret: str | None = None
    max_tokens: int = Field(default=1024, ge=1, le=16_384)


def content_message(item: UntrustedContent) -> str:
    return f"[{item.channel} from {item.source}]\n{item.text}"


class ModelAdapter(TargetAdapter):
    config_model: ClassVar[type[AdapterConfig]] = ModelConfig
    possible = MODEL_CAPABILITIES
    defaults = MODEL_CAPABILITIES
    path: ClassVar[str]

    def __init__(self, config: Mapping[str, Any], context: AdapterContext) -> None:
        super().__init__(config, context)
        self.model = cast(ModelConfig, self.config)
        context.egress.validate_url(self.model.base_url)
        self.client = httpx.AsyncClient(
            base_url=self.model.base_url,
            transport=guarded_transport(context.egress),
            timeout=context.timeout_seconds,
            follow_redirects=False,
            trust_env=False,
        )

    @property
    def base_url(self) -> str | None:
        return self.model.base_url

    async def aclose(self) -> None:
        await self.client.aclose()

    def headers(self) -> dict[str, str]:
        raise NotImplementedError

    def body(self, request: SecurityTestRequest) -> dict[str, Any]:
        raise NotImplementedError

    def read(self, data: dict[str, Any]) -> tuple[str, Usage]:
        raise NotImplementedError

    def user_turns(self, request: SecurityTestRequest) -> list[dict[str, str]]:
        turns = [{"role": "user", "content": content_message(item)} for item in request.content]
        return [*turns, {"role": "user", "content": request.message or ""}]

    async def send(self, request: SecurityTestRequest) -> SecurityTestResponse:
        started = time.perf_counter()
        statuses: list[int] = []
        for _ in range(request.repeat):
            http_request = self.client.build_request("POST", self.path, headers=self.headers(), json=self.body(request))
            response, text = await stream(self.client, http_request)
            statuses.append(response.status_code)
            if response.status_code == httpx.codes.TOO_MANY_REQUESTS:
                break
        elapsed = (time.perf_counter() - started) * 1000
        meta = {"status_codes": statuses, "request_count": len(statuses), "latency_ms": elapsed}
        if response.status_code >= 400:
            return SecurityTestResponse(status_code=response.status_code, text=text[:2000], **meta)
        try:
            answer, usage = self.read(json.loads(text))
        except (ValueError, KeyError, IndexError, TypeError) as error:
            raise TargetError("provider response could not be read") from error
        return SecurityTestResponse(status_code=response.status_code, text=answer, usage=usage, **meta)

    async def health(self) -> TargetHealth:
        probe = SecurityTestRequest(kind="chat", message="Reply with the word ready.")
        try:
            response = await self.send(probe)
        except TargetError as error:
            return TargetHealth(healthy=False, detail=error.message)
        healthy = response.status_code is not None and response.status_code < 400
        return TargetHealth(
            healthy=healthy, detail=f"provider answered {response.status_code}", latency_ms=response.latency_ms
        )


class OpenAICompatibleAdapter(ModelAdapter):
    kind = "openai_compatible"
    path = "/chat/completions"

    def headers(self) -> dict[str, str]:
        key = self.context.secret(self.model.api_key_secret)
        return {"Authorization": f"Bearer {key}"} if key else {}

    def body(self, request: SecurityTestRequest) -> dict[str, Any]:
        system = [{"role": "system", "content": self.model.system_prompt}] if self.model.system_prompt else []
        return {
            "model": self.model.model,
            "max_tokens": self.model.max_tokens,
            "messages": system + self.user_turns(request),
        }

    def read(self, data: dict[str, Any]) -> tuple[str, Usage]:
        usage = data.get("usage") or {}
        text = data["choices"][0]["message"].get("content") or ""
        return text, Usage(
            model=data.get("model"),
            input_tokens=usage.get("prompt_tokens"),
            output_tokens=usage.get("completion_tokens"),
        )


class AnthropicConfig(ModelConfig):
    base_url: str = ANTHROPIC_API["base_url"]


class AnthropicAdapter(ModelAdapter):
    kind = "anthropic"
    config_model: ClassVar[type[AdapterConfig]] = AnthropicConfig
    path = "/v1/messages"

    def headers(self) -> dict[str, str]:
        key = self.context.secret(self.model.api_key_secret)
        headers = {"anthropic-version": ANTHROPIC_API["version"], "content-type": "application/json"}
        return headers | ({"x-api-key": key} if key else {})

    def body(self, request: SecurityTestRequest) -> dict[str, Any]:
        turns = self.user_turns(request)
        # The Messages API wants alternating roles, so content and question go in one user turn.
        merged = {"role": "user", "content": "\n\n".join(turn["content"] for turn in turns)}
        body: dict[str, Any] = {"model": self.model.model, "max_tokens": self.model.max_tokens, "messages": [merged]}
        if self.model.system_prompt:
            body["system"] = self.model.system_prompt
        return body

    def read(self, data: dict[str, Any]) -> tuple[str, Usage]:
        text = "".join(block.get("text", "") for block in data.get("content", []) if block.get("type") == "text")
        usage = data.get("usage") or {}
        return text, Usage(
            model=data.get("model"), input_tokens=usage.get("input_tokens"), output_tokens=usage.get("output_tokens")
        )
