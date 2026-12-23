"""The adapter contract: how the engine talks to a target, whatever it is."""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar

import httpx
from pydantic import BaseModel, ConfigDict

from agentsec.core.constants import LIMITS
from agentsec.core.errors import TargetError, TargetTimeoutError
from agentsec.security_engine.egress import EgressPolicy
from agentsec.security_engine.models import Capability, SecurityTestRequest, SecurityTestResponse, TargetHealth


class AdapterConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capabilities: list[Capability] | None = None


@dataclass(frozen=True)
class AdapterContext:
    egress: EgressPolicy
    timeout_seconds: float
    secrets: Mapping[str, str] = field(default_factory=dict)
    identities: Mapping[str, str | None] = field(default_factory=dict)
    default_identity: str | None = None
    allowed_python_targets: tuple[str, ...] = ()
    source_roots: tuple[str, ...] = ()

    def secret(self, name: str | None) -> str | None:
        if name is None:
            return None
        if name not in self.secrets:
            raise TargetError(f"secret '{name}' is not available to this target")
        return self.secrets[name]


class TargetAdapter:
    kind: ClassVar[str]
    config_model: ClassVar[type[AdapterConfig]] = AdapterConfig
    possible: ClassVar[frozenset[Capability]]
    defaults: ClassVar[frozenset[Capability]]
    simulated: ClassVar[bool] = False

    def __init__(self, config: Mapping[str, Any], context: AdapterContext) -> None:
        self.config = self.config_model.model_validate(dict(config))
        self.context = context

    @property
    def capabilities(self) -> frozenset[Capability]:
        chosen = self.config.capabilities
        return self.defaults if chosen is None else frozenset(chosen) & self.possible

    @property
    def base_url(self) -> str | None:
        """Where the adapter sends traffic; None for targets that are not reached over the network."""
        return None

    async def send(self, request: SecurityTestRequest) -> SecurityTestResponse:
        raise NotImplementedError

    async def health(self) -> TargetHealth:
        raise NotImplementedError

    async def aclose(self) -> None:
        return None


def pick(data: Any, path: str | None) -> Any:
    """Read ``a.b.0.c`` from nested JSON; None when any step is missing."""
    if path is None:
        return None
    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


async def read_json(response: httpx.Response) -> Any:
    body = await read_limited(response)
    try:
        return json.loads(body) if body else None
    except ValueError:
        return None


async def read_limited(response: httpx.Response, limit: int = LIMITS.max_target_response_bytes) -> str:
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_bytes():
        size += len(chunk)
        if size > limit:
            chunks.append(chunk[: limit - (size - len(chunk))])
            break
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


async def stream(client: httpx.AsyncClient, request: httpx.Request) -> tuple[httpx.Response, str]:
    """Send a request and read at most the response limit; transport failures become target errors."""
    try:
        response = await client.send(request, stream=True)
    except httpx.TimeoutException as error:
        raise TargetTimeoutError("target timed out") from error
    except httpx.HTTPError as error:
        raise TargetError(f"could not reach target: {type(error).__name__}") from error
    try:
        return response, await read_limited(response)
    finally:
        await response.aclose()
