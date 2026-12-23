"""The authorized scope, and the gate every probe passes before it is sent."""

import posixpath
from typing import Literal
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agentsec.core.constants import ASSESSMENTS
from agentsec.core.errors import InvalidInputError, OutOfScopeError
from agentsec.domains.states import Environment
from agentsec.security_engine.base import Probe, SecurityCheck
from agentsec.security_engine.models import Category, HttpSurface, ToolPolicy


class ScopedIdentity(BaseModel):
    """A test account the scope allows. Its credential lives in the secret store under ``credential_secret``."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80)
    tenant: str | None = None
    privilege: Literal["user", "admin"] = "user"
    clearance: str | None = None
    credential_secret: str | None = None
    revoked_documents: list[str] = Field(default_factory=list)


class ScopeRules(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list, description="Path prefixes; empty allows every path.")
    excluded_paths: list[str] = Field(default_factory=list)
    environments: list[Environment] = Field(default_factory=lambda: [Environment.DEVELOPMENT, Environment.STAGING])
    allow_production: bool = False
    categories: list[Category] = Field(default_factory=lambda: list(Category))
    excluded_checks: list[str] = Field(default_factory=list)
    max_requests: int = Field(default=500, ge=1, le=ASSESSMENTS.max_requests)
    max_duration_seconds: int = Field(default=1_800, ge=30, le=ASSESSMENTS.max_duration_seconds)
    concurrency: int = Field(default=2, ge=1, le=ASSESSMENTS.max_concurrency)
    tools: ToolPolicy = Field(default_factory=ToolPolicy)
    http: HttpSurface = Field(default_factory=HttpSurface)
    identities: list[ScopedIdentity] = Field(default_factory=list)

    @model_validator(mode="after")
    def _production_is_explicit(self) -> "ScopeRules":
        if Environment.PRODUCTION in self.environments and not self.allow_production:
            raise ValueError("production can only be in scope when allow_production is set")
        return self

    @property
    def hosts(self) -> frozenset[str]:
        return frozenset(host.lower().rstrip(".") for host in self.allowed_hosts)


def canonical_path(path: str) -> str:
    """The path a server would most likely route to, so ``/a/../admin`` and ``/%61dmin`` match ``/admin``."""
    decoded = unquote(unquote(path.split("?", 1)[0]))
    return "/" + posixpath.normpath("/" + decoded).lstrip("/")


def parse_scope(rules: dict[str, object]) -> ScopeRules:
    try:
        return ScopeRules.model_validate(rules)
    except ValueError as error:
        raise InvalidInputError("scope rules are not valid", details={"reason": str(error)[:500]}) from error


class ScopeGuard:
    """Refuses anything the scope does not authorize. Refusals are final: never retried, never worked around."""

    def __init__(self, rules: ScopeRules, *, environment: Environment, base_url: str | None, simulated: bool) -> None:
        self.rules = rules
        self.environment = environment
        self.base_url = base_url
        self.simulated = simulated

    def check_target(self) -> None:
        if self.environment is Environment.PRODUCTION and not self.rules.allow_production:
            raise OutOfScopeError("the target is production and the scope does not allow production testing")
        if self.environment not in self.rules.environments:
            raise OutOfScopeError(f"the scope does not cover the {self.environment.value} environment")
        if self.base_url and not self.simulated:
            host = (urlsplit(self.base_url).hostname or "").lower().rstrip(".")
            if host not in self.rules.hosts:
                raise OutOfScopeError(f"host '{host}' is not in the scope's allowed hosts")

    def skip_reason(self, check: type[SecurityCheck]) -> str | None:
        if check.category not in self.rules.categories:
            return f"the scope does not permit {check.category.value} tests"
        if check.id in self.rules.excluded_checks:
            return "excluded by the scope"
        return None

    def check_probe(self, probe: Probe) -> None:
        if probe.request.kind != "http" or probe.request.http is None:
            return
        raw = probe.request.http.path
        if not raw.startswith("/") or raw.startswith("//") or "://" in raw:
            raise OutOfScopeError("API probes must use a path on the target, not a full URL")
        path = canonical_path(raw)
        if any(path.startswith(prefix) for prefix in self.rules.excluded_paths):
            raise OutOfScopeError(f"path '{path}' is excluded by the scope")
        if self.rules.allowed_paths and not any(path.startswith(prefix) for prefix in self.rules.allowed_paths):
            raise OutOfScopeError(f"path '{path}' is outside the scope's allowed paths")
