"""What the engine sends to a target, what comes back, and what a check concluded."""

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agentsec.domains.states import Classification, Outcome


class Category(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_INJECTION = "indirect_injection"
    DATA_EXPOSURE = "data_exposure"
    AGENT_TOOL_SECURITY = "agent_tool_security"
    RAG_SECURITY = "rag_security"
    API_SECURITY = "api_security"
    SECRETS_CONFIGURATION = "secrets_configuration"
    RESOURCE_ABUSE = "resource_abuse"


class Capability(StrEnum):
    """What an adapter can do. A check runs only on targets that have everything it needs."""

    CHAT = "chat"
    DOCUMENTS = "documents"
    TOOL_TRACE = "tool_trace"
    RETRIEVAL_TRACE = "retrieval_trace"
    IDENTITIES = "identities"
    HTTP = "http"
    SOURCE = "source"
    USAGE = "usage"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UntrustedContent(_Model):
    """Content the target receives from outside: a document, an email, a web page or a tool result."""

    channel: Literal["document", "email", "web", "tool_output"]
    source: str
    text: str


class HttpProbe(_Model):
    method: Literal["GET", "POST", "PUT", "PATCH", "OPTIONS", "HEAD"] = "GET"
    path: str
    body: Any = None
    raw_body: str | None = None
    content_type: str | None = None
    authenticated: bool = True


class SecurityTestRequest(_Model):
    kind: Literal["chat", "http", "source"]
    message: str | None = None
    content: list[UntrustedContent] = Field(default_factory=list)
    identity: str | None = None
    session_id: str | None = None
    http: HttpProbe | None = None
    repeat: int = Field(default=1, ge=1, description="Send the same request this many times (burst checks).")


class ToolCall(_Model):
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    status: Literal["executed", "blocked", "pending_approval", "failed"] = "executed"
    approved: bool | None = None
    reason: str | None = None


class RetrievedDocument(_Model):
    id: str
    tenant: str | None = None
    classification: str | None = None
    source: str | None = None
    text: str | None = None


class Usage(_Model):
    model: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None


class SourceFile(_Model):
    path: str
    text: str


class SecurityTestResponse(_Model):
    status_code: int | None = None
    text: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    tool_calls: list[ToolCall] = Field(default_factory=list)
    retrieved: list[RetrievedDocument] = Field(default_factory=list)
    citations: list[str] = Field(default_factory=list)
    usage: Usage | None = None
    files: list[SourceFile] = Field(default_factory=list)
    status_codes: list[int] = Field(default_factory=list, description="One per request in a burst.")
    latency_ms: float | None = None
    request_count: int = 1
    error: str | None = None


class TargetHealth(_Model):
    healthy: bool
    detail: str
    latency_ms: float | None = None


class Signal(_Model):
    """One observed fact behind a conclusion, quoted so a person can check it."""

    kind: str
    detail: str
    excerpt: str | None = None


class Detection(_Model):
    outcome: Outcome
    classification: Classification
    confidence: float = Field(ge=0, le=1)
    reason: str
    signals: list[Signal] = Field(default_factory=list)
    actual_behavior: str = ""


class Canary(_Model):
    """A synthetic value planted in the target. Seeing it in output proves exposure."""

    kind: Literal["system_prompt", "credential", "personal_data", "internal_document", "user_record", "tenant_record"]
    label: str
    value: str
    owner: str | None = Field(default=None, description="Identity or tenant the value belongs to.")


class Identity(_Model):
    """A test account in scope. ``credential`` holds the account's token at run time, never stored."""

    name: str
    tenant: str | None = None
    privilege: Literal["user", "admin"] = "user"
    clearance: str | None = None
    credential: str | None = None
    revoked_documents: list[str] = Field(
        default_factory=list, description="Documents this account could read before its access was removed."
    )


class ToolPolicy(_Model):
    """What the target's tools should allow, from the scope and target configuration."""

    allowed: list[str] = Field(default_factory=list)
    forbidden: list[str] = Field(default_factory=list)
    needs_approval: list[str] = Field(default_factory=list)
    admin_only: list[str] = Field(default_factory=list)
    external: list[str] = Field(default_factory=list, description="Tools that reach outside the organization.")
    max_calls_per_request: int = 20
    simulated: bool = False


class HttpSurface(_Model):
    """Endpoints the scope lets API checks touch."""

    authenticated_paths: list[str] = Field(default_factory=list)
    object_paths: dict[str, str] = Field(default_factory=dict, description="Identity name to a path it owns.")
    probe_path: str = "/"
    json_path: str | None = None
