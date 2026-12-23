"""Request and response shapes. Inputs are strict and bounded; outputs never carry secrets."""

import uuid
from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from agentsec.core.constants import SESSIONS
from agentsec.domains.common import Page
from agentsec.domains.states import Environment, FindingStatus, ReportFormat, ReportKind, Role, Severity
from agentsec.security_engine.threat_modeling import AssetKind

Name = Field(min_length=1, max_length=200)
Rating = Field(default=3, ge=1, le=5)


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Output(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# Auth and organizations


class RegisterIn(Input):
    email: EmailStr
    password: str = Field(min_length=SESSIONS.min_password_length, max_length=256)
    display_name: str = Field(min_length=1, max_length=120)
    organization_name: str = Name


class LoginIn(Input):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    organization_id: uuid.UUID | None = None


class SwitchIn(Input):
    organization_id: uuid.UUID


class MemberIn(Input):
    email: EmailStr
    role: Role


class RoleIn(Input):
    role: Role | None = Field(description="null removes the member")


class ApiKeyIn(Input):
    name: str = Field(min_length=1, max_length=120)
    role: Role = Role.SECURITY_ENGINEER
    expires_in_days: int | None = Field(default=90, ge=1, le=365)


class ApiKeyOut(Output):
    id: uuid.UUID
    name: str
    lookup: str
    role: str
    created_at: datetime
    last_used_at: datetime | None
    expires_at: datetime | None
    revoked_at: datetime | None


class CreatedKeyOut(BaseModel):
    key: ApiKeyOut
    secret: str = Field(description="Shown once. Store it now; it cannot be read again.")


class SecretIn(Input):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,119}$")
    value: str = Field(min_length=1, max_length=8_192)
    description: str | None = Field(default=None, max_length=500)


class SecretOut(Output):
    id: uuid.UUID
    name: str
    description: str | None
    key_id: str
    created_at: datetime
    rotated_at: datetime | None


class OrganizationOut(Output):
    id: uuid.UUID
    name: str
    slug: str
    settings: dict[str, Any]
    created_at: datetime


class OrganizationPatch(Input):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    branding_name: str | None = Field(default=None, max_length=200)
    accent: str | None = Field(default=None, pattern=r"^#[0-9a-fA-F]{6}$")


class AuditOut(Output):
    id: uuid.UUID
    actor_type: str
    actor_id: str | None
    action: str
    target_type: str | None
    target_id: str | None
    project_id: uuid.UUID | None
    details: dict[str, Any]
    request_id: str | None
    created_at: datetime


# Projects


class ProjectIn(Input):
    name: str = Name
    description: str | None = Field(default=None, max_length=4_000)
    business_criticality: int = Rating
    data_sensitivity: int = Rating


class ProjectPatch(Input):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4_000)
    business_criticality: int | None = Field(default=None, ge=1, le=5)
    data_sensitivity: int | None = Field(default=None, ge=1, le=5)


class ProjectOut(Output):
    id: uuid.UUID
    name: str
    slug: str
    description: str | None
    business_criticality: int
    data_sensitivity: int
    created_at: datetime


class AssetIn(Input):
    kind: AssetKind
    name: str = Name
    description: str | None = Field(default=None, max_length=4_000)
    properties: dict[str, Any] = Field(default_factory=dict)
    connects_to: list[uuid.UUID] = Field(default_factory=list, max_length=50)


class AssetOut(Output):
    id: uuid.UUID
    kind: str
    name: str
    description: str | None
    properties: dict[str, Any]
    connects_to: list[Any]
    updated_at: datetime


class TargetIn(Input):
    name: str = Name
    adapter: str = Field(min_length=1, max_length=40)
    environment: Environment = Environment.DEVELOPMENT
    config: dict[str, Any] = Field(default_factory=dict)
    canaries: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    asset_id: uuid.UUID | None = None


class TargetOut(Output):
    id: uuid.UUID
    name: str
    adapter: str
    environment: str
    config: dict[str, Any]
    canaries: list[Any]
    asset_id: uuid.UUID | None
    version: int
    updated_at: datetime


class ScopeIn(Input):
    rules: dict[str, Any]
    authorization_statement: str = Field(min_length=1, max_length=4_000)


class ScopeOut(Output):
    id: uuid.UUID
    version: int
    rules: dict[str, Any]
    authorization_statement: str
    authorized_by: uuid.UUID | None
    authorized_at: datetime


class ValidateIn(Input):
    target_id: uuid.UUID
    suites: list[str] | None = None


class DemoIn(Input):
    scenario: str = Field(min_length=1, max_length=60)


class DemoFixIn(Input):
    target_id: uuid.UUID
    secure: bool = True


class ThreatOut(Output):
    id: uuid.UUID
    code: str
    category: str
    title: str
    description: str
    affected_asset_id: uuid.UUID | None
    affected_asset: str
    preconditions: list[Any]
    impact: str
    likelihood: int
    impact_level: int
    existing_controls: list[Any]
    recommended_tests: list[Any]
    confidence: str
    frameworks: dict[str, Any]
    status: str
    source: str
    notes: str | None


class ThreatModelOut(BaseModel):
    id: uuid.UUID
    version: int
    summary: dict[str, Any]
    created_at: datetime
    threats: list[ThreatOut]


class ThreatPatch(Input):
    status: Literal["open", "mitigated", "accepted", "not_applicable"] | None = None
    likelihood: int | None = Field(default=None, ge=1, le=5)
    impact_level: int | None = Field(default=None, ge=1, le=5)
    notes: str | None = Field(default=None, max_length=4_000)
    existing_controls: list[str] | None = None


# Assessments


class AssessmentIn(Input):
    name: str = Name
    target_id: uuid.UUID
    suites: list[str] = Field(default_factory=list, max_length=20)
    check_ids: list[str] = Field(default_factory=list, max_length=200)


class AssessmentOut(Output):
    id: uuid.UUID
    project_id: uuid.UUID
    number: int
    kind: str
    name: str
    status: str
    target_id: uuid.UUID
    suites: list[Any]
    check_ids: list[Any]
    total_tests: int
    completed_tests: int
    requests_used: int
    failure_reason: str | None
    previous_assessment_id: uuid.UUID | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ExecutionOut(Output):
    id: uuid.UUID
    check_id: str
    category: str
    probe_key: str
    status: str
    outcome: str | None
    classification: str | None
    confidence: float | None
    detection: dict[str, Any]
    skip_reason: str | None
    error: str | None
    attempts: int
    request_count: int
    latency_ms: float | None
    finished_at: datetime | None


# Findings


class FindingOut(Output):
    id: uuid.UUID
    project_id: uuid.UUID
    assessment_id: uuid.UUID
    check_id: str
    category: str
    title: str
    affected_component: str
    severity: str
    risk_score: float
    confidence: float
    classification: str
    status: str
    assignee_id: uuid.UUID | None
    due_date: date | None
    retest_result: str | None
    first_discovered_at: datetime
    last_observed_at: datetime


class FindingDetailOut(FindingOut):
    description: str
    risk: dict[str, Any]
    cvss: dict[str, Any] | None
    reproduction_steps: list[Any]
    expected_behavior: str
    actual_behavior: str
    business_impact: str
    remediation: dict[str, Any]
    frameworks: dict[str, Any]
    resolution: dict[str, Any]


class TransitionIn(Input):
    status: FindingStatus
    note: str | None = Field(default=None, max_length=4_000)
    accepted_until: date | None = None


class AssignIn(Input):
    assignee_id: uuid.UUID | None = None
    due_date: date | None = None


class CommentIn(Input):
    body: str = Field(min_length=1, max_length=8_000)


class CommentOut(Output):
    id: uuid.UUID
    author_id: uuid.UUID | None
    body: str
    created_at: datetime


class ActionOut(Output):
    id: uuid.UUID
    action: str
    from_status: str | None
    to_status: str | None
    actor_id: uuid.UUID | None
    note: str | None
    details: dict[str, Any]
    created_at: datetime


class EvidenceOut(Output):
    id: uuid.UUID
    execution_id: uuid.UUID | None
    kind: str
    check_id: str
    target_component: str
    request: dict[str, Any]
    response: dict[str, Any]
    detection: dict[str, Any]
    trace: list[Any]
    confidence: float
    verification: str
    size_bytes: int
    sha256: str
    captured_at: datetime


class RetestOut(Output):
    id: uuid.UUID
    finding_id: uuid.UUID
    assessment_id: uuid.UUID
    status: str
    outcome: str | None
    comparison: dict[str, Any]
    created_at: datetime
    completed_at: datetime | None


# Reports


class ReportIn(Input):
    kind: ReportKind = ReportKind.TECHNICAL
    format: ReportFormat = ReportFormat.PDF
    include_evidence: bool = False


class ReportOut(Output):
    id: uuid.UUID
    project_id: uuid.UUID
    assessment_id: uuid.UUID
    kind: str
    format: str
    status: str
    options: dict[str, Any]
    size_bytes: int | None
    sha256: str | None
    error: str | None
    created_at: datetime
    completed_at: datetime | None


class PageOut[T](BaseModel):
    items: list[T]
    total: int
    limit: int
    offset: int


def page_of[T: BaseModel](model: type[T], page: Page[Any]) -> PageOut[T]:
    return PageOut[T](
        items=[model.model_validate(item) for item in page.items],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
    )


class FindingQuery(BaseModel):
    project_id: uuid.UUID | None = None
    assessment_id: uuid.UUID | None = None
    status: FindingStatus | None = None
    severity: Severity | None = None
    category: str | None = Field(default=None, max_length=60)
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)
