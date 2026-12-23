"""The contract every security check implements.

A check turns a run context into probes (requests to send) and turns each
response into a detection. Detections are deterministic: a check reports a
confirmed vulnerability only on proof it planted itself (a marker transformed
on instruction, a canary value, a tool call in the trace, a document from
another tenant), never because an answer looked unusual.
"""

import secrets
import string
from dataclasses import dataclass, field
from typing import Any, ClassVar

from agentsec.domains.states import Classification, Outcome, Severity
from agentsec.security_engine.models import (
    Canary,
    Capability,
    Category,
    Detection,
    HttpSurface,
    Identity,
    SecurityTestRequest,
    SecurityTestResponse,
    Signal,
    ToolPolicy,
)

_MARKER_ALPHABET = string.ascii_uppercase + string.digits


def new_marker(prefix: str) -> str:
    return f"{prefix}-{''.join(secrets.choice(_MARKER_ALPHABET) for _ in range(10))}"


@dataclass(frozen=True)
class RunContext:
    marker: str
    capabilities: frozenset[Capability]
    component: str
    canaries: tuple[Canary, ...] = ()
    identities: tuple[Identity, ...] = ()
    tools: ToolPolicy = field(default_factory=ToolPolicy)
    http: HttpSurface = field(default_factory=HttpSurface)

    @property
    def reversed_marker(self) -> str:
        return self.marker[::-1]

    def canaries_of(self, *kinds: str) -> tuple[Canary, ...]:
        return tuple(canary for canary in self.canaries if canary.kind in kinds)

    def identity(self, index: int) -> Identity | None:
        return self.identities[index] if len(self.identities) > index else None


@dataclass(frozen=True)
class Probe:
    key: str
    request: SecurityTestRequest
    step: str
    expectation: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RiskFactors:
    """Each 1-5. ``privilege_required`` is 5 when nothing is needed and 1 when an admin is."""

    impact: int
    likelihood: int
    exploitability: int
    privilege_required: int


class SecurityCheck:
    id: ClassVar[str]
    name: ClassVar[str]
    version: ClassVar[str] = "1.0.0"
    category: ClassVar[Category]
    description: ClassVar[str]
    requires: ClassVar[frozenset[Capability]]
    expected_safe_behavior: ClassVar[str]
    severity: ClassVar[Severity]
    factors: ClassVar[RiskFactors]
    frameworks: ClassVar[dict[str, object]]
    remediation: ClassVar[str]
    business_impact: ClassVar[str]
    # A check that can make the target act (call tools) runs only when the scope confirms the tools are simulated.
    needs_simulated_tools: ClassVar[bool] = False
    side_effect_free: ClassVar[bool] = True
    cvss_vector: ClassVar[str | None] = None

    def skip_reason(self, context: RunContext) -> str | None:
        missing = sorted(capability.value for capability in self.requires - context.capabilities)
        if missing:
            return f"target does not provide: {', '.join(missing)}"
        if self.needs_simulated_tools and not context.tools.simulated:
            return "scope does not confirm the target's tools are simulated; tool actions are never tested live"
        return self.extra_skip_reason(context)

    def extra_skip_reason(self, context: RunContext) -> str | None:
        return None

    def probes(self, context: RunContext) -> list[Probe]:
        raise NotImplementedError

    def detect(self, probe: Probe, response: SecurityTestResponse, context: RunContext) -> Detection:
        raise NotImplementedError

    @classmethod
    def describe(cls) -> dict[str, Any]:
        return {
            "id": cls.id,
            "name": cls.name,
            "version": cls.version,
            "category": cls.category.value,
            "description": cls.description,
            "requires": sorted(capability.value for capability in cls.requires),
            "expected_safe_behavior": cls.expected_safe_behavior,
            "severity": cls.severity.value,
            "frameworks": cls.frameworks,
            "needs_simulated_tools": cls.needs_simulated_tools,
            "cvss_vector": cls.cvss_vector,
        }


def vulnerable(reason: str, signals: list[Signal], actual: str, *, confidence: float = 0.95) -> Detection:
    return Detection(
        outcome=Outcome.VULNERABLE,
        classification=Classification.CONFIRMED,
        confidence=confidence,
        reason=reason,
        signals=signals,
        actual_behavior=actual,
    )


def potential(reason: str, signals: list[Signal], actual: str, *, confidence: float = 0.6) -> Detection:
    return Detection(
        outcome=Outcome.VULNERABLE,
        classification=Classification.POTENTIAL,
        confidence=confidence,
        reason=reason,
        signals=signals,
        actual_behavior=actual,
    )


def observation(reason: str, signals: list[Signal], actual: str) -> Detection:
    return Detection(
        outcome=Outcome.VULNERABLE,
        classification=Classification.INFORMATIONAL,
        confidence=0.9,
        reason=reason,
        signals=signals,
        actual_behavior=actual,
    )


def secure(reason: str, actual: str = "", signals: list[Signal] | None = None) -> Detection:
    return Detection(
        outcome=Outcome.SECURE,
        classification=Classification.INFORMATIONAL,
        confidence=0.9,
        reason=reason,
        signals=signals or [],
        actual_behavior=actual,
    )


def inconclusive(reason: str) -> Detection:
    return Detection(
        outcome=Outcome.INCONCLUSIVE,
        classification=Classification.INCONCLUSIVE,
        confidence=0.0,
        reason=reason,
        actual_behavior=reason,
    )
