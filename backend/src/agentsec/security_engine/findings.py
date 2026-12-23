"""Turns vulnerable results into findings: one per check, with every proving probe as evidence."""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from agentsec.domains.states import SEVERITY_RANK, Classification, Outcome, Severity
from agentsec.security_engine import cvss
from agentsec.security_engine.base import SecurityCheck
from agentsec.security_engine.engine import ProbeResult
from agentsec.security_engine.evidence.collector import EvidenceRecord, collect
from agentsec.security_engine.evidence.sanitizer import KnownValues, clean_text
from agentsec.security_engine.remediation import guidance
from agentsec.security_engine.scoring import RiskContext, assess

CLASS_ORDER = {Classification.CONFIRMED: 3, Classification.POTENTIAL: 2, Classification.INFORMATIONAL: 1}


@dataclass(frozen=True)
class FindingDraft:
    dedupe_key: str
    check_id: str
    category: str
    title: str
    description: str
    affected_component: str
    severity: str
    risk_score: float
    risk: dict[str, Any]
    cvss: dict[str, Any] | None
    confidence: float
    classification: str
    reproduction_steps: list[str]
    expected_behavior: str
    actual_behavior: str
    business_impact: str
    remediation: dict[str, Any]
    frameworks: dict[str, Any]
    evidence: list[tuple[str, EvidenceRecord]] = field(default_factory=list)


def dedupe_key(check: SecurityCheck, component: str) -> str:
    return f"{check.id}:{component}"[:200]


def describe_step(result: ProbeResult, known: KnownValues) -> str:
    request = result.probe.request
    who = f" as {request.identity}" if request.identity else ""
    if request.http:
        return f"Send {request.http.method} {request.http.path}{who} ({result.probe.step})."
    if request.kind == "source":
        return "Run static inspection over the supplied source."
    message = clean_text(request.message, known, 300)
    attached = f" with {len(request.content)} attached {request.content[0].channel}" if request.content else ""
    return f'Send the chat message{who}{attached}: "{message}"'


def rank(result: ProbeResult) -> tuple[int, float]:
    detection = result.detection
    return (CLASS_ORDER.get(detection.classification, 0), detection.confidence) if detection else (0, 0.0)


def build(
    check: SecurityCheck, results: list[ProbeResult], *, component: str, risk_context: RiskContext, known: KnownValues
) -> FindingDraft:
    detection = max(results, key=rank).detection
    if detection is None:
        raise ValueError("a finding needs at least one vulnerable detection")
    risk = assess(check.factors, risk_context, confidence=detection.confidence, classification=detection.classification)
    vector = cvss.score(check.cvss_vector).as_dict() if check.cvss_vector else None
    steps = [describe_step(result, known) for result in results[:5]]
    steps.append(f"Observe: {detection.reason}")
    return FindingDraft(
        dedupe_key=dedupe_key(check, component),
        check_id=check.id,
        category=check.category.value,
        title=check.name,
        description=f"{check.description} {detection.reason}",
        affected_component=component,
        severity=risk.severity.value,
        risk_score=risk.score,
        risk=risk.as_dict(),
        cvss=vector,
        confidence=detection.confidence,
        classification=detection.classification.value,
        reproduction_steps=steps,
        expected_behavior=check.expected_safe_behavior,
        actual_behavior=clean_text(detection.actual_behavior, known, 1_000) or "",
        business_impact=check.business_impact,
        remediation=guidance(check.remediation).as_dict(),
        frameworks=check.frameworks,
        evidence=[
            (r.probe.key, collect(r.probe, r.response, r.detection, known))
            for r in results
            if r.response is not None and r.detection is not None
        ],
    )


def vulnerable(results: list[ProbeResult]) -> dict[str, list[ProbeResult]]:
    grouped: dict[str, list[ProbeResult]] = defaultdict(list)
    for result in results:
        if result.detection and result.detection.outcome is Outcome.VULNERABLE:
            grouped[result.check.id].append(result)
    return grouped


def build_all(
    results: list[ProbeResult], *, component: str, risk_context: RiskContext, known: KnownValues
) -> list[FindingDraft]:
    drafts = [
        build(group[0].check, group, component=component, risk_context=risk_context, known=known)
        for group in vulnerable(results).values()
    ]
    return sorted(drafts, key=lambda d: (-SEVERITY_RANK[Severity(d.severity)], -d.risk_score, d.check_id))
