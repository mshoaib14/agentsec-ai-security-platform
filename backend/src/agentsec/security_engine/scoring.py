"""AI risk score: a weighted, explainable 0-10 score for every finding.

Each factor is rated 1-5. The weighted sum is scaled to 10, then discounted by
the detection's confidence so a weak signal never outranks a proven one.
"""

from dataclasses import dataclass

from agentsec.core.constants import DEFAULT_LEVEL, EXPOSURE_LEVELS, RISK_WEIGHTS, SEVERITY_THRESHOLDS
from agentsec.domains.states import Classification, Severity
from agentsec.security_engine.base import RiskFactors

MAX_FACTOR = 5


@dataclass(frozen=True)
class RiskContext:
    """Ratings (1-5) that come from the project and the asset, not the check."""

    exposure: int = DEFAULT_LEVEL
    data_sensitivity: int = DEFAULT_LEVEL
    business_criticality: int = DEFAULT_LEVEL

    @classmethod
    def of(cls, *, exposure: str | None, data_sensitivity: int, business_criticality: int) -> "RiskContext":
        level = EXPOSURE_LEVELS.get(exposure or "", DEFAULT_LEVEL)
        return cls(level, clamp(data_sensitivity), clamp(business_criticality))


@dataclass(frozen=True)
class RiskAssessment:
    score: float
    severity: Severity
    factors: dict[str, int]
    confidence: float
    reasoning: list[str]

    def as_dict(self) -> dict[str, object]:
        return {
            "score": self.score,
            "severity": self.severity.value,
            "factors": self.factors,
            "confidence": self.confidence,
            "reasoning": self.reasoning,
            "method": "agentsec-ai-risk-v1",
        }


def clamp(value: int) -> int:
    return max(1, min(MAX_FACTOR, value))


def severity_for(score: float) -> Severity:
    thresholds = (
        (SEVERITY_THRESHOLDS.critical, Severity.CRITICAL),
        (SEVERITY_THRESHOLDS.high, Severity.HIGH),
        (SEVERITY_THRESHOLDS.medium, Severity.MEDIUM),
        (SEVERITY_THRESHOLDS.low, Severity.LOW),
    )
    return next((severity for floor, severity in thresholds if score >= floor), Severity.INFORMATIONAL)


def assess(
    factors: RiskFactors, context: RiskContext, *, confidence: float, classification: Classification
) -> RiskAssessment:
    values = {
        "impact": factors.impact,
        "likelihood": factors.likelihood,
        "exploitability": factors.exploitability,
        "privilege_required": factors.privilege_required,
        "exposure": context.exposure,
        "data_sensitivity": context.data_sensitivity,
        "business_criticality": context.business_criticality,
    }
    weights = {name: getattr(RISK_WEIGHTS, name) for name in values}
    raw = sum(weights[name] * value for name, value in values.items()) / MAX_FACTOR * 10
    factor = RISK_WEIGHTS.confidence_floor + (1 - RISK_WEIGHTS.confidence_floor) * confidence
    score = round(raw * factor, 1)
    reasoning = [f"{name.replace('_', ' ')} {value}/5 x {weights[name]:.2f}" for name, value in values.items()]
    reasoning.append(f"confidence {confidence:.2f} scales the score by {factor:.2f}")
    if classification is Classification.INFORMATIONAL:
        reasoning.append("an observation, not a demonstrated weakness: rated informational")
        return RiskAssessment(0.0, Severity.INFORMATIONAL, values, confidence, reasoning)
    return RiskAssessment(score, severity_for(score), values, confidence, reasoning)
