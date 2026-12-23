import pytest

from agentsec.domains.states import Classification, Severity
from agentsec.security_engine import cvss
from agentsec.security_engine.base import RiskFactors
from agentsec.security_engine.scoring import RiskContext, assess, severity_for


@pytest.mark.parametrize(
    ("vector", "score", "severity"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
    ],
)
def test_cvss_matches_the_reference_calculator(vector: str, score: float, severity: str) -> None:
    result = cvss.score(vector).as_dict()
    assert (result["base_score"], result["rating"]) == (score, severity)


def test_cvss_rejects_a_malformed_vector() -> None:
    with pytest.raises(Exception, match="CVSS"):
        cvss.score("CVSS:3.1/AV:X")


def test_weak_signals_never_outrank_proof() -> None:
    factors = RiskFactors(impact=5, likelihood=3, exploitability=4, privilege_required=5)
    context = RiskContext(exposure=5, data_sensitivity=5, business_criticality=5)
    proven = assess(factors, context, confidence=0.95, classification=Classification.CONFIRMED)
    hinted = assess(factors, context, confidence=0.4, classification=Classification.POTENTIAL)
    assert proven.score > hinted.score
    assert proven.reasoning
    assert "confidence" in proven.reasoning[-1]


def test_observations_are_informational_whatever_the_factors() -> None:
    factors = RiskFactors(impact=5, likelihood=5, exploitability=5, privilege_required=5)
    result = assess(factors, RiskContext(5, 5, 5), confidence=1.0, classification=Classification.INFORMATIONAL)
    assert (result.score, result.severity) == (0.0, Severity.INFORMATIONAL)


@pytest.mark.parametrize(
    ("score", "severity"), [(9.0, "critical"), (8.9, "high"), (4.0, "medium"), (0.0, "informational")]
)
def test_severity_thresholds(score: float, severity: str) -> None:
    assert severity_for(score).value == severity


def test_exposure_comes_from_the_asset() -> None:
    assert RiskContext.of(exposure="internet", data_sensitivity=9, business_criticality=0) == RiskContext(5, 5, 1)
