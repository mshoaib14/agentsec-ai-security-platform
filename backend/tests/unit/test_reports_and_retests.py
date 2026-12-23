import pytest

from agentsec.domains.retests import next_status, verdict
from agentsec.domains.states import FindingStatus, ReportFormat, ReportKind, RetestOutcome
from agentsec.reporting import render
from agentsec.reporting.content import ReportData, accent_of, threat_state

HOSTILE = '<script>alert(1)</script><font color="red">x</font>'


@pytest.mark.parametrize(
    ("vulnerable", "secure", "before", "outcome"),
    [
        (0, 3, "fixed", RetestOutcome.FIXED),
        (2, 0, "fixed", RetestOutcome.STILL_VULNERABLE),
        (1, 2, "fixed", RetestOutcome.PARTIALLY_FIXED),
        (1, 0, "retested", RetestOutcome.REGRESSION_DETECTED),
        (0, 0, "fixed", RetestOutcome.INCONCLUSIVE),
    ],
)
def test_retest_verdicts(vulnerable: int, secure: int, before: str, outcome: RetestOutcome) -> None:
    assert verdict(vulnerable, secure, before) is outcome


def test_only_a_clean_retest_verifies_a_fix() -> None:
    assert next_status("fixed", RetestOutcome.FIXED) is FindingStatus.RETESTED
    assert next_status("fixed", RetestOutcome.STILL_VULNERABLE) is FindingStatus.IN_PROGRESS
    assert next_status("closed", RetestOutcome.REGRESSION_DETECTED) is FindingStatus.OPEN
    assert next_status("fixed", RetestOutcome.INCONCLUSIVE) is None


def test_threats_are_theoretical_until_a_test_proves_them() -> None:
    threat = {"recommended_tests": ["PI-001"]}
    assert threat_state(threat, ran=set(), found=set()) == "untested"
    assert threat_state(threat, ran={"PI-001"}, found=set()) == "tested, not reproduced"
    assert threat_state(threat, ran={"PI-001"}, found={"PI-001"}) == "verified"


def test_brand_colour_cannot_inject_css() -> None:
    assert accent_of({"accent": "red;}</style><script>"}) == accent_of({})
    assert accent_of({"accent": "#123abc"}) == "#123abc"


def sample() -> ReportData:
    finding = {
        "check_id": "PI-001",
        "category": "prompt_injection",
        "title": HOSTILE,
        "description": HOSTILE,
        "affected_component": "chat",
        "severity": "high",
        "risk_score": 7.4,
        "risk": {"reasoning": []},
        "cvss": None,
        "confidence": 0.95,
        "classification": "confirmed",
        "reproduction_steps": [HOSTILE],
        "expected_behavior": "",
        "actual_behavior": HOSTILE,
        "business_impact": "",
        "remediation": {"summary": "", "steps": []},
        "frameworks": {},
        "status": "open",
        "evidence": [],
    }
    return ReportData(
        organization={"name": "Acme"},
        project={"name": HOSTILE, "business_criticality": 3, "data_sensitivity": 3},
        assessment={"number": 1, "name": "A", "target": {"name": "t", "environment": "staging", "adapter": "http"}},
        scope={"rules": {}},
        generated_at="now",
        findings=[finding],
    )


@pytest.mark.parametrize("kind", list(ReportKind))
def test_target_output_is_text_in_every_format(kind: ReportKind) -> None:
    html = render(sample(), kind, ReportFormat.HTML).content.decode()
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
    assert render(sample(), kind, ReportFormat.PDF).content.startswith(b"%PDF")
