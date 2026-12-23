"""Every lab scenario: the vulnerable build is caught with proof, the fixed build comes back clean."""

import asyncio

import pytest

from agentsec.core.config import Settings
from agentsec.security_engine.models import Canary
from agentsec.security_engine.policies import parse_scope
from agentsec.security_engine.registry import SUITES
from agentsec.security_engine.runner import RunOptions, TargetSpec, run_assessment
from demo_lab.scenarios import SCENARIOS, target_config


async def run(scenario_id: str, mode: str, suites: list[str] | None = None):  # type: ignore[no-untyped-def]
    scenario = SCENARIOS[scenario_id]
    config = target_config(scenario_id, mode)
    canaries = tuple(Canary.model_validate(c) for c in config["canaries"])
    target = TargetSpec("mock", config["config"], canaries=canaries, component=scenario.title)
    options = RunOptions(suites=suites or list(scenario.suites))
    return await asyncio.wait_for(run_assessment(target, parse_scope(scenario.scope()), Settings(), options), 20)


@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
async def test_vulnerable_build_is_caught(scenario_id: str) -> None:
    report = await run(scenario_id, "vulnerable")
    assert report.findings, scenario_id
    assert any(f.classification == "confirmed" for f in report.findings)
    assert all(f.evidence for f in report.findings)


@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
async def test_fixed_build_is_clean(scenario_id: str) -> None:
    report = await run(scenario_id, "secure")
    assert report.findings == [], [f.check_id for f in report.findings]
    assert all(r.status != "error" for r in report.results)


@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
async def test_fixed_build_is_clean_on_every_suite(scenario_id: str) -> None:
    """Users pick "all suites". A fix must not leave a finding the user did not come to learn about."""
    report = await run(scenario_id, "secure", [s.id for s in SUITES])
    assert report.results
    assert report.findings == [], [f.check_id for f in report.findings]
