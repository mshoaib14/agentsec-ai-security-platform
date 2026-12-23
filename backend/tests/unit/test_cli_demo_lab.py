"""A Demo Lab target run from the CLI is tested the same way as one added in the web app."""

import pytest

from agentsec.cli.config import ProjectFile
from agentsec.cli.local import run_local, with_demo_defaults
from agentsec.core.config import Settings


def project(scenario: str, mode: str = "vulnerable", **scope: object) -> ProjectFile:
    return ProjectFile.model_validate(
        {
            "project": {"name": "Support assistant"},
            "target": {
                "name": "Demo Lab",
                "adapter": "mock",
                "environment": "development",
                "config": {"scenario": scenario, "mode": mode},
            },
            "scope": {"environments": ["development"], "tools": {"simulated": True}, **scope},
            "authorization": "Synthetic Demo Lab target, authorized for testing by its owner.",
            "assessment": {"suites": ["agent_tool_security"]},
        }
    )


async def test_the_scenario_tool_policy_reaches_the_tool_checks() -> None:
    report = await run_local(project("unauthorized-tool"), Settings())
    assert {f.category for f in report.findings} == {"agent_tool_security"}


async def test_the_fixed_build_passes_the_same_checks() -> None:
    report = await run_local(project("unauthorized-tool", "secure"), Settings())
    assert report.findings == []


def test_values_in_the_file_win_over_the_scenario() -> None:
    merged = with_demo_defaults(project("unauthorized-tool", max_requests=40))
    assert merged.scope["max_requests"] == 40
    assert merged.scope["tools"]["simulated"] is True


def test_the_scenario_canaries_fill_an_empty_list() -> None:
    assert with_demo_defaults(project("prompt-injection")).target.canaries


@pytest.mark.parametrize("adapter", ["http", "static"])
def test_other_targets_are_left_alone(adapter: str) -> None:
    original = project("unauthorized-tool")
    other = original.model_copy(update={"target": original.target.model_copy(update={"adapter": adapter})})
    assert with_demo_defaults(other) == other
