"""The CLI's exit codes are its contract with CI: 1 blocks a merge, 2 is a usage or safety refusal."""

import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from agentsec.cli.client import Client
from agentsec.cli.config import TEMPLATE
from agentsec.core.errors import AuthenticationError


def agentsec(folder: Path, *args: str) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-c", "from agentsec.cli.main import main; main()", *args]
    return subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=120, check=False)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "agentsec.yaml").write_text(TEMPLATE, encoding="utf-8")
    return tmp_path


def set_mode(folder: Path, old: str, new: str) -> None:
    path = folder / "agentsec.yaml"
    path.write_text(path.read_text().replace(old, new), encoding="utf-8")


def test_findings_at_the_threshold_fail_the_build(project: Path) -> None:
    result = agentsec(project, "assessment", "run", "--local", "--fail-on", "high")
    assert result.returncode == 1, result.stderr
    assert (project / "agentsec-report.html").is_file()


def test_a_clean_target_passes(project: Path) -> None:
    set_mode(project, "mode: vulnerable", "mode: secure")
    assert agentsec(project, "assessment", "run", "--local", "--fail-on", "low").returncode == 0


def test_production_is_refused_without_the_flag(project: Path) -> None:
    set_mode(project, "environment: development", "environment: production")
    result = agentsec(project, "assessment", "run", "--local")
    assert result.returncode == 2
    assert "production" in result.stderr


def test_sarif_export(project: Path) -> None:
    result = agentsec(project, "findings", "export", "--local", "--format", "sarif", "--out", "out.sarif")
    assert result.returncode == 0, result.stderr
    assert '"version": "2.1.0"' in (project / "out.sarif").read_text()


def test_a_mistyped_command_prints_usage_not_a_traceback(project: Path) -> None:
    result = agentsec(project, "assesment", "run")
    assert result.returncode == 2
    assert "No such command" in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("name: Support assistant", "name: Demo: support: assistant", "not valid YAML at line"),
        ("adapter: mock", "adaptor: mock", "target.adaptor"),
    ],
)
def test_a_broken_config_is_a_usage_error_not_a_finding(project: Path, old: str, new: str, message: str) -> None:
    set_mode(project, old, new)
    result = agentsec(project, "assessment", "run", "--local", "--fail-on", "high")
    assert result.returncode == 2
    assert message in result.stderr
    assert "Traceback" not in result.stderr


def test_a_refused_api_key_says_so() -> None:
    client = Client("http://localhost:8000", api_key="revoked")
    reply = {"error": {"category": "authentication", "message": "sign in again"}}
    client.http = httpx.Client(
        base_url="http://localhost:8000/api/v1",
        transport=httpx.MockTransport(lambda _: httpx.Response(401, json=reply)),
    )
    with pytest.raises(AuthenticationError, match="refused the API key"):
        client.call("GET", "/projects")
