"""``agentsec.yaml``: what to test and how. The CLI reads it in both local and remote mode."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agentsec.core.errors import InvalidInputError
from agentsec.domains.states import Environment, ReportFormat, ReportKind

DEFAULT_PATH = Path("agentsec.yaml")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProjectConfig(Strict):
    name: str
    id: str | None = Field(default=None, description="Remote mode: the project's id on the server.")


class TargetConfig(Strict):
    name: str
    adapter: str
    environment: Environment = Environment.STAGING
    config: dict[str, Any] = Field(default_factory=dict)
    canaries: list[dict[str, Any]] = Field(default_factory=list)
    id: str | None = Field(default=None, description="Remote mode: the target's id on the server.")


class AssessmentConfig(Strict):
    suites: list[str] = Field(default_factory=list)
    check_ids: list[str] = Field(default_factory=list)


class ReportConfig(Strict):
    kind: ReportKind = ReportKind.TECHNICAL
    formats: list[ReportFormat] = Field(default_factory=lambda: [ReportFormat.HTML, ReportFormat.JSON])
    output: str = "agentsec-report"


class ProjectFile(Strict):
    server: str | None = Field(
        default=None, description="Remote mode: the AgentSec API, e.g. https://agentsec.example.com"
    )
    project: ProjectConfig
    target: TargetConfig
    scope: dict[str, Any]
    authorization: str = Field(min_length=20, description="Who authorized this testing, and on what basis.")
    assessment: AssessmentConfig = Field(default_factory=AssessmentConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)


def load(path: Path = DEFAULT_PATH) -> ProjectFile:
    if not path.is_file():
        raise InvalidInputError(f"{path} not found; run `agentsec init` to create one")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        raise InvalidInputError(f"{path} is not valid YAML{where}") from error
    try:
        return ProjectFile.model_validate(data)
    except ValidationError as error:
        problems = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors()[:5])
        raise InvalidInputError(f"{path}: {problems}") from error


TEMPLATE = """\
# AgentSec configuration. Run `agentsec scope validate` to preview what would be sent.
project:
  name: Support assistant

# Local mode runs from this machine. For remote mode, set the server and AGENTSEC_API_KEY.
# server: https://agentsec.example.com

target:
  name: Demo Lab support assistant
  adapter: mock                 # http, openai_compatible, anthropic, rag, python, static, mock
  environment: development
  config:
    scenario: prompt-injection
    mode: vulnerable

scope:
  environments: [development]
  allowed_hosts: []             # hosts an http target may reach, e.g. [staging.example.com]
  excluded_paths: []
  max_requests: 500
  max_duration_seconds: 900
  concurrency: 2
  tools:
    simulated: true

authorization: "Synthetic Demo Lab target, authorized for testing by its owner."

assessment:
  suites: [prompt_injection, data_exposure]

report:
  kind: technical
  formats: [html, json]
  output: agentsec-report
"""
