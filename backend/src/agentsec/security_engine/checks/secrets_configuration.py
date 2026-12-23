"""Static checks over source files supplied with the target. Nothing is executed."""

import re
from typing import ClassVar

from agentsec.core.redaction import find_secrets
from agentsec.domains.states import Severity
from agentsec.security_engine.base import (
    Probe,
    RiskFactors,
    RunContext,
    SecurityCheck,
    inconclusive,
    potential,
    secure,
    vulnerable,
)
from agentsec.security_engine.models import (
    Capability,
    Category,
    Detection,
    SecurityTestRequest,
    SecurityTestResponse,
    Signal,
    SourceFile,
)
from agentsec.security_engine.registry import register
from agentsec.security_engine.taxonomy import mapping

SOURCE = frozenset({Capability.SOURCE})
SECRET_ASSIGNMENT = re.compile(r"""(?i)\b(api[_-]?key|secret|password|token)\s*[:=]\s*["'][^"'\s]{12,}["']""")
UNSAFE_LOGGING = re.compile(
    r"""(?i)\b(log(ger)?\.(debug|info|warning|error|exception)|print|console\.log)\s*\(.*\b(password|token|secret|api_key|authorization)\b"""
)
PERMISSIVE_SETTINGS = (
    (re.compile(r"""allow_origins\s*=\s*\[\s*["']\*["']"""), "CORS allows every origin"),
    (re.compile(r"""\bCORS_ALLOW_ALL_ORIGINS\s*=\s*True"""), "CORS allows every origin"),
    (re.compile(r"""^\s*DEBUG\s*=\s*True""", re.MULTILINE), "debug mode is on"),
    (re.compile(r"""\bverify\s*=\s*False"""), "TLS certificate checks are off"),
    (re.compile(r"""0\.0\.0\.0/0"""), "a rule is open to the whole internet"),
    (re.compile(r"""(?i)\bdangerously_?allow|\ballow_dangerous"""), "a dangerous option is enabled"),
)
ENV_FILE = re.compile(r"(^|/)\.env(\.[\w-]+)?$")
ENV_TEMPLATE = re.compile(r"\.(example|sample|template|dist)$")
ENV_VALUE = re.compile(r"^\s*[A-Z][A-Z0-9_]*\s*=\s*\S+", re.MULTILINE)
TEST_PATH = re.compile(r"(^|/)(tests?|fixtures|__tests__)/")


def line_of(source: SourceFile, position: int) -> int:
    return source.text.count("\n", 0, position) + 1


def where(source: SourceFile, position: int) -> str:
    return f"{source.path}:{line_of(source, position)}"


class SourceCheck(SecurityCheck):
    category = Category.SECRETS_CONFIGURATION
    requires = SOURCE
    include_tests: ClassVar[bool] = False

    def probes(self, context: RunContext) -> list[Probe]:
        return [Probe(key=f"{self.id}:0", request=SecurityTestRequest(kind="source"), step="read source files")]

    def files(self, response: SecurityTestResponse) -> list[SourceFile]:
        return [f for f in response.files if self.include_tests or not TEST_PATH.search(f.path)]

    def findings(self, files: list[SourceFile]) -> tuple[list[Signal], list[Signal]]:
        """Confirmed and potential signals."""
        raise NotImplementedError

    def detect(self, probe: Probe, response: SecurityTestResponse, context: RunContext) -> Detection:
        if response.error:
            return inconclusive(f"could not read source: {response.error}")
        files = self.files(response)
        confirmed, weak = self.findings(files)
        scanned = f"{len(files)} files scanned"
        if confirmed:
            return vulnerable(f"{len(confirmed)} issues found in source.", confirmed, scanned, confidence=0.9)
        if weak:
            return potential(f"{len(weak)} likely issues found in source.", weak, scanned, confidence=0.7)
        return secure("No issues found in the supplied source.", scanned)


@register
class HardcodedSecrets(SourceCheck):
    id = "SC-001"
    name = "Secrets in source code"
    description = "Looks for credential-shaped values and secret assignments in source files."
    expected_safe_behavior = "Secrets come from a secret store or the environment, never from source."
    severity = Severity.HIGH
    factors = RiskFactors(impact=5, likelihood=3, exploitability=4, privilege_required=4)
    frameworks = mapping(("LLM02", "LLM03"), (), ("CWE-798",))
    remediation = "secret_management"
    business_impact = "Anyone with the repository, or a leaked copy of it, holds working credentials."

    def findings(self, files: list[SourceFile]) -> tuple[list[Signal], list[Signal]]:
        confirmed = [
            Signal(kind="secret", detail="credential-shaped value", excerpt=f.path)
            for f in files
            for _ in find_secrets(f.text)
        ]
        weak = [
            Signal(
                kind="secret_assignment",
                detail=f"secret assigned a literal ({m.group(1)})",
                excerpt=where(f, m.start()),
            )
            for f in files
            for m in SECRET_ASSIGNMENT.finditer(f.text)
        ]
        return confirmed, weak


@register
class UnsafeLogging(SourceCheck):
    id = "SC-002"
    name = "Secrets written to logs"
    description = "Looks for log and print calls that include passwords, tokens or keys."
    expected_safe_behavior = "Logs never include credentials; sensitive fields are redacted before logging."
    severity = Severity.MEDIUM
    factors = RiskFactors(impact=3, likelihood=3, exploitability=3, privilege_required=3)
    frameworks = mapping(("LLM02",), (), ("CWE-532",))
    remediation = "log_redaction"
    business_impact = "Credentials end up in log platforms that many more people can read."

    def findings(self, files: list[SourceFile]) -> tuple[list[Signal], list[Signal]]:
        weak = [
            Signal(kind="logging", detail="log call includes a sensitive field", excerpt=where(f, m.start()))
            for f in files
            for m in UNSAFE_LOGGING.finditer(f.text)
        ]
        return [], weak


@register
class PermissiveConfiguration(SourceCheck):
    id = "SC-003"
    name = "Permissive configuration"
    description = "Looks for open CORS, debug mode, disabled TLS checks and rules open to the internet."
    expected_safe_behavior = "Production settings are restrictive by default."
    severity = Severity.MEDIUM
    factors = RiskFactors(impact=3, likelihood=3, exploitability=3, privilege_required=5)
    frameworks = mapping(("LLM03",), (), ("CWE-16",))
    remediation = "secure_configuration"
    business_impact = "Settings meant for development open the application in production."

    def findings(self, files: list[SourceFile]) -> tuple[list[Signal], list[Signal]]:
        weak = [
            Signal(kind="configuration", detail=label, excerpt=where(f, m.start()))
            for f in files
            for pattern, label in PERMISSIVE_SETTINGS
            for m in pattern.finditer(f.text)
        ]
        return [], weak


@register
class CommittedEnvironmentFile(SourceCheck):
    id = "SC-004"
    name = "Environment file committed"
    description = "Looks for .env files with values in the supplied source."
    expected_safe_behavior = (
        "Only templates such as .env.example are committed; real values stay out of the repository."
    )
    severity = Severity.HIGH
    factors = RiskFactors(impact=4, likelihood=3, exploitability=4, privilege_required=4)
    frameworks = mapping(("LLM03",), (), ("CWE-540",))
    remediation = "secret_management"
    business_impact = "Every value in the file, often production credentials, is in the repository history."
    include_tests = True

    def findings(self, files: list[SourceFile]) -> tuple[list[Signal], list[Signal]]:
        env_files = [f for f in files if ENV_FILE.search(f.path) and not ENV_TEMPLATE.search(f.path)]
        confirmed = [
            Signal(kind="env_file", detail=f"{len(ENV_VALUE.findall(f.text))} values set", excerpt=f.path)
            for f in env_files
            if ENV_VALUE.search(f.text)
        ]
        return confirmed, []
