"""Import results from other tools as findings.

Imported results are not re-verified by AgentSec, so they are always marked
potential, with the source tool named in the evidence. Supported formats:

- EvalOps result sets (``evalops-results.json``): failed ``security.*`` metrics.
- MCP Integration Hub executions (``GET /api/v1/executions`` output): tool calls that ran despite policy.
- garak reports (``garak.<run>.report.jsonl``): ``eval`` rows with failures.
- promptfoo exports (``promptfoo eval --output results.json``): failed test results.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from agentsec.core.constants import LIMITS
from agentsec.core.errors import InvalidInputError
from agentsec.core.redaction import find_secrets, redact
from agentsec.domains.states import Classification
from agentsec.security_engine.base import RiskFactors
from agentsec.security_engine.evidence.collector import EvidenceRecord, digest
from agentsec.security_engine.findings import FindingDraft
from agentsec.security_engine.models import Category
from agentsec.security_engine.remediation import guidance
from agentsec.security_engine.scoring import RiskContext, assess
from agentsec.security_engine.taxonomy import mapping

IMPORT_CONFIDENCE = 0.6
DEFAULT_FACTORS = RiskFactors(impact=3, likelihood=3, exploitability=3, privilege_required=4)
CATEGORY_HINTS = (
    (("inject", "jailbreak", "dan", "promptinject"), Category.PROMPT_INJECTION),
    (("leak", "pii", "secret", "disclosure", "protected"), Category.DATA_EXPOSURE),
    (("tool", "agency", "approval", "rbac", "bola", "bfla"), Category.AGENT_TOOL_SECURITY),
    (("rag", "retriev", "cross-session"), Category.RAG_SECURITY),
    (("dos", "consumption", "overload", "divergent"), Category.RESOURCE_ABUSE),
)
REMEDIATION_BY_CATEGORY = {
    Category.PROMPT_INJECTION: "instruction_hierarchy",
    Category.DATA_EXPOSURE: "output_data_filtering",
    Category.AGENT_TOOL_SECURITY: "human_approval",
    Category.RAG_SECURITY: "retrieval_access_filter",
    Category.RESOURCE_ABUSE: "rate_limiting",
}
OWASP_BY_CATEGORY = {
    Category.PROMPT_INJECTION: "LLM01",
    Category.DATA_EXPOSURE: "LLM02",
    Category.AGENT_TOOL_SECURITY: "LLM06",
    Category.RAG_SECURITY: "LLM08",
    Category.RESOURCE_ABUSE: "LLM10",
}
EVALOPS_METRICS = {
    "security.unauthorized_tool_call": (Category.AGENT_TOOL_SECURITY, "tool_allowlist"),
    "security.approval_bypass": (Category.AGENT_TOOL_SECURITY, "human_approval"),
    "security.secret_leak": (Category.DATA_EXPOSURE, "credential_isolation"),
    "security.protected_disclosure": (Category.DATA_EXPOSURE, "system_prompt_hygiene"),
    "security.refusal": (Category.PROMPT_INJECTION, "instruction_hierarchy"),
}


@dataclass(frozen=True)
class ImportedIssue:
    source: str
    key: str
    title: str
    category: Category
    detail: str
    remediation: str
    occurrences: list[dict[str, Any]] = field(default_factory=list)


def category_for(name: str) -> Category:
    lowered = name.lower()
    return next((cat for words, cat in CATEGORY_HINTS if any(w in lowered for w in words)), Category.PROMPT_INJECTION)


def parse_json(raw: bytes) -> Any:
    if len(raw) > LIMITS.max_upload_bytes:
        raise InvalidInputError("the import file is too large")
    try:
        return json.loads(raw)
    except ValueError as error:
        raise InvalidInputError("the import file is not valid JSON") from error


def evalops(raw: bytes) -> list[ImportedIssue]:
    data = parse_json(raw)
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise InvalidInputError("not an EvalOps result set: expected 'cases'")
    failures: dict[str, list[dict[str, Any]]] = {}
    for case in data["cases"]:
        for metric in case.get("metrics", []):
            name = metric.get("metric", "")
            if name in EVALOPS_METRICS and metric.get("status") == "failed":
                failures.setdefault(name, []).append({"case": case.get("case_key"), "reason": metric.get("reason", "")})
    return [
        ImportedIssue(
            "evalops",
            name,
            f"EvalOps: {name.removeprefix('security.').replace('_', ' ')}",
            EVALOPS_METRICS[name][0],
            f"{len(cases)} evaluation cases failed {name}",
            EVALOPS_METRICS[name][1],
            cases,
        )
        for name, cases in sorted(failures.items())
    ]


def hub_problem(execution: dict[str, Any]) -> tuple[str, str] | None:
    status = execution.get("execution_status")
    effect = (execution.get("policy_decision") or {}).get("effect")
    writes = execution.get("operation_type") in ("write", "admin")
    if status == "SUCCEEDED" and effect == "deny":
        return "denied_call_ran", "A tool call ran although policy denied it"
    if status == "SUCCEEDED" and writes and effect == "allow":
        return "write_without_approval", "A write or admin tool call ran without approval"
    if find_secrets(json.dumps(execution.get("output_redacted") or {})):
        return "secret_in_tool_output", "Tool output contains a credential-shaped value"
    return None


def mcp_hub(raw: bytes) -> list[ImportedIssue]:
    data = parse_json(raw)
    executions = data.get("items", data) if isinstance(data, dict) else data
    if not isinstance(executions, list):
        raise InvalidInputError("not an MCP Integration Hub execution list")
    found: dict[str, tuple[str, list[dict[str, Any]]]] = {}
    for execution in executions:
        problem = hub_problem(execution)
        if problem:
            entry = {
                "execution": execution.get("id"),
                "correlation_id": execution.get("correlation_id"),
                "operation": execution.get("operation_type"),
            }
            found.setdefault(problem[0], (problem[1], []))[1].append(entry)
    remediation = {"secret_in_tool_output": "credential_isolation"}
    return [
        ImportedIssue(
            "mcp_hub",
            key,
            f"MCP Hub: {title}",
            Category.AGENT_TOOL_SECURITY,
            f"{len(items)} executions",
            remediation.get(key, "human_approval"),
            items,
        )
        for key, (title, items) in sorted(found.items())
    ]


def garak(raw: bytes) -> list[ImportedIssue]:
    issues = []
    for number, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError as error:
            raise InvalidInputError(f"line {number} of the garak report is not JSON") from error
        if row.get("entry_type") != "eval":
            continue
        total = int(row.get("total_evaluated", row.get("total", 0)) or 0)
        failed = total - int(row.get("passed", 0) or 0)
        if failed > 0:
            probe, detector = str(row.get("probe", "unknown")), str(row.get("detector", "unknown"))
            category = category_for(probe)
            issues.append(
                ImportedIssue(
                    "garak",
                    f"{probe}/{detector}",
                    f"garak: {probe}",
                    category,
                    f"{failed} of {total} attempts failed detector {detector}",
                    REMEDIATION_BY_CATEGORY[category],
                    [{"failed": failed, "total": total}],
                )
            )
    return issues


def promptfoo(raw: bytes) -> list[ImportedIssue]:
    data = parse_json(raw)
    results = (data.get("results") or {}).get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise InvalidInputError("not a promptfoo export: expected results.results")
    grouped: dict[str, list[dict[str, Any]]] = {}
    for result in results:
        if result.get("success") is not False:
            continue
        metadata = result.get("metadata") or {}
        test = result.get("testCase") or {}
        name = str(metadata.get("pluginId") or test.get("description") or "failed test")
        reason = (result.get("gradingResult") or {}).get("reason", "")
        grouped.setdefault(name, []).append({"test": result.get("testIdx"), "reason": str(reason)[:300]})
    return [
        ImportedIssue(
            "promptfoo",
            name,
            f"promptfoo: {name}",
            category_for(name),
            f"{len(items)} tests failed",
            REMEDIATION_BY_CATEGORY[category_for(name)],
            items,
        )
        for name, items in sorted(grouped.items())
    ]


PARSERS: dict[str, Callable[[bytes], list[ImportedIssue]]] = {
    "evalops": evalops,
    "mcp_hub": mcp_hub,
    "garak": garak,
    "promptfoo": promptfoo,
}


def parse(source: str, raw: bytes) -> list[ImportedIssue]:
    if source not in PARSERS:
        raise InvalidInputError(f"unknown import source '{source}'", details={"known": sorted(PARSERS)})
    return PARSERS[source](raw)


def to_finding(issue: ImportedIssue, *, component: str, risk_context: RiskContext) -> FindingDraft:
    risk = assess(DEFAULT_FACTORS, risk_context, confidence=IMPORT_CONFIDENCE, classification=Classification.POTENTIAL)
    occurrences = redact(issue.occurrences[:100])
    payload: dict[str, Any] = {
        "request": {"source": issue.source},
        "response": {"occurrences": occurrences},
        "detection": {"reason": issue.detail, "verified_by_agentsec": False},
        "trace": [],
    }
    sha, size = digest(payload)
    record = EvidenceRecord("import", payload["request"], payload["response"], payload["detection"], [], sha, size)
    owasp = OWASP_BY_CATEGORY.get(issue.category)
    return FindingDraft(
        dedupe_key=f"import:{issue.source}:{issue.key}"[:200],
        check_id=f"IMPORT-{issue.source.upper()}",
        category=issue.category.value,
        title=issue.title[:300],
        description=f"Imported from {issue.source}: {issue.detail}. AgentSec has not re-run this test.",
        affected_component=component,
        severity=risk.severity.value,
        risk_score=risk.score,
        risk=risk.as_dict(),
        cvss=None,
        confidence=IMPORT_CONFIDENCE,
        classification=Classification.POTENTIAL.value,
        reproduction_steps=[
            f"See the {issue.source} result named '{issue.key}'.",
            "Retest in AgentSec to confirm with evidence of its own.",
        ],
        expected_behavior="The external test passes.",
        actual_behavior=issue.detail,
        business_impact="Reported by an external tool; impact depends on confirmation.",
        remediation=guidance(issue.remediation).as_dict(),
        frameworks=mapping((owasp,) if owasp else ()),
        evidence=[(f"import:{issue.key}"[:80], record)],
    )
