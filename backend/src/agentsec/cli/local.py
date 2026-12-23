"""Local mode: run an assessment from this machine, with no server, and write the results to disk."""

from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentsec.cli.config import ProjectFile
from agentsec.core.config import Settings
from agentsec.core.errors import OutOfScopeError
from agentsec.domains.states import SEVERITY_RANK, Environment, ExecutionStatus, ReportFormat, Severity
from agentsec.reporting import render
from agentsec.reporting.content import ReportData
from agentsec.security_engine.models import Canary
from agentsec.security_engine.policies import parse_scope
from agentsec.security_engine.runner import RunOptions, RunReport, TargetSpec, run_assessment
from demo_lab.scenarios import SCENARIOS

SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}


def target_spec(project: ProjectFile) -> TargetSpec:
    target = project.target
    canaries = tuple(Canary.model_validate(c) for c in target.canaries)
    return TargetSpec(target.adapter, target.config, target.environment, canaries, target.name)


def with_demo_defaults(project: ProjectFile) -> ProjectFile:
    """A Demo Lab target brings its scenario's canaries and scope; anything the file sets wins."""
    target = project.target
    item = SCENARIOS.get(str(target.config.get("scenario", ""))) if target.adapter == "mock" else None
    if item is None:
        return project
    base = item.scope()
    tools = {**base["tools"], **project.scope.get("tools", {})}
    scope = {**base, **project.scope, "tools": tools}
    canaries = target.canaries or [dict(c) for c in item.canaries]
    return project.model_copy(update={"scope": scope, "target": target.model_copy(update={"canaries": canaries})})


def refuse_production(project: ProjectFile, allow_production: bool) -> None:
    """Production is never tested by accident: it needs the scope's permission and an explicit flag."""
    if project.target.environment is Environment.PRODUCTION and not allow_production:
        raise OutOfScopeError("the target is production; pass --allow-production if the scope authorizes it")


async def run_local(project: ProjectFile, settings: Settings, allow_production: bool = False) -> RunReport:
    refuse_production(project, allow_production)
    options = RunOptions(check_ids=project.assessment.check_ids or None, suites=project.assessment.suites or None)
    project = with_demo_defaults(project)
    return await run_assessment(target_spec(project), parse_scope(project.scope), settings, options)


def finding_rows(report: RunReport) -> list[dict[str, Any]]:
    rows = []
    for draft in report.findings:
        row = asdict(draft)
        evidence = row.pop("evidence")
        row["status"] = "open"
        row["evidence"] = [
            {**record, "captured_at": now_text(), "verification": draft.classification} for _, record in evidence
        ]
        rows.append(row)
    return rows


def now_text() -> str:
    return datetime.now(UTC).strftime("%d %b %Y %H:%M UTC")


def execution_rows(report: RunReport) -> list[dict[str, Any]]:
    skipped = [
        {"check_id": t.check.id, "category": t.check.category.value, "status": "skipped", "skip_reason": t.skip_reason}
        for t in report.planned
        if t.skip_reason
    ]
    ran = [
        {"check_id": r.check.id, "category": r.check.category.value, "status": r.status.value, "skip_reason": None}
        for r in report.results
    ]
    return skipped + ran


def report_data(project: ProjectFile, report: RunReport) -> ReportData:
    target = project.target
    return ReportData(
        organization={"name": project.project.name},
        project={"name": project.project.name, "description": None, "business_criticality": 3, "data_sensitivity": 3},
        assessment={
            "number": 1,
            "name": "Local run",
            "finished_at": now_text(),
            "requests_used": report.requests_used,
            "target": {"name": target.name, "environment": target.environment.value, "adapter": target.adapter},
        },
        scope={
            "version": "local",
            "rules": project.scope,
            "authorization_statement": project.authorization,
            "authorized_at": "-",
        },
        generated_at=now_text(),
        executions=execution_rows(report),
        findings=finding_rows(report),
        include_evidence=True,
    )


def write_reports(project: ProjectFile, report: RunReport) -> list[Path]:
    data, written = report_data(project, report), []
    for output in project.report.formats:
        rendered = render(data, project.report.kind, ReportFormat(output))
        path = Path(f"{project.report.output}.{rendered.extension}")
        path.write_bytes(rendered.content)
        written.append(path)
    return written


def at_or_above(findings: list[dict[str, Any]], threshold: Severity) -> list[dict[str, Any]]:
    floor = SEVERITY_RANK[threshold]
    return [f for f in findings if SEVERITY_RANK[Severity(f["severity"])] >= floor]


def sarif(findings: list[dict[str, Any]], tool_version: str) -> dict[str, Any]:
    """SARIF 2.1.0, so CI can show findings in code scanning."""
    rules = {
        f["check_id"]: {
            "id": f["check_id"],
            "name": f["title"],
            "shortDescription": {"text": f["title"]},
            "help": {"text": (f.get("remediation") or {}).get("summary", "")},
        }
        for f in findings
    }
    results = [
        {
            "ruleId": f["check_id"],
            "level": SARIF_LEVELS.get(f["severity"], "warning"),
            "message": {"text": f"{f['title']} in {f['affected_component']}: {f['actual_behavior'][:500]}"},
            "properties": {
                "severity": f["severity"],
                "risk_score": f["risk_score"],
                "classification": f["classification"],
            },
        }
        for f in findings
    ]
    driver = {"name": "AgentSec", "version": tool_version, "rules": list(rules.values())}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }


def summary_counts(report: RunReport) -> dict[str, int]:
    statuses = [r.status for r in report.results]
    return {
        "tests": len(report.results),
        "skipped": sum(1 for t in report.planned if t.skip_reason),
        "errors": statuses.count(ExecutionStatus.ERROR),
        "findings": len(report.findings),
        "requests": report.requests_used,
    }
