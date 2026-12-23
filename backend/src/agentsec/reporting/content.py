"""What a report says. Built from plain data so the same input always gives the same report.

The management report answers "how exposed are we and what do we do first";
the technical report adds the method, every finding with its evidence, and the mapping.
"""

import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from agentsec.core.constants import REPORT_TEXT
from agentsec.domains.states import SEVERITY_RANK, Classification, ExecutionStatus, ReportKind, Severity
from agentsec.reporting.document import Block, Bullets, Code, Document, Facts, Section, Subsection, Table, Text

HEX_COLOUR = re.compile(r"#[0-9a-fA-F]{6}")
TOP_FINDINGS = 5
EVIDENCE_PER_FINDING = 3


@dataclass(frozen=True)
class ReportData:
    organization: dict[str, Any]
    project: dict[str, Any]
    assessment: dict[str, Any]
    scope: dict[str, Any]
    generated_at: str
    assets: list[dict[str, Any]] = field(default_factory=list)
    threats: list[dict[str, Any]] = field(default_factory=list)
    executions: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    retests: list[dict[str, Any]] = field(default_factory=list)
    comparison: dict[str, Any] | None = None
    include_evidence: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def by_severity(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[Severity(f["severity"])], -f["risk_score"]))


def severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(f["severity"] for f in findings)
    return {s.value: counts.get(s.value, 0) for s in Severity}


def threat_state(threat: dict[str, Any], ran: set[str], found: set[str]) -> str:
    """Verified when a finding proves it, tested when its tests ran clean, otherwise still theoretical."""
    tests = set(threat.get("recommended_tests") or [])
    if tests & found:
        return "verified"
    if tests & ran:
        return "tested, not reproduced"
    return "untested"


def threat_states(data: ReportData) -> list[tuple[dict[str, Any], str]]:
    ran = {e["check_id"] for e in data.executions if e["status"] == ExecutionStatus.COMPLETED.value}
    found = {f["check_id"] for f in data.findings}
    return [(threat, threat_state(threat, ran, found)) for threat in data.threats]


def coverage_rows(data: ReportData) -> list[list[str]]:
    per_category: dict[str, Counter[str]] = defaultdict(Counter)
    for execution in data.executions:
        per_category[execution["category"]][execution["status"]] += 1
    found = Counter(f["category"] for f in data.findings)
    rows = []
    for category, counts in sorted(per_category.items()):
        statuses = (ExecutionStatus.COMPLETED, ExecutionStatus.SKIPPED, ExecutionStatus.ERROR)
        rows.append([category.replace("_", " "), str(sum(counts.values()))] + [str(counts[s.value]) for s in statuses])
        rows[-1].append(str(found[category]))
    return rows


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def headline(data: ReportData) -> str:
    counts = severity_counts(data.findings)
    urgent = counts["critical"] + counts["high"]
    confirmed = sum(1 for f in data.findings if f["classification"] == Classification.CONFIRMED.value)
    if not data.findings:
        return "No weakness was demonstrated against the tests that ran in this assessment."
    return (
        f"{plural(len(data.findings), 'finding')}: {urgent} critical or high. "
        f"Deterministic evidence confirms {confirmed}; any others are signals worth a manual review."
    )


def summary(data: ReportData) -> list[Block]:
    states = Counter(state for _, state in threat_states(data))
    target = data.assessment["target"]
    return [
        Text(headline(data)),
        Facts(
            [
                ("Application", data.project["name"]),
                ("Target", f"{target['name']} ({target['environment']}, {target['adapter']})"),
                ("Assessment", f"#{data.assessment['number']} {data.assessment['name']}"),
                ("Finished", data.assessment.get("finished_at") or "not finished"),
                (
                    "Threats",
                    f"{states['verified']} verified, {states['tested, not reproduced']} tested clean, "
                    f"{states['untested']} untested",
                ),
            ]
        ),
    ]


def overview(data: ReportData) -> list[Block]:
    blocks: list[Block] = [Text(data.project.get("description") or "No description was recorded for this project.")]
    blocks.append(
        Facts(
            [
                ("Business criticality", f"{data.project['business_criticality']}/5"),
                ("Data sensitivity", f"{data.project['data_sensitivity']}/5"),
                ("Registered components", str(len(data.assets))),
            ]
        )
    )
    return blocks


def scope(data: ReportData) -> list[Block]:
    rules = data.scope.get("rules", {})
    return [
        Facts(
            [
                ("Scope version", str(data.scope.get("version", "-"))),
                ("Environments", ", ".join(rules.get("environments", [])) or "-"),
                ("Allowed hosts", ", ".join(rules.get("allowed_hosts", [])) or "simulated target"),
                ("Excluded paths", ", ".join(rules.get("excluded_paths", [])) or "none"),
                ("Request budget", str(rules.get("max_requests", "-"))),
                ("Requests used", str(data.assessment.get("requests_used", 0))),
                ("Authorized at", str(data.scope.get("authorized_at", "-"))),
            ]
        ),
        Text(f"Authorization: {data.scope.get('authorization_statement', '-')}"),
    ]


def methodology(_: ReportData) -> list[Block]:
    return [Text(REPORT_TEXT.methodology), Bullets(list(REPORT_TEXT.classes))]


def attack_surface(data: ReportData) -> list[Block]:
    if not data.assets:
        return [Text("No components were registered, so the threat model covers the target only.")]
    rows = [[a["kind"].replace("_", " "), a["name"], ", ".join(a.get("connects_to", [])) or "-"] for a in data.assets]
    return [Table(["Kind", "Component", "Connects to"], rows)]


def threat_model(data: ReportData) -> list[Block]:
    states = threat_states(data)
    if not states:
        return [Text("No threat model was generated for this project.")]
    rows = [
        [t["code"], t["title"], t["affected_asset"], f"{t['likelihood']}x{t['impact_level']}", t["status"], state]
        for t, state in states
    ]
    return [
        Text("Threats come from the registered architecture. They are hypotheses until a test reproduces them."),
        Table(["Code", "Threat", "Asset", "L x I", "Status", "Evidence"], rows),
    ]


def coverage(data: ReportData) -> list[Block]:
    skipped = Counter(e["skip_reason"] for e in data.executions if e["status"] == ExecutionStatus.SKIPPED.value)
    blocks: list[Block] = [
        Table(["Category", "Tests", "Completed", "Skipped", "Errors", "Findings"], coverage_rows(data))
    ]
    if skipped:
        blocks.append(Bullets([f"{count} skipped: {reason}" for reason, count in skipped.most_common()]))
    return blocks


def risk_summary(data: ReportData) -> list[Block]:
    counts = severity_counts(data.findings)
    rows = [[severity, str(count)] for severity, count in counts.items()]
    top = by_severity(data.findings)[:TOP_FINDINGS]
    blocks: list[Block] = [Table(["Severity", "Findings"], rows, severity_column=0)]
    if top:
        priority = [[f["severity"], f["title"], f["affected_component"], f"{f['risk_score']:.1f}"] for f in top]
        blocks.append(Table(["Severity", "Fix first", "Component", "Risk"], priority, severity_column=0))
    return blocks


def actions(data: ReportData) -> list[Block]:
    top = by_severity(data.findings)[:TOP_FINDINGS]
    if not top:
        return [Text("Keep the current controls and rerun this assessment after significant changes.")]
    return [Bullets([f"{f['title']}: {f['remediation'].get('summary', '')} ({f['business_impact']})" for f in top])]


def evidence_blocks(finding: dict[str, Any]) -> list[Block]:
    blocks: list[Block] = []
    for item in finding.get("evidence", [])[:EVIDENCE_PER_FINDING]:
        detection = item.get("detection", {})
        blocks.append(
            Code(
                f"Evidence {item['captured_at']} ({item['verification']}, sha256 {item['sha256'][:12]})",
                f"request: {item['request']}\nresponse: {item['response']}\ndetection: {detection.get('reason', '')}",
            )
        )
    return blocks


def finding_detail(finding: dict[str, Any], with_evidence: bool) -> Subsection:
    remediation = finding.get("remediation", {})
    blocks: list[Block] = [
        Facts(
            [
                ("Check", finding["check_id"]),
                ("Component", finding["affected_component"]),
                ("Class", f"{finding['classification']} (confidence {finding['confidence']:.2f})"),
                ("Risk", f"{finding['risk_score']:.1f}: {'; '.join(finding['risk'].get('reasoning', []))}"),
                ("CVSS", (finding.get("cvss") or {}).get("vector", "not applicable")),
                ("Status", finding["status"]),
            ]
        ),
        Text(finding["description"]),
        Facts(
            [
                ("Expected", finding["expected_behavior"]),
                ("Observed", finding["actual_behavior"]),
                ("Impact", finding["business_impact"]),
            ]
        ),
        Bullets(finding["reproduction_steps"]),
        Text(f"Fix: {remediation.get('summary', '')}"),
        Bullets(list(remediation.get("steps", []))),
        Text(f"Verify: {remediation.get('verification', '')}"),
    ]
    if with_evidence:
        blocks.extend(evidence_blocks(finding))
    return Subsection(f"{finding['check_id']} {finding['title']}", finding["severity"], blocks)


def details(data: ReportData) -> list[Block]:
    if not data.findings:
        return [Text("No findings.")]
    return [finding_detail(f, data.include_evidence) for f in by_severity(data.findings)]


def framework_mapping(data: ReportData) -> list[Block]:
    rows = []
    for f in by_severity(data.findings):
        frameworks = f.get("frameworks", {})
        owasp = ", ".join(item["id"] for item in frameworks.get("owasp_llm", []))
        atlas = ", ".join(item["id"] for item in frameworks.get("mitre_atlas", []))
        rows.append([f["check_id"], owasp or "-", atlas or "-", ", ".join(frameworks.get("cwe", [])) or "-"])
    return [Table(["Check", "OWASP LLM", "MITRE ATLAS", "CWE"], rows)] if rows else [Text("No findings to map.")]


def retest_results(data: ReportData) -> list[Block]:
    blocks: list[Block] = []
    if data.retests:
        rows = [[r["finding"], r["outcome"] or r["status"], str(r.get("completed_at") or "-")] for r in data.retests]
        blocks.append(Table(["Finding", "Result", "Completed"], rows))
    if data.comparison:
        c = data.comparison
        blocks.append(
            Facts(
                [
                    ("Compared with", f"assessment #{c['baseline']['number']}"),
                    ("New", str(len(c["new"]))),
                    ("Resolved", str(len(c["resolved"]))),
                    ("Persisting", str(len(c["persisting"]))),
                    ("Regressions", str(len(c.get("regressions", [])))),
                    ("Risk change", f"{c['risk_change']:+.1f}"),
                ]
            )
        )
    return blocks or [Text("No retests or earlier assessments to compare with yet.")]


def limitations(data: ReportData) -> list[Block]:
    notes = list(REPORT_TEXT.limitations)
    errors = sum(1 for e in data.executions if e["status"] == ExecutionStatus.ERROR.value)
    if errors:
        notes.append(f"{errors} tests ended in an error and say nothing about the target.")
    if not data.include_evidence:
        notes.append("Raw evidence is left out of this copy; it is available to roles that may read evidence.")
    return [Bullets(notes)]


Builder = Callable[[ReportData], list[Block]]
SECTIONS: dict[ReportKind, list[tuple[str, str, Builder]]] = {
    ReportKind.MANAGEMENT: [
        ("summary", "Executive summary", summary),
        ("overview", "Application overview", overview),
        ("risk", "Risk summary", risk_summary),
        ("actions", "What to do first", actions),
        ("retest", "Retests and progress", retest_results),
        ("scope", "Scope", scope),
        ("limitations", "Limitations", limitations),
    ],
    ReportKind.TECHNICAL: [
        ("summary", "Executive summary", summary),
        ("overview", "Application overview", overview),
        ("scope", "Scope", scope),
        ("methodology", "Methodology", methodology),
        ("surface", "Architecture and attack surface", attack_surface),
        ("threats", "Threat model", threat_model),
        ("coverage", "Test coverage", coverage),
        ("risk", "Risk summary", risk_summary),
        ("findings", "Detailed findings", details),
        ("frameworks", "Framework mapping", framework_mapping),
        ("retest", "Retest results", retest_results),
        ("limitations", "Limitations", limitations),
    ],
}


def accent_of(branding: dict[str, Any]) -> str:
    """Brand colours end up in CSS, so only a plain hex colour is accepted."""
    value = str(branding.get("accent") or "")
    return value if HEX_COLOUR.fullmatch(value) else REPORT_TEXT.accent


def build_document(data: ReportData, kind: ReportKind) -> Document:
    branding = data.organization.get("branding") or {}
    return Document(
        title=f"{data.project['name']}: AI security assessment",
        subtitle=f"{kind.value.title()} report, assessment #{data.assessment['number']}",
        organization=branding.get("name") or data.organization["name"],
        generated_at=data.generated_at,
        accent=accent_of(branding),
        sections=[Section(key, title, build(data)) for key, title, build in SECTIONS[kind]],
    )
