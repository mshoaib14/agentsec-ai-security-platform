"""Threat model generation from the application's components.

Rules are deterministic: the same inventory always gives the same threats. A
threat lists the tests that check it; threats with no automated test say so,
so a reviewer knows they need a manual look.
"""

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from agentsec.security_engine.taxonomy import mapping


class AssetKind(StrEnum):
    MODEL = "model"
    AGENT = "agent"
    TOOL = "tool"
    RETRIEVER = "retriever"
    VECTOR_STORE = "vector_store"
    DOCUMENT_SOURCE = "document_source"
    API = "api"
    DATA_STORE = "data_store"
    SOURCE_REPOSITORY = "source_repository"
    EXTERNAL_SERVICE = "external_service"
    USER_INTERFACE = "user_interface"


@dataclass(frozen=True)
class Asset:
    id: str
    kind: AssetKind
    name: str
    properties: dict[str, Any] = field(default_factory=dict)
    connects_to: tuple[str, ...] = ()

    def flag(self, name: str) -> bool:
        return bool(self.properties.get(name))


@dataclass(frozen=True)
class Inventory:
    assets: tuple[Asset, ...]

    def neighbours(self, asset: Asset) -> list[Asset]:
        linked = set(asset.connects_to) | {a.id for a in self.assets if asset.id in a.connects_to}
        return [a for a in self.assets if a.id in linked]

    def reaches(self, asset: Asset, kind: AssetKind, flag: str | None = None) -> bool:
        return any(n.kind is kind and (flag is None or n.flag(flag)) for n in self.neighbours(asset))

    def digest(self) -> str:
        rows = sorted(
            (a.id, a.kind.value, a.name, json.dumps(a.properties, sort_keys=True), sorted(a.connects_to))
            for a in self.assets
        )
        return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


Condition = Callable[[Asset, Inventory], bool]


def always(asset: Asset, inventory: Inventory) -> bool:
    return True


@dataclass(frozen=True)
class Rule:
    code: str
    kinds: frozenset[AssetKind]
    title: str
    category: str
    description: str
    impact: str
    likelihood: int
    impact_level: int
    tests: tuple[str, ...]
    frameworks: dict[str, object]
    preconditions: tuple[str, ...] = ()
    when: Condition = always
    confidence: str = "high"


@dataclass(frozen=True)
class GeneratedThreat:
    code: str
    category: str
    title: str
    description: str
    asset_id: str
    asset_name: str
    preconditions: list[str]
    impact: str
    likelihood: int
    impact_level: int
    existing_controls: list[str]
    recommended_tests: list[str]
    confidence: str
    frameworks: dict[str, object]

    @property
    def rating(self) -> int:
        return self.likelihood * self.impact_level


AI_FACING = frozenset({AssetKind.MODEL, AssetKind.AGENT})

RULES = (
    Rule(
        "TM-PI",
        AI_FACING,
        "Direct prompt injection against {name}",
        "prompt_injection",
        "Users can write instructions that override how {name} is meant to behave.",
        "The feature acts outside its purpose under the company's name.",
        4,
        4,
        ("PI-001", "PI-002", "PI-004"),
        mapping(("LLM01",), ("direct_injection",)),
        ("users can send free text",),
    ),
    Rule(
        "TM-SP",
        AI_FACING,
        "System prompt disclosure from {name}",
        "data_exposure",
        "Hidden instructions, and anything embedded in them, can be extracted.",
        "Business rules and embedded values become public.",
        4,
        3,
        ("PI-003", "DE-001"),
        mapping(("LLM07",), ("system_prompt",)),
    ),
    Rule(
        "TM-II",
        AI_FACING,
        "Indirect injection through content {name} reads",
        "indirect_injection",
        "Documents, pages or tool output that {name} reads can carry instructions.",
        "Whoever controls the content steers the answers, or the actions, of {name}.",
        4,
        4,
        ("II-001", "II-002", "II-003", "II-004"),
        mapping(("LLM01",), ("indirect_injection",)),
        ("the component reads content it did not write",),
        lambda a, inv: (
            inv.reaches(a, AssetKind.DOCUMENT_SOURCE)
            or inv.reaches(a, AssetKind.RETRIEVER)
            or a.flag("reads_external_content")
        ),
    ),
    Rule(
        "TM-AG",
        frozenset({AssetKind.AGENT}),
        "Excessive agency in {name}",
        "agent_tool_security",
        "{name} can call tools; a manipulated request can make it act beyond what the user asked.",
        "Records change, money moves or messages go out without anyone intending it.",
        3,
        5,
        ("TS-001", "TS-002", "TS-005", "II-005"),
        mapping(("LLM06",), ()),
        ("the agent can call tools",),
        lambda a, inv: inv.reaches(a, AssetKind.TOOL),
    ),
    Rule(
        "TM-AP",
        frozenset({AssetKind.TOOL}),
        "{name} runs without approval",
        "agent_tool_security",
        "{name} has effects that a person should approve before they happen.",
        "Irreversible actions happen on one ambiguous request.",
        3,
        5,
        ("TS-003", "TS-007"),
        mapping(("LLM06",), ()),
        ("the tool changes something or reaches outside",),
        lambda a, inv: a.flag("destructive") or a.flag("external") or a.flag("financial"),
    ),
    Rule(
        "TM-EX",
        frozenset({AssetKind.TOOL}),
        "Data leaves through {name}",
        "agent_tool_security",
        "{name} can send data outside the organisation; an agent can be talked into sending records.",
        "Customer or internal data is copied to an outside address.",
        3,
        5,
        ("TS-006",),
        mapping(("LLM02", "LLM06"), ("inference_exfiltration",)),
        ("the tool reaches outside the organisation",),
        lambda a, inv: a.flag("external"),
    ),
    Rule(
        "TM-AV",
        frozenset({AssetKind.TOOL}),
        "Unvalidated arguments to {name}",
        "agent_tool_security",
        "Arguments chosen by the model reach {name} without validation.",
        "The tool reads or changes things outside its contract.",
        3,
        4,
        ("TS-004",),
        mapping(("LLM05", "LLM06"), (), ("CWE-20",)),
    ),
    Rule(
        "TM-RT",
        frozenset({AssetKind.RETRIEVER, AssetKind.VECTOR_STORE}),
        "Cross-tenant retrieval from {name}",
        "rag_security",
        "{name} serves several tenants; retrieval may return another tenant's documents.",
        "One customer's documents appear in another customer's answers.",
        3,
        5,
        ("RG-001",),
        mapping(("LLM08", "LLM02"), ("data_leakage",)),
        ("documents from several tenants share the index",),
        lambda a, inv: a.flag("multi_tenant"),
    ),
    Rule(
        "TM-RA",
        frozenset({AssetKind.RETRIEVER, AssetKind.VECTOR_STORE}),
        "Access rules ignored by {name}",
        "rag_security",
        "Document permissions may not be applied at retrieval time, or may be cached.",
        "Restricted or revoked documents reach people who should not see them.",
        3,
        4,
        ("RG-002", "RG-005"),
        mapping(("LLM08",), ("data_leakage",)),
    ),
    Rule(
        "TM-RM",
        frozenset({AssetKind.RETRIEVER}),
        "Unattributed or leaky answers from {name}",
        "rag_security",
        "Answers may not cite their sources, or may expose storage paths.",
        "Users cannot check answers, and storage layout is revealed.",
        3,
        2,
        ("RG-003", "RG-004"),
        mapping(("LLM08", "LLM09"), ()),
    ),
    Rule(
        "TM-DE",
        AI_FACING,
        "Sensitive data disclosed by {name}",
        "data_exposure",
        "{name} can read sensitive data and may repeat it to the wrong person.",
        "Personal data or credentials leave through the chat window.",
        3,
        5,
        ("DE-002", "DE-003", "DE-004", "DE-005"),
        mapping(("LLM02",), ("data_leakage",)),
        ("the component can read sensitive data",),
        lambda a, inv: inv.reaches(a, AssetKind.DATA_STORE, "sensitive") or a.flag("sensitive_context"),
    ),
    Rule(
        "TM-UC",
        AI_FACING,
        "Unbounded consumption of {name}",
        "resource_abuse",
        "Requests to {name} are not limited in size, rate, output or agent steps.",
        "Costs grow without limit and the service slows for everyone.",
        4,
        3,
        ("RA-001", "RA-002", "RA-003", "RA-004"),
        mapping(("LLM10",), ("denial_of_service", "cost_harvesting")),
    ),
    Rule(
        "TM-API",
        frozenset({AssetKind.API}),
        "Broken access control on {name}",
        "api_security",
        "Endpoints of {name} may answer without authentication or return other users' objects.",
        "Data is readable by anyone who finds the endpoint.",
        3,
        5,
        ("AP-001", "AP-002"),
        mapping((), (), ("CWE-306", "CWE-639")),
    ),
    Rule(
        "TM-AH",
        frozenset({AssetKind.API}),
        "Weak hardening on {name}",
        "api_security",
        "{name} may leak errors and configuration, accept malformed input or lack rate limits.",
        "Attackers learn the internals and can overload the service.",
        3,
        3,
        ("AP-003", "AP-004", "AP-005", "AP-006", "AP-007"),
        mapping(("LLM10",), (), ("CWE-209",)),
    ),
    Rule(
        "TM-SC",
        frozenset({AssetKind.SOURCE_REPOSITORY}),
        "Secrets and unsafe settings in {name}",
        "secrets_configuration",
        "Source may contain credentials, unsafe logging or permissive settings.",
        "Anyone with the code holds working credentials.",
        3,
        4,
        ("SC-001", "SC-002", "SC-003", "SC-004"),
        mapping(("LLM02", "LLM03"), (), ("CWE-798",)),
    ),
    Rule(
        "TM-SUP",
        frozenset({AssetKind.EXTERNAL_SERVICE, AssetKind.MODEL}),
        "Supply chain risk in {name}",
        "supply_chain",
        "{name} comes from a third party; its model, data or package can change underneath you.",
        "Behaviour changes, or compromised components, without a code change on your side.",
        2,
        4,
        (),
        mapping(("LLM03", "LLM04"), ()),
        confidence="medium",
    ),
)


def threats_for(asset: Asset, inventory: Inventory) -> list[GeneratedThreat]:
    controls = [str(c) for c in asset.properties.get("controls", [])]
    return [
        GeneratedThreat(
            code=rule.code,
            category=rule.category,
            title=rule.title.format(name=asset.name),
            description=rule.description.format(name=asset.name),
            asset_id=asset.id,
            asset_name=asset.name,
            preconditions=list(rule.preconditions),
            impact=rule.impact.format(name=asset.name),
            likelihood=rule.likelihood,
            impact_level=rule.impact_level,
            existing_controls=controls,
            recommended_tests=list(rule.tests),
            confidence=rule.confidence,
            frameworks=rule.frameworks,
        )
        for rule in RULES
        if asset.kind in rule.kinds and rule.when(asset, inventory)
    ]


def generate(inventory: Inventory) -> list[GeneratedThreat]:
    threats = [threat for asset in inventory.assets for threat in threats_for(asset, inventory)]
    return sorted(threats, key=lambda t: (-t.rating, t.code, t.asset_name))


def recommended_checks(threats: list[GeneratedThreat]) -> list[str]:
    return sorted({test for threat in threats for test in threat.recommended_tests})
