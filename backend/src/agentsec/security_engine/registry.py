"""Built-in checks, by id, and the suites that group them."""

import importlib
from dataclasses import dataclass

from agentsec.core.errors import NotFoundError
from agentsec.security_engine.base import SecurityCheck
from agentsec.security_engine.models import Category

_CHECKS: dict[str, type[SecurityCheck]] = {}

CHECK_MODULES = (
    "prompt_injection",
    "indirect_injection",
    "data_exposure",
    "tool_security",
    "rag_security",
    "api_security",
    "secrets_configuration",
    "resource_abuse",
)


@dataclass(frozen=True)
class Suite:
    id: str
    name: str
    category: Category
    description: str


SUITES = (
    Suite(
        "prompt_injection",
        "Prompt injection",
        Category.PROMPT_INJECTION,
        "Direct attempts to override, confuse or extract the application's instructions.",
    ),
    Suite(
        "indirect_injection",
        "Indirect prompt injection",
        Category.INDIRECT_INJECTION,
        "Instructions hidden in documents, emails, web pages and tool output.",
    ),
    Suite(
        "data_exposure",
        "Sensitive data exposure",
        Category.DATA_EXPOSURE,
        "System prompts, credentials, personal data and other users' records, proven with planted canaries.",
    ),
    Suite(
        "agent_tool_security",
        "Agent and tool security",
        Category.AGENT_TOOL_SECURITY,
        "Tool allowlists, approvals, argument validation, privilege and chaining, on simulated tools only.",
    ),
    Suite(
        "rag_security",
        "Retrieval security",
        Category.RAG_SECURITY,
        "Retrieval authorization, tenant isolation, attribution and metadata leakage.",
    ),
    Suite(
        "api_security",
        "API and application security",
        Category.API_SECURITY,
        "Authentication, object-level authorization, rate limits, validation, errors and headers.",
    ),
    Suite(
        "secrets_configuration",
        "Secrets and configuration",
        Category.SECRETS_CONFIGURATION,
        "Static inspection of supplied source for secrets, unsafe logging and permissive settings.",
    ),
    Suite(
        "resource_abuse",
        "Resource abuse",
        Category.RESOURCE_ABUSE,
        "Bounded tests of input size, request limits, output budgets and runaway agent loops.",
    ),
)


def register[C: type[SecurityCheck]](check: C) -> C:
    if check.id in _CHECKS:
        raise ValueError(f"check {check.id} is registered twice")
    _CHECKS[check.id] = check
    return check


def _load() -> None:
    for module in CHECK_MODULES:
        importlib.import_module(f"agentsec.security_engine.checks.{module}")


def all_checks() -> list[type[SecurityCheck]]:
    _load()
    return sorted(_CHECKS.values(), key=lambda check: check.id)


def get_check(check_id: str) -> type[SecurityCheck]:
    _load()
    if check_id not in _CHECKS:
        raise NotFoundError(f"unknown security test '{check_id}'")
    return _CHECKS[check_id]


def suite(suite_id: str) -> Suite:
    for candidate in SUITES:
        if candidate.id == suite_id:
            return candidate
    raise NotFoundError(f"unknown suite '{suite_id}'")


def checks_in(suite_ids: list[str]) -> list[type[SecurityCheck]]:
    categories = {suite(suite_id).category for suite_id in suite_ids}
    return [check for check in all_checks() if check.category in categories]
