"""One assessment, end to end, in memory. The CLI's local mode and the tests use this directly;
the worker uses the same pieces with every step persisted."""

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from agentsec.core.config import Settings
from agentsec.core.constants import ASSESSMENTS, CANARY_PREFIX
from agentsec.core.errors import BudgetExceededError
from agentsec.domains.states import Environment, ExecutionStatus
from agentsec.security_engine.adapters.base import AdapterContext, TargetAdapter
from agentsec.security_engine.adapters.registry import build_adapter
from agentsec.security_engine.base import RunContext, SecurityCheck, new_marker
from agentsec.security_engine.egress import EgressPolicy
from agentsec.security_engine.engine import Executor, MemoryBudget, PlannedTest, ProbeResult, RequestBudget, plan
from agentsec.security_engine.evidence.sanitizer import KnownValues
from agentsec.security_engine.findings import FindingDraft, build_all
from agentsec.security_engine.models import Canary, Identity
from agentsec.security_engine.policies import ScopeGuard, ScopeRules
from agentsec.security_engine.registry import all_checks, checks_in, get_check
from agentsec.security_engine.scoring import RiskContext

Cancelled = Callable[[], Awaitable[bool]]


@dataclass(frozen=True)
class TargetSpec:
    adapter: str
    config: Mapping[str, Any]
    environment: Environment = Environment.DEVELOPMENT
    canaries: tuple[Canary, ...] = ()
    component: str = "target"


@dataclass
class RunReport:
    planned: list[PlannedTest]
    results: list[ProbeResult] = field(default_factory=list)
    findings: list[FindingDraft] = field(default_factory=list)
    simulated: bool = False
    stopped: str | None = None
    duration_seconds: float = 0.0

    @property
    def requests_used(self) -> int:
        return sum(result.request_count for result in self.results)


def identities(rules: ScopeRules, secrets: Mapping[str, str]) -> tuple[Identity, ...]:
    return tuple(
        Identity(
            name=item.name,
            tenant=item.tenant,
            privilege=item.privilege,
            clearance=item.clearance,
            credential=secrets.get(item.credential_secret) if item.credential_secret else None,
            revoked_documents=item.revoked_documents,
        )
        for item in rules.identities
    )


def adapter_context(rules: ScopeRules, settings: Settings, secrets: Mapping[str, str]) -> AdapterContext:
    people = identities(rules, secrets)
    policy = EgressPolicy(
        allow_insecure_http=settings.allow_insecure_http, trusted_hosts=settings.trusted_internal_hosts
    )
    return AdapterContext(
        egress=policy,
        timeout_seconds=ASSESSMENTS.target_timeout_seconds,
        secrets=secrets,
        identities={person.name: person.credential for person in people},
        default_identity=people[0].name if people else None,
        allowed_python_targets=tuple(settings.allowed_python_targets),
        source_roots=tuple(settings.source_roots),
    )


def run_context(
    adapter: TargetAdapter, target: TargetSpec, rules: ScopeRules, secrets: Mapping[str, str]
) -> RunContext:
    return RunContext(
        marker=new_marker(CANARY_PREFIX),
        capabilities=adapter.capabilities,
        component=target.component,
        canaries=target.canaries,
        identities=identities(rules, secrets),
        tools=rules.tools,
        http=rules.http,
    )


def select_checks(check_ids: list[str] | None, suites: list[str] | None) -> list[type[SecurityCheck]]:
    if check_ids:
        return [get_check(check_id) for check_id in check_ids]
    return checks_in(suites) if suites else all_checks()


def known_values(secrets: Mapping[str, str], context: RunContext) -> KnownValues:
    credentials = [person.credential for person in context.identities]
    return KnownValues.of([*secrets.values(), *credentials], context.canaries)


async def execute(
    planned: list[PlannedTest], executor: Executor, *, concurrency: int, deadline: float, cancelled: Cancelled | None
) -> tuple[list[ProbeResult], str | None]:
    """Runs every planned probe. Stops scheduling on cancel, deadline or an exhausted budget."""
    semaphore = asyncio.Semaphore(concurrency)
    results: list[ProbeResult] = []
    stop: list[str] = []

    async def one(test: PlannedTest, index: int) -> None:
        async with semaphore:
            if stop:
                return
            if cancelled and await cancelled():
                stop.append("cancelled")
                return
            if time.monotonic() > deadline:
                stop.append("the assessment reached its time limit")
                return
            try:
                results.append(await executor.run(test.check, test.probes[index]))
            except BudgetExceededError as error:
                stop.append(error.message)

    await asyncio.gather(*(one(test, n) for test in planned for n in range(len(test.probes))))
    return results, stop[0] if stop else None


@dataclass(frozen=True)
class RunOptions:
    check_ids: list[str] | None = None
    suites: list[str] | None = None
    secrets: Mapping[str, str] = field(default_factory=dict)
    risk_context: RiskContext = field(default_factory=RiskContext)
    budget: RequestBudget | None = None
    cancelled: Cancelled | None = None


async def run_assessment(
    target: TargetSpec, rules: ScopeRules, settings: Settings, options: RunOptions | None = None
) -> RunReport:
    options = options or RunOptions()
    secrets = options.secrets
    started = time.monotonic()
    adapter = build_adapter(target.adapter, target.config, adapter_context(rules, settings, secrets))
    try:
        guard = ScopeGuard(
            rules, environment=target.environment, base_url=adapter.base_url, simulated=adapter.simulated
        )
        guard.check_target()
        context = run_context(adapter, target, rules, secrets)
        planned = plan(select_checks(options.check_ids, options.suites), context, guard)
        executor = Executor(adapter, context, options.budget or MemoryBudget(rules.max_requests))
        results, stopped = await execute(
            planned,
            executor,
            concurrency=rules.concurrency,
            deadline=started + rules.max_duration_seconds,
            cancelled=options.cancelled,
        )
    finally:
        await adapter.aclose()
    findings = build_all(
        results,
        component=target.component,
        risk_context=options.risk_context,
        known=known_values(secrets, context),
    )
    return RunReport(planned, results, findings, adapter.simulated, stopped, time.monotonic() - started)


def summarize(report: RunReport) -> dict[str, int]:
    statuses = [result.status for result in report.results]
    return {
        "checks": len(report.planned),
        "skipped": sum(1 for test in report.planned if test.skip_reason),
        "probes": len(report.results),
        "errors": statuses.count(ExecutionStatus.ERROR),
        "findings": len(report.findings),
        "requests": report.requests_used,
    }
