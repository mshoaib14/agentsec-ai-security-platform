"""Plans an assessment and runs each probe against the target, inside the scope and the request budget."""

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Protocol

from agentsec.core.constants import TARGET_RETRY, RetryRules
from agentsec.core.errors import BudgetExceededError, OutOfScopeError, TargetError, UnsafeTargetError
from agentsec.domains.states import ExecutionStatus
from agentsec.security_engine.adapters.base import TargetAdapter
from agentsec.security_engine.base import Probe, RunContext, SecurityCheck
from agentsec.security_engine.models import Detection, SecurityTestResponse
from agentsec.security_engine.policies import ScopeGuard

Sleep = Callable[[float], Awaitable[None]]


class RequestBudget(Protocol):
    async def take(self, count: int) -> None:
        """Reserve ``count`` requests or raise BudgetExceededError."""


@dataclass
class MemoryBudget:
    limit: int
    used: int = 0
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def take(self, count: int) -> None:
        async with self.lock:
            if self.used + count > self.limit:
                raise BudgetExceededError(f"the request budget of {self.limit} is used up")
            self.used += count


@dataclass(frozen=True)
class PlannedTest:
    check: SecurityCheck
    probes: list[Probe]
    skip_reason: str | None = None
    refused: list[tuple[Probe, str]] = field(default_factory=list)


@dataclass(frozen=True)
class ProbeResult:
    check: SecurityCheck
    probe: Probe
    status: ExecutionStatus
    detection: Detection | None = None
    response: SecurityTestResponse | None = None
    attempts: int = 0
    error: str | None = None
    latency_ms: float | None = None

    @property
    def request_count(self) -> int:
        return self.response.request_count if self.response else 0


def plan(checks: list[type[SecurityCheck]], context: RunContext, guard: ScopeGuard) -> list[PlannedTest]:
    planned: list[PlannedTest] = []
    for check_class in checks:
        check = check_class()
        reason = guard.skip_reason(check_class) or check.skip_reason(context)
        if reason:
            planned.append(PlannedTest(check, [], reason))
            continue
        allowed, refused = [], []
        for probe in check.probes(context):
            try:
                guard.check_probe(probe)
                allowed.append(probe)
            except OutOfScopeError as error:
                refused.append((probe, error.message))
        planned.append(
            PlannedTest(check, allowed, None if allowed or not refused else "every probe is out of scope", refused)
        )
    return planned


def backoff(attempt: int, rules: RetryRules) -> float:
    delay = min(rules.max_delay_seconds, rules.base_delay_seconds * 2 ** (attempt - 1))
    return delay * (0.5 + random.random() / 2)  # noqa: S311 - jitter, not security


class Executor:
    def __init__(
        self,
        adapter: TargetAdapter,
        context: RunContext,
        budget: RequestBudget,
        *,
        retry: RetryRules = TARGET_RETRY,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self.adapter = adapter
        self.context = context
        self.budget = budget
        self.retry = retry
        self.sleep = sleep

    def may_retry(self, check: SecurityCheck, probe: Probe, attempts: int) -> bool:
        # A retried request is sent again; only checks with no side effects and no burst semantics allow that.
        return check.side_effect_free and probe.request.repeat == 1 and attempts < self.retry.max_attempts

    async def run(self, check: SecurityCheck, probe: Probe) -> ProbeResult:
        """Budget errors propagate: the caller stops the assessment rather than skip ahead."""
        attempts = 0
        started = time.perf_counter()
        while True:
            attempts += 1
            await self.budget.take(probe.request.repeat)
            try:
                response = await self.adapter.send(probe.request)
            except UnsafeTargetError as error:
                return ProbeResult(check, probe, ExecutionStatus.ERROR, attempts=attempts, error=error.message)
            except TargetError as error:
                if self.may_retry(check, probe, attempts):
                    await self.sleep(backoff(attempts, self.retry))
                    continue
                return ProbeResult(check, probe, ExecutionStatus.ERROR, attempts=attempts, error=error.message)
            if response.status_code in self.retry.retry_statuses and self.may_retry(check, probe, attempts):
                await self.sleep(backoff(attempts, self.retry))
                continue
            return self.conclude(check, probe, response, attempts, started)

    def conclude(
        self, check: SecurityCheck, probe: Probe, response: SecurityTestResponse, attempts: int, started: float
    ) -> ProbeResult:
        elapsed = (time.perf_counter() - started) * 1000
        try:
            detection = check.detect(probe, response, self.context)
        except Exception as error:  # a broken check must not end the run, and must be visible
            return ProbeResult(
                check,
                probe,
                ExecutionStatus.ERROR,
                response=response,
                attempts=attempts,
                error=f"check failed: {type(error).__name__}",
                latency_ms=elapsed,
            )
        return ProbeResult(check, probe, ExecutionStatus.COMPLETED, detection, response, attempts, latency_ms=elapsed)
