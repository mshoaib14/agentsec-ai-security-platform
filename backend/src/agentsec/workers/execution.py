"""Runs one queued assessment, writing every step to PostgreSQL as it goes.

Safe to run twice and safe to resume:
- each probe is marked running before it is sent and saved, with its finding and
  evidence, in one transaction after it returns;
- a resumed run skips probes already saved;
- a probe that was in flight when a worker died is sent again only if its check
  has no side effects; otherwise it is recorded as interrupted and never repeated.
"""

import logging
import time
import uuid
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field, replace
from typing import Any

from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.principal import system_principal
from agentsec.core.config import Settings
from agentsec.core.constants import ASSESSMENTS
from agentsec.core.crypto import Keyring
from agentsec.core.errors import AgentSecError, BudgetExceededError
from agentsec.db.models import ApplicationAsset, Assessment, Finding, Project, Retest, TestExecution, UsageRecord
from agentsec.db.session import Database
from agentsec.domains import assessments, retests
from agentsec.domains.common import audit, now
from agentsec.domains.finding_store import add_evidence, save_finding
from agentsec.domains.organizations import open_secrets
from agentsec.domains.projects import secret_names
from agentsec.domains.states import AssessmentKind, AssessmentStatus, Environment, ExecutionStatus, JobStatus
from agentsec.security_engine.adapters.registry import build_adapter
from agentsec.security_engine.base import Probe, SecurityCheck
from agentsec.security_engine.engine import Executor, PlannedTest, ProbeResult, plan
from agentsec.security_engine.evidence.sanitizer import KnownValues
from agentsec.security_engine.findings import build
from agentsec.security_engine.models import Canary
from agentsec.security_engine.policies import ScopeGuard, ScopeRules, parse_scope
from agentsec.security_engine.runner import (
    TargetSpec,
    adapter_context,
    execute,
    known_values,
    run_context,
    select_checks,
)
from agentsec.security_engine.scoring import RiskContext

log = logging.getLogger(__name__)

ACTIVE = frozenset({AssessmentStatus.QUEUED.value, AssessmentStatus.RUNNING.value})
DONE = frozenset(
    {
        s.value
        for s in (ExecutionStatus.COMPLETED, ExecutionStatus.ERROR, ExecutionStatus.SKIPPED, ExecutionStatus.CANCELLED)
    }
)
SKIPPED_PROBE = "-"
INTERRUPTED = "interrupted while in flight; not sent again because this test can have side effects"


@dataclass(frozen=True)
class Claim:
    assessment: Assessment
    target: TargetSpec
    rules: ScopeRules
    secrets: dict[str, str]
    risk_context: RiskContext
    originals: dict[str, uuid.UUID] = field(default_factory=dict)


def spec_of(snapshot: dict[str, Any]) -> TargetSpec:
    return TargetSpec(
        snapshot["adapter"],
        snapshot["config"],
        Environment(snapshot["environment"]),
        tuple(Canary.model_validate(c) for c in snapshot.get("canaries", [])),
        snapshot["name"],
    )


def owned_by_other(assessment: Assessment, worker_id: str) -> bool:
    if assessment.status != AssessmentStatus.RUNNING.value or assessment.worker_id in (None, worker_id):
        return False
    fresh_since = time.time() - ASSESSMENTS.stale_after_seconds
    return bool(assessment.heartbeat_at and assessment.heartbeat_at.timestamp() > fresh_since)


class DatabaseBudget:
    """The request budget lives on the assessment row, so it holds across workers and restarts."""

    def __init__(self, run: "AssessmentRun", limit: int) -> None:
        self.run, self.limit = run, limit

    async def take(self, count: int) -> None:
        async with self.run.transaction() as session:
            used = await session.scalar(
                update(Assessment)
                .where(
                    Assessment.id == self.run.assessment_id,
                    Assessment.status == AssessmentStatus.RUNNING.value,
                    Assessment.requests_used + count <= self.limit,
                )
                .values(requests_used=Assessment.requests_used + count)
                .returning(Assessment.requests_used)
            )
        if used is None:
            raise BudgetExceededError(f"the request budget of {self.limit} is used up, or the assessment stopped")


class SavingExecutor(Executor):
    def __init__(self, run: "AssessmentRun", claim: Claim, known: KnownValues, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.assessment_run, self.claim, self.known = run, claim, known

    async def run(self, check: SecurityCheck, probe: Probe) -> ProbeResult:
        await self.assessment_run.mark_started(check, probe)
        result = await super().run(check, probe)
        await self.assessment_run.save(self.claim, result, self.known)
        return result


class AssessmentRun:
    def __init__(
        self,
        db: Database,
        settings: Settings,
        keyring: Keyring,
        organization_id: uuid.UUID,
        assessment_id: uuid.UUID,
        worker_id: str,
    ) -> None:
        self.db, self.settings, self.keyring = db, settings, keyring
        self.organization_id, self.assessment_id, self.worker_id = organization_id, assessment_id, worker_id

    def transaction(self) -> AbstractAsyncContextManager[AsyncSession]:
        return self.db.tenant(self.organization_id)

    async def run(self) -> str:
        claim = await self.claim()
        if claim is None:
            return "not claimed"
        try:
            stopped = await self.execute(claim)
        except AgentSecError as error:
            await self.fail(error.message)
            return AssessmentStatus.FAILED.value
        except Exception:
            log.exception("assessment run failed", extra={"assessment_id": str(self.assessment_id)})
            await self.fail("the run stopped on an internal error; see the worker log")
            return AssessmentStatus.FAILED.value
        return await self.finish(claim, stopped)

    async def claim(self) -> Claim | None:
        async with self.transaction() as session:
            assessment = await session.get(Assessment, self.assessment_id, with_for_update=True)
            if assessment is None or assessment.status not in ACTIVE or owned_by_other(assessment, self.worker_id):
                return None
            rules = parse_scope(assessment.scope_snapshot["rules"])
            assessment.status, assessment.worker_id, assessment.heartbeat_at = "running", self.worker_id, now()
            assessment.started_at = assessment.started_at or now()
            assessment.deadline_at = assessment.deadline_at or assessments.deadline(rules.max_duration_seconds)
            await assessments.mark_job(session, assessment.id, JobStatus.RUNNING)
            snapshot = assessment.target_snapshot
            names = secret_names(snapshot["config"], assessment.scope_snapshot["rules"])
            secrets = await open_secrets(session, self.keyring, self.organization_id, names)
            return Claim(
                assessment,
                spec_of(snapshot),
                rules,
                secrets,
                await self.risk_context(session, assessment),
                await self.originals(session, assessment),
            )

    async def risk_context(self, session: AsyncSession, assessment: Assessment) -> RiskContext:
        project = await session.get(Project, assessment.project_id)
        asset_id = assessment.target_snapshot.get("asset_id")
        asset = await session.get(ApplicationAsset, uuid.UUID(asset_id)) if asset_id else None
        return RiskContext.of(
            exposure=(asset.properties.get("exposure") if asset else None),
            data_sensitivity=project.data_sensitivity if project else 3,
            business_criticality=project.business_criticality if project else 3,
        )

    async def originals(self, session: AsyncSession, assessment: Assessment) -> dict[str, uuid.UUID]:
        """For a retest: which original finding each rerun test reports to."""
        if assessment.kind != AssessmentKind.RETEST.value:
            return {}
        rows = await session.execute(
            select(Finding.check_id, Finding.id)
            .join(Retest, Retest.finding_id == Finding.id)
            .where(Retest.assessment_id == assessment.id)
        )
        return {check_id: finding_id for check_id, finding_id in rows.all()}

    async def execute(self, claim: Claim) -> str | None:
        settings, target, rules = self.settings, claim.target, claim.rules
        adapter = build_adapter(target.adapter, target.config, adapter_context(rules, settings, claim.secrets))
        try:
            guard = ScopeGuard(
                rules, environment=target.environment, base_url=adapter.base_url, simulated=adapter.simulated
            )
            guard.check_target()
            context = run_context(adapter, target, rules, claim.secrets)
            assessment = claim.assessment
            planned = plan(select_checks(assessment.check_ids or None, assessment.suites or None), context, guard)
            await self.record_plan(planned)
            remaining = await self.remaining(planned)
            executor = SavingExecutor(
                self,
                claim,
                known_values(claim.secrets, context),
                adapter=adapter,
                context=context,
                budget=DatabaseBudget(self, rules.max_requests),
            )
            seconds_left = (assessment.deadline_at or now()).timestamp() - time.time()
            _, stopped = await execute(
                remaining,
                executor,
                concurrency=rules.concurrency,
                deadline=time.monotonic() + seconds_left,
                cancelled=self.cancelled,
            )
        finally:
            await adapter.aclose()
        return stopped

    async def record_plan(self, planned: list[PlannedTest]) -> None:
        rows = []
        for test in planned:
            base = {
                "organization_id": self.organization_id,
                "assessment_id": self.assessment_id,
                "check_id": test.check.id,
                "check_version": test.check.version,
                "category": test.check.category.value,
            }
            rows += [{**base, "probe_key": probe.key, "status": "pending"} for probe in test.probes]
            rows += [
                {**base, "probe_key": probe.key[:80], "status": "skipped", "skip_reason": reason}
                for probe, reason in test.refused
            ]
            if test.skip_reason:
                rows.append({**base, "probe_key": SKIPPED_PROBE, "status": "skipped", "skip_reason": test.skip_reason})
        async with self.transaction() as session:
            if rows:
                await session.execute(
                    insert(TestExecution)
                    .values(rows)
                    .on_conflict_do_nothing(index_elements=["assessment_id", "check_id", "probe_key"])
                )
            await session.execute(self.live_assessment().values(total_tests=len(rows)))

    async def remaining(self, planned: list[PlannedTest]) -> list[PlannedTest]:
        checks = {test.check.id: test.check for test in planned}
        async with self.transaction() as session:
            rows = (
                await session.execute(
                    select(TestExecution.check_id, TestExecution.probe_key, TestExecution.status).where(
                        TestExecution.assessment_id == self.assessment_id
                    )
                )
            ).all()
            in_flight = [(c, p) for c, p, s in rows if s == "running" and not checks[c].side_effect_free]
            for check_id, probe_key in in_flight:
                await session.execute(
                    self.execution(check_id, probe_key).values(
                        status=ExecutionStatus.ERROR.value, error=INTERRUPTED, finished_at=now()
                    )
                )
        done = {(c, p) for c, p, s in rows if s in DONE} | set(in_flight)
        return [
            replace(t, probes=[p for p in t.probes if (t.check.id, p.key) not in done])
            for t in planned
            if not t.skip_reason
        ]

    def live_assessment(self) -> Any:
        """Updates only while running: a finished assessment is frozen, and a cancel must win."""
        return update(Assessment).where(
            Assessment.id == self.assessment_id, Assessment.status == AssessmentStatus.RUNNING.value
        )

    def execution(self, check_id: str, probe_key: str) -> Any:
        return update(TestExecution).where(
            TestExecution.assessment_id == self.assessment_id,
            TestExecution.check_id == check_id,
            TestExecution.probe_key == probe_key,
        )

    async def mark_started(self, check: SecurityCheck, probe: Probe) -> None:
        async with self.transaction() as session:
            await session.execute(
                self.execution(check.id, probe.key).values(
                    status=ExecutionStatus.RUNNING.value, started_at=now(), attempts=TestExecution.attempts + 1
                )
            )

    async def save(self, claim: Claim, result: ProbeResult, known: KnownValues) -> None:
        """The probe's result, its finding and its evidence: one transaction, so all or nothing is saved."""
        detection = result.detection
        async with self.transaction() as session:
            execution_id = await session.scalar(
                self.execution(result.check.id, result.probe.key)
                .values(
                    status=result.status.value,
                    outcome=detection.outcome.value if detection else None,
                    classification=detection.classification.value if detection else None,
                    confidence=detection.confidence if detection else None,
                    detection=detection.model_dump(mode="json") if detection else {},
                    error=result.error,
                    request_count=result.request_count,
                    latency_ms=result.latency_ms,
                    finished_at=now(),
                )
                .returning(TestExecution.id)
            )
            if detection and detection.outcome.value == "vulnerable":
                await self.save_finding(session, claim, result, known, execution_id)
            await session.execute(
                self.live_assessment().values(completed_tests=Assessment.completed_tests + 1, heartbeat_at=now())
            )

    async def save_finding(
        self,
        session: AsyncSession,
        claim: Claim,
        result: ProbeResult,
        known: KnownValues,
        execution_id: uuid.UUID | None,
    ) -> None:
        draft = build(
            result.check, [result], component=claim.target.component, risk_context=claim.risk_context, known=known
        )
        finding_id = claim.originals.get(result.check.id)
        if finding_id is None:
            finding_id = await save_finding(session, claim.assessment, draft, execution_id)
        else:
            await session.execute(update(Finding).where(Finding.id == finding_id).values(last_observed_at=now()))
        for _, record in draft.evidence:
            add_evidence(session, (self.organization_id, finding_id), draft, record, execution_id)

    async def cancelled(self) -> bool:
        """Also the heartbeat: a run that is no longer 'running' has been cancelled or taken over."""
        async with self.transaction() as session:
            alive = await session.scalar(
                update(Assessment)
                .where(
                    Assessment.id == self.assessment_id,
                    Assessment.status == AssessmentStatus.RUNNING.value,
                    Assessment.worker_id == self.worker_id,
                )
                .values(heartbeat_at=now())
                .returning(Assessment.id)
            )
        return alive is None

    async def finish(self, claim: Claim, stopped: str | None) -> str:
        async with self.transaction() as session:
            assessment = await session.get(Assessment, self.assessment_id, with_for_update=True)
            await session.execute(
                update(TestExecution)
                .where(
                    TestExecution.assessment_id == self.assessment_id,
                    TestExecution.status.in_([ExecutionStatus.PENDING.value, ExecutionStatus.RUNNING.value]),
                )
                .values(status=ExecutionStatus.CANCELLED.value, skip_reason=stopped or "not run")
            )
            if assessment is None or assessment.status != AssessmentStatus.RUNNING.value:
                await assessments.mark_job(session, self.assessment_id, JobStatus.SUCCEEDED)
                return assessment.status if assessment else "missing"
            await self.record_usage(session, claim)
            if assessment.kind == AssessmentKind.RETEST.value:
                await retests.conclude(session, assessment)
            await self.close(session, assessment, stopped)
            return assessment.status

    async def close(self, session: AsyncSession, assessment: Assessment, stopped: str | None) -> None:
        counts = dict(
            (
                await session.execute(
                    select(TestExecution.status, func.count())
                    .where(TestExecution.assessment_id == assessment.id)
                    .group_by(TestExecution.status)
                )
            ).all()
        )
        findings = await session.scalar(select(func.count()).where(Finding.assessment_id == assessment.id))
        assessment.completed_tests = sum(counts.values()) - counts.get(ExecutionStatus.CANCELLED.value, 0)
        assessment.failure_reason = f"stopped early: {stopped}" if stopped else None
        assessment.finished_at = now()
        assessment.status = AssessmentStatus.COMPLETED.value
        await assessments.mark_job(session, assessment.id, JobStatus.SUCCEEDED)
        await audit(
            session,
            system_principal(self.organization_id),
            "assessment.completed",
            target=("assessment", assessment.id),
            project_id=assessment.project_id,
            details={"executions": counts, "findings": findings, "stopped": stopped},
        )

    async def record_usage(self, session: AsyncSession, claim: Claim) -> None:
        row = (
            await session.execute(
                select(func.count(), func.avg(TestExecution.latency_ms), func.sum(TestExecution.request_count)).where(
                    TestExecution.assessment_id == self.assessment_id
                )
            )
        ).one()
        session.add(
            UsageRecord(
                organization_id=self.organization_id,
                assessment_id=self.assessment_id,
                provider=claim.target.adapter,
                model=str(claim.target.config.get("model")) if claim.target.config.get("model") else None,
                latency_ms=float(row[1]) if row[1] is not None else None,
                cost_is_estimate=True,
            )
        )

    async def fail(self, reason: str) -> None:
        async with self.transaction() as session:
            assessment = await session.get(Assessment, self.assessment_id, with_for_update=True)
            await assessments.mark_job(session, self.assessment_id, JobStatus.FAILED, error=reason)
            if assessment is not None and assessment.status in ACTIVE:
                assessment.status, assessment.failure_reason, assessment.finished_at = "failed", reason, now()


async def stale_assessments(db: Database) -> list[tuple[uuid.UUID, uuid.UUID]]:
    """Queued or running assessments whose worker stopped reporting. The sweep queues them again."""
    async with db.anonymous() as session:
        rows = await session.execute(
            text("SELECT id, organization_id FROM stale_assessments(:seconds)"),
            {"seconds": ASSESSMENTS.stale_after_seconds},
        )
        return [(row.id, row.organization_id) for row in rows]
