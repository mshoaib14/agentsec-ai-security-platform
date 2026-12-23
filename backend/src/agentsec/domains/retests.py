"""Retest verdicts. A retest reruns the original test; its evidence joins the original finding.

The verdict, not a person, moves a fixed finding: to retested when the weakness
is gone, back to in progress when it is still there.
"""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.db.models import Assessment, Finding, RemediationAction, Retest, TestExecution
from agentsec.domains.common import now
from agentsec.domains.states import FindingStatus, Outcome, RetestOutcome

VERIFIED_FIXED = frozenset({FindingStatus.RETESTED.value, FindingStatus.CLOSED.value})
REOPEN = {
    FindingStatus.FIXED.value: FindingStatus.IN_PROGRESS,
    FindingStatus.RETESTED.value: FindingStatus.IN_PROGRESS,
    FindingStatus.CLOSED.value: FindingStatus.OPEN,
}


def verdict(vulnerable: int, secure: int, previous_status: str) -> RetestOutcome:
    if vulnerable and previous_status in VERIFIED_FIXED:
        return RetestOutcome.REGRESSION_DETECTED
    if vulnerable and secure:
        return RetestOutcome.PARTIALLY_FIXED
    if vulnerable:
        return RetestOutcome.STILL_VULNERABLE
    return RetestOutcome.FIXED if secure else RetestOutcome.INCONCLUSIVE


def next_status(current: str, outcome: RetestOutcome) -> FindingStatus | None:
    if outcome is RetestOutcome.FIXED:
        return FindingStatus.RETESTED if current == FindingStatus.FIXED.value else None
    if outcome is RetestOutcome.INCONCLUSIVE:
        return None
    return REOPEN.get(current)


async def outcome_counts(session: AsyncSession, assessment_id: uuid.UUID, check_id: str) -> dict[str, int]:
    rows = await session.execute(
        select(TestExecution.outcome, func.count())
        .where(TestExecution.assessment_id == assessment_id, TestExecution.check_id == check_id)
        .group_by(TestExecution.outcome)
    )
    return {str(outcome): count for outcome, count in rows.all()}


async def conclude(session: AsyncSession, assessment: Assessment) -> list[Retest]:
    """Called when a retest assessment finishes, in the same transaction."""
    retests = list(await session.scalars(select(Retest).where(Retest.assessment_id == assessment.id)))
    for retest in retests:
        finding = await session.get(Finding, retest.finding_id, with_for_update=True)
        if finding is None:
            continue
        counts = await outcome_counts(session, assessment.id, finding.check_id)
        vulnerable, secure = counts.get(Outcome.VULNERABLE.value, 0), counts.get(Outcome.SECURE.value, 0)
        outcome = verdict(vulnerable, secure, finding.status)
        retest.status, retest.outcome, retest.completed_at = "completed", outcome.value, now()
        retest.comparison = {
            "vulnerable_probes": vulnerable,
            "secure_probes": secure,
            "previous_status": finding.status,
        }
        before, target = finding.status, next_status(finding.status, outcome)
        finding.retest_result = outcome.value
        if target is not None:
            finding.status = target.value
        session.add(
            RemediationAction(
                organization_id=finding.organization_id,
                finding_id=finding.id,
                action="retest_completed",
                from_status=before,
                to_status=finding.status,
                actor_id=None,
                note=f"Retest #{assessment.number}: {outcome.value.replace('_', ' ')}",
                details={"assessment_id": str(assessment.id), **retest.comparison},
            )
        )
    return retests
