"""Writes findings and their evidence. Shared by the worker and the import service.

A finding is unique per assessment and issue (``dedupe_key``). Saving the same
issue twice keeps one row and the stronger detection, so a repeated probe or a
resumed run never duplicates a finding.
"""

import uuid
from dataclasses import asdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.db.models import Assessment, Finding, FindingEvidence
from agentsec.domains.common import now
from agentsec.security_engine.evidence.collector import EvidenceRecord
from agentsec.security_engine.findings import FindingDraft

STRONGER_FIELDS = (
    "severity",
    "risk_score",
    "risk",
    "cvss",
    "confidence",
    "classification",
    "description",
    "reproduction_steps",
    "actual_behavior",
)


def draft_values(draft: FindingDraft) -> dict[str, Any]:
    values = asdict(draft)
    values.pop("evidence")
    return values


async def save_finding(
    session: AsyncSession, assessment: Assessment, draft: FindingDraft, execution_id: uuid.UUID | None
) -> uuid.UUID:
    values = draft_values(draft)
    inserted: uuid.UUID | None = await session.scalar(
        insert(Finding)
        .values(
            organization_id=assessment.organization_id,
            project_id=assessment.project_id,
            assessment_id=assessment.id,
            execution_id=execution_id,
            **values,
        )
        .on_conflict_do_nothing(index_elements=["assessment_id", "dedupe_key"])
        .returning(Finding.id)
    )
    if inserted is not None:
        return inserted
    existing = await session.scalar(
        select(Finding)
        .where(Finding.assessment_id == assessment.id, Finding.dedupe_key == draft.dedupe_key)
        .with_for_update()
    )
    if existing is None:
        raise LookupError("the finding vanished between insert and update")
    existing.last_observed_at = now()
    if draft.confidence > existing.confidence:
        for name in STRONGER_FIELDS:
            setattr(existing, name, values[name])
    return existing.id


def add_evidence(
    session: AsyncSession,
    finding: tuple[uuid.UUID, uuid.UUID],
    draft: FindingDraft,
    record: EvidenceRecord,
    execution_id: uuid.UUID | None,
) -> None:
    organization_id, finding_id = finding
    session.add(
        FindingEvidence(
            organization_id=organization_id,
            finding_id=finding_id,
            execution_id=execution_id,
            kind=record.kind,
            check_id=draft.check_id,
            target_component=draft.affected_component,
            request=record.request,
            response=record.response,
            detection=record.detection,
            trace=record.trace,
            logs=[],
            confidence=draft.confidence,
            verification=draft.classification,
            size_bytes=record.size_bytes,
            sha256=record.sha256,
        )
    )
