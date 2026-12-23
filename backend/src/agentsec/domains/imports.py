"""Results from other tools (garak, promptfoo, EvalOps, MCP Hub) brought in as findings.

An import is recorded as a finished assessment of its own. Its findings are
"potential" until AgentSec reruns a test of its own and confirms them.
"""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from agentsec.auth.permissions import Permission
from agentsec.auth.principal import Principal
from agentsec.core.constants import LIMITS
from agentsec.core.errors import InvalidInputError
from agentsec.db.models import Assessment
from agentsec.domains import assessments
from agentsec.domains.common import audit, now, visible_project
from agentsec.domains.finding_store import add_evidence, save_finding
from agentsec.domains.projects import current_scope, get_target
from agentsec.domains.states import AssessmentKind, AssessmentStatus
from agentsec.security_engine.integrations.importers import parse, to_finding
from agentsec.security_engine.scoring import RiskContext


async def import_results(
    session: AsyncSession, principal: Principal, project_id: uuid.UUID, target_id: uuid.UUID, source: str, raw: bytes
) -> Assessment:
    project = await visible_project(session, principal, project_id)
    principal.require(Permission.ASSESSMENTS_RUN)
    if len(raw) > LIMITS.max_upload_bytes:
        raise InvalidInputError("the results file is too large")
    issues = parse(source, raw)
    target = await get_target(session, principal, project_id, target_id)
    scope = await current_scope(session, principal, project_id)
    assessment = Assessment(
        organization_id=principal.organization_id,
        project_id=project_id,
        number=await assessments.next_number(session, project_id),
        kind=AssessmentKind.IMPORT.value,
        name=f"Imported {source} results",
        status=AssessmentStatus.RUNNING.value,
        target_id=target.id,
        target_snapshot=assessments.target_snapshot(target),
        scope_id=scope.id,
        scope_snapshot={"version": scope.version, "rules": scope.rules},
        created_by=principal.user_id,
        queued_at=now(),
        started_at=now(),
    )
    session.add(assessment)
    await session.flush()
    context = RiskContext.of(
        exposure=None, data_sensitivity=project.data_sensitivity, business_criticality=project.business_criticality
    )
    for issue in issues:
        draft = to_finding(issue, component=target.name, risk_context=context)
        finding_id = await save_finding(session, assessment, draft, None)
        for _, record in draft.evidence:
            add_evidence(session, (assessment.organization_id, finding_id), draft, record, None)
    assessment.status, assessment.finished_at = AssessmentStatus.COMPLETED.value, now()
    await audit(
        session,
        principal,
        "results.imported",
        target=("assessment", assessment.id),
        project_id=project_id,
        details={"source": source, "issues": len(issues)},
    )
    return assessment
