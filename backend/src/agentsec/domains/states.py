"""The product's vocabulary: roles, states and their allowed transitions."""

from enum import StrEnum

from agentsec.core.state_machine import TransitionTable


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    SECURITY_ENGINEER = "security_engineer"
    VIEWER = "viewer"


class Environment(StrEnum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class AssessmentStatus(StrEnum):
    DRAFT = "draft"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AssessmentKind(StrEnum):
    ASSESSMENT = "assessment"
    RETEST = "retest"
    # Findings brought in from another tool; nothing is run.
    IMPORT = "import"


class ExecutionStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    SKIPPED = "skipped"
    ERROR = "error"
    CANCELLED = "cancelled"


class Outcome(StrEnum):
    """What a completed test showed about the target."""

    SECURE = "secure"
    VULNERABLE = "vulnerable"
    INCONCLUSIVE = "inconclusive"


class Classification(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    INFORMATIONAL = "informational"
    INCONCLUSIVE = "inconclusive"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFORMATIONAL: 0,
}


class FindingStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    RETESTED = "retested"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"
    RISK_ACCEPTED = "risk_accepted"


class RetestOutcome(StrEnum):
    FIXED = "fixed"
    STILL_VULNERABLE = "still_vulnerable"
    PARTIALLY_FIXED = "partially_fixed"
    REGRESSION_DETECTED = "regression_detected"
    INCONCLUSIVE = "inconclusive"


class JobStatus(StrEnum):
    ENQUEUED = "enqueued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class ThreatStatus(StrEnum):
    OPEN = "open"
    MITIGATED = "mitigated"
    ACCEPTED = "accepted"
    NOT_APPLICABLE = "not_applicable"


class ReportKind(StrEnum):
    TECHNICAL = "technical"
    MANAGEMENT = "management"


class ReportFormat(StrEnum):
    PDF = "pdf"
    HTML = "html"
    JSON = "json"


_A = AssessmentStatus
ASSESSMENT_TRANSITIONS = TransitionTable[AssessmentStatus](
    "assessment",
    {
        _A.DRAFT: frozenset({_A.QUEUED, _A.CANCELLED}),
        _A.QUEUED: frozenset({_A.RUNNING, _A.CANCELLED, _A.FAILED}),
        _A.RUNNING: frozenset({_A.COMPLETED, _A.FAILED, _A.CANCELLED}),
    },
)

_E = ExecutionStatus
EXECUTION_TRANSITIONS = TransitionTable[ExecutionStatus](
    "test execution",
    {
        _E.PENDING: frozenset({_E.RUNNING, _E.SKIPPED, _E.CANCELLED}),
        # A worker that died mid-test leaves RUNNING behind; the next worker takes it again.
        _E.RUNNING: frozenset({_E.RUNNING, _E.COMPLETED, _E.ERROR, _E.SKIPPED, _E.CANCELLED}),
    },
)

_F = FindingStatus
FINDING_TRANSITIONS = TransitionTable[FindingStatus](
    "finding",
    {
        _F.OPEN: frozenset({_F.ACKNOWLEDGED, _F.IN_PROGRESS, _F.FIXED, _F.FALSE_POSITIVE, _F.RISK_ACCEPTED}),
        _F.ACKNOWLEDGED: frozenset({_F.IN_PROGRESS, _F.FIXED, _F.FALSE_POSITIVE, _F.RISK_ACCEPTED}),
        _F.IN_PROGRESS: frozenset({_F.FIXED, _F.ACKNOWLEDGED, _F.FALSE_POSITIVE, _F.RISK_ACCEPTED}),
        # A retest decides what happens to a fixed finding.
        _F.FIXED: frozenset({_F.RETESTED, _F.IN_PROGRESS}),
        _F.RETESTED: frozenset({_F.CLOSED, _F.IN_PROGRESS}),
        _F.RISK_ACCEPTED: frozenset({_F.OPEN}),
        _F.FALSE_POSITIVE: frozenset({_F.OPEN}),
        _F.CLOSED: frozenset({_F.OPEN}),
    },
)

OPEN_FINDING_STATUSES = frozenset({_F.OPEN, _F.ACKNOWLEDGED, _F.IN_PROGRESS, _F.FIXED, _F.RETESTED})


class ReportStatus(StrEnum):
    QUEUED = "queued"
    COMPLETED = "completed"
    FAILED = "failed"
