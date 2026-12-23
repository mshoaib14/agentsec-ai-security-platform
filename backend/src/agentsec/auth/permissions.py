"""Roles and what they may do. Owners and admins see every project; others see projects they belong to."""

from enum import StrEnum

from agentsec.domains.states import Role


class Permission(StrEnum):
    ORGANIZATION_MANAGE = "organization:manage"
    MEMBERS_MANAGE = "members:manage"
    PROJECTS_CREATE = "projects:create"
    PROJECT_READ = "project:read"
    PROJECT_WRITE = "project:write"
    SCOPE_AUTHORIZE = "scope:authorize"
    ASSESSMENTS_RUN = "assessments:run"
    FINDINGS_TRIAGE = "findings:triage"
    RISK_ACCEPT = "risk:accept"
    EVIDENCE_READ = "evidence:read"
    REPORTS_GENERATE = "reports:generate"
    SECRETS_MANAGE = "secrets:manage"
    API_KEYS_MANAGE = "api_keys:manage"
    AUDIT_READ = "audit:read"


_P = Permission
_ENGINEER = frozenset(
    {
        _P.PROJECT_READ,
        _P.PROJECT_WRITE,
        _P.ASSESSMENTS_RUN,
        _P.FINDINGS_TRIAGE,
        _P.EVIDENCE_READ,
        _P.REPORTS_GENERATE,
    }
)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(Permission),
    Role.ADMIN: frozenset(Permission),
    Role.SECURITY_ENGINEER: _ENGINEER,
    # Viewers read findings and reports, never raw evidence: it can hold the target's responses.
    Role.VIEWER: frozenset({_P.PROJECT_READ}),
}

ALL_PROJECT_ROLES = frozenset({Role.OWNER, Role.ADMIN})
ROLE_RANK = {Role.VIEWER: 0, Role.SECURITY_ENGINEER: 1, Role.ADMIN: 2, Role.OWNER: 3}


def allows(role: Role, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS[role]


def sees_all_projects(role: Role) -> bool:
    return role in ALL_PROJECT_ROLES


def can_grant(granter: Role, role: Role) -> bool:
    """Nobody hands out a role above their own, and only owners create owners."""
    return ROLE_RANK[role] <= ROLE_RANK[granter]
