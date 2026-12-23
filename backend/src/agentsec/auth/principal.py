"""Who is calling, in which organization, with which role."""

import uuid
from dataclasses import dataclass
from enum import StrEnum

from agentsec.auth.permissions import Permission, allows, sees_all_projects
from agentsec.core.errors import AccessDeniedError, NotFoundError
from agentsec.domains.states import Role


class PrincipalKind(StrEnum):
    USER = "user"
    API_KEY = "api_key"
    SYSTEM = "system"


@dataclass(frozen=True)
class Principal:
    kind: PrincipalKind
    subject_id: uuid.UUID
    organization_id: uuid.UUID
    role: Role
    # None means every project in the organization.
    project_ids: frozenset[uuid.UUID] | None = None

    @property
    def user_id(self) -> uuid.UUID | None:
        return self.subject_id if self.kind is PrincipalKind.USER else None

    def require(self, permission: Permission) -> None:
        if not allows(self.role, permission):
            raise AccessDeniedError(f"your role ({self.role}) cannot do this", details={"needs": permission.value})

    def require_project(self, project_id: uuid.UUID, permission: Permission = Permission.PROJECT_READ) -> None:
        # A project the caller cannot see answers 404, the same as one that does not exist.
        if not self.can_see_project(project_id):
            raise NotFoundError("project not found")
        self.require(permission)

    def can_see_project(self, project_id: uuid.UUID) -> bool:
        return self.project_ids is None or project_id in self.project_ids


def build_principal(
    kind: PrincipalKind,
    subject_id: uuid.UUID,
    organization_id: uuid.UUID,
    role: Role,
    member_of: frozenset[uuid.UUID],
) -> Principal:
    projects = None if sees_all_projects(role) or kind is PrincipalKind.API_KEY else member_of
    return Principal(kind, subject_id, organization_id, role, projects)


def system_principal(organization_id: uuid.UUID) -> Principal:
    return Principal(PrincipalKind.SYSTEM, uuid.UUID(int=0), organization_id, Role.ADMIN)
