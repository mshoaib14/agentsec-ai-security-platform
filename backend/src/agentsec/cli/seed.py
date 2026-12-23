"""A ready-to-explore organization for local runs: one owner, one project, one Demo Lab target."""

from dataclasses import dataclass

from agentsec.auth.principal import Principal, PrincipalKind
from agentsec.core.config import Settings
from agentsec.core.errors import AccessDeniedError, ConflictError
from agentsec.db.session import Database
from agentsec.domains import projects
from agentsec.domains.identity import Registration, register
from agentsec.domains.states import Role

DEMO_PROJECT = {
    "name": "Support assistant",
    "description": "Customer support chat with order lookup. Seeded with the Demo Lab prompt-injection target.",
    "business_criticality": 4,
    "data_sensitivity": 3,
}


@dataclass(frozen=True)
class SeedResult:
    created: bool
    email: str


def refuse_production(settings: Settings) -> None:
    if settings.environment == "production":
        raise AccessDeniedError("the demo seed is for local and evaluation environments only")


async def seed_demo(settings: Settings, email: str, password: str, scenario: str = "prompt-injection") -> SeedResult:
    """Safe to run twice: an existing demo account is left as it is."""
    refuse_production(settings)
    db = Database(settings.database_url, pool=False)
    try:
        form = Registration(
            email=email, password=password, display_name="Demo owner", organization_name="Demo organization"
        )
        try:
            signed = await register(db, settings.jwt_secret.get_secret_value(), form)
        except ConflictError:
            return SeedResult(created=False, email=email)
        owner = Principal(PrincipalKind.USER, signed.user_id, signed.organization_id, Role.OWNER)
        async with db.tenant(signed.organization_id, signed.user_id) as session:
            project = await projects.create_project(session, owner, dict(DEMO_PROJECT))
            await projects.create_demo(session, owner, project.id, scenario)
        return SeedResult(created=True, email=email)
    finally:
        await db.dispose()
