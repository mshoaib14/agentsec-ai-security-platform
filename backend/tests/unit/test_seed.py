import pytest

from agentsec.cli.seed import refuse_production
from agentsec.core.config import Settings
from agentsec.core.errors import AccessDeniedError


def test_the_demo_seed_refuses_production() -> None:
    production = Settings.model_construct(environment="production")
    with pytest.raises(AccessDeniedError):
        refuse_production(production)


def test_the_demo_seed_runs_in_development() -> None:
    refuse_production(Settings.model_construct(environment="development"))
