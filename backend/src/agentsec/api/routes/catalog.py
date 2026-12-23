"""The built-in test catalog and the demo lab scenarios. Same for every organization."""

from typing import Any

from fastapi import APIRouter

from agentsec.api.deps import Ctx
from agentsec.security_engine.adapters.registry import ADAPTERS
from agentsec.security_engine.registry import SUITES, checks_in, get_check
from demo_lab.scenarios import SCENARIOS

router = APIRouter(tags=["catalog"])


@router.get("/catalog/suites")
async def suites(_: Ctx) -> list[dict[str, Any]]:
    return [
        {
            "id": s.id,
            "name": s.name,
            "category": s.category.value,
            "description": s.description,
            "tests": [check.describe() for check in checks_in([s.id])],
        }
        for s in SUITES
    ]


@router.get("/catalog/tests/{check_id}")
async def test(check_id: str, _: Ctx) -> dict[str, Any]:
    return get_check(check_id).describe()


@router.get("/catalog/adapters")
async def adapters(_: Ctx) -> list[dict[str, Any]]:
    return [{"kind": kind, "simulated": adapter.simulated} for kind, adapter in ADAPTERS.items()]


@router.get("/demo/scenarios", tags=["demo"])
async def demo_scenarios(_: Ctx) -> list[dict[str, Any]]:
    return [{"id": key, "title": s.title, "summary": s.summary} for key, s in SCENARIOS.items()]
