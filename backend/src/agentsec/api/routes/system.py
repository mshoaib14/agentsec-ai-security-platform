"""Liveness, readiness and metrics. Unauthenticated; they reveal nothing about tenants."""

from fastapi import APIRouter, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import func, select, text

from agentsec.api import metrics
from agentsec.api.deps import State
from agentsec.core.errors import UnavailableError
from agentsec.db.models import WorkerHeartbeat
from agentsec.domains.common import now

router = APIRouter(tags=["system"])
RECENT_SECONDS = 120


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready")
async def ready(state: State) -> dict[str, str]:
    if not await state.db.ping():
        raise UnavailableError("database unavailable")
    return {"status": "ready"}


@router.get("/metrics")
async def prometheus(state: State) -> Response:
    async with state.db.anonymous() as session:
        metrics.queue_depth.set(await session.scalar(text("SELECT queue_depth()")) or 0)
        cutoff = now().timestamp() - RECENT_SECONDS
        seen = await session.scalar(select(func.count()).where(func.extract("epoch", WorkerHeartbeat.seen_at) > cutoff))
        metrics.workers_seen.set(seen or 0)
    return Response(generate_latest(metrics.registry), media_type=CONTENT_TYPE_LATEST)
