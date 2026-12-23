"""Celery setup. PostgreSQL is the source of truth; the queue only says "look at this row".

Tasks are acknowledged after they finish, so a worker that dies mid-task hands
the message to another worker, and every task is safe to run twice.
"""

from celery import Celery

from agentsec.core.config import get_settings

SWEEP_SECONDS = 60.0


def create_celery() -> Celery:
    settings = get_settings()
    app = Celery("agentsec", broker=settings.redis_url, include=["agentsec.workers.tasks"])
    app.conf.update(
        task_serializer="json",
        accept_content=["json"],
        result_backend=None,
        task_ignore_result=True,
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        worker_concurrency=settings.worker_concurrency,
        task_time_limit=7_200,
        broker_connection_retry_on_startup=True,
        beat_schedule={"sweep-stale": {"task": "agentsec.sweep_stale", "schedule": SWEEP_SECONDS}},
    )
    return app


celery = create_celery()
