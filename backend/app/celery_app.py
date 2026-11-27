"""Celery application (ARCHITECTURE §4.3).

Broker/result backend: Redis via REDIS_URL. In tests the task runs eager
(CELERY_TASK_ALWAYS_EAGER=true) so no worker process is needed; the
production path is still Redis-configured. Never fake a Redis connection:
the health endpoint reports redis honestly.
"""

from __future__ import annotations

from celery import Celery

from app.config import settings

celery_app = Celery(
    "riskscope",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
)
celery_app.conf.update(
    task_always_eager=settings.CELERY_TASK_ALWAYS_EAGER,
    task_eager_propagates=True,
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_routes={
        "app.tasks.ingest_scan": {"queue": "scans"},
        "app.tasks.cleanup_workspaces": {"queue": "maintenance"},
        "app.tasks.purge_old_reports": {"queue": "maintenance"},
    },
    beat_schedule={
        "cleanup-workspaces-nightly": {
            "task": "app.tasks.cleanup_workspaces",
            "schedule": 86400.0,
        },
        "purge-old-reports-nightly": {
            "task": "app.tasks.purge_old_reports",
            "schedule": 86400.0,
        },
    },
)
