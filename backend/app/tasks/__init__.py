"""
Celery Tasks Package
====================
Asynchronous task definitions for background processing.
"""

from celery import Celery

from app.core.config import settings

# Create Celery app
celery_app = Celery(
    "cyber_threat_intel",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
    include=[
        "app.tasks.threat_tasks",
        "app.tasks.feed_tasks",
        "app.tasks.report_tasks",
    ]
)

# Configure Celery
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=3600,  # 1 hour
    task_soft_time_limit=3300,  # 55 minutes
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    
    # Beat schedule for periodic tasks
    beat_schedule={
        "sync-threat-feeds": {
            "task": "app.tasks.feed_tasks.sync_all_feeds",
            "schedule": 3600.0,  # Every hour
        },
        "sync-nvd-cves": {
            "task": "app.tasks.feed_tasks.sync_nvd_cves",
            "schedule": 86400.0,  # Daily
        },
        "cleanup-old-sessions": {
            "task": "app.tasks.cleanup_tasks.cleanup_expired_sessions",
            "schedule": 86400.0,  # Daily
        },
        "update-threat-scores": {
            "task": "app.tasks.threat_tasks.update_risk_scores",
            "schedule": 3600.0,  # Every hour
        },
    }
)
