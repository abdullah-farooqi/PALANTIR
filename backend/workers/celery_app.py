from datetime import datetime, timezone

from celery import Celery
from celery.schedules import crontab
from celery.signals import worker_process_init, worker_ready

from core.config import settings

celery_app = Celery("palantir", broker=settings.REDIS_URL)
# Taken at import, before this process consumes anything: a poll started earlier belongs to a stopped worker.
_PROCESS_STARTED = datetime.now(timezone.utc)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    imports=(
        "workers.metrics_tasks",
        "workers.anomaly_tasks",
        "workers.maintenance_tasks",
        "workers.health_tasks",
        "workers.notify_tasks",
        "workers.investigation_tasks",
        "workers.pcap_tasks",
        "workers.pcap_pipeline",
        "workers.reconcile",
        "workers.hash_reputation",
    ),
    task_routes={
        "workers.pcap_pipeline.*": {"queue": "pcap_analysis"},
        # Its own queue, which the transfer worker takes in turn with downloads: an alert's packets age out on the host.
        "workers.pcap_tasks.capture_alert_snapshot": {"queue": "pcap_snapshot"},
        "workers.pcap_tasks.*": {"queue": "pcap_transfer"},
        # Own queue and worker: a slow investigation or maintenance job must not delay the fleet poll.
        "workers.metrics_tasks.*": {"queue": "metrics"},
        "workers.anomaly_tasks.*": {"queue": "metrics"},
        "workers.health_tasks.*": {"queue": "metrics"},
        "workers.maintenance_tasks.*": {"queue": "default"},
        "workers.notify_tasks.*": {"queue": "default"},
        "workers.reconcile.*": {"queue": "default"},
        "workers.hash_reputation.*": {"queue": "default"},
        "workers.investigation_tasks.*": {"queue": "default"},
    },
    # An unacknowledged task (worker killed or OOM) is redelivered after this long.
    # It must exceed the longest task time limit (merge_snapshot_task uses 1800), or running work is delivered twice.
    broker_transport_options={"visibility_timeout": max(3600, settings.PCAP_TASK_TIME_LIMIT + 300)},
    broker_connection_retry_on_startup=True,
    task_acks_late=True,
    # A killed worker (OOM) fails the task and its chain errback rolls the run back, which retries at most twice.
    # Requeueing it instead would hand the same hostile capture to the next worker forever.
    task_reject_on_worker_lost=False,
    # Reserve one task per process: a reserved long task waits behind the running one and can be delivered twice.
    worker_prefetch_multiplier=1,
    # shortcut: fixed 700 MiB, replaces a pool child after the task that grew it; raise with the container memory limit.
    worker_max_memory_per_child=700 * 1024,  # KiB
    task_soft_time_limit=settings.PCAP_TASK_SOFT_TIME_LIMIT,
    task_time_limit=settings.PCAP_TASK_TIME_LIMIT,
    worker_max_tasks_per_child=settings.PCAP_MAX_TASKS_PER_CHILD,
)

celery_app.conf.beat_schedule = {
    # Ticks often; the task polls only when the interval set in collection_settings has passed.
    "collect-metrics-tick": {
        "task": "workers.metrics_tasks.collect_all_nodes",
        "schedule": 5.0,
        "options": {"expires": 4},  # a delayed tick is obsolete once the next one is due
    },
    "collect-anomaly-5min": {
        "task": "workers.anomaly_tasks.evaluate_all_nodes",
        "schedule": 300.0,
        "options": {"expires": 240},  # a pass still queued when the next is due is dropped, not stacked
    },
    "celery-beat-heartbeat-30s": {
        "task": "workers.health_tasks.record_beat_heartbeat",
        "schedule": 30.0,
    },
    "watch-health-1min": {
        "task": "workers.notify_tasks.watch_health",
        "schedule": 60.0,
        "options": {"expires": 55},
    },
    "ensure-metric-partitions-hourly": {
        "task": "workers.maintenance_tasks.create_metric_partitions",
        "schedule": crontab(minute=7),
    },
    # Checks hourly; each list is actually downloaded at most once a day.
    "refresh-threat-feeds-hourly": {
        "task": "workers.maintenance_tasks.refresh_threat_feeds",
        "schedule": crontab(minute=23),
    },
    "reconcile-interrupted-work-5min": {
        "task": "workers.reconcile.reconcile_interrupted_work",
        "schedule": 300.0,
    },
    "reap-stale-pcap-runs-5min": {
        "task": "workers.maintenance_tasks.reap_stale_analysis_runs",
        "schedule": 300.0,
    },
    "prune-snapshots-daily": {
        "task": "workers.maintenance_tasks.prune_old_snapshots",
        "schedule": crontab(hour=3, minute=0),
    },
}


@worker_process_init.connect
def _own_database_connections(**_kwargs):
    """A child forked after the parent used the database (a chain errback runs there) must not share its sockets."""
    from core.database import sync_engine

    sync_engine.dispose(close=False)


@worker_ready.connect
def _create_partitions_on_startup(sender=None, **_kwargs):
    # A fresh or upgraded database should not wait for the next hourly tick.
    celery_app.send_task("workers.maintenance_tasks.create_metric_partitions")
    celery_app.send_task("workers.maintenance_tasks.refresh_threat_feeds")
    # Delayed so workers can report their active tasks before anything is judged lost.
    celery_app.send_task("workers.reconcile.reconcile_interrupted_work", countdown=30)
    if sender is not None and "metrics" in sender.app.amqp.queues.consume_from:
        celery_app.send_task("workers.metrics_tasks.release_interrupted_polls", args=[_PROCESS_STARTED.isoformat()])
