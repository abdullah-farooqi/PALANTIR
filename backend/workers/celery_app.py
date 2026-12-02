from core.config import settings

try:
    from celery import Celery
    from celery.schedules import crontab
    celery_app = Celery("palantir", broker=settings.REDIS_URL)
    CELERY_AVAILABLE = True
except ImportError:
    CELERY_AVAILABLE = False
    crontab = lambda **kwargs: kwargs

    class _DummyConf:
        def __init__(self):
            self.beat_schedule = {}

        def update(self, *args, **kwargs):
            pass

    class _DummyCelery:
        def __init__(self):
            self.conf = _DummyConf()

        def task(self, *args, **kwargs):
            def decorator(fn):
                fn.delay = fn
                fn.apply_async = lambda *a, **k: fn(*a, **k)
                fn.s = lambda *a, **k: fn
                fn.si = lambda *a, **k: fn
                return fn
            return decorator

    celery_app = _DummyCelery()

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
        "workers.investigation_tasks",
        "workers.pcap_tasks",
        "workers.pcap_pipeline",
        "workers.reconcile",
        "workers.hash_reputation",
        "services.alert_notifier",
    ),
    task_routes={
        "workers.pcap_pipeline.*": {"queue": "pcap_analysis"},
        "workers.pcap_tasks.*": {"queue": "pcap_transfer"},
        "workers.metrics_tasks.*": {"queue": "default"},
        "workers.anomaly_tasks.*": {"queue": "default"},
        "workers.maintenance_tasks.*": {"queue": "default"},
        "workers.reconcile.*": {"queue": "default"},
        "workers.hash_reputation.*": {"queue": "default"},
        "workers.health_tasks.*": {"queue": "default"},
        "workers.investigation_tasks.*": {"queue": "default"},
        "services.alert_notifier.*": {"queue": "default"},
    },
    # An unacknowledged task (worker killed or OOM) is redelivered after this long.
    # It must exceed the longest task time limit, or running work is delivered twice.
    broker_transport_options={"visibility_timeout": 3600},
    broker_connection_retry_on_startup=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_soft_time_limit=settings.PCAP_TASK_SOFT_TIME_LIMIT,
    task_time_limit=settings.PCAP_TASK_TIME_LIMIT,
    worker_max_tasks_per_child=settings.PCAP_MAX_TASKS_PER_CHILD,
)

celery_app.conf.beat_schedule = {
    "collect-metrics-top-of-minute": {
        "task": "workers.metrics_tasks.collect_all_nodes",
        "schedule": crontab(minute="*"),
        # A delayed full-fleet poll is obsolete once the next minute's poll is due.
        "options": {"expires": 55},
    },
    "collect-anomaly-5min": {
        "task": "workers.anomaly_tasks.evaluate_all_nodes",
        "schedule": 300.0,
    },
    "celery-beat-heartbeat-30s": {
        "task": "workers.health_tasks.record_beat_heartbeat",
        "schedule": 30.0,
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
    "process-alert-emails-60s": {
        "task": "services.alert_notifier.process_alert_emails",
        "schedule": 60.0,
        "options": {"expires": 55},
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

if CELERY_AVAILABLE:
    from celery.signals import worker_ready

    @worker_ready.connect
    def _create_partitions_on_startup(**_kwargs):
        # A fresh or upgraded database should not wait for the next hourly tick.
        celery_app.send_task("workers.maintenance_tasks.create_metric_partitions")
        celery_app.send_task("workers.maintenance_tasks.refresh_threat_feeds")
        # Delayed so workers can report their active tasks before anything is judged lost.
        celery_app.send_task("workers.reconcile.reconcile_interrupted_work", countdown=30)
