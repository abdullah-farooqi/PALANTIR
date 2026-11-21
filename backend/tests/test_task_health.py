"""A scheduled task is stale only after it misses a run."""

from datetime import datetime, timedelta, timezone

import pytest

from api.v1.fleet import _SLOW_TASK_INTERVALS, _worker_status
from models.service_heartbeat import ServiceHeartbeat
from workers.celery_app import celery_app


@pytest.mark.parametrize("name,age,expected", [
    ("anomaly_evaluation", 299, "healthy"),   # next run is not due yet
    ("anomaly_evaluation", 601, "stale"),     # a whole run was missed
    ("metrics_collection", 181, "stale"),     # one-minute task keeps the default threshold
])
def test_staleness_follows_the_task_schedule(name, age, expected):
    now = datetime.now(timezone.utc)
    row = ServiceHeartbeat(name=name, status="completed", last_completed_at=now - timedelta(seconds=age))
    assert _worker_status(row, now)["status"] == expected


def test_declared_interval_matches_the_beat_schedule():
    assert _SLOW_TASK_INTERVALS["anomaly_evaluation"] == celery_app.conf.beat_schedule["collect-anomaly-5min"]["schedule"]
