"""Someone is told: a new alert, an unhealthy server, and a recovery reach the webhook."""
import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import delete

from core.config import settings
from core.database import get_sync_session
from models.alert import AlertEvent
from models.service_heartbeat import ServiceHeartbeat
from services import metrics
from workers import notify_tasks

HOOK = "https://hooks.example.test/T000/SECRET"


@pytest.fixture
def sent(monkeypatch):
    """Messages that reach the webhook, with an empty health memory."""
    messages: list[str] = []

    def post(url, json, timeout):
        assert url == HOOK
        messages.append(json["text"])
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr(settings, "ALERT_WEBHOOK_URL", HOOK)
    monkeypatch.setattr(settings, "HEARTBEAT_PING_URL", "")
    monkeypatch.setattr(notify_tasks.httpx, "post", post)
    monkeypatch.setattr(notify_tasks, "_disk_problem", lambda: None)
    notify_tasks._redis().delete(notify_tasks.STATE_KEY)
    with get_sync_session() as session:
        session.execute(delete(ServiceHeartbeat))
        session.commit()
    return messages


def _beat(name: str, age_seconds: int) -> None:
    with get_sync_session() as session:
        session.execute(delete(ServiceHeartbeat).where(ServiceHeartbeat.name == name))
        session.add(ServiceHeartbeat(
            name=name, status="completed",
            last_completed_at=datetime.now(timezone.utc) - timedelta(seconds=age_seconds),
        ))
        session.commit()


def test_a_stalled_task_is_reported_once_and_its_recovery_too(sent):
    _beat("metrics_collection", 3600)
    notify_tasks.watch_health()
    notify_tasks.watch_health()
    assert len(sent) == 1 and "metrics_collection" in sent[0]

    _beat("metrics_collection", 1)
    notify_tasks.watch_health()
    assert len(sent) == 2 and "healthy again" in sent[1]


def test_a_healthy_server_says_nothing(sent):
    _beat("metrics_collection", 1)
    notify_tasks.watch_health()
    assert sent == []


def test_a_webhook_failure_does_not_leak_the_url_and_is_retried_next_time(sent, monkeypatch):
    def refuse(url, json, timeout):
        return httpx.Response(500, request=httpx.Request("POST", url))

    working = notify_tasks.httpx.post
    monkeypatch.setattr(notify_tasks.httpx, "post", refuse)
    with pytest.raises(RuntimeError) as error:
        notify_tasks.post_webhook("x")
    assert "SECRET" not in str(error.value)

    _beat("metrics_collection", 3600)
    with pytest.raises(RuntimeError):
        notify_tasks.watch_health()
    monkeypatch.setattr(notify_tasks.httpx, "post", working)
    notify_tasks.watch_health()
    assert len(sent) == 1


def test_a_new_alert_is_announced_and_a_repeat_of_it_is_not(monkeypatch):
    announced: list[tuple[str, int]] = []
    monkeypatch.setattr(metrics, "notify", lambda text, node_id=None: announced.append((text, node_id)))
    earlier = [None, AlertEvent(investigation_id=None)]

    async def repeated(_session, _event):
        return earlier.pop(0)

    async def no_investigation(*_args, **_kwargs):
        return None, False

    monkeypatch.setattr(metrics, "repeated_alert", repeated)
    monkeypatch.setattr(metrics, "enqueue_investigation_async", no_investigation)
    event = AlertEvent(id=1, node_id=7, alert_name="cpu_high", status="CRITICAL", value=97.0, units="%", threshold=90.0)

    asyncio.run(metrics.MetricsService()._investigate(None, 7, event))
    asyncio.run(metrics.MetricsService()._investigate(None, 7, event))

    assert announced == [("CRITICAL: cpu_high is 97.0% (limit 90.0)", 7)]


def test_nothing_is_queued_without_a_webhook(monkeypatch):
    monkeypatch.setattr(settings, "ALERT_WEBHOOK_URL", "")
    monkeypatch.setattr(notify_tasks.send_notification, "apply_async", lambda *a, **k: pytest.fail("queued"))
    notify_tasks.notify("anything")


def test_the_secret_webhook_url_is_not_written_to_the_log(monkeypatch, caplog):
    monkeypatch.setattr(settings, "ALERT_WEBHOOK_URL", HOOK)
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200)))
    monkeypatch.setattr(notify_tasks.httpx, "post", client.post)
    caplog.set_level("INFO")

    notify_tasks.post_webhook("disk full")

    assert "SECRET" not in caplog.text


def test_the_outside_dead_man_check_goes_quiet_while_monitoring_is_down(sent, monkeypatch):
    pings = []
    monkeypatch.setattr(settings, "HEARTBEAT_PING_URL", "https://ping.example.test/SECRET")
    monkeypatch.setattr(notify_tasks.httpx, "get",
                        lambda url, timeout: pings.append(url) or httpx.Response(200, request=httpx.Request("GET", url)))
    notify_tasks.watch_health()
    assert len(pings) == 1

    monkeypatch.setattr(notify_tasks, "_disk_problem", lambda: "disk is over 90% full")
    notify_tasks.watch_health()
    monkeypatch.setattr(settings, "ALERT_WEBHOOK_URL", "")  # only the ping is configured
    notify_tasks.watch_health()
    assert len(pings) == 1
