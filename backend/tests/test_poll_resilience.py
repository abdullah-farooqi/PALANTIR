"""A host's poll stays short: slow captures leave it, and logs are fetched before the slow categories."""

import asyncio
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import delete, func, select

from core.config import settings
from core.database import get_sync_session
from models.alert import AlertEvent
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode
from services import investigations
from tests.test_capture_history import manifest


@pytest.fixture
def node_id():
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"poll-{uuid4().hex[:8]}", os_type="linux", active=True,
                             collector_url="http://10.99.0.7:20000", machine_id=uuid4().hex)
        session.add(node)
        session.commit()
        ident = node.id
    yield ident
    with get_sync_session() as session:
        session.execute(delete(MonitoredNode).where(MonitoredNode.id == ident))  # the database cascades
        session.commit()


class SlowCollector:
    """Takes a minute to merge its history, as a busy host can."""

    def __init__(self, *_args, **_kwargs):
        pass

    async def create_pcap_snapshot(self, trigger_type="manual", window_seconds=None):
        await asyncio.sleep(60)
        return manifest(trigger_type)

    async def release_pcap_snapshot(self, _snapshot_id):
        return {}


class FastCollector(SlowCollector):
    async def create_pcap_snapshot(self, trigger_type="manual", window_seconds=None):
        return manifest(trigger_type)


@pytest.fixture
def queue(monkeypatch):
    """Investigations and transfers go nowhere; scheduled captures are recorded."""
    scheduled = []
    monkeypatch.setattr(investigations, "_enqueue", lambda *_args: None)

    async def transfer(_evidence_id):
        return True

    monkeypatch.setattr(investigations, "_enqueue_pcap_transfer", transfer)
    monkeypatch.setattr(investigations, "_schedule_alert_snapshot",
                        lambda job, countdown: scheduled.append((job, countdown)) or True)
    monkeypatch.setattr(investigations, "AgentCollectorClient", SlowCollector)
    monkeypatch.setattr(settings, "PCAP_FOLLOWUP_SECONDS", 0)
    return scheduled


def _run_scheduled(monkeypatch, scheduled) -> list[str]:
    """Run the queued capture as the snapshot worker would, against a host that answers."""
    monkeypatch.setattr(investigations, "AgentCollectorClient", FastCollector)
    (job, countdown), = scheduled
    assert countdown == 0
    with get_sync_session() as session:
        asyncio.run(investigations.capture_trigger_evidence(session, **job))
    with get_sync_session() as session:
        return list(session.execute(select(InvestigationEvidence.status).where(
            InvestigationEvidence.investigation_id == job["investigation_id"])).scalars())


def test_an_alert_capture_leaves_the_poll_and_still_produces_evidence(node_id, queue, monkeypatch):
    from services.metrics import MetricsService

    async def raise_alert():
        with get_sync_session() as session:
            event = AlertEvent(node_id=node_id, alert_name="cpu", chart="system.cpu", status="CRITICAL", value=99.0,
                               triggered_agent=False, received_at=datetime.now(timezone.utc))
            session.add(event)
            session.flush()
            await MetricsService()._investigate(session, node_id, event)
            session.commit()
            return event.id

    event_id = asyncio.run(asyncio.wait_for(raise_alert(), timeout=10))  # the host takes 60 s to snapshot

    assert [job["alert_event_id"] for job, _ in queue] == [event_id]
    assert _run_scheduled(monkeypatch, queue) == ["queued"]


def test_an_alert_capture_for_a_streaming_host_is_unavailable_and_asks_nobody(node_id, queue, monkeypatch):
    from services.metrics import MetricsService

    class MustNotBeCalled:
        def __init__(self, *_args, **_kwargs):
            raise AssertionError("the master cannot call a host that connects out")

    with get_sync_session() as session:
        session.get(MonitoredNode, node_id).collector_url = "stream://" + uuid4().hex
        session.commit()

    async def raise_alert():
        with get_sync_session() as session:
            event = AlertEvent(node_id=node_id, alert_name="cpu", chart="system.cpu", status="CRITICAL", value=99.0,
                               triggered_agent=False, received_at=datetime.now(timezone.utc))
            session.add(event)
            session.flush()
            await MetricsService()._investigate(session, node_id, event)
            session.commit()

    asyncio.run(asyncio.wait_for(raise_alert(), timeout=10))
    monkeypatch.setattr(investigations, "AgentCollectorClient", MustNotBeCalled)
    (job, _countdown), = queue
    with get_sync_session() as session:
        asyncio.run(investigations.capture_trigger_evidence(session, **job))
    with get_sync_session() as session:
        rows = session.execute(select(InvestigationEvidence.status, InvestigationEvidence.error_message).where(
            InvestigationEvidence.investigation_id == job["investigation_id"])).all()

    assert [status for status, _ in rows] == ["unavailable"] and "connects out" in rows[0][1]


def test_an_anomaly_capture_leaves_the_anomaly_pass(node_id, queue, monkeypatch):
    import services.anomaly as anomaly

    monkeypatch.setattr(anomaly, "score_contexts", lambda _rows, _now: {name: 1.0 for name in anomaly.CONTEXT_RULES})
    with get_sync_session() as session:
        asyncio.run(asyncio.wait_for(anomaly.AnomalyService().evaluate_and_trigger(node_id, session), timeout=10))

    assert [(job["node_id"], job["trigger_type"]) for job, _ in queue] == [(node_id, "anomaly")]
    assert _run_scheduled(monkeypatch, queue) == ["queued"]


def test_a_capture_the_queue_refuses_is_recorded_as_failed(node_id, queue, monkeypatch):
    from services.metrics import MetricsService

    monkeypatch.setattr(investigations, "_schedule_alert_snapshot", lambda _job, _countdown: False)
    with get_sync_session() as session:
        event = AlertEvent(node_id=node_id, alert_name="cpu", chart="system.cpu", status="WARNING", value=91.0,
                           triggered_agent=False, received_at=datetime.now(timezone.utc))
        session.add(event)
        session.flush()
        event_id = event.id
        asyncio.run(MetricsService()._investigate(session, node_id, event))
    with get_sync_session() as session:
        rows = session.execute(select(InvestigationEvidence).where(InvestigationEvidence.node_id == node_id)).scalars().all()
        assert [(row.status, row.alert_event_id) for row in rows] == [("failed", event_id)]


def test_logs_are_stored_when_a_later_category_runs_out_the_poll(node_id):
    from models.log_event import LogEvent
    from services.metrics import MetricsService

    class StuckAfterSystem:
        async def get_metrics(self, category):
            if category != "system":
                await asyncio.sleep(60)  # a process scan on a busy host
            return {"status": "unavailable", "data": {}}

        async def get_logs(self, since):
            return {"data": {"events": [{"event_id": "e1", "timestamp": datetime.now(timezone.utc).isoformat(),
                                         "source": "journald", "message": "Accepted publickey for root"}]}}

    service = MetricsService()
    service.collector = StuckAfterSystem()
    with get_sync_session() as session:
        with pytest.raises(asyncio.TimeoutError):
            asyncio.run(asyncio.wait_for(service.collect_and_persist(node_id, session), timeout=2))
    with get_sync_session() as session:
        stored = session.execute(select(LogEvent.message).where(LogEvent.node_id == node_id)).scalars().all()
    assert stored == ["Accepted publickey for root"]


def test_one_host_is_never_polled_twice_at_once(node_id, monkeypatch):
    from services.metrics import MetricsService
    from workers import metrics_tasks

    running, peak, polls = 0, 0, 0

    async def slow_poll(_self, _node_id, _session):
        nonlocal running, peak, polls
        running += 1
        polls += 1
        peak = max(peak, running)
        await asyncio.sleep(0.3)
        running -= 1
        return True

    monkeypatch.setattr(MetricsService, "collect_and_persist", slow_poll)
    item = (node_id, "h", "http://10.99.0.7:20000", None)

    async def two_overlapping_polls():
        return await asyncio.gather(metrics_tasks._collect_one(*item, timeout=5), metrics_tasks._collect_one(*item, timeout=5))

    assert asyncio.run(two_overlapping_polls()) == [True, True]  # the skipped one is not a failure
    assert (peak, polls) == (1, 1)
    assert asyncio.run(metrics_tasks._collect_one(*item, timeout=5)) is True  # the lock was released
    assert polls == 2


def test_parallel_polls_fit_the_database_connection_budget():
    from core.database import sync_engine
    from workers import metrics_tasks

    # Each host in flight holds one connection, plus the session that loaded the host list.
    assert sync_engine.pool.size() + sync_engine.pool._max_overflow >= metrics_tasks.MAX_CONCURRENT_NODE_COLLECTIONS + 1
    assert metrics_tasks.MAX_CONCURRENT_NODE_COLLECTIONS >= 16


def test_a_heartbeat_alone_does_not_put_a_host_on_the_fast_poll(node_id):
    from models.category_status import CategoryCollectionStatus
    from services.metrics import SOURCE
    from workers import metrics_tasks

    now = datetime.now(timezone.utc)
    with get_sync_session() as session:
        node = session.get(MonitoredNode, node_id)
        node.last_seen_at = now  # its heartbeat arrived, but the master cannot reach its collector
        answering = MonitoredNode(hostname=f"poll-{uuid4().hex[:8]}", os_type="linux", active=True,
                                  collector_url="http://10.99.0.8:20000", last_seen_at=now - timedelta(minutes=1))
        session.add(answering)
        session.flush()
        session.add(CategoryCollectionStatus(node_id=answering.id, category="system", source=SOURCE, status="available",
                                             last_attempt_at=now - timedelta(minutes=1), last_success_at=now - timedelta(minutes=1)))
        session.add(CategoryCollectionStatus(node_id=node_id, category="system", source=SOURCE, status="collection_error",
                                             last_attempt_at=now, last_success_at=now - timedelta(hours=2)))
        session.commit()
        answering_id = answering.id
        try:
            fast, slow = metrics_tasks._poll_lists(session, now)
        finally:
            session.execute(delete(MonitoredNode).where(MonitoredNode.id == answering_id))
            session.commit()
    ours = {node_id, answering_id}
    assert [item[0] for item in fast if item[0] in ours] == [answering_id]
    assert [item[0] for item in slow if item[0] in ours] == [node_id]


def test_a_log_line_stamped_in_the_future_does_not_move_the_cursor_past_now(node_id):
    from models.log_event import LogEvent
    from services.metrics import MetricsService

    now = datetime.now(timezone.utc)
    with get_sync_session() as session:
        for event_id, at in (("real", now - timedelta(minutes=1)), ("utc-plus-5", now + timedelta(hours=5))):
            session.add(LogEvent(node_id=node_id, event_id=event_id, event_at=at, source="syslog", severity="info",
                                 message="m", fields={}, parser="syslog"))
        session.commit()

    asked = []

    class Collector:
        async def get_logs(self, since):
            asked.append(since)
            return {"data": {"events": []}}

    service = MetricsService()
    service.collector = Collector()
    with get_sync_session() as session:
        asyncio.run(service._collect_logs(node_id, session))
    assert asked == [pytest.approx((now - timedelta(minutes=1)).timestamp() - 2.0, abs=0.01)]


def test_a_backlog_of_log_lines_is_stored_in_few_statements_and_only_once(node_id):
    from sqlalchemy import event as sa_event

    from core.database import sync_engine
    from models.log_event import LogEvent
    from services.metrics import MetricsService

    now = datetime.now(timezone.utc)
    lines = [{"event_id": f"e{n}", "timestamp": (now - timedelta(seconds=n)).isoformat(), "source": "journald",
              "message": f"line {n}"} for n in range(2500)]

    class Collector:
        async def get_logs(self, since):
            return {"data": {"events": lines + [lines[0], {"timestamp": "not a time"}]}}  # a repeat and a bad line

    inserts = []

    def count(_conn, _cursor, statement, *_args):
        if statement.lstrip().upper().startswith("INSERT INTO LOG_EVENTS"):
            inserts.append(statement)

    service = MetricsService()
    service.collector = Collector()
    sa_event.listen(sync_engine, "before_cursor_execute", count)
    try:
        for _ in range(2):  # the second poll sees the same lines again
            with get_sync_session() as session:
                asyncio.run(service._collect_logs(node_id, session))
    finally:
        sa_event.remove(sync_engine, "before_cursor_execute", count)
    with get_sync_session() as session:
        stored = session.execute(select(func.count()).select_from(LogEvent).where(LogEvent.node_id == node_id)).scalar()
    assert stored == 2500
    assert len(inserts) <= 2 * 3


def test_a_log_burst_is_paged_through_instead_of_read_again_forever(node_id):
    """5,000+ lines in two seconds: asking from "newest - 2 s" alone returns the same page on every poll."""
    from models.log_event import LogEvent
    from services.metrics import MetricsService

    start = datetime.now(timezone.utc) - timedelta(seconds=60)
    lines = [{"event_id": f"burst-{n}", "timestamp": (start + timedelta(microseconds=n)).isoformat(), "message": f"m{n}"}
             for n in range(25)]

    class Collector:
        async def get_logs(self, since):
            newer = [line for line in lines if datetime.fromisoformat(line["timestamp"]).timestamp() >= since - 1e-6]
            return {"data": {"events": newer[:10], "has_more": len(newer) > 10}}

    service = MetricsService()
    service.collector = Collector()
    with get_sync_session() as session:
        for _ in range(2):
            asyncio.run(service._collect_logs(node_id, session))
    with get_sync_session() as session:
        stored = session.execute(select(func.count()).select_from(LogEvent).where(LogEvent.node_id == node_id)).scalar_one()
    assert stored == 25


def test_a_queued_alert_capture_reaches_back_from_the_alert_not_from_when_a_worker_is_free(node_id, queue):
    import time

    before = time.time()
    with get_sync_session() as session:
        assert asyncio.run(investigations.queue_trigger_capture(
            session, node_id=node_id, investigation_id=1, trigger_type="alert")) is True
    ((job, _countdown),) = queue
    assert job["since"] == pytest.approx(before - settings.PCAP_ALERT_HISTORY_MINUTES * 60, abs=5)


def test_alert_snapshots_do_not_wait_behind_file_transfers():
    from workers.celery_app import celery_app
    from workers.pcap_tasks import capture_alert_snapshot, transfer_pcap_artifact

    def queue_of(task):
        return celery_app.amqp.router.route({}, task.name, args=(), kwargs={})["queue"].name

    assert queue_of(capture_alert_snapshot) == "pcap_snapshot"
    assert queue_of(transfer_pcap_artifact) == "pcap_transfer"


def test_a_new_worker_child_does_not_share_its_parents_database_connections():
    from celery.signals import worker_process_init

    import workers.celery_app  # noqa: F401
    from core.database import sync_engine

    before = sync_engine.pool
    worker_process_init.send(sender=None)
    assert sync_engine.pool is not before


def test_a_poll_whose_worker_was_killed_is_retaken_within_minutes():
    from workers import metrics_tasks

    assert metrics_tasks.ABANDONED_POLL_SECONDS <= 300


def test_a_host_cut_off_in_the_middle_of_a_poll_still_counts_as_seen(node_id, monkeypatch):
    """The first category answered, then the time limit hit: the host is slow, not gone."""
    from services.metrics import MetricsService
    from workers import metrics_tasks

    class Collector:
        async def get_metrics(self, category):
            if category != "system":
                await asyncio.sleep(60)
            return {"status": "available", "data": {}}

        async def get_logs(self, since):
            return {"data": {"events": []}}

    monkeypatch.setattr(MetricsService, "use_collector", lambda self, *_: setattr(self, "collector", Collector()))
    long_ago = datetime.now(timezone.utc) - timedelta(days=1)
    with get_sync_session() as session:
        session.get(MonitoredNode, node_id).last_seen_at = long_ago
        session.commit()
    assert asyncio.run(metrics_tasks._collect_one(node_id, "h", "http://10.99.0.7:20000", timeout=2)) is False
    with get_sync_session() as session:
        assert session.get(MonitoredNode, node_id).last_seen_at > long_ago + timedelta(hours=23)
