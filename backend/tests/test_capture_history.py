"""Alert evidence: snapshot retries and follow-ups, trimmed evidence, and the alert timeline."""

import asyncio
import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

from core.api_auth import get_api_role
from core.config import settings
from core.database import get_sync_session
from integrations.agent.pcap_contract import PcapFileManifest
from models.alert import AlertEvent
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.log_event import LogEvent
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from models.pcap_analysis import PcapAnalysisRuns, TcpSessions
from services import investigations as service
from services.timeline import build_timeline, process_changes, timeline_for
from workers import pcap_tasks, reconcile

TRIM = {
    "packets_seen": 100, "packets_kept": 10, "bytes_seen": 100000, "bytes_kept": 2000, "copies_removed": 5,
    "encrypted_limit_bytes": 16384, "plain_limit_bytes": 1048576, "connections_cut": 1,
    "connections": [{"proto": "tcp", "client_ip": "10.0.0.5", "client_port": 50000, "server_ip": "203.0.113.9",
                     "server_port": 443, "first_seen": 1, "last_seen": 2, "client_bytes": 40_000_000,
                     "server_bytes": 900, "dropped_packets": 90, "dropped_bytes": 40_000_000}],
}


def manifest(trigger, trim=TRIM):
    file_id = f"capture_20261201T000000Z_{uuid4().hex[:12]}.pcap"
    return {
        "schema_version": "1.0", "collector_version": "t", "snapshot_id": uuid4().hex,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=6)).isoformat(),
        "coverage_seconds": 60, "trigger_type": trigger,
        "files": [{"file_id": file_id, "filename": file_id,
                   "size_bytes": 100, "original_size_bytes": 200, "compression": "none", "status": "ready",
                   "interface": "any", "snaplen": 262144, "packet_count": 1, "sha256": "a" * 64,
                   "hash_status": "complete", "trim": trim, "dropped_packets": 12}],
    }


@pytest.fixture
def case():
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"history-{uuid4().hex[:8]}", os_type="linux",
                             collector_url="http://10.99.0.1:20000", active=True, machine_id=uuid4().hex)
        session.add(node)
        session.flush()
        investigation = AgentInvestigation(node_id=node.id, trigger_type="manual", status="complete",
                                           queued_at=datetime.now(timezone.utc) - timedelta(minutes=20))
        session.add(investigation)
        session.commit()
        ids = (node.id, investigation.id)
    yield ids
    with get_sync_session() as session:
        session.execute(delete(MonitoredNode).where(MonitoredNode.id == ids[0]))  # the database cascades
        session.commit()


class FakeCollector:
    calls: list = []
    answers: list = []

    def __init__(self, *args, **kwargs):
        pass

    async def create_pcap_snapshot(self, trigger_type="manual", window_seconds=None):
        FakeCollector.calls.append((trigger_type, window_seconds))
        answer = FakeCollector.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def release_pcap_snapshot(self, snapshot_id):
        return {}


@pytest.fixture
def collector(monkeypatch):
    scheduled, transfers = [], []

    async def enqueue(evidence_id):
        transfers.append(evidence_id)
        return True

    FakeCollector.calls, FakeCollector.answers = [], []
    monkeypatch.setattr(service, "AgentCollectorClient", FakeCollector)
    monkeypatch.setattr(service, "_enqueue_pcap_transfer", enqueue)
    monkeypatch.setattr(service, "_schedule_alert_snapshot",
                        lambda job, countdown: scheduled.append((job, countdown)) or True)
    monkeypatch.setattr(settings, "PCAP_ALERT_HISTORY_MINUTES", 60)
    monkeypatch.setattr(settings, "PCAP_FOLLOWUP_SECONDS", 180)
    return scheduled, transfers


def capture(case, **kwargs):
    with get_sync_session() as session:
        return asyncio.run(service.capture_trigger_evidence(
            session, node_id=case[0], investigation_id=case[1], trigger_type="alert", **kwargs))


def evidence(case):
    with get_sync_session() as session:
        return session.execute(select(InvestigationEvidence).where(
            InvestigationEvidence.investigation_id == case[1]).order_by(InvestigationEvidence.id)).scalars().all()


def test_alert_fetches_the_hour_before_it_and_schedules_one_follow_up(case, collector):
    scheduled, transfers = collector
    FakeCollector.answers = [manifest("alert")]

    assert capture(case) == 1

    assert FakeCollector.calls == [("alert", 3600)]
    [(job, countdown)] = scheduled
    assert countdown == 180 and job["followup"] is True and 0 <= time.time() - 30 - job["since"] < 5
    [row] = evidence(case)
    assert row.capture_trim["connections"][0]["client_bytes"] == 40_000_000 and transfers == [row.id]
    assert row.capture_dropped_packets == 12  # the host lost packets while recording: the record says so

    scheduled.clear()
    FakeCollector.answers = [manifest("alert", None)]
    capture(case, since=job["since"], followup=True)

    assert scheduled == []  # a follow-up never schedules another
    assert FakeCollector.calls[-1][1] < 120
    assert [r.capture_trim is None for r in evidence(case)] == [False, True]


def test_failed_alert_snapshot_is_retried_for_the_same_period_and_leaves_one_note(case, collector):
    scheduled, _transfers = collector
    FakeCollector.answers = [RuntimeError("host asleep"), RuntimeError("host asleep"), manifest("alert")]

    capture(case, since=time.time() - 3600)
    job, countdown = scheduled.pop()
    assert (countdown, job["attempt"]) == (60, 1)
    assert "Trying again in 1 min" in evidence(case)[0].error_message

    capture(case, **{k: v for k, v in job.items() if k not in ("node_id", "investigation_id", "trigger_type", "alert_event_id")})
    assert len(evidence(case)) == 1 and "3 min" in evidence(case)[0].error_message
    job, _countdown = scheduled.pop()

    capture(case, since=job["since"], attempt=job["attempt"])

    [row] = evidence(case)
    assert row.status == "queued" and row.collector_file_id
    assert scheduled == []  # a late first success already includes what came after
    assert FakeCollector.calls[0][1] <= FakeCollector.calls[-1][1] <= 3610


def test_retries_stop_and_say_so(case, collector):
    scheduled, _transfers = collector
    FakeCollector.answers = [RuntimeError("still down")]

    capture(case, attempt=len(service.SNAPSHOT_RETRY_SECONDS))

    assert scheduled == [] and "Gave up after 5 attempts" in evidence(case)[0].error_message


def test_snapshot_is_not_released_while_a_failed_transfer_can_be_retried(case, monkeypatch):
    released = []

    class Client:
        def __init__(self, *args, **kwargs):
            pass

        async def release_pcap_snapshot(self, snapshot_id):
            released.append(snapshot_id)

    monkeypatch.setattr(pcap_tasks, "AgentCollectorClient", Client)
    snapshot = uuid4().hex
    with get_sync_session() as session:
        row = InvestigationEvidence(node_id=case[0], investigation_id=case[1], capture_snapshot_id=snapshot,
                                    collector_file_id="capture_20261201T000000Z_0123456789ab.pcap", status="failed")
        session.add(row)
        session.commit()
        row_id = row.id

    pcap_tasks._release_snapshot_if_done(snapshot, case[0])
    assert released == []

    with get_sync_session() as session:
        session.get(InvestigationEvidence, row_id).status = "complete"
        session.commit()
    pcap_tasks._release_snapshot_if_done(snapshot, case[0])
    assert released == [snapshot]
    assert len(pcap_tasks._TRANSFER_RETRY_SECONDS) == pcap_tasks.transfer_pcap_artifact.max_retries


def test_transfers_in_flight_count_against_the_storage_limit(case, monkeypatch):
    class Client:
        def __init__(self, *args, **kwargs):
            pass

        async def release_pcap_snapshot(self, snapshot_id):
            return {}

        async def get_pcap_files(self, snapshot_id=None):
            raise ValueError("the quota check should have stopped this transfer")

    monkeypatch.setattr(pcap_tasks, "AgentCollectorClient", Client)
    monkeypatch.setattr(settings, "PCAP_EVIDENCE_STORAGE_LIMIT_GB", 1)
    with get_sync_session() as session:
        rows = [InvestigationEvidence(node_id=case[0], investigation_id=case[1], status=status,
                                      collector_file_id=f"capture_20261201T00000{n}Z_0123456789ab.pcap",
                                      collector_size_bytes=size, upload_started_at=datetime.now(timezone.utc))
                for n, (status, size) in enumerate((("uploading", 900 * 1024**2), ("queued", 150 * 1024**2)))]
        session.add_all(rows)
        session.commit()
        queued_id = rows[1].id

    assert pcap_tasks.transfer_pcap_artifact(queued_id)["reason"] == "storage_limit"


def test_transfers_that_cannot_be_queued_keep_the_host_copy_for_retry(case, monkeypatch):
    released = []

    class Client(FakeCollector):
        async def release_pcap_snapshot(self, snapshot_id):
            released.append(snapshot_id)

    async def broker_down(evidence_id):
        return False

    monkeypatch.setattr(service, "AgentCollectorClient", Client)
    monkeypatch.setattr(service, "_enqueue_pcap_transfer", broker_down)
    FakeCollector.answers = [manifest("alert")]

    assert capture(case) == 0

    [row] = evidence(case)
    assert row.status == "failed" and row.collector_file_id and released == []


def test_delayed_retries_count_as_live_work(monkeypatch):
    class Inspector:
        def active(self):
            return {}

        def reserved(self):
            return None

        def scheduled(self):
            return {"worker": [{"eta": "x", "request": {"name": "workers.pcap_tasks.transfer_pcap_artifact",
                                                        "args": [7], "kwargs": {}}}]}

    monkeypatch.setattr(reconcile.celery_app.control, "inspect", lambda **kwargs: Inspector())

    assert reconcile._is_transferring(reconcile.active_task_text(), 7)


def test_trim_totals_are_bounded_by_the_contract():
    item = manifest("alert")["files"][0]
    assert PcapFileManifest.model_validate(item).trim.connections_cut == 1
    with pytest.raises(ValueError):
        PcapFileManifest.model_validate({**item, "trim": {**TRIM, "connections": TRIM["connections"] * 1001}})


def _sample(node_id, category, at, inner):
    return MetricSnapshot(node_id=node_id, category=category, collected_at=at, data={"data": inner})


def _process(pid, name, started, cpu, rss=50_000_000):
    return {"pid": pid, "name": name, "username": "1000", "command": f"/usr/bin/{name} --token=hunter2",
            "started_at": started.timestamp(), "cpu_core_pct": cpu, "rss_bytes": rss}


def _socket(pid, process, remote, port, local_port=50000, state="ESTABLISHED"):
    return {"pid": pid, "process": process, "type": "tcp", "state": state, "local_address": "10.0.0.5",
            "local_port": local_port, "remote_address": remote, "remote_port": port}


def test_timeline_links_the_new_process_its_connection_and_the_bytes_it_sent(case):
    node_id, investigation_id = case
    now = datetime.now(timezone.utc)
    anchor = now - timedelta(minutes=20)
    old, born = anchor - timedelta(days=2), anchor - timedelta(minutes=4)
    steady = _process(10, "postgres", old, 30.0)
    with get_sync_session() as session:
        alert = AlertEvent(node_id=node_id, alert_name="cpu_high", chart="system.cpu", status="WARNING",
                           value=95.0, units="%", received_at=anchor)
        session.add(alert)
        session.flush()
        investigation = session.get(AgentInvestigation, investigation_id)
        investigation.trigger_type, investigation.trigger_id = "alert", alert.id
        for minutes in range(20, 0, -2):
            at = anchor - timedelta(minutes=minutes)
            late = at > born
            recorder = {**_process(900 + minutes, "tcpdump", at, 50.0), "command":
                        "tcpdump -n -U -i any -C 50 -Z root -w /var/lib/palantir-agent/pcap/ring/capture_x.pcap"}
            session.add(_sample(node_id, "processes", at, {
                "rows": [steady, recorder, *([_process(66, "miner", born, 380.0)] if late else [])]}))
            sockets = [_socket(10, "postgres", "10.0.0.9", 5432, 40001),
                       _socket(1, "collector", "10.99.0.1", 20000, 40002)]
            if late:
                sockets.append(_socket(66, "miner", "::ffff:203.0.113.9", 443))
                # The other end of the same connection, as seen when both ends are on one host.
                sockets.append({**_socket(7, "receiver", "10.0.0.5", 50000, 443), "local_address": "203.0.113.9"})
            session.add(_sample(node_id, "connections", at, {"sockets": sockets}))
        session.add(LogEvent(node_id=node_id, event_id=uuid4().hex, event_at=born, source="journal",
                             severity="warning", service="sshd", message="authentication failure"))
        session.add(LogEvent(node_id=node_id, event_id=uuid4().hex, event_at=born, source="journal",
                             severity="info", service="cron", message="routine"))
        # The same connection in the first snapshot (trimmed + recent file) and again in the follow-up.
        for snapshot, trim, session_bytes in (("1" * 32, TRIM, 111), ("1" * 32, None, 5000), ("2" * 32, None, 5000)):
            row = InvestigationEvidence(node_id=node_id, investigation_id=investigation_id, capture_snapshot_id=snapshot,
                                        collector_file_id=uuid4().hex, status="complete", capture_trim=trim)
            session.add(row)
            session.flush()
            run = PcapAnalysisRuns(run_id=uuid4().hex, evidence_id=row.id, investigation_id=investigation_id,
                                   node_id=node_id, status="complete")
            session.add(run)
            session.flush()
            session.add(TcpSessions(run_id=run.run_id, evidence_id=row.id, src_ip="10.0.0.5", src_port=50000,
                                    dst_ip="203.0.113.9", dst_port=443, client_bytes=session_bytes, server_bytes=10,
                                    first_seen=born, last_seen=anchor))
        session.commit()

        result = asyncio.run(build_timeline(session, investigation, now=now))

    kinds = [e["kind"] for e in result["events"]]
    assert result["anchor"] == anchor.isoformat() and result["window"]["complete"]
    assert sorted(set(kinds)) == ["alert", "connection", "log", "process"]
    assert kinds.count("log") == 1 and [e for e in result["events"] if e["kind"] == "alert"][0]["is_trigger"]
    # Not the old or collector connections.
    [connection] = [e for e in result["events"] if e["kind"] == "connection" and e["pid"] == 66]
    assert not [e for e in result["events"] if e["kind"] == "connection" and e["pid"] in (1, 10)]
    assert connection["title"] == "miner (PID 66) connected to 203.0.113.9:443"
    # Trimmed file: the collector's count wins over the cut session; the other file in that snapshot adds to it.
    assert connection["bytes"] == {"client": 40_005_000, "server": 910}
    assert [c["name"] for c in result["process_changes"]] == ["miner"]
    assert not [e for e in result["events"] if "tcpdump" in e["title"]]
    assert result["top_transfers"][0]["process"] == "miner"
    assert result["coverage"]["process_samples"] == 10


def test_an_old_process_entering_the_top_list_is_not_reported_as_memory_growth():
    anchor = datetime.now(timezone.utc)
    old = _process(1, "browser", anchor - timedelta(days=1), 0.0, rss=300_000_000)
    new = _process(2, "build", anchor - timedelta(minutes=2), 0.0, rss=700_000_000)
    samples = [(anchor - timedelta(minutes=10), [_process(3, "db", anchor - timedelta(days=1), 1.0)]),
               (anchor - timedelta(minutes=1), [old, new])]

    assert [item["name"] for item in process_changes(samples, anchor)] == ["build"]


def test_timeline_is_saved_when_its_window_closes_and_survives_sample_deletion(case):
    node_id, investigation_id = case
    with get_sync_session() as session:
        queued = session.get(AgentInvestigation, investigation_id).queued_at
        session.add(_sample(node_id, "processes", queued - timedelta(minutes=1),
                            {"rows": [_process(5, "job", queued - timedelta(minutes=2), 1.0)]}))
        session.commit()

    assert reconcile.save_due_timelines(datetime.now(timezone.utc), only={investigation_id}) == 1
    assert reconcile.save_due_timelines(datetime.now(timezone.utc), only={investigation_id}) == 0

    with get_sync_session() as session:
        session.query(MetricSnapshot).filter(MetricSnapshot.node_id == node_id).delete()
        session.commit()
        investigation = session.get(AgentInvestigation, investigation_id)
        result = asyncio.run(timeline_for(session, investigation))
    assert result["source"] == "saved" and any(e["kind"] == "process" for e in result["events"])


async def test_timeline_api_redacts_command_lines_and_needs_a_token(case):
    from httpx import ASGITransport, AsyncClient

    from core.database import async_engine
    from main import app

    node_id, investigation_id = case
    with get_sync_session() as session:
        queued = session.get(AgentInvestigation, investigation_id).queued_at
        session.add(_sample(node_id, "processes", queued - timedelta(minutes=1),
                            {"rows": [_process(5, "job", queued - timedelta(minutes=2), 1.0)]}))
        session.commit()
    url = f"/api/v1/investigations/{investigation_id}/timeline"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get(url)).status_code in (401, 403, 503)
        app.dependency_overrides[get_api_role] = lambda: "read"
        try:
            response = await client.get(url)
        finally:
            app.dependency_overrides.pop(get_api_role, None)
    await async_engine.dispose()
    assert response.status_code == 200, response.text
    assert "hunter2" not in response.text and "Process started: job" in response.text


def test_capture_is_not_requested_from_a_host_whose_capture_is_down(case, collector):
    scheduled, _transfers = collector
    with get_sync_session() as session:
        session.get(MonitoredNode, case[0]).capabilities = {"features": [{
            "name": "packet_capture", "status": "unavailable",
            "details": {"last_error": "tcpdump exited unexpectedly with status 1"}}]}
        session.commit()

    assert capture(case) == 0

    assert FakeCollector.calls == [] and scheduled == []  # no request, and no half hour of retries
    [row] = evidence(case)
    assert row.status == "unavailable" and "tcpdump exited unexpectedly" in row.error_message


def test_an_alert_hovering_at_its_level_starts_one_investigation_and_one_capture(case, collector, monkeypatch):
    from services.metrics import MetricsService

    monkeypatch.setattr(service, "_enqueue", lambda *_args: None)
    FakeCollector.answers = [manifest("alert")]
    metrics = MetricsService()
    with get_sync_session() as session:
        for cpu in (85.0, 75.0, 70.0, 85.0):  # raised, held by the clear margin, cleared, raised again
            asyncio.run(metrics._evaluate_alerts(case[0], session, {"cpu_pct": cpu}))
            session.commit()
        events = session.execute(select(AlertEvent).where(AlertEvent.node_id == case[0])
                                 .order_by(AlertEvent.id)).scalars().all()
        alert_investigations = session.execute(select(AgentInvestigation.id).where(
            AgentInvestigation.node_id == case[0], AgentInvestigation.trigger_type == "alert")).scalars().all()

    assert [e.status for e in events] == ["WARNING", "CLEAR", "WARNING"]
    assert len(alert_investigations) == 1 and len(collector[0]) == 1  # one capture queued
    assert events[2].investigation_id == events[0].investigation_id == alert_investigations[0]


def _alert_case(node_id, investigation_id, anchor, session, threshold=None):
    alert = AlertEvent(node_id=node_id, alert_name="cpu_high", chart="system.cpu", status="WARNING",
                       value=91.5, units="%", threshold=threshold, received_at=anchor)
    session.add(alert)
    session.flush()
    investigation = session.get(AgentInvestigation, investigation_id)
    investigation.trigger_type, investigation.trigger_id = "alert", alert.id
    return investigation


def test_the_trigger_survives_a_noisy_half_hour_and_says_which_rule_it_crossed(case):
    node_id, investigation_id = case
    now = datetime.now(timezone.utc)
    anchor = now - timedelta(minutes=20)
    with get_sync_session() as session:
        for second in range(0, 1500, 12):  # 125 other alerts in the half hour before
            session.add(AlertEvent(node_id=node_id, alert_name="disk_busy", chart="system.disk", status="WARNING",
                                   value=1.0, units="%", received_at=anchor - timedelta(minutes=30) + timedelta(seconds=second)))
        investigation = _alert_case(node_id, investigation_id, anchor, session, threshold=80.0)
        session.commit()
        result = asyncio.run(build_timeline(session, investigation, now=now))
    [trigger] = [e for e in result["events"] if e.get("is_trigger")]
    assert trigger["detail"] == "system.cpu 91.5% (rule: warning at 80%)"


def test_a_short_collection_interval_keeps_the_samples_after_the_alert(case):
    node_id, investigation_id = case
    now = datetime.now(timezone.utc)
    anchor = now - timedelta(minutes=12)
    with get_sync_session() as session:
        investigation = _alert_case(node_id, investigation_id, anchor, session)
        at = anchor - timedelta(minutes=30)
        while at <= now:  # every 10 s, the shortest interval a user can set
            session.add(_sample(node_id, "processes", at, {"rows": [_process(10, "postgres", anchor - timedelta(days=1), 1.0)]}))
            session.add(_sample(node_id, "connections", at, {"sockets": []}))
            at += timedelta(seconds=10)
        session.commit()
        result = asyncio.run(build_timeline(session, investigation, now=now))
    assert result["coverage"]["process_samples"] == 241  # 30 min before and 10 after, every 10 s
    assert result["coverage"]["typical_sample_gap_seconds"] == 10
    assert result["coverage"]["largest_sample_gap_seconds"] <= 10


def test_an_alert_after_one_whose_investigation_never_started_gets_its_own(case, collector, monkeypatch):
    from services.metrics import MetricsService

    calls = []

    def enqueue(*args):
        calls.append(args)
        if len(calls) == 1:
            raise ConnectionError("queue down")
    monkeypatch.setattr(service, "_enqueue", enqueue)
    FakeCollector.answers = [manifest("alert")]
    metrics = MetricsService()
    with get_sync_session() as session:
        for cpu in (85.0, 70.0, 85.0):  # raised while the queue is down, cleared, raised again
            asyncio.run(metrics._evaluate_alerts(case[0], session, {"cpu_pct": cpu}))
            session.commit()
        events = session.execute(select(AlertEvent).where(AlertEvent.node_id == case[0])
                                 .order_by(AlertEvent.id)).scalars().all()
        started = session.execute(select(AgentInvestigation).where(
            AgentInvestigation.node_id == case[0], AgentInvestigation.trigger_type == "alert",
            AgentInvestigation.status == "queued")).scalars().all()

    assert [e.status for e in events] == ["WARNING", "CLEAR", "WARNING"]
    assert events[0].threshold == 80.0 and events[1].threshold is None
    assert len(started) == 1 and events[2].investigation_id == started[0].id
    assert len(collector[0]) == 1  # one capture queued
