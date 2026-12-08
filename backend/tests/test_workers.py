import asyncio
import pytest
from datetime import datetime, timezone, timedelta
from sqlalchemy import select
from core.database import get_sync_session, AsyncSessionLocal
from models.node import MonitoredNode
from models.metric import MetricSnapshot
from models.category_status import CategoryCollectionStatus
from services.metrics import KNOWN_CATEGORIES, MetricsService
from workers import metrics_tasks
from workers.maintenance_tasks import prune_old_snapshots


@pytest.fixture
def local_node_sync():
    with get_sync_session() as session:
        stmt = select(MonitoredNode).where(MonitoredNode.hostname == "test-fixture-node")
        node = session.execute(stmt).scalar_one_or_none()
        if not node:
            node = MonitoredNode(
                hostname="test-fixture-node",
                collector_url="http://127.0.0.1:20000",
                os_type="linux",
                active=True,
            )
            session.add(node)
            session.commit()
            session.refresh(node)
        elif not node.active:
            node.active = True
            session.commit()
            session.refresh(node)

    yield node

    try:
        with get_sync_session() as cleanup_session:
            n = cleanup_session.execute(select(MonitoredNode).where(MonitoredNode.id == node.id)).scalar_one_or_none()
            if n:
                cleanup_session.delete(n)
                cleanup_session.commit()
    except Exception:
        pass


@pytest.mark.asyncio
async def test_metrics_service_without_collector(local_node_sync):
    svc = MetricsService()
    with get_sync_session() as session:
        result = await svc.collect_and_persist(local_node_sync.id, session)
        assert result is False


@pytest.mark.asyncio
async def test_a_host_that_stops_answering_marks_every_category_failed(local_node_sync, monkeypatch):
    class Down:
        async def get_metrics(self, _category):
            raise ConnectionError("collector stopped")

    async def skip(*_args):
        return None

    svc = MetricsService()
    svc.collector = Down()
    monkeypatch.setattr(svc, "_refresh_capabilities", skip)
    monkeypatch.setattr(svc, "_collect_logs", skip)
    with get_sync_session() as session:
        assert await svc.collect_and_persist(local_node_sync.id, session) is False
    with get_sync_session() as session:
        rows = session.query(CategoryCollectionStatus).filter_by(node_id=local_node_sync.id).all()
        assert {row.category: row.status for row in rows} == {name: "collection_error" for name in KNOWN_CATEGORIES}


@pytest.mark.asyncio
async def test_system_snapshot_keeps_distro_in_json_without_changing_os_family(monkeypatch):
    service = MetricsService()

    class FakeSession:
        def __init__(self):
            self.added = []

        def add(self, row):
            self.added.append(row)

        async def execute(self, _statement):
            raise AssertionError("system snapshot persistence should not rewrite the node OS family")

    session = FakeSession()

    async def no_cpu_samples(_node_id, _session):
        return []

    async def no_alerts(_node_id, _session, _values):
        return None

    async def no_status(*_args, **_kwargs):
        return None

    monkeypatch.setattr(service, "_cpu_sample_rows", no_cpu_samples)
    monkeypatch.setattr(service, "_evaluate_alerts", no_alerts)
    monkeypatch.setattr(service, "_record_category_status", no_status)

    await service._persist_category(
        1,
        session,
        "system",
        {"status": "available", "data": {"os_release": {"ID": "ubuntu"}}},
        datetime.now(timezone.utc),
    )

    snapshots = [row for row in session.added if isinstance(row, MetricSnapshot)]
    assert snapshots[0].data["data"]["os_release"]["ID"] == "ubuntu"


def test_prune_old_snapshots_maintenance(local_node_sync):
    # Insert an old snapshot (>24h) and a fresh snapshot
    old_time = datetime.now(timezone.utc) - timedelta(hours=36)
    fresh_time = datetime.now(timezone.utc) - timedelta(minutes=5)

    with get_sync_session() as session:
        old_snap = MetricSnapshot(
            node_id=local_node_sync.id,
            category="system",
            collected_at=old_time,
            data={"test": "old"},
        )
        fresh_snap = MetricSnapshot(
            node_id=local_node_sync.id,
            category="system",
            collected_at=fresh_time,
            data={"test": "fresh"},
        )
        session.add_all([old_snap, fresh_snap])
        session.commit()
        old_id = old_snap.id
        fresh_id = fresh_snap.id

    # Run maintenance task
    prune_old_snapshots()

    # Verify old snapshot was removed and fresh snapshot retained
    with get_sync_session() as session:
        check_old = session.execute(
            select(MetricSnapshot).where(
                MetricSnapshot.id == old_id,
                MetricSnapshot.collected_at == old_time,
            )
        ).scalar_one_or_none()

        check_fresh = session.execute(
            select(MetricSnapshot).where(
                MetricSnapshot.id == fresh_id,
                MetricSnapshot.collected_at == fresh_time,
            )
        ).scalar_one_or_none()

        assert check_old is None
        assert check_fresh is not None


@pytest.mark.asyncio
async def test_collect_batch_limits_parallel_node_sessions(monkeypatch):
    current = 0
    peak = 0

    async def fake_collect_one(*_item, **_kwargs):
        nonlocal current, peak
        current += 1
        peak = max(peak, current)
        await asyncio.sleep(0.01)
        current -= 1
        return True

    monkeypatch.setattr(metrics_tasks, "_collect_one", fake_collect_one)
    failures = await metrics_tasks._collect_batch(
        [(node_id, f"node-{node_id}", None, None) for node_id in range(25)]
    )

    assert failures == 0
    assert peak == metrics_tasks.MAX_CONCURRENT_NODE_COLLECTIONS


def test_network_alert_values_take_the_busiest_real_interface_and_counted_half_open_sockets():
    from services.metrics import alert_values

    network = {"interfaces": {
        "lo": {"is_loopback": True, "rx_packets_per_sec": 90000.0, "rx_bytes_per_sec": 9e9},
        "eth0": {"is_loopback": False, "rx_packets_per_sec": 30000.0, "rx_bytes_per_sec": 75e6},
        "docker0": {"is_loopback": False, "rx_packets_per_sec": 10.0, "rx_bytes_per_sec": None},
    }}

    assert alert_values("network", network, {}) == {
        "rx_packets_per_sec": 30000.0, "rx_mbit_per_sec": 600.0, "tx_mbit_per_sec": None}
    assert alert_values("connections", {"states": {"SYN_RECV": 240, "LISTEN": 3}}, {}) == {
        "syn_recv": 240.0, "established_connections": 0.0}
    assert alert_values("connections", {"sockets": []}, {}) == {}  # an older collector: no rule, not a zero
    assert alert_values("storage", {"filesystems": [{"mountpoint": "/boot", "percent": 99},
                                                    {"mountpoint": "/", "percent": 46.3}]}, {}) == {
        "root_used_pct": 46.3, "max_disk_used_pct": 99.0}


def test_hosts_that_answer_are_polled_apart_from_hosts_that_do_not():
    from datetime import datetime, timedelta, timezone
    from types import SimpleNamespace

    now = datetime.now(timezone.utc)
    node = lambda ident, seen: SimpleNamespace(id=ident, hostname=f"h{ident}", collector_url=f"http://h{ident}", agent_token=None, last_seen_at=seen)  # noqa: E731
    fast, slow = metrics_tasks._split_by_reachability(
        [node(1, now - timedelta(seconds=30)), node(2, now - timedelta(hours=1)), node(3, None)], now)
    assert [item[0] for item in fast] == [1]
    assert [item[0] for item in slow] == [2, 3]


def test_the_offline_hosts_poll_does_not_hold_back_the_main_poll():
    from datetime import datetime, timedelta, timezone
    from core.database import get_sync_session
    from models.service_heartbeat import ServiceHeartbeat

    now = datetime.now(timezone.utc)
    with get_sync_session() as session:
        for name in (metrics_tasks.HEARTBEAT, metrics_tasks.SLOW_HEARTBEAT):
            session.merge(ServiceHeartbeat(name=name, last_started_at=now - timedelta(seconds=40), last_completed_at=None, status="running"))
        session.commit()
        # The offline hosts' poll is still running (it can take 12 s per host), the main one finished long ago.
        row = session.get(ServiceHeartbeat, metrics_tasks.HEARTBEAT)
        row.last_completed_at = now - timedelta(seconds=39)
        session.commit()
        assert metrics_tasks.claim_poll(session, now, interval=10) is True
        assert metrics_tasks.claim_poll(session, now, name=metrics_tasks.SLOW_HEARTBEAT, interval=60) is False


def test_readings_are_stamped_with_when_they_were_taken_not_when_they_were_fetched():
    from datetime import datetime, timedelta, timezone
    from services.metrics import _data_time

    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    # Taken 40 s before the collector answered, on a collector whose clock is an hour fast: still 40 s old here.
    stale = {"collected_at": "2026-12-04T13:00:00Z", "served_at": "2026-12-04T13:00:40Z"}
    assert _data_time(stale, now) == now - timedelta(seconds=40)
    assert _data_time({"collected_at": "2026-12-04T13:00:40Z", "served_at": "2026-12-04T13:00:40Z"}, now) == now
    assert _data_time({"collected_at": "2026-12-04T13:00:00Z"}, now) == now  # an older collector: taken as fresh
    assert _data_time({"collected_at": "not a time", "served_at": "2026-12-04T13:00:40Z"}, now) == now
    assert _data_time({"collected_at": "2026-12-04T13:00:40Z", "served_at": "2026-12-04T13:00:00Z"}, now) == now  # never in the future
