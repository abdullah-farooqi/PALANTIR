"""What the dashboard reads: cheap to ask for, honest when something failed, and filtered the way it was asked."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from core.api_auth import get_api_role
from core.database import AsyncSessionLocal
from main import app
from models.category_status import CategoryCollectionStatus
from models.node import MonitoredNode


@pytest.fixture
async def client():
    app.dependency_overrides[get_api_role] = lambda: "admin"
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            yield ac
    finally:
        app.dependency_overrides.pop(get_api_role, None)


async def _node(**values) -> MonitoredNode:
    async with AsyncSessionLocal() as session:
        node = MonitoredNode(hostname=f"truth-{uuid4().hex[:10]}", collector_url="http://192.0.2.10:20000",
                             os_type="linux", **{"active": True, **values})
        session.add(node)
        await session.commit()
        await session.refresh(node)
        return node


@pytest.fixture(autouse=True)
async def _retire_fake_hosts():
    """Never leave a fake host active for the live collector to poll."""
    yield
    async with AsyncSessionLocal() as session:
        for node in (await session.execute(select(MonitoredNode).where(MonitoredNode.hostname.like("truth-%")))).scalars():
            node.active = False
        await session.commit()


@pytest.mark.asyncio
async def test_fleet_summary_dates_the_latest_data_from_the_last_reading_that_succeeded(client):
    # A poll that failed still stamps the host; only a category that answered is data.
    read = datetime.now(timezone.utc) + timedelta(days=365)
    node = await _node(last_collection_at=read + timedelta(days=30))
    async with AsyncSessionLocal() as session:
        session.add(CategoryCollectionStatus(node_id=node.id, category="system", source="palantir-agent",
                                             status="available", last_success_at=read))
        await session.commit()
    summary = (await client.get("/api/v1/fleet/summary")).json()
    assert datetime.fromisoformat(summary["latest_metric_at"]) == read


@pytest.mark.asyncio
async def test_fleet_hosts_carries_everything_a_grid_card_shows(client):
    from models.metric import MetricSnapshot

    node = await _node()
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as session:
        session.add_all([
            MetricSnapshot(node_id=node.id, collected_at=now, category="system", cpu_pct=12.5, ram_used_mb=512, ram_total_mb=1024,
                           data={"data": {"os_release": {"ID": "debian"}}}),
            MetricSnapshot(node_id=node.id, collected_at=now, category="storage", data={"data": {"filesystems": [
                {"mountpoint": "/", "percent": 40.0, "used_bytes": 400, "total_bytes": 1000}]}}),
            MetricSnapshot(node_id=node.id, collected_at=now, category="network", net_rx_bps=10.0, net_tx_bps=20.0, data={"data": {}}),
        ])
        await session.commit()
    [card] = [item for item in (await client.get("/api/v1/fleet/hosts")).json()["items"] if item["node_id"] == node.id]
    telemetry = card["telemetry"]
    assert (telemetry["cpu_pct"], telemetry["ram_pct"], telemetry["net_rx_bps"], telemetry["net_tx_bps"]) == (12.5, 50.0, 10.0, 20.0)
    assert (telemetry["disk_root_pct"], telemetry["disk_root_used_bytes"], telemetry["disk_root_total_bytes"]) == (40.0, 400, 1000)
    assert card["os_release"] == {"ID": "debian"}


@pytest.mark.asyncio
async def test_a_windows_card_shows_drive_c_as_its_disk(client):
    from models.metric import MetricSnapshot

    node = await _node()
    async with AsyncSessionLocal() as session:
        session.add(MetricSnapshot(node_id=node.id, collected_at=datetime.now(timezone.utc), category="storage",
                                   data={"data": {"filesystems": [
                                       {"mountpoint": "D:\\", "percent": 90.0, "used_bytes": 9, "total_bytes": 10},
                                       {"mountpoint": "C:\\", "percent": 61.0, "used_bytes": 610, "total_bytes": 1000}]}}))
        await session.commit()
    [card] = [item for item in (await client.get("/api/v1/fleet/hosts")).json()["items"] if item["node_id"] == node.id]
    telemetry = card["telemetry"]
    assert (telemetry["disk_root_pct"], telemetry["disk_root_used_bytes"], telemetry["disk_root_total_bytes"]) == (61.0, 610, 1000)
    assert telemetry["disk_max_pct"] == 90.0


@pytest.mark.asyncio
async def test_kill_names_the_exact_process_the_operator_clicked(client, monkeypatch):
    from integrations.agent.client import AgentCollectorClient

    sent = []

    async def kill_process(self, pid, signal_type="SIGTERM", tree=False, expected_process_name=None, expected_start_time=None):
        sent.append((pid, signal_type, tree, expected_process_name, expected_start_time))
        return {"success": True}

    monkeypatch.setattr(AgentCollectorClient, "kill_process", kill_process)
    node = await _node()
    url = f"/api/v1/nodes/{node.id}/processes/4242/kill"
    # A process number alone may already belong to another process.
    assert (await client.post(url)).status_code == 422
    assert sent == []
    response = await client.post(url, params={"expected_start_time": 1_700_000_000.25, "expected_process_name": "nginx", "tree": True})
    assert response.status_code == 200, response.text
    assert sent == [(4242, "SIGTERM", True, "nginx", 1_700_000_000.25)]


@pytest.mark.asyncio
async def test_queue_depth_counts_the_queues_tasks_really_use(client):
    from redis import Redis

    from core.config import settings

    redis = Redis.from_url(settings.REDIS_URL)
    marker = f"backlog-{uuid4().hex}"
    redis.lpush("metrics", marker)  # the test database's queue; no worker reads it
    try:
        celery = (await client.get("/api/v1/health/operations")).json()["celery"]
        page = (await client.get("/metrics")).text
    finally:
        redis.lrem("metrics", 0, marker)
        redis.close()
    assert celery["queue_depths"]["metrics"] >= 1
    assert set(celery["queue_depths"]) == {"default", "metrics", "pcap_transfer", "pcap_snapshot", "pcap_analysis"}
    assert celery["queue_depth"] == sum(celery["queue_depths"].values())
    assert 'palantir_queue_depth{queue="metrics"}' in page


@pytest.mark.asyncio
async def test_deactivating_a_host_clears_its_alerts(client):
    from models.alert import AlertEvent

    node = await _node()
    async with AsyncSessionLocal() as session:
        session.add_all([
            AlertEvent(node_id=node.id, alert_name="ram_in_use", chart="system.ram", status="CRITICAL"),
            AlertEvent(node_id=node.id, alert_name="disk_space", chart="disk.root", status="CLEAR"),
        ])
        await session.commit()
    assert len((await client.get(f"/api/v1/nodes/{node.id}/alerts/active")).json()) == 1
    assert (await client.delete(f"/api/v1/nodes/{node.id}")).status_code == 204
    assert (await client.get(f"/api/v1/nodes/{node.id}/alerts/active")).json() == []
    async with AsyncSessionLocal() as session:
        cleared = (await session.execute(select(AlertEvent.alert_name).where(
            AlertEvent.node_id == node.id, AlertEvent.status == "CLEAR"))).scalars().all()
    assert sorted(cleared) == ["disk_space", "ram_in_use"]  # one CLEAR for the open alert, none added for the closed one


@pytest.mark.asyncio
async def test_events_export_keeps_the_host_and_time_filter_and_says_when_it_is_cut(client):
    from models.alert import AlertEvent

    node, other = await _node(), await _node()
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as session:
        session.add_all([AlertEvent(node_id=node.id, alert_name=f"a{i}", chart="c", status="WARNING",
                                    received_at=now - timedelta(minutes=i)) for i in range(3)])
        session.add(AlertEvent(node_id=other.id, alert_name="elsewhere", chart="c", status="WARNING", received_at=now))
        session.add(AlertEvent(node_id=node.id, alert_name="too-old", chart="c", status="WARNING", received_at=now - timedelta(days=2)))
        await session.commit()
    since = (now - timedelta(hours=1)).isoformat()
    full = (await client.get("/api/v1/events/export", params={"node_id": node.id, "since": since})).json()
    assert sorted(item["alert_name"] for item in full["items"]) == ["a0", "a1", "a2"] and full["truncated"] is False
    cut = (await client.get("/api/v1/events/export", params={"node_id": node.id, "since": since, "limit": 2})).json()
    assert [item["alert_name"] for item in cut["items"]] == ["a0", "a1"] and cut["truncated"] is True
    stix = (await client.get("/api/v1/events/export", params={"format": "stix", "node_id": node.id, "since": since, "limit": 2})).json()
    assert stix["x_palantir_truncated"] is True


@pytest.mark.asyncio
async def test_routes_nothing_calls_are_gone(client):
    node = await _node()
    for path in ("/api/v1/fleet/series?metric=cpu_pct", f"/api/v1/nodes/{node.id}/metrics", f"/api/v1/nodes/{node.id}/metrics/system",
                 f"/api/v1/nodes/{node.id}/logs", "/api/v1/investigations"):
        assert (await client.get(path)).status_code in (404, 405), path
    # What the dashboard uses stays.
    assert (await client.get(f"/api/v1/nodes/{node.id}/metrics/system/series", params={"limit": 1})).status_code == 200
