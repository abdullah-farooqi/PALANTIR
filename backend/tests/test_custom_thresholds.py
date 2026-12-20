"""User-defined thresholds and the user-set collection interval."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from core.api_auth import get_api_role
from core.database import async_engine, get_sync_session
from main import app
from models.alert import AlertEvent
from models.collection_settings import CollectionSettings
from models.node import MonitoredNode
from models.service_heartbeat import ServiceHeartbeat
from models.threshold import SystemAlertThreshold
from workers.metrics_tasks import ABANDONED_POLL_SECONDS, HEARTBEAT, claim_poll


@pytest.fixture
async def api():
    app.dependency_overrides[get_api_role] = lambda: "admin"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client
    app.dependency_overrides.pop(get_api_role, None)
    await async_engine.dispose()


@pytest.fixture
def node_id():
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"rules-{uuid4().hex[:8]}", os_type="linux", active=True,
                             collector_url="http://10.99.0.3:20000")
        session.add(node)
        session.commit()
        ident = node.id
    yield ident
    with get_sync_session() as session:
        session.execute(delete(MonitoredNode).where(MonitoredNode.id == ident))
        session.execute(delete(SystemAlertThreshold).where(SystemAlertThreshold.id.like("test_load_%")))
        session.commit()


def _events(node: int) -> list[str]:
    with get_sync_session() as session:
        return list(session.execute(select(AlertEvent.status).where(AlertEvent.node_id == node)
                                    .order_by(AlertEvent.id)).scalars())


async def test_a_user_rule_on_any_metric_raises_then_deleting_it_clears_the_alert(api, node_id, monkeypatch):
    import services.metrics as metrics

    async def no_investigation(*_args, **_kwargs):
        return None, False
    monkeypatch.setattr(metrics, "enqueue_investigation_async", no_investigation)

    name = f"test load {uuid4().hex[:6]}"
    created = await api.post("/api/v1/settings/thresholds", json={
        "name": name, "metric_key": "load_avg_1m", "warning_val": 2.0, "critical_val": 4.0})
    assert created.status_code == 201, created.text
    rule = created.json()
    assert rule["chart"] == "system.load" and rule["units"] == "load" and rule["evaluated"] is True

    duplicate = await api.post("/api/v1/settings/thresholds", json={
        "name": name, "metric_key": "cpu_pct", "warning_val": 1, "critical_val": 2})
    assert duplicate.status_code == 409

    service = metrics.MetricsService()
    with get_sync_session() as session:
        await service._evaluate_alerts(node_id, session, {"load_avg_1m": 3.0, "cpu_pct": 1.0})
        session.commit()
    assert _events(node_id) == ["WARNING"]  # cpu 1% is below the seeded cpu rule

    assert (await api.delete(f"/api/v1/settings/thresholds/{rule['id']}")).status_code == 204
    assert _events(node_id) == ["WARNING", "CLEAR"]
    assert (await api.delete(f"/api/v1/settings/thresholds/{rule['id']}")).status_code == 404


async def test_a_rule_needs_a_known_metric_and_sane_levels(api):
    unknown = await api.post("/api/v1/settings/thresholds", json={
        "name": "test load nope", "metric_key": "made_up", "warning_val": 1, "critical_val": 2})
    over = await api.post("/api/v1/settings/thresholds", json={
        "name": "test load pct", "metric_key": "swap_pct", "warning_val": 50, "critical_val": 150})
    inverted = await api.post("/api/v1/settings/thresholds", json={
        "name": "test load inv", "metric_key": "load_avg_1m", "warning_val": 5, "critical_val": 1})
    assert unknown.status_code == over.status_code == inverted.status_code == 422
    keys = {m["key"] for m in (await api.get("/api/v1/settings/metrics")).json()}
    assert {"cpu_pct", "load_avg_1m", "max_disk_used_pct", "established_connections"} <= keys


async def test_the_collection_interval_is_set_within_its_bounds(api):
    before = (await api.get("/api/v1/settings/collection")).json()["interval_seconds"]
    try:
        assert (await api.put("/api/v1/settings/collection", json={"interval_seconds": 5})).status_code == 422
        assert (await api.put("/api/v1/settings/collection", json={"interval_seconds": 121})).status_code == 422
        saved = await api.put("/api/v1/settings/collection", json={"interval_seconds": 15})
        assert saved.json() == {"interval_seconds": 15}
        assert (await api.get("/api/v1/settings/collection")).json() == {"interval_seconds": 15}
    finally:
        await api.put("/api/v1/settings/collection", json={"interval_seconds": before})


def test_a_poll_starts_only_once_the_interval_has_passed_and_the_last_one_finished():
    now = datetime.now(timezone.utc)
    with get_sync_session() as session:
        session.get(CollectionSettings, 1).interval_seconds = 30
        row = session.get(ServiceHeartbeat, HEARTBEAT) or ServiceHeartbeat(name=HEARTBEAT)
        row.last_started_at, row.last_completed_at = now - timedelta(seconds=10), now - timedelta(seconds=8)
        session.add(row)
        session.commit()

        assert claim_poll(session, now) is False  # finished, but only 10 s of 30 have passed
        assert claim_poll(session, now + timedelta(seconds=28)) is True  # within the tick slack
        assert claim_poll(session, now + timedelta(seconds=90)) is False  # that poll never finished
        assert claim_poll(session, now + timedelta(seconds=28 + ABANDONED_POLL_SECONDS + 1)) is True  # an abandoned poll stops blocking
        session.get(CollectionSettings, 1).interval_seconds = 60
        session.commit()
