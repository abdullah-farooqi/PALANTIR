"""Per-host packet history: stored on the master, applied by the host, and used for alert captures."""

import pytest
from sqlalchemy import select

from api.v1 import nodes as nodes_api
from core.api_auth import get_api_role
from core.config import settings
from core.database import AsyncSessionLocal
from main import app
from models.node import MonitoredNode
from services import investigations as investigation_service
from tests.test_api import client, existing_node  # noqa: F401  (fixtures)


class FakeCollector:
    calls: list = []
    filters: list = []
    fail: Exception | None = None

    def __init__(self, *_args, **_kwargs):
        pass

    async def set_pcap_filter(self, expression):
        if FakeCollector.fail:
            raise FakeCollector.fail
        FakeCollector.filters.append(expression)
        return {"user_filter": expression, "filter": f"({expression})" if expression else ""}

    async def set_pcap_history(self, seconds, megabytes):
        if FakeCollector.fail:
            raise FakeCollector.fail
        FakeCollector.calls.append((seconds, megabytes))
        return {}


@pytest.fixture(autouse=True)
def fake_collector(monkeypatch):
    FakeCollector.calls, FakeCollector.filters, FakeCollector.fail = [], [], None
    monkeypatch.setattr(nodes_api, "AgentCollectorClient", FakeCollector)


async def stored(node_id):
    async with AsyncSessionLocal() as session:
        node = (await session.execute(select(MonitoredNode).where(MonitoredNode.id == node_id))).scalar_one()
        return node.pcap_history_minutes, node.pcap_max_size_mb


@pytest.mark.asyncio
async def test_saving_sends_the_host_its_values_and_keeps_them(client, existing_node):  # noqa: F811
    reply = await client.put(f"/api/v1/nodes/{existing_node.id}/capture/settings", json={"history_minutes": 30, "max_size_mb": 600})
    assert reply.status_code == 200 and reply.json()["applied"] is True
    assert FakeCollector.calls == [(1800, 600)]
    assert await stored(existing_node.id) == (30, 600)
    listed = (await client.get("/api/v1/nodes")).json()
    node = next(n for n in (listed["items"] if isinstance(listed, dict) else listed) if n["id"] == existing_node.id)
    assert (node["pcap_history_minutes"], node["pcap_max_size_mb"]) == (30, 600)


@pytest.mark.asyncio
async def test_a_host_that_cannot_be_reached_still_keeps_the_choice_and_says_it_is_not_applied(client, existing_node):  # noqa: F811
    FakeCollector.fail = RuntimeError("Host collector request failed: timed out")
    reply = (await client.put(f"/api/v1/nodes/{existing_node.id}/capture/settings", json={"history_minutes": 45, "max_size_mb": 300})).json()
    assert reply["applied"] is False and "timed out" in reply["error"]
    assert await stored(existing_node.id) == (45, 300)


@pytest.mark.asyncio
async def test_values_the_host_refuses_are_not_saved(client, existing_node):  # noqa: F811
    await client.put(f"/api/v1/nodes/{existing_node.id}/capture/settings", json={"history_minutes": 15, "max_size_mb": 300})
    FakeCollector.fail = RuntimeError("Host collector request failed (HTTP 422): The size limit is more than 80% of the free disk space")
    reply = await client.put(f"/api/v1/nodes/{existing_node.id}/capture/settings", json={"history_minutes": 120, "max_size_mb": 90000})
    assert reply.status_code == 422 and "free disk" in reply.json()["detail"]
    assert await stored(existing_node.id) == (15, 300)


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [{"history_minutes": 4, "max_size_mb": 300}, {"history_minutes": 15, "max_size_mb": 10}, {"history_minutes": 2000, "max_size_mb": 300}])
async def test_out_of_range_values_are_rejected_before_the_host_is_asked(client, existing_node, body):  # noqa: F811
    assert (await client.put(f"/api/v1/nodes/{existing_node.id}/capture/settings", json=body)).status_code == 422
    assert FakeCollector.calls == []


@pytest.mark.asyncio
async def test_only_an_admin_can_change_it(client, existing_node):  # noqa: F811
    app.dependency_overrides[get_api_role] = lambda: "read"
    try:
        reply = await client.put(f"/api/v1/nodes/{existing_node.id}/capture/settings", json={"history_minutes": 15, "max_size_mb": 300})
    finally:
        app.dependency_overrides[get_api_role] = lambda: "admin"
    assert reply.status_code == 403 and FakeCollector.calls == []


@pytest.mark.asyncio
async def test_alert_captures_ask_for_what_the_host_is_set_to_keep(existing_node, monkeypatch):  # noqa: F811
    asked = {}

    async def fake_snapshot(_session, **kwargs):
        asked.update(kwargs)
        return 0, None

    monkeypatch.setattr(investigation_service, "_snapshot_evidence", fake_snapshot)
    async with AsyncSessionLocal() as session:
        node = await session.get(MonitoredNode, existing_node.id)
        node.pcap_history_minutes = 30
        await session.commit()
        await investigation_service.capture_trigger_evidence(session, node_id=existing_node.id, investigation_id=1, trigger_type="alert", followup=True)
        assert 1790 <= asked["window_seconds"] <= 1810
        node.pcap_history_minutes = None
        await session.commit()
        await investigation_service.capture_trigger_evidence(session, node_id=existing_node.id, investigation_id=1, trigger_type="alert", followup=True)
    assert abs(asked["window_seconds"] - settings.PCAP_ALERT_HISTORY_MINUTES * 60) <= 10


@pytest.mark.asyncio
async def test_a_capture_filter_is_sent_to_the_host_and_its_answer_returned(client, existing_node):  # noqa: F811
    reply = await client.put(f"/api/v1/nodes/{existing_node.id}/capture/filter", json={"filter": "tcp port 443"})
    assert reply.status_code == 200 and reply.json()["user_filter"] == "tcp port 443"
    assert FakeCollector.filters == ["tcp port 443"]


@pytest.mark.asyncio
async def test_a_filter_the_host_refuses_comes_back_as_422_with_its_reason(client, existing_node):  # noqa: F811
    FakeCollector.fail = RuntimeError("Host collector request failed (HTTP 422): tcpdump: syntax error")
    reply = await client.put(f"/api/v1/nodes/{existing_node.id}/capture/filter", json={"filter": "tcp prot 80"})
    assert reply.status_code == 422 and "syntax error" in reply.json()["detail"]


@pytest.mark.asyncio
async def test_an_old_collector_without_the_route_is_named_as_too_old_not_as_a_failure(client, existing_node):  # noqa: F811
    FakeCollector.fail = RuntimeError("Host collector request failed (HTTP 404): Not Found")
    reply = await client.put(f"/api/v1/nodes/{existing_node.id}/capture/filter", json={"filter": "tcp port 443"})
    assert reply.status_code == 409 and "update the collector" in reply.json()["detail"].lower()


@pytest.mark.asyncio
async def test_an_unreachable_host_does_not_pretend_the_filter_was_set(client, existing_node):  # noqa: F811
    FakeCollector.fail = RuntimeError("Host collector request failed: timed out")
    reply = await client.put(f"/api/v1/nodes/{existing_node.id}/capture/filter", json={"filter": "tcp port 443"})
    assert reply.status_code == 502


@pytest.mark.asyncio
async def test_a_filter_too_long_or_set_by_a_reader_never_reaches_the_host(client, existing_node):  # noqa: F811
    assert (await client.put(f"/api/v1/nodes/{existing_node.id}/capture/filter", json={"filter": "a" * 513})).status_code == 422
    app.dependency_overrides[get_api_role] = lambda: "read"
    try:
        reply = await client.put(f"/api/v1/nodes/{existing_node.id}/capture/filter", json={"filter": "tcp"})
    finally:
        app.dependency_overrides[get_api_role] = lambda: "admin"
    assert reply.status_code == 403 and FakeCollector.filters == []
