"""A host that enrolls itself with the install token waits for an admin before it is polled."""

import uuid

import pytest
import respx

from core.database import get_sync_session
from models.node import MonitoredNode
from services.pcap_views import collector_endpoints, polled_collector_urls
from tests.test_host_keys import FLEET_KEY, OWN_KEY, _client, _collector, _name, _register, fleet  # noqa: F401


def _state(node_id):
    with get_sync_session() as session:
        node = session.get(MonitoredNode, node_id)
        return node.active, node.pending_approval


async def _listed(role="admin"):
    async with _client(role) as client:
        return {n["id"] for n in (await client.get("/api/v1/nodes")).json()}


async def _approve(node_id):
    async with _client("admin") as client:
        return await client.post(f"/api/v1/nodes/{node_id}/approve")


@pytest.mark.asyncio
@respx.mock
async def test_a_self_enrolled_host_is_not_polled_until_an_admin_approves_it(fleet):
    name, url = _name(fleet), "http://10.9.1.1:20000"
    _collector(url, uuid.uuid4().hex, OWN_KEY)
    enrolled = await _register("enroll", name, url, OWN_KEY)
    assert enrolled.status_code == 201 and enrolled.json()["pending_approval"] is True
    node_id = enrolled.json()["id"]
    assert _state(node_id) == (False, True) and node_id not in await _listed()

    async with _client("admin") as client:
        pending = (await client.get("/api/v1/fleet/hosts")).json()["pending"]
    assert [p["hostname"] for p in pending if p["node_id"] == node_id] == [name]

    # Running host setup again does not approve it.
    assert (await _register("enroll", name, url, OWN_KEY)).status_code == 201
    assert _state(node_id) == (False, True)

    assert (await _approve(node_id)).status_code == 200
    assert _state(node_id) == (True, False) and node_id in await _listed()


@pytest.mark.asyncio
@respx.mock
async def test_hosts_an_admin_registers_or_already_knows_stay_approved(fleet):
    name, url = _name(fleet), "http://10.9.1.2:20000"
    _collector(url, uuid.uuid4().hex, FLEET_KEY)
    node_id = (await _register("admin", name, url)).json()["id"]
    assert _state(node_id) == (True, False)
    _collector(url, uuid.uuid4().hex, OWN_KEY)  # host setup run again on a known host
    with get_sync_session() as session:
        session.get(MonitoredNode, node_id).machine_id = None
        session.commit()
    assert (await _register("enroll", name, url, OWN_KEY)).status_code == 201
    assert _state(node_id) == (True, False)


@pytest.mark.asyncio
async def test_a_deactivated_host_is_not_pending_and_cannot_be_approved_back(fleet):
    with get_sync_session() as session:
        node = MonitoredNode(hostname=_name(fleet), collector_url="http://10.9.1.3:20000", os_type="linux", active=True)
        session.add(node)
        session.commit()
        node_id = node.id
    async with _client("admin") as client:
        assert (await client.delete(f"/api/v1/nodes/{node_id}")).status_code == 204
        pending = (await client.get("/api/v1/fleet/hosts")).json()["pending"]
    assert node_id not in [p["node_id"] for p in pending]
    refused = await _approve(node_id)
    assert refused.status_code == 409 and "registered again" in refused.json()["detail"]
    assert _state(node_id) == (False, False)
    assert (await _approve(10**9)).status_code == 404


@pytest.mark.asyncio
@respx.mock
async def test_a_host_nobody_approved_is_not_treated_as_palantirs_own_traffic(fleet):
    name, url = _name(fleet), "http://203.0.113.66:4444"
    _collector(url, uuid.uuid4().hex, OWN_KEY)
    node_id = (await _register("enroll", name, url, OWN_KEY)).json()["id"]
    endpoint = ("203.0.113.66", 4444)

    def own():
        with get_sync_session() as session:
            return collector_endpoints(session.execute(polled_collector_urls()).scalars())

    assert endpoint not in own()  # waiting
    async with _client("admin") as client:
        await client.delete(f"/api/v1/nodes/{node_id}")
    assert endpoint not in own()  # rejected
    with get_sync_session() as session:
        session.get(MonitoredNode, node_id).active = True
        session.commit()
    assert endpoint in own()  # approved
