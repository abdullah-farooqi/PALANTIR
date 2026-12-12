"""Each host has its own key, same-named machines stay apart, and a failed registration says why."""

import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import respx

from core.api_auth import get_api_role
from core.config import settings
from core.database import get_sync_session
from main import app
from models.node import MonitoredNode
from models.service_heartbeat import ServiceHeartbeat
from services.heartbeat import expected_signature
from workers import metrics_tasks

FLEET_KEY = "fleet-key-" + "f" * 40
OWN_KEY = "palantir-host-" + "a" * 48
OTHER_KEY = "palantir-host-" + "b" * 48


@asynccontextmanager
async def _client(role):
    app.dependency_overrides[get_api_role] = lambda: role
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_api_role, None)


@pytest.fixture(autouse=True)
def fleet(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_AUTH_TOKEN", FLEET_KEY)
    created = []
    yield created
    with get_sync_session() as session:
        for node in session.query(MonitoredNode).filter(MonitoredNode.hostname.in_(created)):
            node.active = False  # never leave a fake host for a live poll
        session.commit()


def _name(fleet):
    name = f"keys-{uuid.uuid4().hex[:10]}"
    fleet.append(name)
    return name


def _collector(url, machine_id, key):
    """A stand-in collector that, like the real one, refuses any other key."""
    def info(request):
        if request.headers.get("x-palantir-agent-token") != key:
            return httpx.Response(403, json={"detail": "Invalid agent token"})
        return httpx.Response(200, json={"os": "Linux", "machine_id": machine_id})

    respx.get(f"{url}/api/v1/info").mock(side_effect=info)
    respx.get(f"{url}/v1/capabilities").respond(200, json={"capabilities": []})


async def _register(role, name, url, key=None):
    body = {"hostname": name, "collector_url": url, "os_type": "linux"}
    if key:
        body["agent_token"] = key
    async with _client(role) as client:
        return await client.post("/api/v1/nodes", json=body)


def _row(node_id):
    with get_sync_session() as session:
        node = session.get(MonitoredNode, node_id)
        return node.machine_id, node.collector_url, node.agent_token


@pytest.mark.asyncio
@respx.mock
async def test_a_host_is_reached_with_its_own_key_which_is_never_returned(fleet):
    name, machine = _name(fleet), uuid.uuid4().hex
    _collector("http://10.9.0.1:20000", machine, OWN_KEY)
    response = await _register("enroll", name, "http://10.9.0.1:20000", OWN_KEY)
    assert response.status_code == 201, response.text
    assert OWN_KEY not in response.text
    assert _row(response.json()["id"]) == (machine, "http://10.9.0.1:20000", OWN_KEY)


@pytest.mark.asyncio
@respx.mock
async def test_a_second_machine_with_the_same_name_gets_its_own_record(fleet):
    name = _name(fleet)
    first_machine, second_machine = uuid.uuid4().hex, uuid.uuid4().hex
    _collector("http://10.9.0.2:20000", first_machine, FLEET_KEY)
    _collector("http://10.9.0.3:20000", second_machine, FLEET_KEY)
    first = await _register("admin", name, "http://10.9.0.2:20000")
    second = await _register("admin", name, "http://10.9.0.3:20000")
    again = await _register("enroll", name, "http://10.9.0.3:20000", FLEET_KEY)
    assert first.json()["id"] != second.json()["id"] == again.json()["id"]
    assert _row(first.json()["id"])[:2] == (first_machine, "http://10.9.0.2:20000")


@pytest.mark.asyncio
@respx.mock
async def test_the_enroll_token_changes_a_host_only_with_that_hosts_key(fleet):
    name, machine = _name(fleet), uuid.uuid4().hex
    for url, key in (("http://10.9.0.4:20000", OWN_KEY), ("http://10.9.0.5:20000", OTHER_KEY),
                     ("http://10.9.0.6:20000", OWN_KEY)):
        _collector(url, machine, key)
    node_id = (await _register("enroll", name, "http://10.9.0.4:20000", OWN_KEY)).json()["id"]

    # another machine claiming this machine ID, with a key of its own
    stolen = await _register("enroll", name, "http://10.9.0.5:20000", OTHER_KEY)
    assert stolen.status_code == 409
    assert _row(node_id)[1:] == ("http://10.9.0.4:20000", OWN_KEY)

    moved = await _register("enroll", name, "http://10.9.0.6:20000", OWN_KEY)
    assert moved.status_code == 201 and _row(node_id)[1] == "http://10.9.0.6:20000"


@pytest.mark.asyncio
@respx.mock
async def test_a_host_on_the_shared_key_can_move_to_its_own_key_from_the_same_address(fleet):
    name, machine, url = _name(fleet), uuid.uuid4().hex, "http://10.9.0.7:20000"
    _collector(url, machine, FLEET_KEY)
    node_id = (await _register("admin", name, url)).json()["id"]
    _collector(url, machine, OWN_KEY)  # the host setup was run again
    assert (await _register("enroll", name, url, OWN_KEY)).status_code == 201
    assert _row(node_id)[2] == OWN_KEY


@pytest.mark.asyncio
async def test_an_address_report_signed_with_another_key_is_refused(fleet):
    name, machine = _name(fleet), uuid.uuid4().hex
    with get_sync_session() as session:
        session.add(MonitoredNode(hostname=name, machine_id=machine, agent_token=OWN_KEY,
                                  collector_url="http://10.9.0.8:20000", os_type="linux", active=True))
        session.commit()

    async def report(key, url, timestamp):
        async with _client("read") as client:
            return await client.post("/api/v1/nodes/heartbeat", json={
                "machine_id": machine, "collector_url": url, "timestamp": timestamp,
                "signature": expected_signature(key, machine, url, timestamp)})

    now = int(time.time())
    assert (await report(FLEET_KEY, "http://10.9.0.66:20000", now)).status_code == 401
    assert (await report(OWN_KEY, "http://10.9.0.9:20000", now)).status_code == 200


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("failure, words", [
    (httpx.ConnectError("refused"), "could not connect"),
    (httpx.ConnectTimeout("slow"), "firewall"),
    (httpx.Response(403, json={"detail": "Invalid agent token"}), "refused the key"),
    (httpx.Response(404, json={"detail": "secret internal text"}), "HTTP 404"),
    (httpx.Response(503, json={"detail": "secret internal text"}), "no key set"),
])
async def test_a_failed_registration_says_why_without_echoing_the_reply(fleet, failure, words):
    route = respx.get("http://10.9.0.10:20000/api/v1/info")
    if isinstance(failure, Exception):
        route.mock(side_effect=failure)
    else:
        route.mock(return_value=failure)
    response = await _register("enroll", _name(fleet), "http://10.9.0.10:20000", OWN_KEY)
    detail = response.json()["detail"]
    assert response.status_code == 502 and words in detail
    assert "secret internal text" not in detail


def test_polls_cut_off_by_a_restart_are_released_and_newer_ones_are_not():
    restarted = datetime.now(timezone.utc)
    with get_sync_session() as session:
        for name, started in ((metrics_tasks.HEARTBEAT, restarted - timedelta(seconds=20)),
                              (metrics_tasks.SLOW_HEARTBEAT, restarted + timedelta(seconds=1))):
            session.merge(ServiceHeartbeat(name=name, last_started_at=started, last_completed_at=None, status="running"))
        session.commit()

    metrics_tasks.release_interrupted_polls(restarted.isoformat())

    with get_sync_session() as session:
        assert session.get(ServiceHeartbeat, metrics_tasks.HEARTBEAT).last_completed_at is not None
        assert session.get(ServiceHeartbeat, metrics_tasks.SLOW_HEARTBEAT).last_completed_at is None
        assert metrics_tasks.claim_poll(session, now=restarted + timedelta(seconds=90))


@pytest.mark.asyncio
@respx.mock
async def test_the_enroll_token_never_makes_the_master_send_the_shared_key_anywhere(fleet):
    """Without a key of its own the master would call the address with the shared key: the address is the caller's choice."""
    name, url = _name(fleet), "http://10.9.0.9:20000"
    info = respx.get(f"{url}/api/v1/info").respond(200, json={"os": "Linux", "machine_id": uuid.uuid4().hex})
    response = await _register("enroll", name, url)
    assert response.status_code == 409
    assert "own key" in response.json()["detail"]
    assert not info.called  # nothing was sent to the address, so the shared key could not leak


@pytest.mark.asyncio
@respx.mock
async def test_the_shared_key_is_not_sent_to_an_address_that_enrolls_with_its_own_key(fleet):
    name, machine, url = _name(fleet), uuid.uuid4().hex, "http://10.9.0.10:20000"
    seen = []

    def info(request):
        seen.append(request.headers.get("x-palantir-agent-token"))
        return httpx.Response(200, json={"os": "Linux", "machine_id": machine})

    respx.get(f"{url}/api/v1/info").mock(side_effect=info)
    respx.get(f"{url}/v1/capabilities").respond(200, json={"capabilities": []})
    assert (await _register("enroll", name, url, OWN_KEY)).status_code == 201
    assert seen and set(seen) == {OWN_KEY}


@pytest.mark.asyncio
@respx.mock
async def test_a_name_that_leads_to_the_cloud_metadata_service_is_not_enrolled(fleet, monkeypatch):
    import core.security as security

    async def resolve(_host, _port):
        return ["169.254.169.254"]

    monkeypatch.setattr(security, "_resolve", resolve)
    security._checked.clear()
    info = respx.get("http://sensor.example.org:20000/api/v1/info").respond(200, json={"os": "Linux"})
    response = await _register("enroll", _name(fleet), "http://sensor.example.org:20000", OWN_KEY)
    assert response.status_code == 400 and "cannot be used as a collector" in response.json()["detail"]
    assert not info.called


@pytest.mark.asyncio
@respx.mock
async def test_polling_refuses_a_name_that_now_leads_into_the_masters_network(monkeypatch):
    import core.security as security
    from integrations.agent.client import AgentCollectorClient

    async def resolve(_host, _port):
        return ["10.213.77.3"]

    monkeypatch.setattr(security, "_resolve", resolve)
    security._checked.clear()
    route = respx.get("http://sensor.example.org:20000/api/v1/info").respond(200, json={})
    with pytest.raises(RuntimeError, match="cannot be used as a collector"):
        await AgentCollectorClient("http://sensor.example.org:20000", token=OWN_KEY).info()
    assert not route.called


@pytest.mark.asyncio
async def test_a_heartbeat_name_that_leads_into_the_masters_network_is_refused(monkeypatch):
    import core.security as security
    from services.heartbeat import HeartbeatRejected, apply_heartbeat

    async def resolve(_host, _port):
        return ["10.213.77.3"]

    monkeypatch.setattr(security, "_resolve", resolve)
    security._checked.clear()
    machine, now = uuid.uuid4().hex, int(time.time())
    with get_sync_session() as session:
        session.add(MonitoredNode(hostname=f"hb-{machine[:8]}", machine_id=machine, agent_token=OWN_KEY,
                                  collector_url="http://10.9.0.20:20000", os_type="linux", active=False))
        session.commit()
    from core.database import AsyncSessionLocal
    url = "http://moved.example.org:20000"
    async with AsyncSessionLocal() as session:
        with pytest.raises(HeartbeatRejected) as refused:
            await apply_heartbeat(session, machine_id=machine, collector_url=url, timestamp=now,
                                  signature=expected_signature(OWN_KEY, machine, url, now))
    assert refused.value.status_code == 400


# --- retiring the shared key: ALLOW_SHARED_AGENT_TOKEN=false makes every host answer to a key of its own ----------

def test_the_shared_key_is_still_allowed_until_the_operator_turns_it_off():
    assert settings.ALLOW_SHARED_AGENT_TOKEN is True


def test_without_the_shared_key_a_collector_is_called_only_with_its_own_key(monkeypatch):
    from integrations.agent.client import AgentCollectorClient

    assert AgentCollectorClient("http://10.9.1.1:20000", token=None)._headers() == {"X-PALANTIR-Agent-Token": FLEET_KEY}
    monkeypatch.setattr(settings, "ALLOW_SHARED_AGENT_TOKEN", False)
    assert AgentCollectorClient("http://10.9.1.1:20000", token=None)._headers() == {}
    assert AgentCollectorClient("http://10.9.1.1:20000", token=OWN_KEY)._headers() == {"X-PALANTIR-Agent-Token": OWN_KEY}


@pytest.mark.asyncio
@respx.mock
async def test_without_the_shared_key_a_host_cannot_be_registered_without_a_key_of_its_own(fleet, monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_SHARED_AGENT_TOKEN", False)
    name, machine, url = _name(fleet), uuid.uuid4().hex, "http://10.9.0.30:20000"
    info = respx.get(f"{url}/api/v1/info").respond(200, json={"os": "Linux", "machine_id": machine})
    response = await _register("admin", name, url)
    assert response.status_code == 400 and "key of its own" in response.json()["detail"]
    assert not info.called
    _collector(url, machine, OWN_KEY)
    assert (await _register("admin", name, url, OWN_KEY)).status_code == 201


@pytest.mark.asyncio
async def test_without_the_shared_key_a_keyless_host_cannot_move_by_heartbeat(fleet, monkeypatch):
    from core.database import AsyncSessionLocal
    from services.heartbeat import HeartbeatRejected, apply_heartbeat

    monkeypatch.setattr(settings, "ALLOW_SHARED_AGENT_TOKEN", False)
    machine, now, url = uuid.uuid4().hex, int(time.time()), "http://10.9.0.31:20000"
    with get_sync_session() as session:
        session.add(MonitoredNode(hostname=_name(fleet), machine_id=machine, agent_token=None,
                                  collector_url="http://10.9.0.30:20000", os_type="linux", active=True))
        session.commit()
    async with AsyncSessionLocal() as session:
        with pytest.raises(HeartbeatRejected) as refused:
            await apply_heartbeat(session, machine_id=machine, collector_url=url, timestamp=now,
                                  signature=expected_signature(FLEET_KEY, machine, url, now))
    assert refused.value.status_code == 401 and "key of its own" in refused.value.detail


@pytest.mark.asyncio
@respx.mock
async def test_the_node_list_says_which_hosts_still_use_the_shared_key(fleet):
    shared, own = _name(fleet), _name(fleet)
    _collector("http://10.9.0.32:20000", uuid.uuid4().hex, FLEET_KEY)
    _collector("http://10.9.0.33:20000", uuid.uuid4().hex, OWN_KEY)
    await _register("admin", shared, "http://10.9.0.32:20000")
    await _register("admin", own, "http://10.9.0.33:20000", OWN_KEY)
    async with _client("admin") as client:
        listed = {n["hostname"]: n for n in (await client.get("/api/v1/nodes")).json()}
    assert listed[shared]["uses_shared_key"] is True and listed[own]["uses_shared_key"] is False
    assert OWN_KEY not in str(listed) and FLEET_KEY not in str(listed)
