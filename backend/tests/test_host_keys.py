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
    again = await _register("enroll", name, "http://10.9.0.3:20000")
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
    node_id = (await _register("enroll", name, url)).json()["id"]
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
])
async def test_a_failed_registration_says_why_without_echoing_the_reply(fleet, failure, words):
    route = respx.get("http://10.9.0.10:20000/api/v1/info")
    if isinstance(failure, Exception):
        route.mock(side_effect=failure)
    else:
        route.mock(return_value=failure)
    response = await _register("enroll", _name(fleet), "http://10.9.0.10:20000")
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
