"""Collector address reports: signed, replay-proof, and unable to redirect the master anywhere unsafe."""

import importlib.util
import time
from pathlib import Path
from uuid import uuid4

import pytest

from core.config import settings
from core.database import get_sync_session
from models.node import MonitoredNode
from services.heartbeat import expected_signature
from tests.test_pcap_forensics import _client

TOKEN = "agent-token-for-heartbeat-tests-0123456789"
URL = "/api/v1/nodes/heartbeat"


def _node(active=True, own_key=None):
    machine = uuid4().hex
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"roaming-{machine[:8]}", machine_id=machine,
                             collector_url="http://192.168.1.10:20000", active=active, agent_token=own_key)
        session.add(node)
        session.commit()
        return node.id, machine


def _report(machine, url, timestamp=None, token=TOKEN):
    timestamp = int(time.time()) if timestamp is None else timestamp
    return {"machine_id": machine, "collector_url": url, "timestamp": timestamp,
            "signature": expected_signature(token, machine, url, timestamp)}


def _stored(node_id):
    with get_sync_session() as session:
        node = session.get(MonitoredNode, node_id)
        url, active = node.collector_url, node.active
        node.active = False  # never leave a fake host for the live collector to poll
        session.commit()
        return url, active


async def _send(monkeypatch, report):
    monkeypatch.setattr(settings, "AGENT_AUTH_TOKEN", TOKEN)
    async with _client() as client:  # note: no bearer token at all
        return await client.post(URL, json=report)


@pytest.mark.asyncio
async def test_signed_report_moves_the_host_and_replays_are_refused(monkeypatch):
    own_key = "own-key-for-heartbeat-tests-0123456789abcdef"
    node_id, machine = _node(own_key=own_key)
    report = _report(machine, "http://10.8.0.5:20000", token=own_key)
    first = await _send(monkeypatch, report)
    assert first.status_code == 200 and first.json() == {"status": "updated", "node_id": node_id}
    assert (await _send(monkeypatch, report)).status_code == 409
    assert _stored(node_id)[0] == "http://10.8.0.5:20000"


@pytest.mark.asyncio
async def test_a_shared_key_host_cannot_be_moved_by_a_report(monkeypatch):
    # Every shared-key host holds the same key, so one of them could sign a move for another.
    node_id, machine = _node()
    moved = await _send(monkeypatch, _report(machine, "http://10.8.0.5:20000"))
    assert moved.status_code == 403 and "host setup" in moved.json()["detail"]
    assert (await _send(monkeypatch, _report(machine, "http://192.168.1.10:20000"))).json()["status"] == "unchanged"
    assert _stored(node_id)[0] == "http://192.168.1.10:20000"


@pytest.mark.asyncio
@pytest.mark.parametrize("change,expected", [
    ({"token": "x" * 40}, 401),                 # wrong secret
    ({"timestamp": 1_000_000}, 401),            # stale clock or old capture
    ({"timestamp": int(time.time()) + 120}, 401),  # future stamp would lock out honest reports
    ({"url": "http://127.0.0.1:20000"}, 400),   # the master itself
    ({"url": "http://169.254.169.254:80"}, 400),
    ({"url": "http://redis:6379"}, 400),        # a stack service name
    ({"url": "file:///etc/passwd"}, 400),
])
async def test_forged_stale_or_unsafe_reports_change_nothing(monkeypatch, change, expected):
    node_id, machine = _node()
    report = _report(machine, change.get("url", "http://10.8.0.9:20000"),
                     timestamp=change.get("timestamp"), token=change.get("token", TOKEN))
    response = await _send(monkeypatch, report)
    assert response.status_code == expected, response.text
    assert _stored(node_id)[0] == "http://192.168.1.10:20000"


@pytest.mark.asyncio
async def test_tampered_url_unknown_machine_and_inactive_host(monkeypatch):
    node_id, machine = _node()
    tampered = {**_report(machine, "http://10.8.0.5:20000"), "collector_url": "http://10.6.6.6:20000"}
    assert (await _send(monkeypatch, tampered)).status_code == 401
    assert (await _send(monkeypatch, _report(uuid4().hex, "http://10.8.0.5:20000"))).status_code == 404
    _stored(node_id)
    inactive, machine = _node(active=False)
    assert (await _send(monkeypatch, _report(machine, "http://10.8.0.5:20000"))).json()["status"] == "ignored"
    assert _stored(inactive) == ("http://192.168.1.10:20000", False)


def test_agent_and_master_sign_identically_and_the_token_is_never_sent():
    path = Path(__file__).resolve().parents[2] / "agent" / "heartbeat.py"
    if not path.exists():
        pytest.skip("agent sources are not mounted in this environment")
    spec = importlib.util.spec_from_file_location("agent_heartbeat", path)
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    report = agent.build_report(TOKEN, "abc12345", "http://10.0.0.2:20000", now=1_700_000_000)
    assert report["signature"] == expected_signature(TOKEN, "abc12345", "http://10.0.0.2:20000", 1_700_000_000)
    assert TOKEN not in str(report)


@pytest.mark.asyncio
async def test_rejected_report_log_names_the_sender(monkeypatch, caplog):
    stranger = uuid4().hex
    with caplog.at_level("WARNING", logger="api.v1.nodes"):
        assert (await _send(monkeypatch, _report(stranger, "http://10.8.0.5:20000"))).status_code == 404
    assert stranger[:12] in caplog.text and "http://10.8.0.5:20000" in caplog.text


@pytest.mark.asyncio
async def test_a_streaming_host_is_never_turned_into_a_pulled_one_by_a_report(monkeypatch):
    own_key = "own-key-for-heartbeat-tests-0123456789abcdef"
    node_id, machine = _node(own_key=own_key)
    with get_sync_session() as session:
        session.get(MonitoredNode, node_id).collector_url = f"stream://{machine}"
        session.commit()

    response = await _send(monkeypatch, _report(machine, "http://10.8.0.5:20000", token=own_key))

    assert response.status_code == 409 and "streams" in response.json()["detail"]
    assert _stored(node_id)[0] == f"stream://{machine}"
