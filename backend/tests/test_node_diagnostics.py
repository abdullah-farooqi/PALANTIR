"""The agent's own account of what it can read on its host, relayed without host paths or secrets."""

import asyncio

import pytest

from integrations.agent.client import AgentCollectorClient
from models.investigation import AgentInvestigation
from core.database import get_sync_session
from services.node_diagnostics import diagnostics_view
from tests.test_pcap_forensics import _client, _read_auth, _seed_run
from tests.test_pcap_pipeline import make_custom_pcap

RAW = {
    "version": "0.1.0", "host_proc": "/host/proc", "host_root": "/host", "proc_stat_readable": True,
    "host_net_namespace_readable": True, "host_mounts_readable": False,
    "cpu_sampler": {"thread_alive": True, "samples_buffered": 900, "current_cpu_pct": 1.5, "last_error": None},
    "rate_sampler": {"thread_alive": True, "fresh": True, "processes_measured": 42,
                     "last_error": "failed to read /host/proc/1234/stat with token=abc123"},
    "interfaces": ["eth0", "lo"], "token_configured": True,
    "sockets": {"docker": "/var/run/docker.sock", "lxd": None, "libvirt": None, "dbus": "/run/dbus/system_bus_socket"},
    "tools": {"tcpdump": True, "nft": False, "journalctl": True},
    "packet_capture": {"running": True, "secret": "x"}, "journal_dirs": ["/host/var/log/journal"],
    "virtualization": {"vendor": "innotek GmbH", "product": "VirtualBox", "hypervisor": "VirtualBox", "is_virtual": True},
}


def test_the_view_keeps_what_is_readable_and_drops_every_host_path():
    view = diagnostics_view(RAW)

    assert view["agent_version"] == "0.1.0"
    assert view["readable"] == {"cpu_counters": True, "network_counters": True, "mounts": False, "journal": True}
    assert view["sockets"] == {"docker": True, "lxd": False, "libvirt": False, "dbus": True}
    assert view["tools"] == {"tcpdump": True, "nft": False, "journalctl": True}
    assert view["interfaces"] == ["eth0", "lo"] and view["token_configured"] is True
    assert view["virtualization"]["hypervisor"] == "VirtualBox"
    text = str(view)
    assert "/host" not in text and "/var/run" not in text and "abc123" not in text and "secret" not in text


def test_a_sampler_error_is_redacted_but_still_says_what_went_wrong():
    error = diagnostics_view(RAW)["rate_sampler"]["last_error"]
    assert "failed to read" in error and "abc123" not in error and "/host" not in error


def test_samplers_report_whether_they_run_how_much_they_hold_and_the_cpu_now():
    view = diagnostics_view(RAW)
    assert view["cpu_sampler"] == {"running": True, "samples_buffered": 900, "current_cpu_pct": 1.5, "last_error": None}
    assert (view["rate_sampler"]["running"], view["rate_sampler"]["fresh"], view["rate_sampler"]["processes_measured"]) == (True, True, 42)


@pytest.mark.parametrize("hostile", [None, [], "x", 7, {}, {"cpu_sampler": "x", "tools": [1], "sockets": 5, "interfaces": "eth0", "virtualization": []},
                                     {"interfaces": list(range(500)), "tools": {str(n): True for n in range(500)}}])
def test_an_odd_answer_gives_a_small_well_formed_view_and_never_raises(hostile):
    view = diagnostics_view(hostile)
    assert set(view) >= {"agent_version", "readable", "cpu_sampler", "rate_sampler", "interfaces", "sockets", "tools", "virtualization"}
    assert len(view["interfaces"]) <= 64 and len(view["tools"]) <= 32


def test_the_client_asks_the_agent_for_its_diagnostics():
    client, asked = AgentCollectorClient("http://agent", token=None), []

    async def fake_get(path, params=None, timeout=None):
        asked.append(path)
        return {"version": "0.1.0"}

    client._get = fake_get
    assert asyncio.run(client.get_diagnostics()) == {"version": "0.1.0"} and asked == ["/api/v1/diagnostics"]


def _host(tmp_path, monkeypatch, *, active):
    from models.node import MonitoredNode
    _ev, inv_id, _run = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    with get_sync_session() as session:
        node = session.get(MonitoredNode, session.get(AgentInvestigation, inv_id).node_id)
        node.active, node.collector_url = active, "http://agent.invalid:20000"
        session.commit()
        return node.id


@pytest.mark.asyncio
async def test_the_route_returns_the_clean_view_for_an_active_host(tmp_path, monkeypatch):
    node_id = _host(tmp_path, monkeypatch, active=True)

    async def fake(self):
        return RAW

    monkeypatch.setattr(AgentCollectorClient, "get_diagnostics", fake)
    async with _client(**_read_auth(monkeypatch)) as client:
        response = await client.get(f"/api/v1/nodes/{node_id}/diagnostics")

    assert response.status_code == 200
    assert response.json()["sockets"]["docker"] is True and "/host" not in response.text and "abc123" not in response.text


@pytest.mark.asyncio
async def test_the_route_refuses_a_deactivated_host_an_unknown_host_and_reports_an_unreachable_agent(tmp_path, monkeypatch):
    node_id = _host(tmp_path, monkeypatch, active=False)
    async with _client(**_read_auth(monkeypatch)) as client:
        off = await client.get(f"/api/v1/nodes/{node_id}/diagnostics")
        unknown = await client.get("/api/v1/nodes/999999/diagnostics")
    assert off.status_code == 409 and "deactivated" in off.json()["detail"] and unknown.status_code == 404

    node_id = _host(tmp_path, monkeypatch, active=True)

    async def broken(self):
        raise RuntimeError("connect failed to http://u:pw@agent.invalid:20000 token=abc123")

    monkeypatch.setattr(AgentCollectorClient, "get_diagnostics", broken)
    async with _client(**_read_auth(monkeypatch)) as client:
        down = await client.get(f"/api/v1/nodes/{node_id}/diagnostics")
    assert down.status_code == 502 and "abc123" not in down.text and "pw@" not in down.text
