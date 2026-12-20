"""Regressions found in investigation #1029: wrong reuse, wrong points, our own polling shown as a problem."""

import threading
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from sqlalchemy import event, select

from core.config import settings
from core.database import async_engine, get_sync_session
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from models.pcap_analysis import PcapAnalysisRuns, PcapFlows, PcapIocs, PcapSeverityScores
from services.pcap_views import collector_endpoints
from tests.test_pcap_forensics import _analyst_auth, _client, _read_auth, _seed_run
from tests.test_pcap_pipeline import build_custom_tcp_packet, make_custom_pcap
from workers.pcap_pipeline import (
    _share_points,
    pcap_analysis_extract_iocs,
    pcap_analysis_parse_capture,
    pcap_analysis_score_severity,
    start_pcap_analysis,
)


@pytest.mark.parametrize("total,weights", [(35, [35.0]), (35, [35.0, 35.0]), (71, [45.0, 21.0, 9.0, 0.0]), (0, [1.0])])
def test_factor_points_always_add_up_to_the_score(total, weights):
    assert sum(_share_points(total, weights)) == total


def test_a_run_in_another_investigation_is_never_reused(tmp_path, monkeypatch):
    """The same capture attached to a second investigation must be analysed there too."""
    digest = uuid4().hex * 2
    first_ev, _inv, first_run = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    with get_sync_session() as session:
        original = session.get(InvestigationEvidence, first_ev)
        original.sha256 = digest
        other = AgentInvestigation(node_id=original.node_id, trigger_type="manual", status="complete")
        session.add(other)
        session.flush()
        copy = InvestigationEvidence(
            investigation_id=other.id, node_id=original.node_id, evidence_type="pcap_collection",
            file_name="copy.pcap", storage_key=original.storage_key, status="complete", sha256=digest,
        )
        session.add(copy)
        session.commit()
        copy_id, other_id = copy.id, other.id

    result = start_pcap_analysis(copy_id)

    assert result["reused"] is False and result["run_id"] != first_run
    with get_sync_session() as session:
        run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == result["run_id"])).scalar_one()
        assert run.investigation_id == other_id
    assert start_pcap_analysis(first_ev)["run_id"] == first_run  # same investigation still reuses


def test_collector_endpoints_skip_hostnames_and_bad_urls():
    urls = ["http://172.15.92.4:20001", "http://collector.lan:20000", None, "nonsense", "http://10.0.0.5"]
    assert collector_endpoints(urls) == [("10.0.0.5", 80), ("172.15.92.4", 20001)]


@pytest.mark.asyncio
async def test_own_polling_and_own_address_are_not_findings(tmp_path, monkeypatch):
    me, public = "8.8.4.100", "93.184.216.34"
    packets = [
        build_custom_tcp_packet(me, public, 40000, 443, 1, 1, 0x18, b"data"),
        build_custom_tcp_packet(public, me, 443, 40000, 1, 5, 0x10),
    ]
    packets += [build_custom_tcp_packet(me, "172.15.92.4", 41000 + n, 20001, 1, 0, 0x02) for n in range(8)]
    ev_id, inv_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(packets))
    with get_sync_session() as session:
        node_id = session.get(InvestigationEvidence, ev_id).node_id
        offline = MonitoredNode(hostname=f"offline-{uuid4().hex[:8]}", collector_url="http://172.15.92.4:20001", active=False,
                                last_collection_at=datetime.now(timezone.utc))
        session.add(offline)
        session.add(MetricSnapshot(node_id=node_id, category="network", data={
            "data": {"interfaces": [{"name": "wlan0", "addresses": [{"family": "ipv4", "address": me}]}]}
        }))
        session.commit()

    result = pcap_analysis_parse_capture(ev_id, run_id=run_id)
    for stage in (pcap_analysis_extract_iocs, pcap_analysis_score_severity):
        result = stage(result, run_id=run_id)

    with get_sync_session() as session:
        own = session.execute(select(PcapIocs).where(PcapIocs.run_id == run_id, PcapIocs.ioc_value == me)).scalar_one()
        score = session.execute(select(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id)).scalar_one()
    assert own.is_allowlisted and "own address" in str(own.threat_intel_match)
    assert float(score.overall_score) == 0 and all(f["points"] == 0 for f in score.top_risk_factors)
    assert not any("half-open" in f["title"] for f in score.top_risk_factors)

    async with _client(**_read_auth(monkeypatch)) as client:
        detail = (await client.get(
            f"/api/v1/investigations/{inv_id}/analysis/{run_id}", params={"include_records": False}
        )).json()
    assert detail["highlights"]["unanswered_connections"] == 0
    assert detail["highlights"]["internal_flows"] == 8
    assert detail["intel_sources"] == []


@pytest.mark.asyncio
async def test_search_finds_an_investigation_by_number_or_host(tmp_path, monkeypatch):
    _ev, inv_id, _run = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    async with _client(**_read_auth(monkeypatch)) as client:
        by_number = (await client.get("/api/v1/investigations/search", params={"q": f"INV #{inv_id}"})).json()["items"]
        host = by_number[0]["node_hostname"]
        by_host = (await client.get("/api/v1/investigations/search", params={"q": host})).json()["items"]
        wildcard = (await client.get("/api/v1/investigations/search", params={"q": "%"})).json()["items"]
    assert [i["id"] for i in by_number] == [inv_id]
    assert inv_id in {i["id"] for i in by_host} and wildcard == []


@pytest.mark.asyncio
async def test_a_deactivated_host_is_not_contacted(tmp_path, monkeypatch):
    _ev, inv_id, _run = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    with get_sync_session() as session:
        node_id = session.get(AgentInvestigation, inv_id).node_id
    async with _client(**_read_auth(monkeypatch)) as client:
        response = await client.get(f"/api/v1/nodes/{node_id}/capture/status")
    assert response.status_code == 409 and "deactivated" in response.json()["detail"]


def _add_ioc(run_id, evidence_id, ioc_type, value):
    with get_sync_session() as session:
        session.add(PcapIocs(run_id=run_id, evidence_id=evidence_id, ioc_type=ioc_type, ioc_value=value, context={}))
        session.commit()


@pytest.mark.asyncio
async def test_stix_pattern_escapes_quotes_in_indicator_values(tmp_path, monkeypatch):
    ev_id, inv_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    _add_ioc(run_id, ev_id, "user_agent", "o'brien\\x'] OR [a:b = 'c")
    async with _client(**_analyst_auth(monkeypatch)) as client:
        bundle = (await client.get(f"/api/v1/investigations/{inv_id}/export", params={"format": "stix"})).json()
    pattern = next(o["pattern"] for o in bundle["objects"] if o["type"] == "indicator")
    assert pattern == "[user_agent:value = 'o\\'brien\\\\x\\'] OR [a:b = \\'c']"


@pytest.mark.asyncio
async def test_run_list_query_count_does_not_grow_with_runs(tmp_path, monkeypatch):
    ev_id, inv_id, _run = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    statements = []
    listener = lambda conn, cursor, statement, *a: statements.append(statement)
    event.listen(async_engine.sync_engine, "before_cursor_execute", listener)
    try:
        async with _client(**_read_auth(monkeypatch)) as client:
            await client.get(f"/api/v1/investigations/{inv_id}/analysis")
            few = len(statements)
            with get_sync_session() as session:
                node_id = session.get(AgentInvestigation, inv_id).node_id
                for _ in range(4):
                    session.add(PcapAnalysisRuns(run_id=uuid4().hex, evidence_id=ev_id, investigation_id=inv_id,
                                                 node_id=node_id, status="complete"))
                session.commit()
            statements.clear()
            body = (await client.get(f"/api/v1/investigations/{inv_id}/analysis")).json()
    finally:
        event.remove(async_engine.sync_engine, "before_cursor_execute", listener)
    assert body["total_runs"] == 5 and len(statements) == few


@pytest.mark.asyncio
async def test_trigger_runs_off_the_event_loop_and_reports_dispatch_failure(tmp_path, monkeypatch):
    ev_id, inv_id, _run = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    monkeypatch.setattr(settings, "PALANTIR_API_ADMIN_TOKEN", "a" * 40)
    seen = []

    def fake_start(evidence_id, force=False):
        seen.append(threading.current_thread() is threading.main_thread())
        raise RuntimeError("PCAP analysis could not be submitted to the worker queue")

    monkeypatch.setattr("api.v1.investigations.start_pcap_analysis", fake_start)
    async with _client(Authorization="Bearer " + "a" * 40) as client:
        response = await client.post(f"/api/v1/investigations/{inv_id}/analysis/trigger", params={"evidence_id": ev_id})
    assert seen == [False]
    assert response.status_code == 503 and "worker queue" in response.json()["detail"]


@pytest.mark.asyncio
async def test_connection_pages_never_repeat_tied_groups(tmp_path, monkeypatch):
    ev_id, inv_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    now = datetime.now(timezone.utc)
    with get_sync_session() as session:
        for n in range(6):  # same client, port and byte totals: only the server address differs
            session.add(PcapFlows(
                run_id=run_id, evidence_id=ev_id, src_ip="8.8.8.8", dst_ip=f"93.184.216.{n + 1}", src_port=4000 + n,
                dst_port=443, protocol="tcp", flow_key=f"k{n}", packet_count=1, byte_count=10,
                first_seen=now, last_seen=now, reverse_packet_count=1, reverse_byte_count=10,
            ))
        session.commit()
    async with _client(**_read_auth(monkeypatch)) as client:
        servers = []
        for offset in range(6):
            page = (await client.get(f"/api/v1/investigations/{inv_id}/analysis/{run_id}/connections",
                                     params={"limit": 1, "offset": offset})).json()
            servers += [row["server_ip"] for row in page["items"]]
    assert servers == sorted(servers) and len(set(servers)) == 6
