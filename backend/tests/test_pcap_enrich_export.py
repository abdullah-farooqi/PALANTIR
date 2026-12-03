"""Tests for IOC enrichment skip path, rollback wipe, hash dedup, and PDF export."""

from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest
import respx
from sqlalchemy import func, select

from core.config import settings
from core.database import get_sync_session
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode
from models.pcap_analysis import PcapAnalysisRuns, PcapArtifacts, PcapFlows, PcapIocs, PcapThreatIntelCache
from services.pcap_report_pdf import build_investigation_pdf
from workers.pcap import detections
from workers.pcap_pipeline import (
    handle_chain_failure,
    pcap_analysis_enrich_iocs,
    pcap_analysis_extract_iocs,
    start_pcap_analysis,
)


def _seed_evidence(tmp_path, monkeypatch, *, sha256: str | None = None, status: str = "complete"):
    monkeypatch.setattr(settings, "PCAP_STORAGE_DIR", tmp_path)
    pcap = tmp_path / "seed.pcap"
    # Minimal classic PCAP global header only is enough for storage presence checks
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"node-{uuid4().hex[:8]}", collector_url="http://127.0.0.1:20000", active=True)
        session.add(node)
        session.flush()
        inv = AgentInvestigation(node_id=node.id, trigger_type="manual", status="complete")
        session.add(inv)
        session.flush()
        ev = InvestigationEvidence(
            investigation_id=inv.id,
            node_id=node.id,
            evidence_type="pcap_collection",
            file_name="seed.pcap",
            storage_key="seed.pcap",
            status=status,
            sha256=sha256,
            collector_sha256=sha256,
        )
        session.add(ev)
        session.commit()
        return ev.id, inv.id, node.id


def test_enrich_iocs_skips_without_api_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "")
    monkeypatch.setattr(settings, "OTX_API_KEY", "")
    ev_id, inv_id, node_id = _seed_evidence(tmp_path, monkeypatch)
    run_id = uuid4().hex
    with get_sync_session() as session:
        session.add(
            PcapAnalysisRuns(
                run_id=run_id,
                evidence_id=ev_id,
                investigation_id=inv_id,
                node_id=node_id,
                status="running",
                current_step="extract_iocs",
            )
        )
        session.commit()

    result = pcap_analysis_enrich_iocs({"evidence_id": ev_id, "run_id": run_id})
    assert result["status"] == "complete"
    assert result["enriched"] == 0
    assert result["skipped"] == "no_api_keys"


def test_handle_chain_failure_deletes_partial_child_rows(tmp_path, monkeypatch):
    ev_id, inv_id, node_id = _seed_evidence(tmp_path, monkeypatch)
    run_id = uuid4().hex
    with get_sync_session() as session:
        session.add(
            PcapAnalysisRuns(
                run_id=run_id,
                evidence_id=ev_id,
                investigation_id=inv_id,
                node_id=node_id,
                status="running",
                current_step="extract_flows",
            )
        )
        session.flush()
        session.add(
            PcapFlows(
                run_id=run_id,
                evidence_id=ev_id,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                src_port=1234,
                dst_port=80,
                protocol="tcp",
                flow_key="10.0.0.1:1234-10.0.0.2:80-tcp",
                packet_count=2,
                byte_count=100,
                first_seen=datetime.now(timezone.utc),
                last_seen=datetime.now(timezone.utc),
            )
        )
        session.add(
            PcapIocs(
                run_id=run_id,
                evidence_id=ev_id,
                ioc_type="ipv4",
                ioc_value="203.0.113.9",
                context={},
                is_allowlisted=False,
            )
        )
        session.commit()

    handle_chain_failure(None, Exception("boom"), run_id=run_id, evidence_id=ev_id)

    with get_sync_session() as session:
        run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
        assert run.status == "rolled_back"
        flows = session.execute(select(func.count(PcapFlows.id)).where(PcapFlows.run_id == run_id)).scalar_one()
        iocs = session.execute(select(func.count(PcapIocs.id)).where(PcapIocs.run_id == run_id)).scalar_one()
        assert flows == 0
        assert iocs == 0
        # Original evidence row remains
        ev = session.execute(select(InvestigationEvidence).where(InvestigationEvidence.id == ev_id)).scalar_one()
        assert ev.storage_key == "seed.pcap"


def test_start_pcap_analysis_reuses_complete_run_by_sha256(tmp_path, monkeypatch):
    fingerprint = "a" * 64
    ev_id, inv_id, node_id = _seed_evidence(tmp_path, monkeypatch, sha256=fingerprint)
    prior_run = uuid4().hex
    with get_sync_session() as session:
        session.add(
            PcapAnalysisRuns(
                run_id=prior_run,
                evidence_id=ev_id,
                investigation_id=inv_id,
                node_id=node_id,
                status="complete",
                current_step="score_severity",
                completed_at=datetime.now(timezone.utc),
            )
        )
        session.commit()

    result = start_pcap_analysis(ev_id)
    assert result["reused"] is True
    assert result["run_id"] == prior_run
    assert result["status"] == "complete"


def test_build_investigation_pdf_returns_pdf_bytes():
    pdf = build_investigation_pdf(
        {
            "exported_at": "2026-11-18T00:00:00+00:00",
            "investigation": {"id": 7, "status": "complete", "trigger_type": "manual", "node": {"hostname": "web-01"}},
            "evidence_count": 1,
            "flows_count": 3,
            "iocs_count": 2,
            "cves_count": 1,
            "severity": {"overall_score": 8.1, "overall_severity": "high", "top_risk_factors": []},
            "iocs": [{"type": "ipv4", "value": "203.0.113.10", "allowlisted": False}],
            "cve_matches": [{"cve_id": "CVE-2021-44228", "cvss": 10.0, "severity": "critical"}],
            "artifacts": [{"type": "http_response", "sha256": "b" * 64}],
        }
    )
    assert pdf.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf
    assert len(pdf) > 200


def _run_with_iocs(tmp_path, monkeypatch, values, ioc_type="ipv4"):
    ev_id, inv_id, node_id = _seed_evidence(tmp_path, monkeypatch)
    run_id = uuid4().hex
    with get_sync_session() as session:
        session.add(PcapAnalysisRuns(run_id=run_id, evidence_id=ev_id, investigation_id=inv_id, node_id=node_id,
                                     status="running", current_step="extract_iocs"))
        session.flush()
        session.add_all(PcapIocs(run_id=run_id, evidence_id=ev_id, ioc_type=ioc_type, ioc_value=v,
                                 context={}, is_allowlisted=False) for v in values)
        session.commit()
    return run_id


def _otx_only(monkeypatch):
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "")
    monkeypatch.setattr(settings, "OTX_API_KEY", "k" * 40)
    monkeypatch.setattr(settings, "PCAP_THREAT_FEEDS_ENABLED", False)


def _ips(n):
    base = uuid4().int
    return [f"45.{(base >> 8) % 256}.{(base >> 16) % 256}.{i + 1}" for i in range(n)]


@pytest.mark.parametrize("address", ["100.64.0.1", "198.51.100.7", "::ffff:10.0.0.1"])
def test_carrier_grade_nat_and_documentation_ranges_are_not_sent_to_intel_services(address):
    assert detections.is_ioc_allowlisted("ipv6" if ":" in address else "ipv4", address, [])[0] is True


def test_domain_allowlist_wildcard_does_not_match_lookalike_suffix():
    rules = [("domain", "*.example.com", "")]
    assert detections.is_ioc_allowlisted("domain", "a.example.com", rules)[0] is True
    assert detections.is_ioc_allowlisted("domain", "evil-example.com", rules)[0] is False


def test_otx_lookup_keeps_a_hostile_domain_inside_its_path_segment():
    with respx.mock as mock:
        route = mock.get(url__startswith="https://otx.alienvault.com/").respond(200, json={})
        detections._lookup_otx("domain", "a/../../pulses/x?y=1#z", "k")
    request = route.calls[0].request
    assert request.url.raw_path.count(b"/") == 6 and b"?" not in request.url.raw_path


def test_enrichment_stops_calling_out_before_the_task_time_limit(tmp_path, monkeypatch):
    _otx_only(monkeypatch)
    monkeypatch.setattr(settings, "PCAP_TASK_SOFT_TIME_LIMIT", 60)
    clock = [1000.0]
    monkeypatch.setattr(detections, "time", type("T", (), {
        "monotonic": staticmethod(lambda: clock[0]),
        "sleep": staticmethod(lambda s: clock.__setitem__(0, clock[0] + s))}))
    calls = []
    monkeypatch.setattr(detections, "_lookup_otx", lambda *a: calls.append(a) or {"provider": "otx", "score": 0})
    run_id = _run_with_iocs(tmp_path, monkeypatch, _ips(30))
    result = pcap_analysis_enrich_iocs({"evidence_id": 1, "run_id": run_id}, run_id=run_id)
    assert result["status"] == "complete" and 0 < len(calls) < 30
    assert clock[0] - 1000.0 < 60


def test_enrichment_commits_its_cache_so_other_runs_are_not_blocked(tmp_path, monkeypatch):
    _otx_only(monkeypatch)
    ips = _ips(3)
    monkeypatch.setattr(detections.time, "sleep", lambda s: None)
    visible = []

    def lookup(ioc_type, value, key):
        with get_sync_session() as other:
            visible.append(other.query(PcapThreatIntelCache).filter(PcapThreatIntelCache.ioc_value.in_(ips)).count())
        return {"provider": "otx", "score": 1, "description": "OTX pulses 1"}

    monkeypatch.setattr(detections, "_lookup_otx", lookup)
    run_id = _run_with_iocs(tmp_path, monkeypatch, ips)
    pcap_analysis_enrich_iocs({"evidence_id": 1, "run_id": run_id}, run_id=run_id)
    assert visible == [0, 1, 2]


def test_rerunning_enrichment_does_not_duplicate_provider_hits(tmp_path, monkeypatch):
    _otx_only(monkeypatch)
    monkeypatch.setattr(detections, "_lookup_otx",
                        lambda *a: {"provider": "otx", "score": 2, "description": "OTX pulses 2"})
    ip = _ips(1)[0]
    run_id = _run_with_iocs(tmp_path, monkeypatch, [ip])
    for _ in range(2):
        pcap_analysis_enrich_iocs({"evidence_id": 1, "run_id": run_id}, run_id=run_id)
    with get_sync_session() as session:
        match = session.execute(select(PcapIocs.threat_intel_match).where(PcapIocs.run_id == run_id)).scalar_one()
    assert [m["provider"] for m in match["providers"]] == ["otx"]


def test_dns_answer_that_is_not_an_address_is_not_an_ioc(tmp_path, monkeypatch):
    ev_id, inv_id, node_id = _seed_evidence(tmp_path, monkeypatch)
    run_id = uuid4().hex
    with get_sync_session() as session:
        session.add(PcapAnalysisRuns(run_id=run_id, evidence_id=ev_id, investigation_id=inv_id, node_id=node_id,
                                     status="running", current_step="parse_capture"))
        session.flush()
        session.add(PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="dns_response", metadata_json={
            "query_name": "Evil.Example.COM.",
            "answers": [{"type": 1, "rdata": "../../x"}, {"type": 1, "rdata": "93.184.216.34"}]}))
        session.add(PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="tls_client_hello",
                                  metadata_json={"sni": "evil.example.com"}))
        session.commit()
    pcap_analysis_extract_iocs({"evidence_id": ev_id, "run_id": run_id}, run_id=run_id)
    with get_sync_session() as session:
        rows = {(r.ioc_type, r.ioc_value) for r in session.execute(select(PcapIocs).where(PcapIocs.run_id == run_id)).scalars()}
    assert rows == {("domain", "evil.example.com"), ("ipv4", "93.184.216.34")}


def test_only_the_service_port_of_a_connection_is_watch_listed(tmp_path, monkeypatch):
    ev_id, inv_id, node_id = _seed_evidence(tmp_path, monkeypatch)
    run_id = uuid4().hex
    now = datetime.now(timezone.utc)
    with get_sync_session() as session:
        session.add(PcapAnalysisRuns(run_id=run_id, evidence_id=ev_id, investigation_id=inv_id, node_id=node_id,
                                     status="running", current_step="parse_capture"))
        session.flush()
        for sport, dport in ((4444, 443), (51000, 1337)):  # a client that happened to pick 4444; a service on 1337
            session.add(PcapFlows(run_id=run_id, evidence_id=ev_id, src_ip="10.0.0.5", dst_ip="93.184.216.34",
                                  src_port=sport, dst_port=dport, protocol="tcp",
                                  flow_key=f"tcp:10.0.0.5:{sport}-93.184.216.34:{dport}", packet_count=1,
                                  byte_count=60, first_seen=now, last_seen=now))
        session.commit()
    pcap_analysis_extract_iocs({"evidence_id": ev_id, "run_id": run_id}, run_id=run_id)
    with get_sync_session() as session:
        ports = set(session.execute(select(PcapIocs.ioc_value).where(
            PcapIocs.run_id == run_id, PcapIocs.ioc_type == "port")).scalars())
    assert ports == {"1337"}
