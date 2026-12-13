"""Stage 5: CVE signatures, severity scoring and run resiliency."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from sqlalchemy import event, select

from core.database import get_sync_session
from models.pcap_analysis import PcapAnalysisRuns, PcapArtifacts, PcapCveMatches, PcapFlows, PcapIocs, TcpSessions
from tests.test_pcap_forensics import _seed_run
from tests.test_pcap_pipeline import make_custom_pcap
from workers.pcap.common import _pipeline_step
from workers.pcap.scoring import compute_severity
from workers.pcap_pipeline import pcap_analysis_match_cve, rollback_run

NOW = datetime.now(timezone.utc)


def _scan(tmp_path, monkeypatch, artifacts):
    """artifacts: (type, metadata). Returns the CVE ids matched."""
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]))
    with get_sync_session() as session:
        for kind, meta in artifacts:
            session.add(PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type=kind, metadata_json=meta))
        session.commit()
    pcap_analysis_match_cve(ev_id, run_id=run_id)
    with get_sync_session() as session:
        return [m.cve_id for m in session.execute(select(PcapCveMatches).where(PcapCveMatches.run_id == run_id)).scalars()]


def test_shellshock_payload_is_detected_but_ordinary_code_is_not(tmp_path, monkeypatch):
    attack = {"headers": {"user-agent": "() { :; }; /bin/bash -c 'id'"}, "uri": "/cgi-bin/x.cgi"}
    assert _scan(tmp_path, monkeypatch, [("http_request", attack)]) == ["CVE-2014-6271"]
    code = {"headers": {}, "uri": "/", "body_preview": "class A { run() { return 1; }; }"}
    assert _scan(tmp_path, monkeypatch, [("http_request", code)]) == []


def test_a_client_user_agent_is_not_a_vulnerable_server_banner(tmp_path, monkeypatch):
    client = {"headers": {"user-agent": "curl/7.29.0 OpenSSL/1.0.1e"}, "uri": "/"}
    server = {"headers": {"server": "Apache OpenSSL/1.0.1e"}}
    assert _scan(tmp_path, monkeypatch, [("http_request", client)]) == []
    assert _scan(tmp_path, monkeypatch, [("http_response", server)]) == ["CVE-2014-0160"]


def test_cve_scan_only_loads_http_artifacts(tmp_path, monkeypatch):
    loaded = []
    listener = lambda target, context: loaded.append(target.artifact_type)
    event.listen(PcapArtifacts, "load", listener)
    try:
        _scan(tmp_path, monkeypatch, [("dns_query", {"big": "x"}), ("tls_ja3", {}), ("http_request", {"uri": "/"})])
    finally:
        event.remove(PcapArtifacts, "load", listener)
    assert "dns_query" not in loaded and "tls_ja3" not in loaded


def _run(tmp_path, monkeypatch, status):
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status=status)
    return ev_id, run_id


def _state(run_id):
    with get_sync_session() as session:
        return session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()


def test_a_redelivered_task_cannot_reopen_a_completed_run(tmp_path, monkeypatch):
    _ev, run_id = _run(tmp_path, monkeypatch, "complete")
    with pytest.raises(RuntimeError, match="refusing"):
        with _pipeline_step(run_id, "validate"):
            pass
    assert _state(run_id).status == "complete"


def test_a_memory_error_is_recorded_and_classified_as_oom(tmp_path, monkeypatch):
    _ev, run_id = _run(tmp_path, monkeypatch, "pending")
    with pytest.raises(MemoryError):
        with _pipeline_step(run_id, "extract_flows"):
            raise MemoryError()  # str() of it is empty
    assert _state(run_id).error_message == "MemoryError"
    rollback_run(run_id, "Pipeline task error")
    assert _state(run_id).exit_code == "137 (SIGKILL / OOM)"


def _add_flow(session, ev_id, run_id):
    session.add(PcapFlows(run_id=run_id, evidence_id=ev_id, flow_key=uuid4().hex, src_ip="10.0.0.1", dst_ip="10.0.0.2",
                          src_port=1, dst_port=2, protocol="tcp", first_seen=NOW, last_seen=NOW))


def test_rollback_never_wipes_a_completed_run(tmp_path, monkeypatch):
    """A stale errback or a reaper that read the run just before it finished must not erase its results."""
    ev_id, run_id = _run(tmp_path, monkeypatch, "complete")
    with get_sync_session() as session:
        _add_flow(session, ev_id, run_id)
        session.commit()
    rollback_run(run_id, "Pipeline task error")
    with get_sync_session() as session:
        assert session.execute(select(PcapFlows).where(PcapFlows.run_id == run_id)).first() is not None
    assert _state(run_id).status == "complete"


def test_a_file_name_containing_137_is_not_an_oom(tmp_path, monkeypatch):
    _ev, run_id = _run(tmp_path, monkeypatch, "running")
    rollback_run(run_id, "Evidence capture file is missing from disk: capture_137.pcap")
    assert _state(run_id).exit_code == "1 (PIPELINE_ERROR)"


def test_scoring_reads_aggregates_not_every_session_and_flow(tmp_path, monkeypatch):
    ev_id, run_id = _run(tmp_path, monkeypatch, "running")
    with get_sync_session() as session:
        for number in range(6):  # six SYNs that never completed: above the failed-attempt floor
            session.add(TcpSessions(
                run_id=run_id, evidence_id=ev_id, src_ip="203.0.113.5", dst_ip="198.51.100.9", src_port=40000 + number,
                dst_port=22, state="open", client_isn=1, first_seen=NOW, last_seen=NOW, payload_truncated=number == 0,
                snaplen=96, total_bytes=100, retransmit_bytes=50,
            ))
        _add_flow(session, ev_id, run_id)
        session.commit()
    loaded = []
    listeners = [(model, lambda target, context: loaded.append(target)) for model in (TcpSessions, PcapFlows)]
    for model, fn in listeners:
        event.listen(model, "load", fn)
    try:
        result = compute_severity(ev_id, run_id)
    finally:
        for model, fn in listeners:
            event.remove(model, "load", fn)
    assert loaded == []
    with get_sync_session() as session:
        from models.pcap_analysis import PcapSeverityScores
        score = session.execute(select(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id)).scalar_one()
    assert score.factors["half_open_sessions"] == 6 and score.factors["truncation_observed"] is True
    assert score.anomaly_score == 6  # half-open 3.0 + retransmits 3.0
    assert any("snaplen 96" in f["title"] for f in score.top_risk_factors)
    assert result["status"] == "complete"


def test_a_reason_seen_twice_is_listed_once_and_keeps_all_its_points():
    from workers.pcap.scoring import _unique_factors

    factors = [{"title": "WEB-SQLI in URI", "points": 40, "severity": "high"},
               {"title": "a scan", "points": 5, "severity": "medium"},
               {"title": "WEB-SQLI in URI", "points": 0, "severity": "info"},
               {"title": "WEB-SQLI in URI", "points": 3, "severity": "info"}]
    assert [(f["title"], f["points"], f["severity"]) for f in _unique_factors(factors)] == [
        ("WEB-SQLI in URI", 43, "high"), ("a scan", 5, "medium")]
