"""Heuristic detections: floods, scans, disguised programs and the EICAR test file set the run's severity."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import select

from core.database import get_sync_session
from models.pcap_analysis import PcapArtifacts, PcapCveMatches, PcapDetections, PcapFlows, PcapIocs, PcapSeverityScores, TcpSessions
from services.threat_feeds import TEST_FILES
from tests.test_pcap_forensics import _seed_run
from tests.test_pcap_pipeline import make_custom_pcap
from workers.pcap.detections import _match_blocklists
from workers.pcap.heuristics import disguise
from workers.pcap.scoring import compute_severity

NOW = datetime.now(timezone.utc)
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def _attempt(ev_id, run_id, src, dst_port, n, *, refused=True):
    at = NOW + timedelta(milliseconds=3 * n)
    return TcpSessions(run_id=run_id, evidence_id=ev_id, src_ip=src, dst_ip="198.51.100.9", src_port=1024 + n % 60000,
                       dst_port=dst_port, state="reset" if refused else "closed", handshake_complete=not refused,
                       client_isn=n, first_seen=at, last_seen=at)


def _score(tmp_path, monkeypatch, rows):
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="running")
    with get_sync_session() as session:
        session.add_all(rows(ev_id, run_id))
        session.commit()
    compute_severity(ev_id, run_id)
    compute_severity(ev_id, run_id)  # repeated when file checks finish: replaces, never adds
    return run_id, _stored(run_id)


def _stored(run_id):
    with get_sync_session() as session:
        score = session.execute(select(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id)).scalar_one()
        found = session.execute(select(PcapDetections).where(PcapDetections.run_id == run_id)
                                .order_by(PcapDetections.category)).scalars().all()
        return score, [(d.category, d.severity) for d in found]


def test_a_refused_syn_flood_and_a_port_scan_are_detected_but_busy_normal_traffic_is_not(tmp_path, monkeypatch):
    def rows(ev_id, run_id):
        return ([_attempt(ev_id, run_id, "203.0.113.5", 80, n) for n in range(600)]  # 600 in 1.8 s, all refused
                + [_attempt(ev_id, run_id, "203.0.113.7", 1000 + n, n) for n in range(25)]
                + [_attempt(ev_id, run_id, "203.0.113.8", 443, n, refused=False) for n in range(600)])

    _run_id, (score, found) = _score(tmp_path, monkeypatch, rows)

    assert found == [("port_scan", "medium"), ("syn_flood", "medium")]
    assert (float(score.overall_score), score.overall_severity) == (4.0, "medium")
    assert score.top_risk_factors[0]["title"].startswith("SYN flood: 600 connection attempts to 198.51.100.9:80")
    assert sum(f["points"] for f in score.top_risk_factors) == 40


def test_a_udp_flood_is_detected_but_a_large_download_over_udp_is_not(tmp_path, monkeypatch):
    def flow(ev_id, run_id, dst, packets, size, replies):
        return PcapFlows(run_id=run_id, evidence_id=ev_id, flow_key=uuid4().hex, src_ip="203.0.113.5", dst_ip=dst,
                         src_port=5000, dst_port=9, protocol="udp", packet_count=packets, byte_count=packets * size,
                         reverse_packet_count=replies, first_seen=NOW, last_seen=NOW + timedelta(seconds=2))

    _run_id, (score, found) = _score(tmp_path, monkeypatch, lambda ev_id, run_id: [
        flow(ev_id, run_id, "198.51.100.9", 20000, 42, 0),
        flow(ev_id, run_id, "198.51.100.10", 20000, 1250, 9000),  # QUIC: big packets, acknowledged
    ])

    assert found == [("datagram_flood", "high")] and score.overall_severity == "high"


@pytest.mark.parametrize("name,kind,flagged", [
    ("invoice.pdf.exe", "application/x-dosexec", "look like a .pdf"),
    ("invoice.pdf", "application/x-dosexec", "named as a .pdf"),
    ("setup.exe", "application/x-dosexec", None),
    ("carved-0123456789ab.elf", "application/x-executable", None),
    ("report.pdf", "application/pdf", None),
    (None, "application/x-dosexec", None),
])
def test_a_program_is_flagged_only_when_its_name_hides_it(name, kind, flagged):
    reason = disguise(name, kind)
    assert (flagged in reason) if flagged else reason is None


def test_a_disguised_program_from_a_listed_address_is_high_risk(tmp_path, monkeypatch):
    def rows(ev_id, run_id):
        return [
            PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="http_file", filename="invoice.pdf.exe",
                          detected_type="application/x-dosexec", sha256="b" * 64, metadata_json={}),
            PcapIocs(run_id=run_id, evidence_id=ev_id, ioc_type="ipv4", ioc_value="1.10.16.10", context={},
                     threat_intel_match={"providers": [{"provider": "Spamhaus DROP"}],
                                         "description": "Listed by Spamhaus DROP (1.10.16.0/20, SBL256894)"}),
        ]

    _run_id, (score, found) = _score(tmp_path, monkeypatch, rows)

    assert found == [("disguised_executable", "high"), ("threat_list_contact", "medium")]
    assert (float(score.overall_score), score.overall_severity) == (7.0, "high")  # it scored "low 2.4" before
    assert "invoice.pdf.exe" in score.top_risk_factors[0]["title"]


def test_the_eicar_test_file_is_recognised_offline_without_any_key(tmp_path, monkeypatch):
    assert EICAR_SHA256 in TEST_FILES
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="running")
    with get_sync_session() as session:
        session.add(PcapIocs(run_id=run_id, evidence_id=ev_id, ioc_type="sha256", ioc_value=EICAR_SHA256, context={}))
        session.commit()

    assert _match_blocklists(run_id, []) == 1  # no feeds downloaded, no API keys
    compute_severity(ev_id, run_id)

    score, found = _stored(run_id)
    assert found == [("known_malware", "high")] and score.overall_severity == "high"
    assert "EICAR" in score.top_risk_factors[0]["title"]


def _cve(ev_id, run_id, cve, cvss, *, where="HTTP request URI", kind="payload_signature", confidence="high"):
    return PcapCveMatches(run_id=run_id, evidence_id=ev_id, cve_id=cve, cvss_score=cvss, severity="critical", match_type=kind,
                          confidence=confidence, description="d", matched_data={"title": f"{cve} title", "location": where})


def test_an_exploit_attempt_in_a_request_is_high_risk_even_though_cvss_alone_scores_medium(tmp_path, monkeypatch):
    run_id, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        _cve(ev, run, "CVE-2021-44228", 10.0), _cve(ev, run, "CVE-2021-44228", 10.0, where="HTTP request header x"),
        _cve(ev, run, "CVE-2014-6271", 9.8)])
    assert found == [("exploit_attempt", "high"), ("exploit_attempt", "high")]  # one per CVE, not per request
    assert (float(score.overall_score), score.overall_severity) == (7.0, "high")  # 0.45 x 10 = 4.5 "medium" before
    assert "CVE-2021-44228" in score.top_risk_factors[0]["title"] and "2 request" in score.top_risk_factors[0]["title"]
    assert sum(f["points"] for f in score.top_risk_factors) == 70


def test_a_banner_or_a_response_that_mentions_a_signature_is_not_an_exploit_attempt(tmp_path, monkeypatch):
    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        _cve(ev, run, "CVE-2014-0160", 7.5, where="HTTP response header server", kind="banner", confidence="medium"),
        _cve(ev, run, "CVE-2021-44228", 10.0, where="HTTP response header x-echo")])
    assert found == [] and score.overall_severity == "medium"
