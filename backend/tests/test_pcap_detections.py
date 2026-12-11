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


def test_a_burst_is_still_a_flood_when_the_same_target_saw_other_traffic_earlier(tmp_path, monkeypatch):
    # A gateway or DNS server also gets ordinary traffic: that must not stretch the span and hide a burst.
    long_ago = NOW - timedelta(minutes=10)

    def rows(ev_id, run_id):
        stray_udp = PcapFlows(run_id=run_id, evidence_id=ev_id, flow_key=uuid4().hex, src_ip="203.0.113.6",
                              dst_ip="198.51.100.9", src_port=4000, dst_port=53, protocol="udp", packet_count=2,
                              byte_count=120, reverse_packet_count=0, first_seen=long_ago, last_seen=long_ago)
        burst = PcapFlows(run_id=run_id, evidence_id=ev_id, flow_key=uuid4().hex, src_ip="203.0.113.5",
                          dst_ip="198.51.100.9", src_port=5000, dst_port=9, protocol="udp", packet_count=20000,
                          byte_count=20000 * 42, reverse_packet_count=0, first_seen=NOW, last_seen=NOW + timedelta(seconds=2))
        stray_syn = TcpSessions(run_id=run_id, evidence_id=ev_id, src_ip="203.0.113.6", dst_ip="198.51.100.9", src_port=1,
                                dst_port=80, state="reset", handshake_complete=False, client_isn=1,
                                first_seen=long_ago, last_seen=long_ago)
        return [stray_udp, burst, stray_syn] + [_attempt(ev_id, run_id, "203.0.113.5", 80, n) for n in range(600)]

    _run_id, (_score_row, found) = _score(tmp_path, monkeypatch, rows)

    assert ("datagram_flood", "high") in found and ("syn_flood", "medium") in found
    titles = [f["title"] for f in _score_row.top_risk_factors]
    assert any(t.startswith("UDP flood: 20,000 packets to 198.51.100.9 in 2 s") for t in titles)  # the burst, not the stray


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


def test_a_flood_message_describes_the_burst_not_the_quiet_traffic_just_before_it(tmp_path, monkeypatch):
    def flow(ev_id, run_id, port, packets, start, seconds):
        return PcapFlows(run_id=run_id, evidence_id=ev_id, flow_key=uuid4().hex, src_ip="203.0.113.5", dst_ip="198.51.100.9",
                         src_port=5000, dst_port=port, protocol="udp", packet_count=packets, byte_count=packets * 42,
                         reverse_packet_count=0, first_seen=start, last_seen=start + timedelta(seconds=seconds))

    _run_id, (score, _found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        flow(ev, run, 53, 2, NOW - timedelta(seconds=4), 0), flow(ev, run, 9, 20000, NOW, 2)])

    assert score.top_risk_factors[0]["title"].startswith("UDP flood: 20,000 packets to 198.51.100.9 in 2 s")


def test_the_same_disguised_file_fetched_twice_is_one_finding_that_says_so(tmp_path, monkeypatch):
    def rows(ev_id, run_id):
        return [PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="http_file", filename="invoice.pdf.exe",
                              detected_type="application/x-dosexec", sha256="b" * 64, metadata_json={})
                for _ in range(2)]

    _run_id, (score, found) = _score(tmp_path, monkeypatch, rows)

    assert found == [("disguised_executable", "high")]
    assert "seen in 2 responses" in score.top_risk_factors[0]["title"]


def _dns(ev_id, run_id, name, qtype=1):
    return PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="dns_query", source_protocol="dns",
                         metadata_json={"query_name": name, "query_type": qtype, "is_response": False})


def _encoded(n):  # what a tunnel puts in a label: encoded data, never a word
    import hashlib
    return hashlib.sha256(str(n).encode()).hexdigest()[:32]


def test_dns_tunnelling_is_flagged_by_many_encoded_names_or_many_txt_lookups_under_one_domain(tmp_path, monkeypatch):
    def rows(ev_id, run_id):
        return (
            [_dns(ev_id, run_id, f"{_encoded(n)}.t.evil-example.net") for n in range(12)]            # encoded labels
            + [_dns(ev_id, run_id, f"c{n}.txt.slow-example.org", qtype=16) for n in range(25)]       # TXT, short labels
            + [_dns(ev_id, run_id, "www.example.com") for _ in range(300)]                           # busy but ordinary
            + [_dns(ev_id, run_id, f"{_encoded(n)}.cdn-example.com") for n in range(3)]              # a few hashed hosts
            + [_dns(ev_id, run_id, f"host{n}.corp-example.co.uk") for n in range(40)]                # many short names
        )

    _run_id, (score, found) = _score(tmp_path, monkeypatch, rows)

    assert found == [("dns_tunnelling", "medium"), ("dns_tunnelling", "medium")]
    titles = " ".join(f["title"] for f in score.top_risk_factors)
    assert "evil-example.net" in titles and "slow-example.org" in titles
    assert "www.example.com" not in titles and "cdn-example.com" not in titles and "corp-example.co.uk" not in titles


def _probe(ev_id, run_id, src, port, flags, packets=1, replies=0):
    return PcapFlows(run_id=run_id, evidence_id=ev_id, flow_key=uuid4().hex, src_ip=src, dst_ip="198.51.100.9", src_port=40000,
                     dst_port=port, protocol="tcp", packet_count=packets, byte_count=packets * 54, reverse_packet_count=replies,
                     first_seen=NOW, last_seen=NOW, flags=flags)


def test_null_xmas_and_fin_scans_are_flagged_but_a_few_stray_fins_are_not(tmp_path, monkeypatch):
    null = {"FIN": 0, "SYN": 0, "RST": 0, "PSH": 0, "ACK": 0, "URG": 0}
    xmas = {**null, "FIN": 1, "PSH": 1, "URG": 1}
    fin = {**null, "FIN": 1}

    def rows(ev_id, run_id):
        return ([_probe(ev_id, run_id, "203.0.113.1", 1000 + n, null) for n in range(25)]
                + [_probe(ev_id, run_id, "203.0.113.2", 1000 + n, xmas) for n in range(25)]
                + [_probe(ev_id, run_id, "203.0.113.3", 1000 + n, fin) for n in range(25)]
                + [_probe(ev_id, run_id, "203.0.113.4", 1000 + n, fin) for n in range(5)]            # stray FINs
                + [_probe(ev_id, run_id, "203.0.113.5", 1000 + n, {**null, "SYN": 1}) for n in range(25)]  # plain SYNs
                # closed ports answer a probe with a reset, and flow flags count both directions
                + [_probe(ev_id, run_id, "203.0.113.6", 1000 + n, {**xmas, "RST": 1, "ACK": 1}, packets=2, replies=1) for n in range(25)]
                + [_probe(ev_id, run_id, "203.0.113.7", 1000 + n, {**null, "RST": 1}, packets=2, replies=1) for n in range(25)]
                + [_probe(ev_id, run_id, "203.0.113.8", 1000 + n, {**null, "RST": 1}) for n in range(25)]  # lone resets, nothing was probed
                + [_probe(ev_id, run_id, "203.0.113.9", 1000 + n, {**null, "ACK": 1}) for n in range(25)])  # lone ACKs

    _run_id, (score, found) = _score(tmp_path, monkeypatch, rows)

    assert found == [("stealth_scan", "medium")] * 5
    titles = " ".join(f["title"] for f in score.top_risk_factors)
    for who, kind in (("203.0.113.1", "NULL"), ("203.0.113.2", "XMAS"), ("203.0.113.3", "FIN"), ("203.0.113.6", "XMAS"), ("203.0.113.7", "NULL")):
        assert f"{kind} scan from {who}" in titles
    for quiet in ("203.0.113.4", "203.0.113.5", "203.0.113.8", "203.0.113.9"):
        assert quiet not in titles


def test_icmp_carrying_large_payloads_in_bulk_is_flagged_but_ordinary_pings_are_not(tmp_path, monkeypatch):
    def ping(ev_id, run_id, dst, packets, size):
        return PcapFlows(run_id=run_id, evidence_id=ev_id, flow_key=uuid4().hex, src_ip="203.0.113.5", dst_ip=dst, src_port=None,
                         dst_port=None, protocol="icmp", packet_count=packets, byte_count=packets * size,
                         reverse_packet_count=packets, reverse_byte_count=packets * size, first_seen=NOW, last_seen=NOW + timedelta(seconds=30))

    _run_id, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        ping(ev, run, "198.51.100.20", 400, 600), ping(ev, run, "198.51.100.21", 400, 84), ping(ev, run, "198.51.100.22", 5, 900),
        ping(ev, run, "198.51.100.23", 12, 650),   # 24 packets but only 15 KB: too little data to be a tunnel
        ping(ev, run, "198.51.100.24", 20, 650)])  # 40 packets, 26 KB

    assert found == [("icmp_tunnelling", "medium")] * 2
    titles = " ".join(f["title"] for f in score.top_risk_factors)
    assert "between 203.0.113.5 and 198.51.100.20: 800 ICMP packets averaging 600 bytes" in titles
    assert "198.51.100.24" in titles and "198.51.100.23" not in titles


def test_regular_callbacks_to_one_service_are_beaconing_but_irregular_or_expected_traffic_is_not(tmp_path, monkeypatch):
    def calls(ev_id, run_id, src, dst, port, offsets):
        return [PcapFlows(run_id=run_id, evidence_id=ev_id, flow_key=uuid4().hex, src_ip=src, dst_ip=dst, src_port=40000 + i,
                          dst_port=port, protocol="tcp", packet_count=6, byte_count=400, reverse_packet_count=4,
                          first_seen=NOW + timedelta(seconds=at), last_seen=NOW + timedelta(seconds=at + 0.2))
                for i, at in enumerate(offsets)]

    steady = [30 * n + (n % 3) for n in range(12)]                     # every 30 s with ~3 s of jitter
    ragged = [0, 2, 3, 41, 44, 90, 91, 200, 230, 231, 400, 405]        # a person browsing
    _run_id, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: (
        calls(ev, run, "203.0.113.5", "198.51.100.30", 8443, steady) + calls(ev, run, "203.0.113.5", "198.51.100.31", 443, ragged)
        + calls(ev, run, "203.0.113.5", "198.51.100.32", 123, steady) + calls(ev, run, "203.0.113.5", "198.51.100.33", 8443, steady[:6])
        + calls(ev, run, "127.0.0.1", "127.0.0.1", 10255, steady) + calls(ev, run, "::1", "::1", 10255, steady)))  # local health checks

    assert found == [("beaconing", "low")]  # a lead only: it must never raise the severity score by itself
    assert score.overall_severity == "low" and "127.0.0.1" not in score.top_risk_factors[0]["title"]
    assert "198.51.100.30:8443" in score.top_risk_factors[0]["title"]


def _login(ev_id, run_id, protocol, username, server="10.9.0.9", port=21, mechanism="USER/PASS"):
    return PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="cleartext_login", source_protocol=protocol,
                         metadata_json={"protocol": protocol, "username": username, "mechanism": mechanism, "password_sent": True,
                                        "server": server, "port": port})


def test_a_cleartext_login_is_flagged_once_per_user_and_server_and_never_shows_a_password(tmp_path, monkeypatch):
    _run_id, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        _login(ev, run, "ftp", "alice"), _login(ev, run, "ftp", "alice"), _login(ev, run, "ftp", "alice"),
        _login(ev, run, "telnet", "eve", port=23, mechanism="login prompt"), _login(ev, run, "smtp", "bob@example.com", port=587)])

    assert found == [("cleartext_credentials", "medium")] * 3
    titles = " ".join(f["title"] for f in score.top_risk_factors)
    assert "alice to ftp 10.9.0.9:21 (3 logins)" in titles and "eve to telnet" in titles and "bob@example.com to smtp" in titles
    assert "unencrypted" in titles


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



# ── Phase 2b: ARP spoofing and rogue DHCP ──────────────────────────────────────────────────────────

def _arp(ev_id, run_id, ip, mac, replies=1, requests=0):
    return PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="arp_binding", source_protocol="arp", is_complete=True,
                         metadata_json={"ip": ip, "mac": mac, "packets": replies + requests, "replies": replies, "requests": requests,
                                        "first_seen": "100.0", "last_seen": "200.0"})


def _dhcp(ev_id, run_id, server, offered="10.0.0.50"):
    return PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="dhcp_server", source_protocol="dhcp", is_complete=True,
                         metadata_json={"server_id": server, "source_ip": server, "offers": 1, "acks": 0, "naks": 0, "offered": [offered]})


def test_two_hardware_addresses_claiming_one_ip_is_arp_spoofing(tmp_path, monkeypatch):
    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        _arp(ev, run, "10.0.0.1", "aa:aa:aa:aa:aa:01", replies=3), _arp(ev, run, "10.0.0.1", "bb:bb:bb:bb:bb:02", replies=2),
        _arp(ev, run, "10.0.0.7", "cc:cc:cc:cc:cc:03")])

    assert found == [("arp_spoofing", "medium")]
    title = score.top_risk_factors[0]["title"]
    assert "10.0.0.1" in title and "aa:aa:aa:aa:aa:01" in title and "bb:bb:bb:bb:bb:02" in title
    assert "failover" in title  # the harmless explanations are named so an analyst can rule them out
    assert float(score.overall_score) == 4.0


def test_one_mac_with_many_ips_and_hosts_that_only_ask_are_not_arp_spoofing(tmp_path, monkeypatch):
    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: (
        [_arp(ev, run, f"10.0.0.{n}", "aa:aa:aa:aa:aa:01") for n in range(1, 8)]  # a router doing proxy ARP answers for many addresses
        + [_arp(ev, run, "10.0.0.50", "dd:dd:dd:dd:dd:04", replies=0, requests=2),
           _arp(ev, run, "10.0.0.50", "ee:ee:ee:ee:ee:05", replies=0, requests=1)]))  # two hosts only asking: nobody answered
    assert found == [] and float(score.overall_score) < 4.0


def test_a_second_dhcp_server_is_flagged_and_a_single_one_is_not(tmp_path, monkeypatch):
    _run, (_score_one, found_one) = _score(tmp_path, monkeypatch, lambda ev, run: [_dhcp(ev, run, "10.0.0.1")])
    assert found_one == []

    _run, (score, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        _dhcp(ev, run, "10.0.0.1"), _dhcp(ev, run, "10.0.0.250", offered="10.0.0.99")])

    assert found == [("rogue_dhcp", "medium")]
    title = score.top_risk_factors[0]["title"]
    assert "10.0.0.1" in title and "10.0.0.250" in title and "10.0.0.99" in title


def test_arp_spoofing_findings_are_capped_for_a_flood_of_conflicts(tmp_path, monkeypatch):
    _run, (_score_, found) = _score(tmp_path, monkeypatch, lambda ev, run: [
        row for n in range(300) for row in (_arp(ev, run, f"10.1.{n // 250}.{n % 250}", "aa:aa:aa:aa:aa:01"),
                                            _arp(ev, run, f"10.1.{n // 250}.{n % 250}", "bb:bb:bb:bb:bb:02"))])
    assert 0 < len(found) <= 50
