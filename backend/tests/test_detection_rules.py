"""Domain and certificate detection rules (ET Open format): reading, matching, updating and alerting."""

import io
import json
import tarfile
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select

from core.config import settings
from core.database import get_sync_session
from models.pcap_analysis import PcapDetections, PcapSeverityScores
from services import detection_rules
from tests.l7synth import make_cert, tls_certificate_record, tls_client_hello_record
from tests.test_pcap_forensics import _client, _conversation, _dns_query, _read_auth, _seed_run
from tests.test_pcap_pipeline import build_custom_udp_packet, make_custom_pcap
from workers.pcap import certs, heuristics
from workers.pcap.rule_match import RuleSet, parse_rules
from workers.pcap.scoring import compute_severity
from workers.pcap_pipeline import pcap_analysis_parse_capture, pcap_analysis_score_severity


def _rule(sid: int, body: str, msg: str = "test rule", severity: str = "Major", proto: str = "dns") -> str:
    meta = f"metadata:signature_severity {severity};" if severity else ""
    return (f'alert {proto} $HOME_NET any -> any any (msg:"{msg}"; {body} '
            f"classtype:trojan-activity; sid:{sid}; rev:1; {meta})")


def _matched(rules: str, event: dict[str, str]) -> list[int]:
    return sorted(rule.sid for rule in RuleSet(parse_rules(rules)[0]).match(event))


@pytest.mark.parametrize("body, hit, miss", [
    ('dns.query; content:"bad.test"; nocase; endswith;', "x.BAD.test", "bad.test.example"),
    ('dns.query; content:"bad.test"; bsize:8;', "bad.test", "x.bad.test"),
    ('dns.query; dotprefix; content:".bad.test"; endswith;', "bad.test", "notbad.test"),
    ('dns.query; content:"evil"; startswith; content:!"good"; content:".test"; distance:0; endswith;',
     "evil-host.test", "evil.good.test"),
    ('dns.query; content:".test"; endswith; pcre:"/^[a-f0-9]{8}\\./";', "deadbeef.test", "deadbeefs.test"),
    ('dns.query; content:"ab"; content:"cd"; distance:1; within:3;', "ab.cd.test", "abcd.test"),
    ('dns.query; content:"abc"; content:"xy"; within:4;', "abcxy.test", "xyabc.test"),
    ('dns.query; content:".portmap."; pcre:"/^(?:com|io)/Ri";', "www.portmap.io", "io.portmap.net"),
    ('dns.query; content:"|62|ad.test"; isdataat:!1,relative;', "bad.test", "bad.tester"),
])
def test_a_rule_matches_the_names_it_describes_and_no_others(body, hit, miss):
    rules = _rule(1, body)
    assert _matched(rules, {"dns.query": hit}) == [1]
    assert _matched(rules, {"dns.query": miss}) == []


def test_every_part_of_a_certificate_rule_must_match_the_same_certificate():
    rules = _rule(2, 'tls.cert_subject; content:"CN=c2.test"; tls.cert_issuer; content:"O=Evil CA";', proto="tls")
    assert _matched(rules, {"tls.cert_subject": "C=US, CN=c2.test", "tls.cert_issuer": "O=Evil CA"}) == [2]
    assert _matched(rules, {"tls.cert_subject": "C=US, CN=c2.test", "tls.cert_issuer": "O=Good CA"}) == []


def test_rules_that_need_more_than_names_are_counted_and_not_half_run():
    text = "\n".join([
        _rule(3, 'dns.query; content:"bad.test"; flowbits:set,x;'),
        _rule(4, 'content:"bad.test";'),  # raw packet bytes
        _rule(5, 'dns.query; content:"bad.test"; threshold:type threshold, track by_src, count 5, seconds 60;'),
        _rule(6, 'dns.query; content:"bad.test"; noalert;'),
        _rule(7, 'dns.query; content:"bad.test"; pcre:"/(?<=unclosed/";'),
        _rule(8, 'dns.query; content:"bad.test"; threshold:type limit, track by_src, count 1, seconds 60;'),
        "# " + _rule(9, 'dns.query; content:"bad.test";'),  # switched off by its authors
    ])
    rules, not_run = parse_rules(text)
    assert ([r.sid for r in rules], not_run) == ([8], 5)


def test_a_slow_regular_expression_cannot_stall_the_analysis():
    rules = _rule(10, 'dns.query; content:"a"; pcre:"/^(a+)+$/";')
    assert _matched(rules, {"dns.query": "a" * 200 + "!"}) == []  # returns, instead of backtracking for years


def _archive(text: str) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in (("rules/emerging-dns.rules", text.encode()), ("rules/LICENSE", b"BSD")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


@pytest.fixture
def rule_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "PCAP_STORAGE_DIR", tmp_path)
    monkeypatch.setattr(settings, "PCAP_DETECTION_RULES_ENABLED", True)
    monkeypatch.setattr(detection_rules, "MIN_RULES", 1)
    return detection_rules.rule_file().parent


def test_a_good_download_is_kept_when_a_later_one_is_broken(rule_dir, monkeypatch):
    good = _rule(11, 'dns.query; content:"bad.test";')
    monkeypatch.setattr(detection_rules, "_download_bytes", lambda url: _archive(good))
    assert detection_rules.refresh_rules() == "updated"
    assert good in detection_rules.rule_file().read_text()
    assert detection_rules.refresh_rules() == "current"  # not asked again the same day

    for broken in (b"<html>not an archive</html>", _archive("# nothing here")):
        (rule_dir / "et-open.json").unlink()
        monkeypatch.setattr(detection_rules, "_download_bytes", lambda url, data=broken: data)
        assert detection_rules.refresh_rules() == "failed"
        assert good in detection_rules.rule_file().read_text()
    assert json.loads((rule_dir / "et-open.json").read_text())["error"]


def test_nothing_is_downloaded_or_matched_when_switched_off(rule_dir, monkeypatch):
    monkeypatch.setattr(settings, "PCAP_DETECTION_RULES_ENABLED", False)
    monkeypatch.setattr(detection_rules, "_download_bytes", lambda url: pytest.fail("downloaded"))
    assert detection_rules.refresh_rules() == "disabled"
    assert detection_rules.load_rules() is None
    assert detection_rules.source_record() is None


def test_status_says_when_the_rules_have_not_arrived(rule_dir):
    assert "not downloaded" in detection_rules.source_record()["unavailable"].lower()


def _alerts(run_id):
    with get_sync_session() as session:
        rows = session.execute(select(PcapDetections).where(
            PcapDetections.run_id == run_id, PcapDetections.detection_type == "signature_alert",
            PcapDetections.category == "rule_match").order_by(PcapDetections.signature_id))
        score = session.execute(select(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id)).scalar_one()
        return rows.scalars().all(), score


def test_a_certificate_alert_names_the_certificate_and_one_connection_is_counted_once(tmp_path, monkeypatch):
    der = make_cert(cn="c2cert.test", sans=("c2cert.test",))
    der = der[0] if isinstance(der, tuple) else der
    visit = _conversation(50201, 443, tls_client_hello_record("front.example.test"), tls_certificate_record(der), split=1400)
    evidence_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(visit))
    monkeypatch.setattr(settings, "PCAP_DETECTION_RULES_ENABLED", True)
    rule_file = detection_rules.rule_file()
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    rule_file.write_text("\n".join([
        _rule(2000003, 'tls.cert_subject; content:"CN=c2cert.test";', msg="Bad certificate", proto="tls"),
        _rule(2000004, 'tls.sni; content:"front.example.test"; bsize:18;', msg="Server name", proto="tls"),
    ]))

    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    pcap_analysis_score_severity(evidence_id, run_id=run_id)

    alerts, _score = _alerts(run_id)
    assert [(a.signature_id, a.details["name"], a.details["seen"]) for a in alerts] == [
        ("2000003", "CN=c2cert.test", 1), ("2000004", "front.example.test", 1)]


def test_a_capture_raises_alerts_for_listed_names_and_the_operators_own_rules(tmp_path, monkeypatch):
    lookup = build_custom_udp_packet("192.168.5.10", "192.168.5.1", 40000, 53, _dns_query(b"c2.bad.test"))
    hello = _conversation(50200, 443, tls_client_hello_record("drop.bad.test"), b"")
    evidence_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([lookup, lookup, *hello]))
    monkeypatch.setattr(settings, "PCAP_DETECTION_RULES_ENABLED", True)
    rule_file = detection_rules.rule_file()
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    rule_file.write_text("\n".join([
        _rule(2000001, 'dns.query; content:"c2.bad.test"; bsize:11;', msg="Known C2 lookup"),
        _rule(2000002, 'tls.sni; content:".bad.test"; endswith;', msg="Informational name", severity="Informational",
              proto="tls"),
    ]))
    (rule_file.parent / "custom.rules").write_text(
        _rule(1000001, 'dns.query; content:"bad.test"; endswith;', msg="My own rule", severity=""))

    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    pcap_analysis_score_severity(evidence_id, run_id=run_id)
    compute_severity(evidence_id, run_id)  # scoring again must not double the alerts

    alerts, score = _alerts(run_id)
    assert [(a.signature_id, a.severity, a.signature, a.src_ip and str(a.src_ip)) for a in alerts] == [
        ("1000001", "low", "My own rule", "192.168.5.10"),
        ("2000001", "high", "Known C2 lookup", "192.168.5.10"),
        ("2000002", "info", "Informational name", "192.168.5.10"),
    ]
    with get_sync_session() as session:  # the API pages newest first, so the worst must be saved last
        paged = session.execute(select(PcapDetections.severity).where(PcapDetections.run_id == run_id)
                                .order_by(PcapDetections.id.desc())).scalars().all()
    assert paged == ["high", "low", "info"]
    known = alerts[1]
    assert known.details == {"name": "c2.bad.test", "seen": 2, "classtype": "trojan-activity"}
    assert str(known.dst_ip) == "192.168.5.1" and known.detected_at is not None
    assert score.overall_severity == "high"
    assert all(factor["severity"] != "info" for factor in score.top_risk_factors)


@pytest.mark.asyncio
async def test_the_detections_list_can_be_filtered_to_informational_alerts(tmp_path, monkeypatch):
    lookup = build_custom_udp_packet("192.168.5.10", "192.168.5.1", 40000, 53, _dns_query(b"chat.example.test"))
    evidence_id, inv_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([lookup]))
    monkeypatch.setattr(settings, "PCAP_DETECTION_RULES_ENABLED", True)
    rule_file = detection_rules.rule_file()
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    rule_file.write_text(_rule(2000005, 'dns.query; content:"chat.example.test";', severity="Informational"))
    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    pcap_analysis_score_severity(evidence_id, run_id=run_id)

    async with _client(**_read_auth(monkeypatch)) as client:
        response = await client.get(f"/api/v1/investigations/{inv_id}/analysis/{run_id}/collections/detections",
                                    params={"severity": "info"})

    assert response.status_code == 200
    assert [d["signature_id"] for d in response.json()["items"]] == ["2000005"]


def test_a_broken_line_costs_only_that_rule():
    deep = "(" * 3000 + "a" + ")" * 3000
    text = "\n".join([
        _rule(20, f'dns.query; content:"a"; pcre:"/{deep}/";'),
        'alert dns any any -> any any (msg:"no final semicolon"; dns.query; content:"bad.test"; sid:21; endswith)',
        'alert dns any any -> any any (msg:"junk"; dns.query; content:"bad.test"; sid:22; ' + "x" * 80_000 + ";)",
        _rule(23, 'dns.query; content:"bad.test";'),
    ])
    rules, not_run = parse_rules(text)
    assert ([r.sid for r in rules], not_run) == ([23], 3)


def test_the_operators_rule_replaces_a_downloaded_one_and_an_unreadable_file_is_skipped(rule_dir):
    rule_dir.mkdir(parents=True)
    detection_rules.rule_file().write_text(_rule(30, 'dns.query; content:"evil.test";'))
    custom = rule_dir / "custom.rules"
    custom.write_text(_rule(30, 'dns.query; content:"other.test";'))
    loaded = detection_rules.load_rules()
    assert loaded.size == 1 and loaded.match({"dns.query": "evil.test"}) == []
    assert [r.sid for r in loaded.match({"dns.query": "other.test"})] == [30]

    custom.unlink()
    custom.symlink_to(rule_dir)  # reading it raises OSError, whoever runs the test
    detection_rules._parsed.cache_clear()
    assert detection_rules._parsed(((str(detection_rules.rule_file()), 0), (str(custom), 0))).size == 1


@pytest.mark.parametrize("number, written", [
    (0xC55ACC01BDA75BDA, "00:C5:5A:CC:01:BD:A7:5B:DA"), (0x1F2E, "1F:2E"), (0x5, "05"),
])
def test_certificate_serials_are_written_the_way_rules_spell_them(number, written):
    assert heuristics._serial(format(number, "x")) == written
    assert heuristics._serial(written) == written


def test_a_long_certificate_name_keeps_its_common_name_and_attribute_names():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(oid, value) for oid, value in (
        (NameOID.ORGANIZATION_NAME, "o" * 64), (NameOID.ORGANIZATIONAL_UNIT_NAME, "u" * 64),
        (NameOID.EMAIL_ADDRESS, "a@evil.test"), (NameOID.SERIAL_NUMBER, "42"), (NameOID.COMMON_NAME, "evil.test"))])
    start = datetime(2024, 1, 1, tzinfo=timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(start).not_valid_after(start + timedelta(days=30))
            .sign(key, hashes.SHA256()))
    parsed = certs.parse_chain(cert.public_bytes(serialization.Encoding.DER).hex())
    for part in ("subject_dn", "issuer_dn"):
        assert parsed[part].endswith("emailAddress=a@evil.test, serialNumber=42, CN=evil.test")


def test_one_busy_rule_does_not_push_the_others_off_the_list(tmp_path, monkeypatch):
    packets = [build_custom_udp_packet(f"192.168.5.{host}", "192.168.5.1", 40000, 53, _dns_query(b"busy.test"))
               for host in (10, 11, 12)]
    packets.append(build_custom_udp_packet("192.168.5.10", "192.168.5.1", 40001, 53, _dns_query(b"rare.test")))
    evidence_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(packets))
    monkeypatch.setattr(settings, "PCAP_DETECTION_RULES_ENABLED", True)
    monkeypatch.setattr(heuristics, "MAX_RULE_ALERTS", 2)
    rule_file = detection_rules.rule_file()
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    rule_file.write_text(_rule(40, 'dns.query; content:"busy.test";') + "\n" + _rule(41, 'dns.query; content:"rare.test";'))
    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    pcap_analysis_score_severity(evidence_id, run_id=run_id)

    alerts, _score = _alerts(run_id)
    assert sorted(a.signature_id for a in alerts if a.signature_id) == ["40", "41"]
