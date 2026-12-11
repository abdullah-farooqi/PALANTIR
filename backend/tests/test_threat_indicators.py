"""Known-bad TLS fingerprints, certificates, domains and file hashes: matched offline from public lists.

The sample rows below follow the real abuse.ch exports (layouts checked on 2026-12-10).
"""

import hashlib
import json
import os
import random
import shutil
from datetime import datetime, timezone

import httpx
import pytest
import respx

from core.config import settings
from core.database import get_sync_session
from models.pcap_analysis import PcapArtifacts, PcapFlows, PcapIocs
from services import threat_feeds
from services.threat_indicators import Entries, Indicators
from services.threat_feeds import (
    CUSTOM_FILE, FEEDS, feed_dir, load_feeds, load_indicators, match_address, match_file, parse_custom, parse_sslbl_certs,
    parse_sslbl_ja3, parse_threatfox, parse_urlhaus, refresh_feeds, source_records,
)
from tests.test_pcap_detections import _score
from workers.pcap import certs
from workers.pcap.detections import _match_blocklists

KEY = "k" * 48
JA3_DRIDEX = "b386946a5a44d1ddcc843bc75336dfce"
JA3_ADWARE = "8991a387e4cc841740f25d6f5139f92d"
JA3_OTHER = "00" * 16
SHA1_BAD = "50651a66977ae38a8f2c99440d2d80d11f691eb4"
SHA256_BAD = "ab" * 32

SSLBL_JA3 = (
    "################################################################\n# abuse.ch Suricata JA3 Fingerprint Blacklist (CSV)\n#\n"
    "# ja3_md5,Firstseen,Lastseen,Listingreason\n"
    f"{JA3_DRIDEX},2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex\n"
    f"{JA3_ADWARE},2017-07-14 19:02:03,2019-07-28 00:34:38,Adware\n"
    "not-a-hash,2017-07-14 19:02:03,2019-07-28 00:34:38,Dridex\n"
    "\n# END (2) entries\n"
)
SSLBL_CERTS = (
    "# abuse.ch SSLBL SSL Certificate Blacklist (SHA1 Fingerprints)\n# Listingdate,SHA1,Listingreason\n"
    f"2026-12-02 10:33:06,{SHA1_BAD},PureRAT C&C\n"
    "2026-12-02 10:11:08,91AD53A1FA3F5F3674D227A2382ED24520A45D77,OffLoader C&C\n"
    "2026-12-02 10:11:08,tooshort,OffLoader C&C\n"
)
FOX_ROW = '"2026-12-10 17:28:11", "{id}", "{value}", "{kind}", "{threat}", "win.vidar", "None", "Vidar", "", "{conf}", "False", "None", "vidar", "0", "crep1x"\n'
FOX_HEAD = ('# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable",'
            '"last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"\n')


def fox(*rows):
    return FOX_HEAD + "".join(FOX_ROW.format(id=i, value=v, kind=k, threat=t, conf=c) for i, (v, k, t, c) in enumerate(rows))


THREATFOX = fox(
    ("j.belandafc.org", "domain", "botnet_cc", 100), ("cdn.stage.example-bad.net", "domain", "payload_delivery", 75),
    ("low-confidence.example", "domain", "botnet_cc", 50), ("duckdns.org", "domain", "botnet_cc", 100),
    ("com", "domain", "botnet_cc", 100), ("89.169.12.130:80", "ip:port", "botnet_cc", 100), ("89.169.12.131:443", "ip:port", "botnet_cc", 50),
    ("[2001:db8::7]:8443", "ip:port", "botnet_cc", 90), ("10.0.0.9:80", "ip:port", "botnet_cc", 100), (SHA256_BAD, "sha256_hash", "payload", 100),
    ("a" * 32, "md5_hash", "payload", 100), ("http://x.example/a", "url", "payload_delivery", 100),
)
URLHAUS = (
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    '"1","2026-12-10 17:47:07","http://36.89.252.178:44519/i","online","2026-12-10 17:47:07","malware_download","Mozi","https://urlhaus.abuse.ch/url/1/","a"\n'
    '"2","2026-12-10 17:47:07","https://raw.githubusercontent.com/someone/repo/main/x.sh","online","","malware_download","None","https://urlhaus.abuse.ch/url/2/","a"\n'
    '"3","2026-12-10 17:47:07","http://[2001:db8::9]:80/x","offline","","malware_download","None","https://urlhaus.abuse.ch/url/3/","a"\n'
    '"4","2026-12-10 17:47:07","http://10.1.1.1/x","online","","malware_download","None","https://urlhaus.abuse.ch/url/4/","a"\n'
)
BODIES = {"sslbl_ja3": SSLBL_JA3, "sslbl_certs": SSLBL_CERTS, "threatfox": THREATFOX, "urlhaus": URLHAUS}


@pytest.fixture
def feeds_on(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "PCAP_STORAGE_DIR", tmp_path)
    monkeypatch.setattr(settings, "PCAP_THREAT_FEEDS_ENABLED", True)
    monkeypatch.setattr(settings, "MALWAREBAZAAR_API_KEY", "")  # a test never uses the real key
    threat_feeds._parsed.cache_clear()
    return tmp_path


def put(name, text):
    feed_dir().mkdir(parents=True, exist_ok=True)
    (feed_dir() / name).write_text(text, encoding="utf-8")


# ── parsers, on the real layouts ─────────────────────────────────────────

def test_the_ja3_list_maps_each_hash_to_its_family_and_skips_notes_and_junk():
    assert parse_sslbl_ja3(SSLBL_JA3).values == {"ja3": {JA3_DRIDEX: "Dridex", JA3_ADWARE: "Adware"}}


def test_the_certificate_list_maps_each_sha1_to_why_it_is_listed_in_lower_case():
    assert parse_sslbl_certs(SSLBL_CERTS).values == {"cert_sha1": {SHA1_BAD: "PureRAT C&C", "91ad53a1fa3f5f3674d227a2382ed24520a45d77": "OffLoader C&C"}}


def test_threatfox_keeps_only_confident_entries_and_reads_ports_ipv6_and_hashes():
    entries = parse_threatfox(THREATFOX)
    nets = {str(n): ref for n, ref in entries.networks}
    assert set(nets) == {"89.169.12.130/32", "2001:db8::7/128", "10.0.0.9/32"}  # 89.169.12.131 is confidence 50
    assert nets["89.169.12.130/32"] == "Vidar botnet_cc, port 80"
    assert set(entries.values["domain"]) == {"j.belandafc.org", "cdn.stage.example-bad.net"}  # low confidence, a shared parent and a bare suffix are left out
    assert entries.values["domain"]["j.belandafc.org"] == "Vidar botnet_cc"
    assert entries.values["sha256"] == {SHA256_BAD: "Vidar payload"}


def test_urlhaus_gives_addresses_only_never_the_host_names_of_urls():
    entries = parse_urlhaus(URLHAUS)
    assert {str(n) for n, _ref in entries.networks} == {"36.89.252.178/32", "2001:db8::9/128", "10.1.1.1/32"}  # raw.githubusercontent.com hosts 21,000 listed URLs
    assert entries.values == {}


def test_a_listed_address_matches_through_the_existing_address_path_with_the_family_in_the_text(feeds_on):
    put("threatfox.list", THREATFOX)
    feeds = load_feeds()
    hit = match_address("89.169.12.130", feeds)
    assert hit and "abuse.ch ThreatFox" in hit[0]["description"] and "Vidar botnet_cc" in hit[0]["description"]
    assert match_address("89.169.12.131", feeds) == [] and match_address("10.0.0.9", feeds) == []  # low confidence; private


def test_the_custom_file_takes_every_kind_and_skips_bad_lines():
    entries = parse_custom(
        "# type,value,label\nja3,%s,Test bot\nja3s,%s,Test server\nja4,t13d1516h2_8daaf6152771_b186095e22b6,Test client\n"
        "cert_sha1,%s,Test cert\ndomain,Evil.Example.,Test domain\nsha256,%s,Test file\nip,203.0.113.50,Test C2\nip,not-an-ip,x\nbogus,1,2\nja3,short,x\n"
        % (JA3_OTHER, "11" * 16, SHA1_BAD, SHA256_BAD))
    assert entries.values["ja3"] == {JA3_OTHER: "Test bot"} and entries.values["ja3s"] == {"11" * 16: "Test server"}
    assert entries.values["ja4"] == {"t13d1516h2_8daaf6152771_b186095e22b6": "Test client"}
    assert entries.values["cert_sha1"] == {SHA1_BAD: "Test cert"} and entries.values["domain"] == {"evil.example": "Test domain"}
    assert entries.values["sha256"] == {SHA256_BAD: "Test file"} and [str(n) for n, _ in entries.networks] == ["203.0.113.50/32"]


@pytest.mark.parametrize("parse", [parse_sslbl_ja3, parse_sslbl_certs, parse_threatfox, parse_urlhaus, parse_custom])
def test_hostile_input_gives_nothing_and_never_raises(parse):
    rng = random.Random(7)
    blobs = ["", "\x00" * 5000, "," * 100_000, '"' * 9999, "a,\n" * 50_000, "﻿# x\n", "\r\r\r", '"unterminated,\n"', "x" * 2_000_000,
             bytes(rng.randrange(256) for _ in range(20_000)).decode("utf-8", errors="replace"), "ja3,%s,%s\n" % ("a" * 32, "L" * 100_000)]
    for blob in blobs:
        entries = parse(blob)
        assert isinstance(entries.networks, list) and isinstance(entries.values, dict)
    pieces = ['"', ", ", "\\", "\x00", "ja3", "domain", "a" * 32, "1.2.3.4:5", "[::1]:80", "[", "]", "\n"]
    for _ in range(60):
        parse("".join(rng.choice(pieces) for _ in range(rng.randrange(1, 30))) * rng.randrange(1, 5))


# ── domain rules ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("name,hit", [
    ("j.belandafc.org", True), ("J.BELANDAFC.ORG.", True), ("a.b.j.belandafc.org", True),  # case, trailing dot, a subdomain of a listed name
    ("belandafc.org", False), ("org", False), ("xj.belandafc.org", False), ("j.belandafc.org.evil.net", False),  # parents and look-alikes are not listed
    ("", False), ("1.2.3.4", False), ("a" * 300, False), ("duckdns.org", False), ("anything.duckdns.org", False),
])
def test_domain_matching_covers_the_name_and_its_subdomains_and_nothing_near_it(feeds_on, name, hit):
    put("threatfox.list", THREATFOX)
    found = load_indicators().lookup_domain(name)
    assert bool(found) is hit
    if hit:
        assert found[0] == "j.belandafc.org" and "Vidar" in found[2]


# ── keys, refreshing, caching ────────────────────────────────────────────

def _mock_all(mock):
    for feed in FEEDS:
        for url in feed.urls:
            mock.get(url.replace("{key}", KEY)).respond(200, text=BODIES.get(feed.kind, ""))


def test_the_keyed_lists_wait_for_a_key_and_are_never_requested_without_one(feeds_on):
    with respx.mock(assert_all_called=False) as mock:
        _mock_all(mock)
        outcome = refresh_feeds()
        keyed = [str(call.request.url) for call in mock.calls if "api.abuse.ch" in str(call.request.url)]
    assert keyed == [] and outcome["threatfox"] == outcome["urlhaus"] == "no_key"
    assert {f.key for f, _s, _i in load_feeds()}.isdisjoint({"threatfox", "urlhaus"})


def test_with_a_key_the_lists_download_and_the_key_stays_out_of_every_file_and_message(feeds_on, monkeypatch, caplog):
    monkeypatch.setattr(settings, "MALWAREBAZAAR_API_KEY", KEY)
    with respx.mock(assert_all_called=False) as mock:
        _mock_all(mock)
        assert refresh_feeds()["threatfox"] == "updated"
        assert any(KEY in str(call.request.url) for call in mock.calls)  # the key travels only in the abuse.ch request itself
    assert {f.key for f, _s, _i in load_feeds()} >= {"threatfox", "urlhaus"}
    later = datetime.now(timezone.utc).replace(year=2099)  # a failing download must not copy its address, which holds the key, anywhere
    with respx.mock(assert_all_called=False) as mock:
        for feed in FEEDS:
            for url in feed.urls:
                mock.get(url.replace("{key}", KEY)).mock(side_effect=httpx.ConnectError(f"cannot reach https://x/v2/files/exports/{KEY}/recent.csv"))
        assert refresh_feeds(later)["threatfox"] == "failed"
    blob = " ".join(p.read_text(errors="replace") for p in feed_dir().iterdir() if p.suffix == ".json") + caplog.text
    assert KEY not in blob and "<key>" in blob


def test_a_download_that_looks_like_an_error_page_never_replaces_a_good_list(feeds_on, monkeypatch):
    monkeypatch.setattr(settings, "MALWAREBAZAAR_API_KEY", KEY)
    with respx.mock(assert_all_called=False) as mock:
        _mock_all(mock)
        refresh_feeds()
    good = (feed_dir() / "threatfox.list").read_text()
    with respx.mock(assert_all_called=False) as mock:
        for feed in FEEDS:
            for url in feed.urls:
                mock.get(url.replace("{key}", KEY)).respond(200, text="410 Gone: legacy file exports are no longer available\n")
        outcome = refresh_feeds(datetime.now(timezone.utc).replace(year=2099))
    assert outcome["threatfox"] == "failed" and (feed_dir() / "threatfox.list").read_text() == good


def test_a_download_that_is_too_slow_or_too_large_is_abandoned_and_the_last_good_copy_stays(feeds_on, monkeypatch):
    monkeypatch.setattr(settings, "MALWAREBAZAAR_API_KEY", KEY)
    with respx.mock(assert_all_called=False) as mock:
        _mock_all(mock)
        refresh_feeds()
    good = (feed_dir() / "threatfox.list").read_text()
    for limit, value, why in (("MAX_SECONDS", -1, "too slow"), ("MAX_BYTES", 10, "size limit")):
        monkeypatch.setattr(threat_feeds, limit, value)
        with respx.mock(assert_all_called=False) as mock:
            _mock_all(mock)
            outcome = refresh_feeds(datetime.now(timezone.utc).replace(year=2090 + (limit == "MAX_BYTES")))
        assert outcome["threatfox"] == "failed" and why in json.loads((feed_dir() / "threatfox.json").read_text())["error"]
        assert (feed_dir() / "threatfox.list").read_text() == good


def test_lists_are_parsed_again_only_when_the_file_changes(feeds_on, monkeypatch):
    put("threatfox.list", THREATFOX)
    calls = []
    original = threat_feeds._PARSERS["threatfox"]
    monkeypatch.setitem(threat_feeds._PARSERS, "threatfox", lambda text: calls.append(1) or original(text))
    for _ in range(3):
        load_feeds()
        load_indicators()
    assert len(calls) == 1
    put("threatfox.list", THREATFOX + fox(("new.example-bad.net", "domain", "botnet_cc", 100)))
    stat = os.stat(feed_dir() / "threatfox.list")
    os.utime(feed_dir() / "threatfox.list", ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000))
    assert load_indicators().lookup_domain("new.example-bad.net") and len(calls) == 2


def test_with_the_feature_off_nothing_is_loaded(feeds_on, monkeypatch):
    put("threatfox.list", THREATFOX)
    monkeypatch.setattr(settings, "PCAP_THREAT_FEEDS_ENABLED", False)
    assert load_feeds() == [] and load_indicators().lookup_domain("j.belandafc.org") is None


# ── the certificate's own fingerprint ────────────────────────────────────

def test_the_certificate_reading_includes_its_sha1_fingerprint():
    from tests import l7synth
    der = l7synth.make_cert("fp.example.com", ("fp.example.com",))
    assert certs.parse_chain(der.hex())["sha1"] == hashlib.sha1(der).hexdigest()  # noqa: S324  the list we match against is SHA-1


# ── scoring ──────────────────────────────────────────────────────────────

def _flow(ev, run, client="10.0.0.5", server="203.0.113.9", port=443):
    now = datetime.now(timezone.utc)
    return PcapFlows(run_id=run, evidence_id=ev, src_ip=client, dst_ip=server, src_port=50000, dst_port=port, protocol="tcp",
                     flow_key=f"{client}:50000-{server}:{port}-tcp", packet_count=10, byte_count=1000, first_seen=now, last_seen=now, bidirectional=True)


def _artifact(ev, run, kind, meta, flow_id=None):
    return PcapArtifacts(run_id=run, evidence_id=ev, artifact_type=kind, source_protocol="tls", is_complete=True, metadata_json=meta, flow_id=flow_id)


def with_flow(ev, run, kind, meta, **where):
    flow = _flow(ev, run, **where)
    with get_sync_session() as session:
        session.add(flow)
        session.commit()
        flow_id = flow.id
    return _artifact(ev, run, kind, meta, flow_id)


def scored(tmp_path, monkeypatch, build, *, lists=()):
    monkeypatch.setattr(settings, "PCAP_THREAT_FEEDS_ENABLED", True)
    monkeypatch.setattr(settings, "MALWAREBAZAAR_API_KEY", "")
    threat_feeds._parsed.cache_clear()

    def rows(ev, run):
        for name, text in lists:
            put(name, text)
        return build(ev, run)

    run, (score, found) = _score(tmp_path, monkeypatch, rows)
    return run, score, found


def test_a_client_fingerprint_listed_for_a_named_family_is_a_medium_lead_that_names_it_and_the_hosts(tmp_path, monkeypatch):
    _run, score, found = scored(tmp_path, monkeypatch, lambda ev, run: [with_flow(ev, run, "tls_ja3", {"ja3_hash": JA3_DRIDEX})], lists=[("sslbl_ja3.list", SSLBL_JA3)])
    assert found == [("known_bad_tls_fingerprint", "medium")]
    assert float(score.overall_score) == 4.0
    title = score.top_risk_factors[0]["title"]
    assert "Dridex" in title and "10.0.0.5" in title and "203.0.113.9" in title and "JA3" in title
    assert sum(f["points"] for f in score.top_risk_factors) == round(float(score.overall_score) * 10)


def test_a_fingerprint_listed_only_as_adware_is_a_low_lead_that_adds_no_points(tmp_path, monkeypatch):
    _run, score, found = scored(tmp_path, monkeypatch, lambda ev, run: [with_flow(ev, run, "tls_ja3", {"ja3_hash": JA3_ADWARE})], lists=[("sslbl_ja3.list", SSLBL_JA3)])
    assert found == [("known_bad_tls_fingerprint", "low")] and float(score.overall_score) == 0.0


def test_an_unlisted_fingerprint_is_silent(tmp_path, monkeypatch):
    _run, _score_row, found = scored(tmp_path, monkeypatch, lambda ev, run: [with_flow(ev, run, "tls_ja3", {"ja3_hash": JA3_OTHER})], lists=[("sslbl_ja3.list", SSLBL_JA3)])
    assert found == []


def test_a_listed_fingerprint_talking_to_a_listed_address_is_high_and_says_so(tmp_path, monkeypatch):
    def build(ev, run):
        listed = PcapIocs(run_id=run, evidence_id=ev, ioc_type="ipv4", ioc_value="203.0.113.9", occurrence_count=1, context={}, is_allowlisted=False,
                          threat_intel_match={"providers": [{"provider": "T", "description": "listed", "network": "203.0.113.0/24"}], "description": "listed"})
        return [listed, with_flow(ev, run, "tls_ja3", {"ja3_hash": JA3_DRIDEX})]
    _run, score, found = scored(tmp_path, monkeypatch, build, lists=[("sslbl_ja3.list", SSLBL_JA3)])
    assert ("known_bad_tls_fingerprint", "high") in found and float(score.overall_score) >= 7.0
    assert any("also on a threat list" in f["title"] for f in score.top_risk_factors)


def test_server_and_client_hello_fingerprints_from_the_custom_file_are_matched_too(tmp_path, monkeypatch):
    custom = f"ja3s,{'11' * 16},Test server\nja4,t13d1516h2_8daaf6152771_b186095e22b6,Test client\n"

    def build(ev, run):
        return [with_flow(ev, run, "tls_ja3s", {"ja3s_hash": "11" * 16}),
                with_flow(ev, run, "tls_ja4", {"ja4": "t13d1516h2_8daaf6152771_b186095e22b6"}, client="10.0.0.6")]
    _run, _score_row, found = scored(tmp_path, monkeypatch, build, lists=[(CUSTOM_FILE, custom)])
    assert found == [("known_bad_tls_fingerprint", "medium")] * 2


def test_a_listed_certificate_is_high_and_names_the_server_and_the_reason(tmp_path, monkeypatch):
    meta = {"server": "203.0.113.9", "sni": "c2.example", "subject": "c2.example", "sha1": SHA1_BAD, "serial": "1", "dns_names": ["c2.example"]}
    _run, score, found = scored(tmp_path, monkeypatch, lambda ev, run: [_artifact(ev, run, "tls_certificate", meta)], lists=[("sslbl_certs.list", SSLBL_CERTS)])
    assert ("known_bad_certificate", "high") in found and float(score.overall_score) >= 7.0
    assert any("PureRAT C&C" in f["title"] and "203.0.113.9" in f["title"] for f in score.top_risk_factors)


def test_the_same_fingerprint_on_many_connections_is_capped_and_one_finding_per_pair(tmp_path, monkeypatch):
    def build(ev, run):
        same = [_artifact(ev, run, "tls_ja3", {"ja3_hash": JA3_DRIDEX}) for _ in range(30)]  # no flow: one finding however often
        return same + [with_flow(ev, run, "tls_ja3", {"ja3_hash": JA3_DRIDEX}, client=f"10.0.{n // 250}.{n % 250 + 1}") for n in range(70)]
    _run, _score_row, found = scored(tmp_path, monkeypatch, build, lists=[("sslbl_ja3.list", SSLBL_JA3)])
    assert len(found) == 50 and {c for c, _s in found} == {"known_bad_tls_fingerprint"}


@pytest.mark.parametrize("meta", [{}, {"ja3_hash": None}, {"ja3_hash": 5}, {"ja3_hash": ["x"]}, {"ja3_hash": "A" * 5000}, {"sha1": {"a": 1}}])
def test_odd_artifact_metadata_costs_that_record_and_never_the_scoring(tmp_path, monkeypatch, meta):
    def build(ev, run):
        return [_artifact(ev, run, "tls_ja3", meta), _artifact(ev, run, "tls_certificate", meta), with_flow(ev, run, "tls_ja3", {"ja3_hash": JA3_DRIDEX})]
    _run, _score_row, found = scored(tmp_path, monkeypatch, build, lists=[("sslbl_ja3.list", SSLBL_JA3), ("sslbl_certs.list", SSLBL_CERTS)])
    assert ("known_bad_tls_fingerprint", "medium") in found


def _iocs(kind, *values):
    def build(ev, run):
        with get_sync_session() as session:
            session.add_all([PcapIocs(run_id=run, evidence_id=ev, ioc_type=kind, ioc_value=v, occurrence_count=1, context={"source": "tls_sni"}, is_allowlisted=False)
                             for v in values])
            session.commit()
        _match_blocklists(run, load_feeds(), load_indicators())
        return []
    return build


def test_a_listed_domain_is_medium_and_a_listed_command_server_name_is_high(tmp_path, monkeypatch):
    build = _iocs("domain", "j.belandafc.org", "cdn.stage.example-bad.net", "www.example.com")
    _run, score, found = scored(tmp_path, monkeypatch, build, lists=[("threatfox.list", THREATFOX)])
    assert sorted(found) == [("known_bad_domain", "high"), ("known_bad_domain", "medium")]
    titles = " ".join(f["title"] for f in score.top_risk_factors)
    assert "threat list: j.belandafc.org" in titles and "threat list: www.example.com" not in titles


def test_a_listed_file_hash_from_the_lists_is_known_malware(tmp_path, monkeypatch):
    _run, _score_row, found = scored(tmp_path, monkeypatch, _iocs("sha256", SHA256_BAD), lists=[("threatfox.list", THREATFOX)])
    assert found == [("known_malware", "high")]


def _sized_files(*files):
    """sha256 IOCs that point at an artifact of a known size, like the real pipeline writes them."""
    def build(ev, run):
        with get_sync_session() as session:
            for sha, size in files:
                art = PcapArtifacts(run_id=run, evidence_id=ev, artifact_type="http_response", source_protocol="http", is_complete=True,
                                    metadata_json={}, size_bytes=size, sha256=sha)
                session.add(art)
                session.flush()
                session.add(PcapIocs(run_id=run, evidence_id=ev, ioc_type="sha256", ioc_value=sha, occurrence_count=1, artifact_id=art.id,
                                     context={"source": "artifact"}, is_allowlisted=False))
            session.commit()
        _match_blocklists(run, load_feeds(), load_indicators())
        return []
    return build


def test_a_listed_hash_on_a_tiny_file_is_a_note_not_a_malware_verdict(tmp_path, monkeypatch):
    # Found live: ThreatFox lists the hash of the stock 404 page of Python's http.server (335 bytes). Any machine that got that page scored HIGH.
    _run, score, found = scored(tmp_path, monkeypatch, _sized_files((SHA256_BAD, 335)), lists=[("threatfox.list", THREATFOX)])
    assert found == [("known_malware", "low")] and float(score.overall_score) == 0.0
    assert not score.top_risk_factors or all("Known malware" not in f["title"] for f in score.top_risk_factors)


def test_a_listed_hash_on_a_real_sized_file_is_still_high(tmp_path, monkeypatch):
    _run, _score_row, found = scored(tmp_path, monkeypatch, _sized_files((SHA256_BAD, 48_000)), lists=[("threatfox.list", THREATFOX)])
    assert found == [("known_malware", "high")]


def test_the_size_rule_leaves_the_built_in_test_file_and_the_operators_own_list_alone(tmp_path, monkeypatch):
    from services.threat_feeds import TEST_FILES
    eicar = next(iter(TEST_FILES))
    _run, _s, found = scored(tmp_path, monkeypatch, _sized_files((eicar, 68)))
    assert found == [("known_malware", "high")]  # 68 bytes, and exactly what the anti-virus test file is
    _run, _s, found = scored(tmp_path, monkeypatch, _sized_files((SHA256_BAD, 120)), lists=[("custom-indicators.csv", f"sha256,{SHA256_BAD},My own sample\n")])
    assert found == [("known_malware", "high")]  # the operator listed it on purpose


def test_match_file_without_a_size_behaves_as_before():
    indicators = Indicators([({"name": "abuse.ch ThreatFox"}, Entries(values={"sha256": {SHA256_BAD: "x payload"}}))])
    assert match_file(SHA256_BAD, indicators)[0]["strong"] is True
    assert match_file(SHA256_BAD, indicators, size=335)[0]["strong"] is False
    assert "335 bytes" in match_file(SHA256_BAD, indicators, size=335)[0]["description"]
    assert match_file(SHA256_BAD, indicators, size=2048)[0]["strong"] is True


def test_the_sources_say_what_each_list_covers_and_which_are_waiting_for_a_key(feeds_on):
    put("sslbl_ja3.list", SSLBL_JA3)
    put("threatfox.list", THREATFOX)
    json.dump({"fetched_at": "2026-12-10T00:00:00+00:00"}, open(feed_dir() / "sslbl_ja3.json", "w"))
    records = source_records(load_feeds(), load_indicators())
    by = {r["name"]: r for r in records}
    assert "TLS client fingerprints (JA3)" in by["abuse.ch SSLBL JA3"]["covers"]
    assert "domains" in by["abuse.ch ThreatFox"]["covers"]
    waiting = [r for r in records if r.get("unavailable")]
    assert {r["name"] for r in waiting} == {"abuse.ch URLhaus"} and "Auth-Key" in waiting[0]["unavailable"]


# ── the whole chain, from packets ────────────────────────────────────────

@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark is not installed")
def test_a_capture_with_a_listed_client_fingerprint_and_a_listed_certificate_is_found_from_the_packets(tmp_path, monkeypatch):
    from sqlalchemy import select

    from models.pcap_analysis import PcapDetections, PcapSeverityScores
    from tests import l7synth
    from tests.test_pcap_forensics import _seed_run
    from tests.test_pcap_pipeline import make_custom_pcap
    from workers.pcap.artifacts import _client_hello_bytes, parse_tls_client_hello
    from workers.pcap_pipeline import (
        pcap_analysis_enrich_iocs, pcap_analysis_extract_iocs, pcap_analysis_parse_capture, pcap_analysis_score_severity,
    )

    hello = l7synth.tls_client_hello_record("c2.example-bad.net")
    ja3 = parse_tls_client_hello(_client_hello_bytes(hello))["ja3_hash"]  # the fingerprint the real reader gives this client
    bad_cert = l7synth.make_cert("c2.example-bad.net", ("c2.example-bad.net",))
    clean_cert = l7synth.make_cert("www.example.com", ("www.example.com",))
    packets = [bytes(p) for p in (
        l7synth.tcp_flow("10.0.0.5", "203.0.113.9", 50001, 443, [("c", hello), ("s", l7synth.tls_certificate_record(bad_cert))])
        + l7synth.tcp_flow("10.0.0.6", "203.0.113.10", 50002, 443, [("c", l7synth.tls_client_hello_record("www.example.com")),
                                                                    ("s", l7synth.tls_certificate_record(clean_cert))]))]
    monkeypatch.setattr(settings, "PCAP_THREAT_FEEDS_ENABLED", True)
    monkeypatch.setattr(settings, "MALWAREBAZAAR_API_KEY", "")
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(packets))
    put(CUSTOM_FILE, f"ja3,{ja3},Test family\ncert_sha1,{hashlib.sha1(bad_cert).hexdigest()},Test C2 certificate\ndomain,c2.example-bad.net,Test C2 domain\n")  # noqa: S324
    threat_feeds._parsed.cache_clear()

    result = pcap_analysis_parse_capture(ev_id, run_id=run_id)
    for stage in (pcap_analysis_extract_iocs, pcap_analysis_enrich_iocs, pcap_analysis_score_severity):
        result = stage(result, run_id=run_id)
    with get_sync_session() as session:
        found = session.execute(select(PcapDetections).where(PcapDetections.run_id == run_id)).scalars().all()
        score = session.execute(select(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id)).scalar_one()
    by = {}
    for d in found:
        by.setdefault(d.category, []).append(d.description)
    assert {"known_bad_tls_fingerprint", "known_bad_certificate", "known_bad_domain"} <= set(by)
    # JA3 hashes extension types, not the name asked for, so both synthetic clients share one fingerprint and both are named, with the family
    assert len(by["known_bad_tls_fingerprint"]) == 2 and all("Test family" in t for t in by["known_bad_tls_fingerprint"])
    assert any("10.0.0.5" in t for t in by["known_bad_tls_fingerprint"]) and any("10.0.0.6" in t for t in by["known_bad_tls_fingerprint"])
    # the certificate and the domain are specific: only the bad server, never the clean one
    assert len(by["known_bad_certificate"]) == 1 and "203.0.113.9" in by["known_bad_certificate"][0] and "Test C2 certificate" in by["known_bad_certificate"][0]
    assert len(by["known_bad_domain"]) == 1 and "c2.example-bad.net" in by["known_bad_domain"][0]
    assert not any("203.0.113.10" in t or "www.example.com" in t for t in by["known_bad_certificate"] + by["known_bad_domain"])
    assert score.overall_severity in ("high", "critical") and float(score.overall_score) >= 7.0
    assert sum(f["points"] for f in score.top_risk_factors) == round(float(score.overall_score) * 10)
