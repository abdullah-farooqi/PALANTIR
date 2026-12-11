"""Free blocklists and optional intel APIs: useful when present, harmless when broken or absent."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest
import respx
from sqlalchemy import select

from core.config import settings
from core.database import get_sync_session
from models.pcap_analysis import PcapAnalysisRuns, PcapIocs, PcapSeverityScores
from services import threat_feeds
from services.threat_feeds import FEEDS, FeedIndex, load_feeds, parse_feed, refresh_feeds
from tests.test_pcap_forensics import _client, _read_auth, _seed_run
from tests.test_pcap_pipeline import build_custom_tcp_packet, make_custom_pcap
from workers.maintenance_tasks import _prune_pcap_evidence
from workers.pcap_pipeline import (
    pcap_analysis_enrich_iocs,
    pcap_analysis_extract_iocs,
    pcap_analysis_parse_capture,
    pcap_analysis_score_severity,
)

LISTED = "93.184.216.34"
SPAMHAUS = "".join(f'{{"cidr":"45.{n}.0.0/16","sblid":"SBL{n}"}}\n' for n in range(30))
SPAMHAUS += '{"cidr":"93.184.216.0/24","sblid":"SBL999"}\n{"type":"metadata","copyright":"(c) Spamhaus"}\n'
NETSET = "# firehol\n10.0.0.0/8\n192.168.0.0/16\n0.0.0.0/0\n" + "".join(f"46.{n}.0.0/16\n" for n in range(30))


@pytest.fixture
def enabled(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "PCAP_STORAGE_DIR", tmp_path)
    monkeypatch.setattr(settings, "PCAP_THREAT_FEEDS_ENABLED", True)
    monkeypatch.setattr(settings, "MALWAREBAZAAR_API_KEY", "")  # these tests are about the free lists; the keyed ones are in test_threat_indicators
    threat_feeds._parsed.cache_clear()


def _free(outcome):
    """The outcomes of the lists that need no key."""
    return {value for name, value in outcome.items() if name not in ("threatfox", "urlhaus")}


def _mock_feeds(mock, spamhaus=SPAMHAUS, netset=NETSET):
    mock.get(FEEDS[0].urls[0]).respond(200, text=spamhaus)
    mock.get(FEEDS[0].urls[1]).respond(200, text="")
    mock.get(FEEDS[1].urls[0]).respond(200, text=netset)
    mock.get(FEEDS[2].urls[0]).respond(200, text="b386946a5a44d1ddcc843bc75336dfce,2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex\n")
    mock.get(FEEDS[3].urls[0]).respond(200, text="2026-12-02 10:33:06,50651a66977ae38a8f2c99440d2d80d11f691eb4,PureRAT C&C\n")
    # the keyed lists are not requested without a key


def test_private_ranges_and_match_everything_entries_never_hit():
    index = FeedIndex(parse_feed(NETSET))
    assert index.lookup("10.1.2.3") is None and index.lookup("192.168.1.1") is None
    assert index.lookup("8.8.8.8") is None  # the 0.0.0.0/0 line was rejected
    assert index.lookup("46.3.9.9") == ("46.3.0.0/16", "")
    assert FeedIndex(parse_feed(SPAMHAUS)).lookup(LISTED) == ("93.184.216.0/24", "SBL999")
    assert parse_feed("<html>error</html>\n") == []


def test_download_is_daily_atomic_and_keeps_the_last_good_copy(enabled):
    now = datetime.now(timezone.utc)
    with respx.mock as mock:
        _mock_feeds(mock)
        assert _free(refresh_feeds(now)) == {"updated"}
        calls = len(mock.calls)
        assert _free(refresh_feeds(now + timedelta(hours=23))) == {"current"}
        assert len(mock.calls) == calls  # Spamhaus asks for at most one download a day
    sizes = {feed.key: index.size for feed, _state, index in load_feeds()}
    for broken in (httpx.ConnectError("offline"), httpx.Response(503), httpx.Response(200, text="<html>nope</html>")):
        later = now + timedelta(days=3, hours=len(str(broken)) % 5 + 2)
        now = later
        with respx.mock(assert_all_called=False) as mock:
            for feed in FEEDS:
                for url in feed.urls:
                    route = mock.get(url)
                    if isinstance(broken, Exception):
                        route.mock(side_effect=broken)
                    else:
                        route.mock(return_value=broken)
            assert _free(refresh_feeds(later)) == {"failed"}
        assert {feed.key: index.size for feed, _state, index in load_feeds()} == sizes


def test_pruning_never_deletes_the_feed_cache(enabled):
    with respx.mock as mock:
        _mock_feeds(mock)
        refresh_feeds()
    with get_sync_session() as session:
        _prune_pcap_evidence(session, datetime.now(timezone.utc) + timedelta(days=3))
        session.rollback()
    assert len(load_feeds()) == 2


def _analyse(tmp_path, monkeypatch):
    packets = [
        build_custom_tcp_packet("192.168.1.9", LISTED, 40000, 443, 1, 1, 0x18, b"data"),
        build_custom_tcp_packet(LISTED, "192.168.1.9", 443, 40000, 1, 5, 0x10),
    ]
    ev_id, inv_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap(packets))
    result = pcap_analysis_parse_capture(ev_id, run_id=run_id)
    for stage in (pcap_analysis_extract_iocs, pcap_analysis_enrich_iocs, pcap_analysis_score_severity):
        result = stage(result, run_id=run_id)
    with get_sync_session() as session:
        ioc = session.execute(select(PcapIocs).where(PcapIocs.run_id == run_id, PcapIocs.ioc_value == LISTED)).scalar_one()
        score = session.execute(select(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id)).scalar_one()
        run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
        return ioc.threat_intel_match, score, run.engine_versions["intel_sources"]


def test_a_listed_address_scores_with_no_api_keys(enabled, tmp_path, monkeypatch):
    with respx.mock as mock:
        _mock_feeds(mock)
        refresh_feeds()
    with respx.mock(assert_all_called=False) as mock:  # any network call here would fail the test
        match, score, sources = _analyse(tmp_path, monkeypatch)
    assert "Listed by Spamhaus DROP (93.184.216.0/24, SBL999)" in match["description"]
    assert float(score.overall_score) > 0
    assert "threat list" in score.top_risk_factors[0]["title"]
    assert sum(f["points"] for f in score.top_risk_factors) == round(float(score.overall_score) * 10)
    assert {s["name"] for s in sources if not s.get("unavailable")} == {"Spamhaus DROP", "FireHOL level1", "abuse.ch SSLBL JA3", "abuse.ch SSLBL certificates"}
    assert {s["name"] for s in sources if s.get("unavailable")} == {"abuse.ch ThreatFox", "abuse.ch URLhaus"}  # said, not silently skipped


def test_with_no_feed_copy_the_run_completes_and_says_nothing_was_checked(enabled, tmp_path, monkeypatch):
    match, score, sources = _analyse(tmp_path, monkeypatch)
    assert match is None and [s for s in sources if not s.get("unavailable")] == [] and float(score.overall_score) == 0


@pytest.mark.parametrize("reply,hit", [
    (httpx.Response(200, json={"data": {"abuseConfidenceScore": 0}}), False),  # "no reports" is not a threat
    (httpx.Response(200, json={"data": {"abuseConfidenceScore": 90}}), True),
    (httpx.Response(429), False),
    (httpx.ConnectError("down"), False),
])
def test_abuseipdb_failures_and_clean_answers_never_become_hits(tmp_path, monkeypatch, reply, hit):
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "k" * 40)
    with get_sync_session() as session:  # a cached answer from another test must not satisfy this one
        from models.pcap_analysis import PcapThreatIntelCache
        session.query(PcapThreatIntelCache).filter_by(ioc_value=LISTED).delete()
        session.commit()
    with respx.mock as mock:
        route = mock.get("https://api.abuseipdb.com/api/v2/check")
        if isinstance(reply, Exception):
            route.mock(side_effect=reply)
        else:
            route.mock(return_value=reply)
        match, _score, _sources = _analyse(tmp_path, monkeypatch)
        first_calls = route.call_count
        if reply.__class__ is httpx.Response and reply.status_code == 200:
            _analyse(tmp_path, monkeypatch)
            assert route.call_count == first_calls  # cached for 24 hours
    assert bool(match and match.get("providers")) is hit


@pytest.mark.asyncio
async def test_metrics_need_a_token_and_use_prometheus_format(monkeypatch):
    async with _client() as anonymous:
        _read_auth(monkeypatch)
        assert (await anonymous.get("/metrics")).status_code == 401
    async with _client(**_read_auth(monkeypatch)) as client:
        response = await client.get("/metrics")
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/plain")
    assert "# TYPE palantir_pcap_runs gauge" in response.text
    assert "palantir_database_up 1" in response.text


def test_a_wide_listed_range_still_matches_after_a_nested_entry():
    index = FeedIndex(parse_feed("5.0.0.0/8\n5.1.0.0/16\n" + "".join(f"46.{n}.0.0/16\n" for n in range(30))))
    assert index.lookup("5.2.0.1") == ("5.0.0.0/8", "")
    assert index.lookup("5.1.9.9") == ("5.0.0.0/8", "")
