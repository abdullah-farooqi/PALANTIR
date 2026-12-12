"""MalwareBazaar and VirusTotal: off without keys, honest results, never able to fail an analysis."""

from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest
import respx
from sqlalchemy import select

from core.config import settings
from core.database import get_sync_session
from models.pcap_analysis import PcapAnalysisRuns, PcapArtifacts, PcapIocs, PcapSeverityScores, PcapThreatIntelCache
from tests.test_pcap_forensics import _seed_run
from tests.test_pcap_pipeline import make_custom_pcap
from workers import hash_reputation as rep
from workers.pcap_pipeline import compute_severity


@pytest.fixture
def sent(monkeypatch):
    queued = []
    monkeypatch.setattr(rep.celery_app, "send_task", lambda name, **kw: queued.append((name, kw)))
    monkeypatch.setattr(rep, "_virustotal_slot", lambda now: "ok")
    return queued


def _keys(monkeypatch, bazaar="b" * 20, virustotal="v" * 20):
    monkeypatch.setattr(settings, "MALWAREBAZAAR_API_KEY", bazaar)
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", virustotal)


def _run_with_files(tmp_path, monkeypatch, files):
    """files: (content_type, detected_type, complete)"""
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    hashes = []
    with get_sync_session() as session:
        for content_type, detected, complete in files:
            sha = uuid4().hex + uuid4().hex  # unique, so the 24h cache cannot leak between tests
            hashes.append(sha)
            session.add(PcapArtifacts(
                run_id=run_id, evidence_id=ev_id, artifact_type="http_file", filename="a.bin", sha256=sha,
                content_type=content_type, detected_type=detected, is_complete=complete, size_bytes=10, metadata_json={},
            ))
            session.add(PcapIocs(run_id=run_id, evidence_id=ev_id, ioc_type="sha256", ioc_value=sha))
        session.commit()
    compute_severity(ev_id, run_id)
    return run_id, hashes


def _state(run_id):
    with get_sync_session() as session:
        run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
        score = session.execute(select(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id)).scalar_one()
        return run.engine_versions["file_checks"], float(score.overall_score), score.top_risk_factors


def _check(run_id):
    rep.prepare_file_checks(run_id)
    return rep.run_round(run_id)


def _vt(malicious):
    return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": 0, "undetected": 60 - malicious, "harmless": 0}}}})


def test_without_keys_nothing_is_sent_or_queued(tmp_path, monkeypatch, sent):
    run_id, _ = _run_with_files(tmp_path, monkeypatch, [("application/zip", "application/zip", True)])
    with respx.mock:  # any request would fail
        assert _check(run_id) is None
    state, score, _factors = _state(run_id)
    assert sent == [] and state["services"] == [] and score == 0


def test_only_hashes_of_complete_rebuilt_files_are_sent(tmp_path, monkeypatch, sent):
    _keys(monkeypatch, virustotal="")
    run_id, (good, partial, page) = _run_with_files(tmp_path, monkeypatch, [
        ("application/octet-stream", None, True), ("application/zip", "application/zip", False),
        ("text/html", None, True)])
    with respx.mock as mock:
        route = mock.post(rep.BAZAAR_URL).respond(200, json={"query_status": "hash_not_found"})
        assert _check(run_id) is None
    assert route.call_count == 1
    assert route.calls[0].request.content.decode() == f"query=get_info&hash={good}"
    files = _state(run_id)[0]["files"]
    assert page not in files and files[good]["results"]["MalwareBazaar"]["status"] == "not_found"
    assert files[partial]["results"]["MalwareBazaar"]["status"] == "not_checked"


def test_palantir_own_traffic_is_not_looked_up(tmp_path, monkeypatch, sent):
    from models.pcap_analysis import TcpSessions
    _keys(monkeypatch, virustotal="")
    run_id, (own, outside) = _run_with_files(tmp_path, monkeypatch, [("image/png", "image/png", True)] * 2)
    with get_sync_session() as session:
        ev_id = session.execute(select(PcapAnalysisRuns.evidence_id).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
        for sha, dst_port in ((own, 3000), (outside, 18081)):
            tcp = TcpSessions(run_id=run_id, evidence_id=ev_id, src_ip="127.0.0.1", dst_ip="127.0.0.1",
                              src_port=40000, dst_port=dst_port, state="closed",
                              first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc))
            session.add(tcp)
            session.flush()
            session.query(PcapArtifacts).filter_by(run_id=run_id, sha256=sha).update({"session_id": tcp.id})
        session.commit()
    with respx.mock as mock:
        route = mock.post(rep.BAZAAR_URL).respond(200, json={"query_status": "hash_not_found"})
        _check(run_id)
    assert route.call_count == 1 and outside in route.calls[0].request.content.decode()
    assert list(_state(run_id)[0]["files"]) == [outside]


def test_a_known_malware_sample_makes_the_run_high_risk(tmp_path, monkeypatch, sent):
    _keys(monkeypatch, virustotal="")
    run_id, (sha,) = _run_with_files(tmp_path, monkeypatch, [("application/zip", "application/zip", True)])
    with respx.mock as mock:
        mock.post(rep.BAZAAR_URL).respond(200, json={"query_status": "ok", "data": [{"signature": "Emotet"}]})
        _check(run_id)
    state, score, factors = _state(run_id)
    assert state["state"] == "done" and score == 7.0
    assert "Known malware file" in factors[0]["title"] and "Emotet" in factors[0]["title"]
    assert sum(f["points"] for f in factors) == 70


@pytest.mark.parametrize("engines,status,score", [
    (0, "no_detections", 0.0), (1, "low_detections", 0.0), (4, "match", 2.4), (30, "match", 7.0)])
def test_virustotal_detection_count_decides_the_weight(tmp_path, monkeypatch, sent, engines, status, score):
    _keys(monkeypatch, bazaar="")
    run_id, (sha,) = _run_with_files(tmp_path, monkeypatch, [("application/zip", "application/zip", True)])
    with respx.mock as mock:
        mock.get(rep.VIRUSTOTAL_URL + sha).mock(return_value=_vt(engines))
        _check(run_id)
    state, overall, factors = _state(run_id)
    result = state["files"][sha]["results"]["VirusTotal"]
    assert (result["status"], result["engines"], overall) == (status, 60, score)
    assert sum(f["points"] for f in factors) == round(score * 10)


@pytest.mark.parametrize("reply", [httpx.Response(401), httpx.Response(503), httpx.ConnectError("down"),
                                   httpx.Response(200, text="<html>")])
def test_failures_are_reported_as_failed_and_not_cached(tmp_path, monkeypatch, sent, reply):
    _keys(monkeypatch, virustotal="")
    run_id, hashes = _run_with_files(tmp_path, monkeypatch, [("application/zip", "application/zip", True)] * 6)
    with respx.mock as mock:
        route = mock.post(rep.BAZAAR_URL)
        route.mock(side_effect=reply) if isinstance(reply, Exception) else route.mock(return_value=reply)
        assert _check(run_id) is None
        assert route.call_count == (1 if getattr(reply, "status_code", 0) == 401 else 3)  # stops asking
    state, score, _ = _state(run_id)
    assert {r["results"]["MalwareBazaar"]["status"] for r in state["files"].values()} == {"failed"}
    with get_sync_session() as session:
        assert session.query(PcapThreatIntelCache).filter(PcapThreatIntelCache.ioc_value.in_(hashes)).count() == 0
        assert session.execute(select(PcapAnalysisRuns.status).where(PcapAnalysisRuns.run_id == run_id)).scalar_one() == "complete"


def test_virustotal_quota_waits_instead_of_calling(tmp_path, monkeypatch, sent):
    _keys(monkeypatch, bazaar="")
    slots = iter(["ok", "minute"])
    monkeypatch.setattr(rep, "_virustotal_slot", lambda now: next(slots, "day"))
    run_id, hashes = _run_with_files(tmp_path, monkeypatch, [("application/zip", "application/zip", True)] * 3)
    with respx.mock as mock:
        route = mock.get(url__startswith=rep.VIRUSTOTAL_URL).mock(return_value=_vt(0))
        assert _check(run_id) == 61
        assert route.call_count == 1 and _state(run_id)[0]["state"] == "pending"
        assert rep.run_round(run_id) is None  # daily quota gone
        assert route.call_count == 1
    results = [f["results"]["VirusTotal"] for f in _state(run_id)[0]["files"].values()]
    assert sorted(r["status"] for r in results) == ["failed", "failed", "no_detections"]


def test_a_broken_queue_cannot_fail_the_analysis(tmp_path, monkeypatch, sent):
    _keys(monkeypatch)
    run_id, _ = _run_with_files(tmp_path, monkeypatch, [("application/zip", "application/zip", True)])
    def boom(*a, **k):
        raise OSError("redis is down")
    monkeypatch.setattr(rep.celery_app, "send_task", boom)
    rep.prepare_file_checks(run_id)  # must not raise


def test_two_runs_caching_the_same_hash_do_not_collide():
    from workers.pcap_pipeline import _cache_put
    value = uuid4().hex + uuid4().hex
    with get_sync_session() as first, get_sync_session() as second:
        _cache_put(first, "sha256", value, "virustotal", {"status": "not_found"})
        first.commit()
        _cache_put(second, "sha256", value, "virustotal", {"status": "match"})  # stale read, then insert
        second.commit()
    with get_sync_session() as session:
        rows = session.query(PcapThreatIntelCache).filter_by(ioc_value=value).all()
    assert [r.payload["status"] for r in rows] == ["match"]


def test_a_minute_limited_virustotal_check_does_not_burn_the_daily_quota(monkeypatch):
    counts = {}

    class FakeRedis:
        @classmethod
        def from_url(cls, *a, **k):
            return cls()

        def incr(self, name):
            counts[name] = counts.get(name, 0) + 1
            return counts[name]

        def expire(self, *a):
            pass

    import redis
    monkeypatch.setattr(redis, "Redis", FakeRedis)
    now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    assert [rep._virustotal_slot(now) for _ in range(7)] == ["ok"] * 4 + ["minute"] * 3
    assert counts["palantir:virustotal:20260101"] == 4  # only real calls count


def test_one_bazaar_throttle_pauses_it_without_failing_every_file(tmp_path, monkeypatch, sent):
    _keys(monkeypatch, virustotal="")
    run_id, _ = _run_with_files(tmp_path, monkeypatch, [("application/zip", "application/zip", True)] * 8)
    with respx.mock as mock:
        route = mock.post(rep.BAZAAR_URL).mock(return_value=httpx.Response(429))
        assert _check(run_id) == 61
        assert route.call_count == 1
    state, _, _ = _state(run_id)
    assert state["state"] == "pending"
    assert {r["results"]["MalwareBazaar"]["status"] for r in state["files"].values()} == {"pending"}


def test_a_switch_turns_hash_lookups_off_even_with_keys(tmp_path, monkeypatch, sent):
    _keys(monkeypatch)
    monkeypatch.setattr(settings, "PCAP_HASH_LOOKUP_ENABLED", False)
    assert rep.providers() == {}
