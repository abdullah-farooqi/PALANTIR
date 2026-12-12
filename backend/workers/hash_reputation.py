"""Primary file check: look up rebuilt files on MalwareBazaar and VirusTotal by SHA-256.

Optional and off unless a key is set. Only hashes leave the server, never files.
Runs after the analysis so a slow or broken service can never delay or fail it.
The offline IP blocklists (services/threat_feeds.py) stay as the backup check.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import or_, select

from core.config import settings
from core.database import get_sync_session
from models.node import MonitoredNode
from models.pcap_analysis import PcapAnalysisRuns, PcapArtifacts, PcapIocs
from services.pcap_views import collector_endpoints, internal_session_ids, sent_hashes
from workers.celery_app import celery_app
from workers.pcap_pipeline import _cache_get, _cache_put, compute_severity

logger = logging.getLogger(__name__)

TASK_NAME = "workers.hash_reputation.check_file_hashes"
BAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/files/"
# VirusTotal free public API limits.
VT_PER_MINUTE = 4
VT_PER_DAY = 500
# One engine flagging a file is often a false positive.
VT_MATCH_ENGINES = 3
VT_STRONG_ENGINES = 10
LOOKUPS_PER_ROUND = 10  # keeps each task far below the Celery time limit
MAX_ERRORS_IN_A_ROW = 3
MAX_THROTTLED_ROUNDS = 5
MAX_ROUNDS = 60
PAGE_TYPES = ("text/", "json", "javascript", "xml")


class Rejected(Exception):
    """The service refused the API key; asking again cannot help."""


class Throttled(Exception):
    """The service asked us to slow down."""


def providers() -> dict[str, str]:
    if not settings.PCAP_HASH_LOOKUP_ENABLED:
        return {}
    keys = {"MalwareBazaar": settings.MALWAREBAZAAR_API_KEY, "VirusTotal": settings.VIRUSTOTAL_API_KEY}
    return {name: key.strip() for name, key in keys.items() if key.strip()}


def lookup_malwarebazaar(sha256: str, key: str) -> dict[str, Any]:
    response = httpx.post(BAZAAR_URL, data={"query": "get_info", "hash": sha256},
                          headers={"Auth-Key": key}, timeout=15.0)
    if response.status_code in (401, 403):
        raise Rejected
    if response.status_code == 429:
        raise Throttled
    response.raise_for_status()
    body = response.json()
    status = str(body.get("query_status") or "")
    if status == "hash_not_found":
        return {"status": "not_found"}
    if status in ("no_api_key", "unknown_auth_key", "invalid_auth_key", "user_blacklisted"):
        raise Rejected
    if status != "ok" or not body.get("data"):
        raise ValueError(f"unexpected reply: {status or 'no status'}")
    sample = body["data"][0]
    family = sample.get("signature")
    return {
        "status": "match", "family": family, "file_type": sample.get("file_type"),
        "first_seen": sample.get("first_seen"), "tags": (sample.get("tags") or [])[:8],
        "summary": f"Known malware sample{f' ({family})' if family else ''}",
        "link": f"https://bazaar.abuse.ch/sample/{sha256}/",
    }


def lookup_virustotal(sha256: str, key: str) -> dict[str, Any]:
    response = httpx.get(VIRUSTOTAL_URL + sha256, headers={"x-apikey": key}, timeout=15.0)
    if response.status_code == 404:
        return {"status": "not_found"}
    if response.status_code in (401, 403):
        raise Rejected
    if response.status_code == 429:
        raise Throttled
    response.raise_for_status()
    attributes = response.json()["data"]["attributes"]
    stats = attributes["last_analysis_stats"]
    malicious = int(stats.get("malicious") or 0)
    engines = sum(int(stats.get(name) or 0) for name in ("malicious", "suspicious", "undetected", "harmless"))
    if malicious >= VT_MATCH_ENGINES:
        status = "match"
    else:
        status = "low_detections" if malicious else "no_detections"
    return {
        "status": status, "malicious": malicious, "suspicious": int(stats.get("suspicious") or 0), "engines": engines,
        "label": (attributes.get("popular_threat_classification") or {}).get("suggested_threat_label"),
        "summary": f"{malicious} of {engines} engines flag this file",
        "link": f"https://www.virustotal.com/gui/file/{sha256}",
    }


def _virustotal_slot(now: datetime) -> str:
    """Share the free quota between all runs. Returns ok, minute or day."""
    from redis import Redis

    try:
        client = Redis.from_url(settings.REDIS_URL, socket_timeout=2)
        for window, limit, ttl in (("minute", VT_PER_MINUTE, 120), ("day", VT_PER_DAY, 90_000)):
            stamp = now.strftime("%Y%m%d" if window == "day" else "%Y%m%d%H%M")
            name = f"palantir:virustotal:{stamp}"
            used = client.incr(name)
            client.expire(name, ttl)
            if used > limit:
                return window
        return "ok"
    except Exception as exc:
        logger.warning("VirusTotal quota counter unavailable, waiting: %s", exc)
        return "minute"


def rebuilt_files(session: Any, run_id: str) -> list[Any]:
    """Distinct rebuilt files, leaving out web pages, scripts, API bodies and PALANTIR's own traffic."""
    own = collector_endpoints(session.execute(select(MonitoredNode.collector_url)).scalars())
    rows = session.execute(
        select(PcapArtifacts).where(
            PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == "http_file",
            PcapArtifacts.sha256.is_not(None), PcapArtifacts.size_bytes > 0,
            PcapArtifacts.sha256.not_in(sent_hashes(run_id)),  # by value: the same file may also be a download
            # Same rule as the overview's file count: the UI's own images would only use up quota.
            or_(PcapArtifacts.session_id.is_(None),
                PcapArtifacts.session_id.not_in(internal_session_ids(run_id, own))),
        ).order_by(PcapArtifacts.id)
    ).scalars()
    files: dict[str, Any] = {}
    for row in rows:
        declared = row.content_type or ""
        if row.detected_type is None and any(token in declared for token in PAGE_TYPES):
            continue
        # A hash of a partly rebuilt file is not the hash of the real file.
        if row.sha256 not in files or row.is_complete:
            files[row.sha256] = row
    return list(files.values())


def _initial_state(session: Any, run_id: str) -> dict[str, Any]:
    names = list(providers())
    files: dict[str, Any] = {}
    waiting = 0
    for row in rebuilt_files(session, run_id):
        reason = None
        if not row.is_complete or row.max_size_exceeded:
            reason = "file is incomplete, so its hash would not identify it"
        elif waiting >= settings.PCAP_HASH_LOOKUP_MAX_FILES:
            reason = "per-analysis lookup limit reached"
        else:
            waiting += 1
        files[row.sha256] = {
            "name": row.filename or f"artifact {row.id}",
            "results": {name: {"status": "not_checked", "reason": reason} if reason else {"status": "pending"}
                        for name in names},
        }
    return {"services": names, "files": files, "state": "pending" if waiting and names else "done", "rounds": 0}


def _save(session: Any, run: Any, state: dict[str, Any]) -> None:
    state["updated_at"] = datetime.now(timezone.utc).isoformat()
    run.engine_versions = {**(run.engine_versions or {}), "file_checks": state}
    session.commit()


def prepare_file_checks(run_id: str) -> None:
    """Called at the end of analysis. Never raises: the analysis must not depend on it."""
    try:
        with get_sync_session() as session:
            run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
            state = _initial_state(session, run_id)
            _save(session, run, state)
        if state["state"] == "pending":
            celery_app.send_task(TASK_NAME, args=[run_id], countdown=5)
    except Exception as exc:
        logger.warning("File reputation checks not started for run %s: %s", run_id, exc)


def _record_match(session: Any, run_id: str, sha256: str, provider: str, result: dict[str, Any]) -> None:
    ioc = session.execute(
        select(PcapIocs).where(PcapIocs.run_id == run_id, PcapIocs.ioc_type == "sha256",
                               PcapIocs.ioc_value == sha256).limit(1)
    ).scalar_one_or_none()
    if ioc is None or ioc.is_allowlisted:
        return
    entry = {
        "provider": provider, "description": f"{provider}: {result['summary']}",
        "score": result.get("malicious", 1),
        "strong": provider == "MalwareBazaar" or result.get("malicious", 0) >= VT_STRONG_ENGINES,
    }
    others = [m for m in (ioc.threat_intel_match or {}).get("providers", []) if m.get("provider") != provider]
    ioc.threat_intel_match = {
        "providers": others + [entry],
        "description": "; ".join(m.get("description") or m.get("provider", "") for m in others + [entry]),
    }


def run_round(run_id: str) -> int | None:
    """Do a few pending lookups. Returns the seconds to wait before the next round, or None when finished."""
    keys = providers()
    with get_sync_session() as session:
        run = session.execute(
            select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id).with_for_update()
        ).scalar_one_or_none()
        if run is None or run.status in ("failed", "rolled_back"):
            return None
        if run.status != "complete":
            return 15
        stored = (run.engine_versions or {}).get("file_checks")
        if not stored or stored.get("state") != "pending":
            return None
        state = {**stored, "files": {k: {**v, "results": dict(v["results"])} for k, v in stored["files"].items()}}
        state["rounds"] += 1
        errors = dict(state.get("errors") or {})
        stopped: dict[str, str] = {}
        waiting_for_quota, calls, matched = False, 0, False
        throttled_now: set[str] = set()

        for sha256, entry in state["files"].items():
            for name, result in list(entry["results"].items()):
                if result["status"] != "pending":
                    continue
                provider_type = name.lower()
                found = _cache_get(session, "sha256", sha256, provider_type)
                if found is None:
                    if name not in keys:
                        stopped[name] = "API key is no longer set"
                    elif state["rounds"] > MAX_ROUNDS:
                        stopped[name] = "gave up after too many retries"
                    if name in stopped:
                        entry["results"][name] = {"status": "failed", "reason": stopped[name]}
                        continue
                    if calls >= LOOKUPS_PER_ROUND or name in throttled_now or (name == "VirusTotal" and waiting_for_quota):
                        continue
                    if name == "VirusTotal":
                        slot = _virustotal_slot(datetime.now(timezone.utc))
                        if slot == "day":
                            stopped[name] = "daily free quota used up"
                            entry["results"][name] = {"status": "failed", "reason": stopped[name]}
                            continue
                        if slot == "minute":
                            waiting_for_quota = True
                            continue
                    calls += 1
                    lookup = lookup_malwarebazaar if name == "MalwareBazaar" else lookup_virustotal
                    try:
                        found = lookup(sha256, keys[name])
                    except Rejected:
                        stopped[name] = "the service rejected the API key"
                        entry["results"][name] = {"status": "failed", "reason": stopped[name]}
                        continue
                    except Throttled:
                        state["throttled"] = state.get("throttled", 0) + 1
                        throttled_now.add(name)
                        waiting_for_quota = True
                        if state["throttled"] >= MAX_THROTTLED_ROUNDS:
                            stopped[name] = "the service quota is used up"
                            entry["results"][name] = {"status": "failed", "reason": stopped[name]}
                        continue
                    except Exception as exc:
                        # The exception text can hold the request, so only its type is logged.
                        logger.warning("%s lookup failed (%s)", name, type(exc).__name__)
                        errors[name] = errors.get(name, 0) + 1
                        if errors[name] >= MAX_ERRORS_IN_A_ROW:
                            stopped[name] = "the service is not responding"
                        entry["results"][name] = {"status": "failed", "reason": "the service did not answer properly"}
                        continue
                    errors[name] = 0
                    if name == "VirusTotal":
                        state["throttled"] = 0
                    _cache_put(session, "sha256", sha256, provider_type, found)
                entry["results"][name] = found
                if found["status"] == "match":
                    _record_match(session, run_id, sha256, name, found)
                    matched = True

        for entry in state["files"].values():
            for name, result in entry["results"].items():
                if result["status"] == "pending" and name in stopped:
                    entry["results"][name] = {"status": "failed", "reason": stopped[name]}
        pending = any(r["status"] == "pending" for e in state["files"].values() for r in e["results"].values())
        state["errors"] = errors
        state["state"] = "pending" if pending else "done"
        _save(session, run, state)
        evidence_id = run.evidence_id

    if matched:
        compute_severity(evidence_id, run_id)
    if not pending:
        return None
    return 61 if waiting_for_quota else 5


@celery_app.task(name=TASK_NAME)
def check_file_hashes(run_id: str) -> None:
    delay = run_round(run_id)
    if delay is not None:
        celery_app.send_task(TASK_NAME, args=[run_id], countdown=delay)
