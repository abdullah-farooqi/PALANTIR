from __future__ import annotations

import fnmatch
import ipaddress
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any
import time
import urllib.error
import urllib.parse
import urllib.request

import httpx

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy import delete, func, select

from core.config import settings
from core.database import get_sync_session
from models.metric import MetricSnapshot
from models.pcap_analysis import (
    PcapArtifacts,
    PcapCveMatches,
    PcapFlows,
    PcapIocAllowlist,
    PcapIocs,
    PcapThreatIntelCache,
)
from services.pcap_views import host_name, sent_hashes
from services import detection_rules, yara_rules
from services.threat_feeds import load_feeds, load_indicators, match_address, match_domain, match_file, source_records
from workers.celery_app import celery_app
from workers.pcap.artifacts import _clean
from workers.pcap.common import _heartbeat, _select_run, _task_ids, _tracked_step
from workers.pcap.flows import _add_in_batches
from workers.pcap.limits import _HEARTBEAT_SECONDS

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Step 6: IOC Extraction & Threat Surface Mapping (Milestone 3)
# ─────────────────────────────────────────────────────────────────────────────

_INTERNAL_TLDS = frozenset({
    "local", "localhost", "localdomain", "lan", "home", "internal", "intranet", "corp", "private", "arpa",
    "invalid", "test", "example",
})


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _host_addresses(session: Any, node_id: int) -> set[str]:
    """Interface addresses the captured host's own collector most recently reported."""
    data = session.execute(
        select(MetricSnapshot.data)
        .where(MetricSnapshot.node_id == node_id, MetricSnapshot.category == "network")
        .order_by(MetricSnapshot.collected_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    found: set[str] = set()
    pending: list[Any] = [data]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            addresses = value.get("addresses")
            if isinstance(addresses, list):
                found.update(str(a["address"]) for a in addresses if isinstance(a, dict) and a.get("address"))
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return found


def is_ioc_allowlisted(
    ioc_type: str,
    ioc_value: str,
    allowlist_entries: list[tuple[str, str, str]],
) -> tuple[bool, str | None]:
    """Evaluate an IOC against RFC standards and configured allowlist rules."""
    if ioc_type in ("ipv4", "ipv6"):
        try:
            ip = ipaddress.ip_address(ioc_value)
            if ip.is_private:
                return True, "RFC 1918 Private Network"
            if ip.is_loopback:
                return True, "Loopback Address"
            if ip.is_link_local:
                return True, "Link-Local Address"
            if ip.is_multicast:
                return True, "Multicast Address"
            if ip.is_reserved:
                return True, "IETF Reserved Address"
            if not ip.is_global:  # CGNAT 100.64/10, documentation and benchmark ranges
                return True, "Non-routable Address"

            for a_type, pattern, desc in allowlist_entries:
                if a_type in (ioc_type, "ip"):
                    try:
                        net = ipaddress.ip_network(pattern, strict=False)
                        if ip in net:
                            return True, desc or f"Matched allowlist CIDR {pattern}"
                    except ValueError:
                        if ioc_value == pattern:
                            return True, desc or f"Matched allowlist {pattern}"
        except ValueError:
            pass

    elif ioc_type == "domain":
        clean_domain = ioc_value.lower().strip(".")
        # Names that only mean something inside one network are never sent to an outside service.
        if "." not in clean_domain or clean_domain.rsplit(".", 1)[1] in _INTERNAL_TLDS:
            return True, "Internal or special-use host name"
        for a_type, pattern, desc in allowlist_entries:
            if a_type == "domain":
                clean_pat = pattern.lower().strip(".")
                if fnmatch.fnmatch(clean_domain, clean_pat):
                    return True, desc or f"Matched domain pattern {pattern}"

    elif ioc_type in ("sha256", "md5", "ja3", "ja3s", "url", "user_agent"):
        for a_type, pattern, desc in allowlist_entries:
            if a_type == ioc_type and pattern.lower() == ioc_value.lower():
                return True, desc or f"Matched {ioc_type} allowlist"

    elif ioc_type == "port":
        try:
            p = int(ioc_value)
            if p in (80, 443, 53, 22, 123, 8080):
                return True, "Standard well-known port"
            for a_type, pattern, desc in allowlist_entries:
                if a_type == "port" and str(p) == pattern:
                    return True, desc or f"Matched port allowlist {pattern}"
        except ValueError:
            pass

    return False, None


@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_extract_iocs")
@_tracked_step("extract_iocs")
def pcap_analysis_extract_iocs(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Extract public/private IPs, domains, URLs, JA3, ports, and match against allowlists."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)

    logger.info("Extracting IOCs for evidence %s (run %s)", evidence_id, run_id)

    with get_sync_session() as session:
        own_addresses = _host_addresses(session, _select_run(session, run_id).node_id)

        # Load allowlist
        allowlist_rows = session.execute(select(PcapIocAllowlist)).scalars().all()
        allowlist = [(row.ioc_type, row.pattern, row.description or "") for row in allowlist_rows]

        # Fetch flows and artifacts for this run
        flows = session.execute(
            select(PcapFlows).where(PcapFlows.run_id == run_id)
        ).scalars().all()

        artifacts = session.execute(
            select(PcapArtifacts).where(PcapArtifacts.run_id == run_id)
        ).scalars().all()

    candidates: dict[tuple[str, str], dict[str, Any]] = {}

    def add_ioc(ioc_type: str, ioc_val: str, ctx: dict[str, Any], flow_id: int | None = None, artifact_id: int | None = None) -> None:
        ioc_val = _clean(ioc_val).strip()[:512]
        if ioc_type == "domain":
            ioc_val = ioc_val.lower().rstrip(".")
        if not ioc_val:
            return
        key = (ioc_type, ioc_val)
        if key not in candidates:
            if ioc_val in own_addresses:
                is_allow, match_desc = True, "This host's own address"
            else:
                is_allow, match_desc = is_ioc_allowlisted(ioc_type, ioc_val, allowlist)
            candidates[key] = {
                "ioc_type": ioc_type,
                "ioc_value": ioc_val,
                "flow_id": flow_id,
                "artifact_id": artifact_id,
                "occurrence_count": 1,
                "context": ctx,
                "is_allowlisted": is_allow,
                "threat_intel_match": {"allowlist_match": match_desc} if match_desc else None,
            }
        else:
            candidates[key]["occurrence_count"] += 1
            if not candidates[key]["flow_id"] and flow_id:
                candidates[key]["flow_id"] = flow_id
            if not candidates[key]["artifact_id"] and artifact_id:
                candidates[key]["artifact_id"] = artifact_id
            for k, v in ctx.items():
                if k not in candidates[key]["context"]:
                    candidates[key]["context"][k] = v

    SUSPICIOUS_PORTS = {
        4444, 1337, 31337, 6667, 8888, 5555, 9001, 7777, 2222, 6666, 9999, 12345
    }

    # 1. Flow IPs & Ports
    for fl in flows:
        if fl.src_ip:
            ip_str = str(fl.src_ip)
            itype = "ipv6" if ":" in ip_str else "ipv4"
            add_ioc(itype, ip_str, {"source": "flow", "protocol": fl.protocol, "role": "src"}, flow_id=fl.id)
        if fl.dst_ip:
            ip_str = str(fl.dst_ip)
            itype = "ipv6" if ":" in ip_str else "ipv4"
            add_ioc(itype, ip_str, {"source": "flow", "protocol": fl.protocol, "role": "dst"}, flow_id=fl.id)
        # The service port only: a client's random source port says nothing, and a scan or flood hits them all.
        if fl.dst_port and fl.dst_port in SUSPICIOUS_PORTS:
            add_ioc("port", str(fl.dst_port), {"source": "flow", "protocol": fl.protocol, "flow_key": fl.flow_key}, flow_id=fl.id)

    # 2. Artifact domains, URLs, JA3, Hashes
    for art in artifacts:
        meta = art.metadata_json or {}
        a_id = art.id
        f_id = art.flow_id
        if art.artifact_type in ("dns_query", "dns_response"):
            qname = meta.get("query_name")
            if qname:
                add_ioc("domain", qname, {"source": "dns", "type": art.artifact_type}, flow_id=f_id, artifact_id=a_id)
            for ans in meta.get("answers") or []:
                if ans.get("type") in (1, 28) and _is_ip_literal(str(ans.get("rdata") or "")):
                    add_ioc("ipv6" if ":" in ans["rdata"] else "ipv4", ans["rdata"],
                            {"source": "dns_answer", "domain": qname}, flow_id=f_id, artifact_id=a_id)

        elif art.artifact_type == "tls_client_hello":
            sni = meta.get("sni")
            if sni:
                add_ioc("domain", sni, {"source": "tls_sni"}, flow_id=f_id, artifact_id=a_id)
            ja3 = meta.get("ja3_hash")
            if ja3:
                add_ioc("ja3", ja3, {"source": "tls_ja3", "sni": sni}, flow_id=f_id, artifact_id=a_id)

        elif art.artifact_type == "tls_ja3":
            ja3 = meta.get("ja3_hash")
            if ja3:
                add_ioc("ja3", ja3, {"source": "tls_ja3"}, flow_id=f_id, artifact_id=a_id)
        elif art.artifact_type == "tls_ja3s":
            ja3s = meta.get("ja3s_hash")
            if ja3s:
                add_ioc("ja3s", ja3s, {"source": "tls_ja3s"}, flow_id=f_id, artifact_id=a_id)

        elif art.artifact_type == "http_request":
            headers = meta.get("headers") or {}
            host = headers.get("host")
            host_domain = host_name(host)
            if host_domain and not _is_ip_literal(host_domain):
                add_ioc("domain", host_domain, {"source": "http_host"}, flow_id=f_id, artifact_id=a_id)
            uri = meta.get("uri")
            if host and uri:
                add_ioc("url", f"http://{host}{uri}", {"source": "http_request", "method": meta.get("method")}, flow_id=f_id, artifact_id=a_id)

        elif art.artifact_type in ("http_response", "http_file"):
            # Extract domain/URL from the source_uri stored on the artifact
            if art.source_uri:
                source = "http_upload" if meta.get("direction") == "upload" else "http_response"
                add_ioc("url", art.source_uri, {"source": source, "artifact_type": art.artifact_type}, flow_id=f_id, artifact_id=a_id)
                # Also extract hostname from the URI
                try:
                    parsed_uri = urllib.parse.urlparse(art.source_uri)
                    if parsed_uri.hostname and not _is_ip_literal(parsed_uri.hostname):
                        add_ioc("domain", parsed_uri.hostname, {"source": f"{source}_host"}, flow_id=f_id, artifact_id=a_id)
                except Exception:
                    pass

        if art.sha256:
            add_ioc("sha256", art.sha256, {"source": "artifact", "artifact_type": art.artifact_type}, flow_id=f_id, artifact_id=a_id)

    iocs_to_insert = [
        PcapIocs(
            run_id=run_id,
            evidence_id=evidence_id,
            flow_id=c.get("flow_id"),
            artifact_id=c.get("artifact_id"),
            ioc_type=c["ioc_type"],
            ioc_value=c["ioc_value"],
            occurrence_count=c.get("occurrence_count", 1),
            context=c["context"],
            is_allowlisted=c["is_allowlisted"],
            threat_intel_match=c["threat_intel_match"],
        )
        for c in candidates.values()
    ]

    allowlisted_count = sum(1 for c in candidates.values() if c["is_allowlisted"])
    public_ips = sum(1 for c in candidates.values() if c["ioc_type"] in ("ipv4", "ipv6") and not c["is_allowlisted"])

    with get_sync_session() as session:
        session.execute(delete(PcapIocs).where(PcapIocs.run_id == run_id))
        _add_in_batches(session, iocs_to_insert)
        session.commit()

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "ioc_count": len(iocs_to_insert),
        "public_ip_count": public_ips,
        "allowlisted_count": allowlisted_count,
        "status": "complete",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Step 7: External threat-intel enrichment (AbuseIPDB + OTX, optional)
# ─────────────────────────────────────────────────────────────────────────────

# An OTX pulse count says how many community uploads mention a value, not that it is bad: GitHub, Google and
# claude.ai all have many. It is only specific enough for a file hash, so OTX is asked about nothing else.
# Domains are checked offline against the ThreatFox list (needs the abuse.ch key) and the operator's own file; no service is asked about them.
_MIN_OTX_PULSES = 5


def _is_adverse(match: dict[str, Any]) -> bool:
    """A provider answering "no reports", or only a trace, is not a threat hit."""
    minimum = {"otx": _MIN_OTX_PULSES, "abuseipdb": settings.PCAP_ABUSEIPDB_MIN_CONFIDENCE}
    return (match.get("score") or 0) >= minimum.get(match.get("provider"), 1)


def _match_blocklists(run_id: str, feeds: list[Any], indicators: Any = None) -> int:
    indicators = indicators if indicators is not None else load_indicators()
    with get_sync_session() as session:
        rows = session.execute(
            select(PcapIocs, PcapArtifacts.size_bytes).outerjoin(PcapArtifacts, PcapArtifacts.id == PcapIocs.artifact_id).where(
                PcapIocs.run_id == run_id,
                PcapIocs.is_allowlisted.is_(False),
                PcapIocs.ioc_type.in_(("ipv4", "ipv6", "sha256", "domain")),
            )
        ).all()
        listed = 0
        for ioc, size in rows:
            if ioc.ioc_type == "sha256":
                matches = match_file(ioc.ioc_value, indicators, size)
            elif ioc.ioc_type == "domain":
                matches = match_domain(ioc.ioc_value, indicators)
            else:
                matches = match_address(ioc.ioc_value, feeds)
            if matches:
                ioc.threat_intel_match = {
                    "providers": matches,
                    "description": "; ".join(m["description"] for m in matches),
                }
                listed += 1
        session.commit()
    return listed


def _record_intel_sources(run_id: str, sources: list[dict[str, Any]]) -> None:
    with get_sync_session() as session:
        run = _select_run(session, run_id)
        run.engine_versions = {**(run.engine_versions or {}), "intel_sources": sources}
        session.commit()


def _cache_get(session: Any, ioc_type: str, ioc_value: str, provider: str) -> dict[str, Any] | None:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    row = session.execute(
        select(PcapThreatIntelCache).where(
            PcapThreatIntelCache.ioc_type == ioc_type,
            PcapThreatIntelCache.ioc_value == ioc_value,
            PcapThreatIntelCache.provider == provider,
            PcapThreatIntelCache.fetched_at >= cutoff,
        )
    ).scalar_one_or_none()
    return dict(row.payload) if row and isinstance(row.payload, dict) else None


def _cache_put(session: Any, ioc_type: str, ioc_value: str, provider: str, payload: dict[str, Any]) -> None:
    # One statement, so two runs caching the same value at once cannot collide.
    now = datetime.now(timezone.utc)
    session.execute(
        pg_insert(PcapThreatIntelCache)
        .values(ioc_type=ioc_type, ioc_value=ioc_value, provider=provider, payload=payload, fetched_at=now)
        .on_conflict_do_update(constraint="uq_pcap_threat_intel_cache", set_={"payload": payload, "fetched_at": now})
    )


class _ProviderRefused(Exception):
    """The service rejected our key or quota; every further call this run would fail the same way."""


_PROVIDER_NAMES = {"abuseipdb": "AbuseIPDB", "otx": "AlienVault OTX"}
_PROVIDER_COVERS = {"abuseipdb": "IP addresses", "otx": "files"}


def _check_refused(resp: httpx.Response) -> None:
    if resp.status_code in (401, 403, 429):
        raise _ProviderRefused(f"HTTP {resp.status_code}")


def _lookup_abuseipdb(ip: str, api_key: str) -> dict[str, Any] | None:
    try:
        resp = httpx.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=10.0,
        )
        _check_refused(resp)
        if resp.status_code != 200:
            return None
        data = resp.json().get("data") or {}
        score = data.get("abuseConfidenceScore")
        return {
            "provider": "abuseipdb",
            "score": score,
            "tags": data.get("usageType") and [str(data.get("usageType"))] or [],
            "description": f"AbuseIPDB confidence {score}",
            "raw": {"abuseConfidenceScore": score, "totalReports": data.get("totalReports")},
        }
    except _ProviderRefused:
        raise
    except Exception as exc:
        logger.warning("AbuseIPDB lookup failed for %s: %s", ip, exc)
        return None


def _lookup_otx(sha256: str, api_key: str) -> dict[str, Any] | None:
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/file/{urllib.parse.quote(sha256, safe='')}/general"
        resp = httpx.get(url, headers={"X-OTX-API-KEY": api_key}, timeout=10.0)
        _check_refused(resp)
        if resp.status_code != 200:
            return None
        data = resp.json()
        pulse = (data.get("pulse_info") or {}).get("count") or 0
        return {
            "provider": "otx",
            "score": pulse,
            "tags": [t.get("name") for t in ((data.get("pulse_info") or {}).get("pulses") or [])[:5] if isinstance(t, dict)],
            "description": f"OTX pulses {pulse}",
            "raw": {"pulse_count": pulse},
        }
    except _ProviderRefused:
        raise
    except Exception as exc:
        logger.warning("OTX lookup failed for %s: %s", sha256, exc)
        return None


@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_enrich_iocs")
@_tracked_step("enrich_iocs")
def pcap_analysis_enrich_iocs(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Enrich non-allowlisted IOCs via AbuseIPDB/OTX with 24h cache and ~10/min rate limit."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)

    abuse_key = (settings.ABUSEIPDB_API_KEY or "").strip()
    otx_key = (settings.OTX_API_KEY or "").strip()
    feeds = load_feeds()
    indicators = load_indicators()
    listed = _match_blocklists(run_id, feeds, indicators)
    sources = source_records(feeds, indicators) + [
        {"name": _PROVIDER_NAMES[name], "covers": _PROVIDER_COVERS[name]} for name, key in (("abuseipdb", abuse_key), ("otx", otx_key)) if key
    ]
    rules = detection_rules.source_record()
    _record_intel_sources(run_id, sources + ([rules] if rules else []) + ([yara_rules.source_record()] if yara_rules.has_rules() else []))
    if not abuse_key and not otx_key:
        return {
            "run_id": run_id,
            "evidence_id": evidence_id,
            "enriched": listed,
            "blocklist_matches": listed,
            "skipped": "no_api_keys",
            "status": "complete",
        }

    rate = max(1, int(settings.PCAP_THREAT_INTEL_RATE_PER_MIN or 10))
    min_interval = 60.0 / rate
    last_call = 0.0
    # Calls are throttled, so an unbounded IOC list would hit the Celery time limit and fail the run.
    deadline = time.monotonic() + settings.PCAP_TASK_SOFT_TIME_LIMIT * 0.8
    truncated = False
    enriched = 0
    refused: dict[str, str] = {}
    unchecked: dict[str, int] = {}

    def _throttle() -> None:
        nonlocal last_call
        elapsed = time.monotonic() - last_call
        if last_call and elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        last_call = time.monotonic()

    with get_sync_session() as session:
        iocs = session.execute(
            select(PcapIocs).where(
                PcapIocs.run_id == run_id,
                PcapIocs.is_allowlisted.is_(False),
                PcapIocs.ioc_type.in_(("ipv4", "ipv6", "sha256")),
                # A web page body is not a file: common pages (error pages, login forms) sit in many OTX pulses.
                ~func.coalesce(PcapIocs.artifact_id.in_(
                    select(PcapArtifacts.id).where(PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == "http_response")
                ), False),
                # What was sent may be private, so its hash is only matched against the local lists.
                PcapIocs.ioc_value.not_in(sent_hashes(run_id)),
            ).order_by(PcapIocs.occurrence_count.desc(), PcapIocs.id)  # if time runs out, the busiest are done
        ).scalars().all()

        last_beat = time.monotonic()
        for ioc in iocs:
            if time.monotonic() - last_beat >= _HEARTBEAT_SECONDS:
                _heartbeat(run_id, "enrich_iocs", iocs_enriched=enriched)
                last_beat = time.monotonic()
            matches: list[dict[str, Any]] = []
            providers: list[tuple[str, Any]] = []
            if ioc.ioc_type in ("ipv4", "ipv6") and abuse_key:
                providers.append(("abuseipdb", lambda v=ioc.ioc_value: _lookup_abuseipdb(v, abuse_key)))
            if otx_key and ioc.ioc_type == "sha256":
                providers.append(("otx", lambda v=ioc.ioc_value: _lookup_otx(v, otx_key)))

            for provider, fetcher in providers:
                if provider in refused:
                    continue
                cached = _cache_get(session, ioc.ioc_type, ioc.ioc_value, provider)
                if cached is not None:
                    matches.append({**cached, "cached": True})
                    continue
                if time.monotonic() + min_interval > deadline:
                    truncated = True
                    unchecked[provider] = unchecked.get(provider, 0) + 1
                    continue
                _throttle()
                try:
                    payload = fetcher()
                except _ProviderRefused as exc:
                    refused[provider] = str(exc)
                    logger.warning("%s refused the request (%s); not asking it again in this run",
                                   _PROVIDER_NAMES[provider], exc)
                    continue
                if payload is None:
                    continue
                _cache_put(session, ioc.ioc_type, ioc.ioc_value, provider, payload)
                matches.append({**payload, "cached": False})

            if matches:
                answered = {m.get("provider") for m in matches}
                # Keep blocklist hits; a fresh answer, hit or clean, replaces that service's earlier one.
                kept = [m for m in (ioc.threat_intel_match or {}).get("providers") or []
                        if m.get("provider") not in answered] + [m for m in matches if _is_adverse(m)]
                ioc.threat_intel_match = {
                    "providers": kept,
                    "description": ", ".join(m.get("description") or m.get("provider", "") for m in kept),
                } if kept else None
                enriched += bool(kept)
            session.commit()  # keeps cache rows from locking out other runs and survives a later failure

    if refused or unchecked:  # the screen says "checked against ..." from this list, so keep it true
        names = {_PROVIDER_NAMES[p]: p for p in _PROVIDER_NAMES}
        _record_intel_sources(run_id, [
            {**s, **({"unchecked": unchecked[names[s["name"]]]} if unchecked.get(names.get(s["name"])) else {})}
            for s in sources if names.get(s["name"]) not in refused
        ])

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "enriched": enriched,
        "truncated": truncated,
        "refused": refused,
        "status": "complete",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Step 8: Passive CVE Matching & Signature Detection (Milestone 4)
# ─────────────────────────────────────────────────────────────────────────────

CVE_SIGNATURES = [
    {
        "cve_id": "CVE-2021-44228",
        "title": "Apache Log4j Remote Code Execution (Log4Shell)",
        "cvss": 10.0,
        "severity": "critical",
        "pattern": re.compile(r"(\$\{jndi:(?:ldap[s]?|rmi|dns|nis|iiop|corba)://|\$\{lower:|\$\{upper:)", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Log4j JNDI lookup payload injection attempt detected in HTTP request.",
    },
    {
        "cve_id": "CVE-2021-41773",
        "title": "Apache HTTP Server Path Traversal & RCE",
        "cvss": 7.5,
        "severity": "high",
        "pattern": re.compile(r"(\.%2e/|\.%2e%2e/|/cgi-bin/\.%2e/)", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Apache 2.4.49 path traversal sequence detected in URI path.",
    },
    {
        "cve_id": "CVE-2014-6271",
        "title": "GNU Bash Remote Code Execution (Shellshock)",
        "cvss": 9.8,
        "severity": "critical",
        "pattern": re.compile(r"\(\)\s*\{\s*[\w:]*\s*;\s*\}", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Shellshock trailing function definition detected in request headers/body.",
    },
    {
        "cve_id": "CVE-2022-22965",
        "title": "Spring Framework RCE (Spring4Shell)",
        "cvss": 9.8,
        "severity": "critical",
        "pattern": re.compile(r"class\.module\.classLoader", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Spring4Shell classLoader manipulation parameter detected.",
    },
    {
        "cve_id": "CVE-2017-9841",
        "title": "PHPUnit eval-stdin.php Remote Code Execution",
        "cvss": 9.8,
        "severity": "critical",
        "pattern": re.compile(r"/phpunit/(?:[\w./-]*/)?eval-stdin\.php", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Request for PHPUnit's eval-stdin.php, which runs PHP sent in the request body.",
    },
    {
        "cve_id": "WEB-SQLI",  # not a CVE: a class of attack, so no CVSS score is claimed
        "title": "SQL injection",
        "cvss": None,
        "severity": "high",
        "pattern": re.compile(r"(?:\bunion\b(?:\s|\+|/\*.*?\*/)+(?:all(?:\s|\+)+)?select\b|['\"]\s*or\s*['\"]?\w+['\"]?\s*=\s*['\"]?\w+|\binformation_schema\b)", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "SQL injection syntax (UNION SELECT, a tautology, or information_schema) in a request.",
    },
    {
        "cve_id": "WEB-TRAVERSAL",
        "title": "Directory traversal to a system file",
        "cvss": None,
        "severity": "high",
        "pattern": re.compile(r"(?:\.\./){2,20}(?:etc/(?:passwd|shadow)|windows/win\.ini|boot\.ini)", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Repeated ../ climbing to a system file (passwd, shadow, win.ini) in a request.",
    },
    {
        "cve_id": "CVE-2014-0160",
        "title": "OpenSSL TLS Heartbeat Information Disclosure (Heartbleed)",
        "cvss": 7.5,
        "severity": "high",
        "pattern": re.compile(r"OpenSSL/1\.0\.1[a-f]?(?![0-9a-z])", re.IGNORECASE),
        "match_type": "banner",
        "confidence": "medium",
        "description": "Vulnerable OpenSSL 1.0.1 branch version observed in server banner.",
    },
]


@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_match_cve")
@_tracked_step("match_cve")
def pcap_analysis_match_cve(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Scan HTTP artifacts, banners, and flows for known CVE vulnerability signatures."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)

    logger.info("Scanning for CVE matches for evidence %s (run %s)", evidence_id, run_id)

    artifact_labels = {"http_request": "HTTP request", "http_response": "HTTP response", "http_file": "HTTP file transfer"}
    with get_sync_session() as session:
        artifacts = session.execute(
            select(PcapArtifacts).where(PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type.in_(artifact_labels))
        ).scalars().all()

    matches_to_insert: list[PcapCveMatches] = []
    seen_cves: set[str] = set()

    for art in artifacts:
        meta = art.metadata_json or {}
        scan: list[tuple[str, str]] = [
            (f"header {name}", f"{name}: {value}") for name, value in (meta.get("headers") or {}).items()
        ]
        # A response only echoes its request's URL, so URLs are scanned once, on the request.
        if art.artifact_type == "http_request":
            scan += [("URI", str(meta.get("uri") or "")), ("body", str(meta.get("body_preview") or ""))]

        for location, text in scan:
            for sig in CVE_SIGNATURES:
                # A banner names the server; a client's own User-Agent library is not one.
                if sig["match_type"] == "banner" and art.artifact_type == "http_request":
                    continue
                # Attackers percent-encode (twice, to get past filters); the raw text is also tried because
                # some signatures (".%2e/") are the encoded form itself.
                once = urllib.parse.unquote(text)
                found = next((f for f in map(sig["pattern"].search, (text, once, urllib.parse.unquote(once))) if f), None)
                if not found:
                    continue
                cve_key = f"{sig['cve_id']}:{art.id}"
                if cve_key in seen_cves:
                    continue
                seen_cves.add(cve_key)
                matches_to_insert.append(
                    PcapCveMatches(
                        run_id=run_id,
                        evidence_id=evidence_id,
                        flow_id=art.flow_id,
                        artifact_id=art.id,
                        cve_id=sig["cve_id"],
                        cvss_score=sig["cvss"],
                        severity=sig["severity"],
                        match_type=sig["match_type"],
                        confidence=sig["confidence"],
                        description=sig["description"],
                        matched_data={
                            "title": sig["title"],
                            "location": f"{artifact_labels[art.artifact_type]} {location}",
                            "matched_sample": found.string[max(0, found.start() - 100):found.start() + 200],
                            "pattern": sig["pattern"].pattern,
                        },
                    )
                )

    with get_sync_session() as session:
        session.execute(delete(PcapCveMatches).where(PcapCveMatches.run_id == run_id))
        _add_in_batches(session, matches_to_insert)
        session.commit()

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "cve_match_count": len(matches_to_insert),
        "status": "complete",
    }
