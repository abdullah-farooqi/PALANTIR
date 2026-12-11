"""TLS fingerprints and certificates that public lists tie to malware (abuse.ch SSLBL, or the operator's own file).

A fingerprint says which TLS software made the connection, and unrelated programs share one, so a listed fingerprint
is a lead (medium; low when the list only says "Adware" and the like). It becomes high when the other end is also on a
threat list. A listed certificate is the server's own, so that is high.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from models.pcap_analysis import PcapArtifacts, PcapFlows
from services.threat_feeds import load_indicators
from services.threat_indicators import GENERIC_LABELS, Indicators

PER_RULE = 50
_FINGERPRINTS = (("tls_ja3", "ja3_hash", "ja3", "TLS client fingerprint (JA3)"),
                 ("tls_ja3s", "ja3s_hash", "ja3s", "TLS server fingerprint (JA3S)"),
                 ("tls_ja4", "ja4", "ja4", "TLS client fingerprint (JA4)"))


def _rows(session: Any, run_id: str, artifact_type: str):
    return session.execute(
        select(PcapArtifacts.metadata_json, PcapFlows.src_ip, PcapFlows.dst_ip, PcapFlows.dst_port)
        .outerjoin(PcapFlows, PcapFlows.id == PcapArtifacts.flow_id)
        .where(PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == artifact_type)
        .order_by(PcapArtifacts.id).limit(20_000))


def fingerprint_detections(session: Any, run_id: str, add: Any, listed_addresses: set[str]) -> None:
    indicators = load_indicators()
    if not indicators:
        return
    for artifact_type, field, kind, what in _FINGERPRINTS:
        seen: set[tuple[str, str, str]] = set()
        for meta, src, dst, port in _rows(session, run_id, artifact_type):
            if len(seen) >= PER_RULE:
                break
            try:
                _fingerprint(indicators, meta, str(src or ""), str(dst or ""), port, kind, field, what, listed_addresses, seen, add)
            except (TypeError, ValueError, AttributeError):  # metadata of an unexpected shape costs that record, not the scoring
                continue
    seen_certs: set[tuple[str, str]] = set()
    for meta, *_ in _rows(session, run_id, "tls_certificate"):
        if len(seen_certs) >= PER_RULE:
            break
        try:
            _certificate(indicators, meta, listed_addresses, seen_certs, add)
        except (TypeError, ValueError, AttributeError):
            continue


def _fingerprint(indicators: Indicators, meta: Any, src: str, dst: str, port: Any, kind: str, field: str, what: str,
                 listed: set[str], seen: set[tuple[str, str, str]], add: Any) -> None:
    value = meta.get(field) if isinstance(meta, dict) else None
    found = indicators.lookup(kind, value)
    if not found or (value, src, dst) in seen:
        return
    seen.add((value, src, dst))
    source, label = found
    ends = f"{src} and {dst}{f':{port}' if port else ''}" if src and dst else "A connection in this capture"
    both = bool({src, dst} & listed)
    generic = label.strip().lower() in GENERIC_LABELS
    severity = "high" if both else "low" if generic else "medium"
    add("known_bad_tls_fingerprint", severity,
        f"{ends} used the {what} {value}, which {source} lists for {label}. Unrelated programs can share a fingerprint, so this is a lead to check"
        + (", not proof." if not both else ". The other end is also on a threat list, which makes it much more likely."),
        confidence="medium" if not generic else "low", details={"fingerprint": value, "list": source, "listed_as": label, "kind": kind})


def _certificate(indicators: Indicators, meta: Any, listed: set[str], seen: set[tuple[str, str]], add: Any) -> None:
    sha1 = meta.get("sha1") if isinstance(meta, dict) else None
    found = indicators.lookup("cert_sha1", sha1)
    server = str(meta.get("server") or "")
    if not found or (sha1, server) in seen:
        return
    seen.add((sha1, server))
    source, label = found
    name = str(meta.get("sni") or meta.get("subject") or "")
    add("known_bad_certificate", "high",
        f"{server or 'A server'}{f' ({name})' if name else ''} presented a certificate (SHA-1 {sha1}) that {source} lists: {label}. "
        f"That certificate was seen on a known malware server", confidence="high", mitre_technique="T1573", dst_ip=server or None,
        details={"sha1": sha1, "list": source, "listed_as": label, "subject": meta.get("subject")})
