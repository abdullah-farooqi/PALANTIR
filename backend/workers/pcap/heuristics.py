"""Behaviour found in one analysed capture, stored as pcap_detections rows.

Every rule is a threshold on what the earlier stages stored, so each finding can be
checked by hand in the Sessions, Connections, Artifacts and IOCs tabs.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import and_, func, or_, select

from models.pcap_analysis import PcapArtifacts, PcapCveMatches, PcapDetections, PcapFlows, PcapIocs, TcpSessions
from services.pcap_views import internal_traffic

# Connection attempts that never completed. Sessions joined mid-stream are not attempts.
FAILED_ATTEMPT = or_(
    TcpSessions.state == "half_open",
    and_(TcpSessions.state == "open", TcpSessions.client_isn.is_not(None)),
    # Refused: the SYN was answered with a reset, as at a closed port.
    and_(TcpSessions.state == "reset", TcpSessions.client_isn.is_not(None), TcpSessions.handshake_complete.is_(False)),
)

# The overall score a run cannot fall below once it holds a finding of this severity.
SEVERITY_FLOOR = {"medium": 4.0, "high": 7.0, "critical": 9.0}

FLOOD_MIN_ATTEMPTS, FLOOD_MIN_RATE = 500, 100.0  # failed attempts at one service, and per second
DATAGRAM_FLOOD_MIN_PACKETS, DATAGRAM_FLOOD_MIN_RATE = 5000, 500.0
SCAN_MIN_TARGETS = 20  # distinct ports, or hosts, one source failed to reach
PER_RULE = 50

EXECUTABLE_TYPES = {"application/x-dosexec", "application/x-executable"}
EXECUTABLE_EXTENSIONS = {"exe", "dll", "scr", "com", "pif", "cpl", "msi", "bat", "cmd", "ps1", "vbs", "js", "jar",
                         "hta", "lnk", "elf", "bin", "so", "run", "sh", "appimage"}
DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "jpg", "jpeg",
                       "png", "gif", "mp3", "mp4", "zip"}

_TABS = {"syn_flood": "sessions", "port_scan": "sessions", "datagram_flood": "connections",
         "disguised_executable": "artifacts", "exploit_attempt": "cve_matches", "known_malware": "iocs", "threat_list_contact": "iocs"}


def floor(severity: str) -> float:
    return SEVERITY_FLOOR.get(severity, 0.0)


def risk_factor(detection: PcapDetections, points: int) -> dict[str, Any]:
    return {"severity": detection.severity, "title": detection.description, "points": points,
            "target_tab": _TABS.get(detection.category, "overview")}


def disguise(filename: str | None, detected_type: str | None) -> str | None:
    """Why a carved file's name hides that it is a program, or None."""
    parts = (filename or "").lower().rsplit("/", 1)[-1].split(".")
    extension = parts[-1] if len(parts) > 1 else ""
    if detected_type in EXECUTABLE_TYPES and extension and extension not in EXECUTABLE_EXTENSIONS:
        return f"is a program named as a .{extension} file"
    if extension in EXECUTABLE_EXTENSIONS and len(parts) > 2 and parts[-2] in DOCUMENT_EXTENSIONS:
        return f"is a .{extension} program named to look like a .{parts[-2]} file"
    return None


def _seconds(start: datetime | None, end: datetime | None) -> float:
    return (end - start).total_seconds() if start and end else 0.0


def find_detections(session: Any, run_id: str, evidence_id: int, own_traffic: Any,
                    intel_hits: list[PcapIocs]) -> list[PcapDetections]:
    found: list[PcapDetections] = []

    def add(category: str, severity: str, description: str, *, kind: str = "behavioral",
            confidence: str = "high", **fields: Any) -> None:
        found.append(PcapDetections(
            run_id=run_id, evidence_id=evidence_id, source="heuristic", detection_type=kind, category=category,
            severity=severity, confidence=confidence, score=SEVERITY_FLOOR.get(severity),
            description=description[:2000], **fields,
        ))

    attempts = (TcpSessions.run_id == run_id, FAILED_ATTEMPT, ~internal_traffic(TcpSessions, own_traffic))
    first, last = func.min(TcpSessions.first_seen), func.max(TcpSessions.last_seen)
    sources = func.count(TcpSessions.src_ip.distinct())
    for dst_ip, dst_port, count, senders, sender, start, end in session.execute(
        select(TcpSessions.dst_ip, TcpSessions.dst_port, func.count(), sources, func.min(TcpSessions.src_ip), first, last)
        .where(*attempts).group_by(TcpSessions.dst_ip, TcpSessions.dst_port)
        .having(func.count() >= FLOOD_MIN_ATTEMPTS).order_by(func.count().desc()).limit(PER_RULE)
    ):
        seconds = _seconds(start, end)
        rate = count / max(seconds, 1.0)
        if rate >= FLOOD_MIN_RATE:
            add("syn_flood", "high" if count >= 10_000 or rate >= 1_000 else "medium",
                f"SYN flood: {count:,} connection attempts to {dst_ip}:{dst_port} never completed "
                f"in {seconds:.0f} s ({rate:,.0f}/s), from {senders:,} source(s)",
                mitre_technique="T1498", dst_ip=dst_ip, dst_port=dst_port, src_ip=sender if senders == 1 else None,
                detected_at=start, details={"attempts": count, "sources": senders, "per_second": round(rate, 1)})

    ports, hosts = func.count(TcpSessions.dst_port.distinct()), func.count(TcpSessions.dst_ip.distinct())
    for src_ip, port_count, host_count, start, end in session.execute(
        select(TcpSessions.src_ip, ports, hosts, first, last).where(*attempts).group_by(TcpSessions.src_ip)
        .having(or_(ports >= SCAN_MIN_TARGETS, hosts >= SCAN_MIN_TARGETS))
        .order_by(func.count().desc()).limit(PER_RULE)
    ):
        add("port_scan", "high" if max(port_count, host_count) >= 200 else "medium",
            f"Port scan: {src_ip} tried {port_count:,} port(s) on {host_count:,} host(s) "
            f"in {_seconds(start, end):.0f} s without completing a connection",
            mitre_technique="T1046", src_ip=src_ip, detected_at=start,
            details={"ports": port_count, "hosts": host_count})

    packets = func.sum(PcapFlows.packet_count)
    for dst_ip, protocol, count, size, replies, senders, start, end in session.execute(
        select(PcapFlows.dst_ip, PcapFlows.protocol, packets, func.sum(PcapFlows.byte_count),
               func.sum(PcapFlows.reverse_packet_count), func.count(PcapFlows.src_ip.distinct()),
               func.min(PcapFlows.first_seen), func.max(PcapFlows.last_seen))
        .where(PcapFlows.run_id == run_id, PcapFlows.protocol.in_(("udp", "icmp", "icmpv6")),
               ~internal_traffic(PcapFlows, own_traffic))
        .group_by(PcapFlows.dst_ip, PcapFlows.protocol)
        .having(packets >= DATAGRAM_FLOOD_MIN_PACKETS).order_by(packets.desc()).limit(PER_RULE)
    ):
        seconds = _seconds(start, end)
        rate = count / max(seconds, 1.0)
        # Small packets nobody answers; a QUIC download or a busy DNS server sends large ones, or replies.
        if rate >= DATAGRAM_FLOOD_MIN_RATE and int(size or 0) / count < 300 and int(replies or 0) < count / 10:
            add("datagram_flood", "high" if rate >= 5_000 else "medium",
                f"{protocol.upper()} flood: {count:,} packets to {dst_ip} in {seconds:.0f} s ({rate:,.0f}/s), "
                f"from {senders:,} source(s)",
                mitre_technique="T1498", dst_ip=dst_ip, detected_at=start,
                details={"packets": count, "sources": senders, "per_second": round(rate, 1)})

    for artifact in session.execute(select(PcapArtifacts).where(
            PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type == "http_file")).scalars():
        reason = disguise(artifact.filename, artifact.detected_type)
        if reason:
            add("disguised_executable", "high", f"Disguised executable: {artifact.filename} {reason}",
                kind="signature_alert", mitre_technique="T1036", flow_id=artifact.flow_id,
                session_id=artifact.session_id, details={"sha256": artifact.sha256, "type": artifact.detected_type,
                                                         "url": artifact.source_uri})

    # CVSS alone is capped at 45 % of the score, so a CVSS 10 payload would read "medium". A known exploit string
    # sent in a request is an attempt, not proof of a break-in: high, not critical.
    attempts_by_cve: dict[str, list[PcapCveMatches]] = {}
    for match in session.execute(select(PcapCveMatches).where(
            PcapCveMatches.run_id == run_id, PcapCveMatches.match_type == "payload_signature",
            PcapCveMatches.confidence == "high").order_by(PcapCveMatches.cvss_score.desc().nulls_last(), PcapCveMatches.id)).scalars():
        if str((match.matched_data or {}).get("location") or "").startswith("HTTP request"):
            attempts_by_cve.setdefault(match.cve_id, []).append(match)
    for cve_id, hits in list(attempts_by_cve.items())[:PER_RULE]:
        title = (hits[0].matched_data or {}).get("title") or cve_id
        add("exploit_attempt", "high", f"Exploit attempt: {cve_id} {title} in {len(hits)} request(s)",
            kind="signature_alert", mitre_technique="T1190", flow_id=hits[0].flow_id,
            details={"cve": cve_id, "cvss": float(hits[0].cvss_score or 0), "requests": len(hits)})

    for ioc in intel_hits[:PER_RULE]:
        match = ioc.threat_intel_match or {}
        if any(m.get("strong") for m in match.get("providers") or []):
            add("known_malware", "high", f"Known malware file: {match.get('description')}", kind="signature_alert",
                details={"sha256": ioc.ioc_value})
        elif ioc.ioc_type in ("ipv4", "ipv6"):
            add("threat_list_contact", "medium",
                f"Traffic with an address {'on a threat list' if any('network' in m for m in match['providers']) else 'flagged by threat intelligence'}: "
                f"{ioc.ioc_value} ({match.get('description')})",
                kind="signature_alert", confidence="medium", details={"address": ioc.ioc_value})

    return sorted(found, key=lambda d: floor(d.severity), reverse=True)
