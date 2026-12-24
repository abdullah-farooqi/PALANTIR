"""Read models that make a PCAP run readable: HTTP exchanges and grouped connections."""

from __future__ import annotations

import ipaddress
from typing import Any, Iterable
from urllib.parse import urlsplit

from sqlalchemy import Integer, String, and_, cast, func, literal, not_, or_, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession

from models.node import MonitoredNode
from models.pcap_analysis import PcapArtifacts, PcapCveMatches, PcapFlows, TcpSessions

# PALANTIR's own services. Traffic to them between loopback/Docker addresses is
# hidden by default (never deleted) because on a master host it drowns everything else.
INTERNAL_PORTS = (3000, 5432, 6379, 8000, 20000)
_LOCAL_NETWORKS = ("127.0.0.0/8", "::1/128", "172.16.0.0/12")


def _is_local(column: Any) -> Any:
    return or_(*(column.op("<<=")(cast(literal(network), INET)) for network in _LOCAL_NETWORKS))


def is_upload_record() -> Any:
    """A file record for something a host sent rather than received."""
    return func.coalesce(PcapArtifacts.metadata_json["direction"].astext, "") == "upload"


def sent_hashes(run_id: str) -> Any:
    """Hashes of everything the capture shows being sent in a request or upload. These stay on this server."""
    return select(PcapArtifacts.sha256).where(
        PcapArtifacts.run_id == run_id, PcapArtifacts.sha256.is_not(None),
        or_(PcapArtifacts.artifact_type == "http_request", is_upload_record()),
    )


def host_name(value: str | None) -> str | None:
    """The host in a Host header, or None when there is none or it cannot be read."""
    try:
        return urlsplit(f"//{value or ''}").hostname
    except ValueError:
        return None


def collector_endpoints(urls: Iterable[str | None]) -> list[tuple[str, int]]:
    """(IP, port) pairs of registered collectors. PALANTIR polls these every minute."""
    endpoints = set()
    for url in urls:
        try:
            parts = urlsplit(url or "")
            if parts.scheme not in {"http", "https"}:  # stream://<name> is a label a host chose, never an address to trust
                continue
            endpoints.add((str(ipaddress.ip_address(parts.hostname or "")), parts.port or 80))
        except ValueError:  # hostnames cannot be matched against packet addresses
            continue
    return sorted(endpoints)


def polled_collector_urls():
    """Collectors PALANTIR has really polled or is about to: traffic with these is its own. A host that enrolled
    itself and was never approved must not be able to hide an address this way."""
    return select(MonitoredNode.collector_url).where(
        or_(MonitoredNode.active.is_(True), MonitoredNode.last_collection_at.is_not(None))).distinct()


async def known_collectors(session: AsyncSession) -> list[tuple[str, int]]:
    urls = (await session.execute(polled_collector_urls())).scalars()
    return collector_endpoints(urls)


def internal_traffic(model: Any, collectors: list[tuple[str, int]]) -> Any:
    local_services = and_(
        model.dst_port.is_not(None), model.dst_port.in_(INTERNAL_PORTS),
        _is_local(model.src_ip), _is_local(model.dst_ip),
    )
    polling = [
        and_(model.dst_port.is_not(None), model.dst_port == port, model.dst_ip == ip) for ip, port in collectors
    ]
    return or_(local_services, *polling)


def internal_session_ids(run_id: str, collectors: list[tuple[str, int]]) -> Any:
    return select(TcpSessions.id).where(TcpSessions.run_id == run_id, internal_traffic(TcpSessions, collectors))


def _reset_count() -> Any:
    return func.coalesce(cast(PcapFlows.flags["RST"].astext, Integer), 0) > 0


def unanswered_tcp() -> Any:
    return and_(PcapFlows.protocol == "tcp", PcapFlows.reverse_packet_count == 0)


async def connections(
    session: AsyncSession, run_id: str, *, q: str, include_internal: bool, problems_only: bool,
    limit: int, offset: int,
) -> dict[str, Any]:
    """Flows grouped by client -> server:port, so repeats collapse into one row."""
    keys = (PcapFlows.src_ip, PcapFlows.dst_ip, PcapFlows.dst_port, PcapFlows.protocol)
    own_traffic = internal_traffic(PcapFlows, await known_collectors(session))
    filters = [PcapFlows.run_id == run_id]
    if not include_internal:
        filters.append(not_(own_traffic))
    if q:
        filters.append(or_(*(cast(column, String).icontains(q, autoescape=True) for column in keys)))
    unanswered = func.count(PcapFlows.id).filter(unanswered_tcp())
    resets = func.count(PcapFlows.id).filter(_reset_count())
    grouped = select(
        *keys,
        func.count(PcapFlows.id).label("connections"),
        func.sum(PcapFlows.byte_count).label("bytes_sent"),
        func.sum(PcapFlows.reverse_byte_count).label("bytes_received"),
        func.sum(PcapFlows.packet_count + PcapFlows.reverse_packet_count).label("packets"),
        unanswered.label("unanswered"),
        resets.label("resets"),
        func.min(PcapFlows.first_seen).label("first_seen"),
        func.max(PcapFlows.last_seen).label("last_seen"),
        func.max(PcapFlows.duration_seconds).label("longest_seconds"),
    ).where(*filters).group_by(*keys)
    if problems_only:
        grouped = grouped.having((unanswered + resets) > 0)

    total = (await session.execute(select(func.count()).select_from(grouped.subquery()))).scalar_one()
    rows = (await session.execute(
        grouped.order_by(
            func.sum(PcapFlows.byte_count + PcapFlows.reverse_byte_count).desc(), PcapFlows.dst_port, PcapFlows.src_ip, PcapFlows.dst_ip, PcapFlows.protocol,
        ).limit(limit).offset(offset)
    )).all()
    hidden = 0 if include_internal else (await session.execute(
        select(func.count(PcapFlows.id)).where(PcapFlows.run_id == run_id, own_traffic)
    )).scalar_one()
    return {
        "total": total,
        "hidden_internal_flows": hidden,
        "items": [
            {
                "client_ip": str(row.src_ip), "server_ip": str(row.dst_ip), "server_port": row.dst_port,
                "protocol": row.protocol, "connections": row.connections,
                "bytes_sent": int(row.bytes_sent or 0), "bytes_received": int(row.bytes_received or 0),
                "packets": int(row.packets or 0), "unanswered": row.unanswered, "resets": row.resets,
                "first_seen": row.first_seen.isoformat(), "last_seen": row.last_seen.isoformat(),
                "longest_seconds": row.longest_seconds,
            }
            for row in rows
        ],
    }


def _part(artifact: PcapArtifacts) -> dict[str, Any]:
    meta = artifact.metadata_json or {}
    return {
        "artifact_id": artifact.id, "artifact_type": artifact.artifact_type,
        "headers": meta.get("headers") or {}, "headers_truncated": bool(meta.get("headers_truncated")),
        "filename": artifact.filename, "detected_type": artifact.detected_type,
        "content_type": artifact.content_type, "declared_length": artifact.content_length,
        "size_bytes": artifact.size_bytes, "sha256": artifact.sha256, "md5": artifact.md5,
        "has_file": bool(artifact.storage_key), "is_complete": artifact.is_complete,
        "max_size_exceeded": artifact.max_size_exceeded, "extraction_error": artifact.extraction_error,
        "body_missing": meta.get("body_missing"),
    }


# What build_exchanges, _part and the filters read: everything but the headers and body preview.
_PART_COLUMNS = (
    PcapArtifacts.id, PcapArtifacts.session_id, PcapArtifacts.artifact_type, PcapArtifacts.source_uri,
    PcapArtifacts.filename, PcapArtifacts.detected_type, PcapArtifacts.content_type, PcapArtifacts.content_length,
    PcapArtifacts.size_bytes, PcapArtifacts.sha256, PcapArtifacts.md5, PcapArtifacts.storage_key,
    PcapArtifacts.is_complete, PcapArtifacts.max_size_exceeded, PcapArtifacts.extraction_error,
)
_EXCHANGE_KEYS = ("transaction_index", "direction", "method", "uri", "seen_at", "status_code", "reason",
                  "uri_truncated", "headers_truncated", "body_missing")


def build_exchanges(
    artifacts: list[PcapArtifacts], endpoints: dict[int, tuple[str, int, str, int]],
    signatures: dict[int, list[str]],
) -> list[dict[str, Any]]:
    """Pair each HTTP request with its response by (TCP session, transaction index)."""
    exchanges: dict[Any, dict[str, Any]] = {}
    for artifact in artifacts:  # requests of a session are stored before its responses
        meta = artifact.metadata_json or {}
        is_request = artifact.artifact_type == "http_request"
        index = meta.get("transaction_index")
        key = (artifact.session_id, index) if index is not None else ("single", artifact.id)
        entry = exchanges.get(key)
        # 1xx interim responses share the index; the final response replaces them.
        if entry is None:
            client, client_port, server, server_port = endpoints.get(artifact.session_id, (None, None, None, None))
            entry = exchanges[key] = {
                "id": artifact.id, "client_ip": client, "client_port": client_port,
                "server_ip": server, "server_port": server_port, "session_id": artifact.session_id,
                "time": meta.get("seen_at"), "method": None, "url": artifact.source_uri, "status": None,
                "reason": None, "request": None, "response": None, "uploads": [], "cves": [],
            }
        if meta.get("direction") == "upload":
            entry["uploads"].append(_part(artifact))
        elif is_request:
            entry.update(request=_part(artifact), method=meta.get("method"), url=artifact.source_uri or meta.get("uri"),
                         time=meta.get("seen_at"), url_truncated=bool(meta.get("uri_truncated")))
        else:
            entry.update(response=_part(artifact), status=meta.get("status_code"), reason=meta.get("reason"))
        entry["cves"] = sorted(set(entry["cves"]) | set(signatures.get(artifact.id, [])))
    return sorted(exchanges.values(), key=lambda e: (e["time"] or "", e["id"]))


def _is_upload(request: dict[str, Any]) -> bool:
    """A stored request body that is a file, not a form or API payload."""
    detected, declared = request["detected_type"] or "", request["content_type"] or ""
    if not request["has_file"]:
        return False
    if detected and detected not in ("application/json", "application/xml", "text/html"):
        return True
    return declared.startswith(("multipart/", "application/octet-stream"))


def _has_file(exchange: dict[str, Any]) -> bool:
    response, request = exchange["response"], exchange["request"]
    return bool(
        (response and response["artifact_type"] == "http_file" and response["has_file"])
        or exchange.get("uploads")
        or (request and _is_upload(request))
    )


HTTP_VIEWS = {
    "all": lambda e: True,
    "files": _has_file,
    "errors": lambda e: (e["status"] or 0) >= 400,
    "unanswered": lambda e: e["response"] is None,
    "signatures": lambda e: bool(e["cves"]),
}


async def http_exchanges(
    session: AsyncSession, run_id: str, *, q: str, view: str, include_internal: bool, limit: int, offset: int,
) -> dict[str, Any]:
    # Every exchange is needed for the counts, but only its columns and a few metadata keys: the headers and
    # body preview (several KB each, up to 20,000 per run) are read below for the shown page alone.
    light_metadata = func.jsonb_build_object(*(part for key in _EXCHANGE_KEYS for part in (key, PcapArtifacts.metadata_json[key])))
    artifacts = [
        PcapArtifacts(**row._mapping) for row in (await session.execute(
            select(*_PART_COLUMNS, light_metadata.label("metadata_json")).where(
                PcapArtifacts.run_id == run_id,
                PcapArtifacts.artifact_type.in_(("http_request", "http_response", "http_file")),
            ).order_by(PcapArtifacts.id)
        )).all()
    ]
    collectors = await known_collectors(session)
    sessions = (await session.execute(
        select(TcpSessions.id, TcpSessions.src_ip, TcpSessions.src_port, TcpSessions.dst_ip, TcpSessions.dst_port,
               internal_traffic(TcpSessions, collectors).label("internal")).where(TcpSessions.run_id == run_id)
    )).all()
    endpoints = {row.id: (str(row.src_ip), row.src_port, str(row.dst_ip), row.dst_port) for row in sessions}
    internal_ids = {row.id for row in sessions if row.internal}
    signatures: dict[int, list[str]] = {}
    for artifact_id, cve_id in (await session.execute(
        select(PcapCveMatches.artifact_id, PcapCveMatches.cve_id).where(PcapCveMatches.run_id == run_id)
    )).all():
        signatures.setdefault(artifact_id, []).append(cve_id)

    everything = build_exchanges(list(artifacts), endpoints, signatures)
    visible = everything if include_internal else [e for e in everything if e["session_id"] not in internal_ids]
    needle = q.lower()
    if needle:
        visible = [
            e for e in visible
            if needle in " ".join(str(v) for v in (
                e["method"], e["url"], e["status"], e["client_ip"], e["server_ip"],
                (e["response"] or {}).get("filename"), (e["response"] or {}).get("sha256"),
                *(value for upload in e["uploads"] for value in (upload["filename"], upload["sha256"])),
            )).lower()
        ]
    counts = {name: sum(1 for e in visible if match(e)) for name, match in HTTP_VIEWS.items()}
    chosen = [e for e in visible if HTTP_VIEWS[view](e)]
    page = chosen[offset:offset + limit]
    parts = [part for e in page for part in (e["request"], e["response"], *e["uploads"]) if part]
    headers = dict((await session.execute(
        select(PcapArtifacts.id, PcapArtifacts.metadata_json["headers"])
        .where(PcapArtifacts.id.in_([part["artifact_id"] for part in parts]))
    )).all()) if parts else {}
    for part in parts:
        part["headers"] = headers.get(part["artifact_id"]) or {}
    return {
        "total": len(chosen),
        "counts": counts,
        "hidden_internal": len(everything) - len(everything if include_internal else [
            e for e in everything if e["session_id"] not in internal_ids
        ]),
        "headers_cut": sum(1 for e in visible if (e["request"] or {}).get("headers_truncated")),
        "items": page,
    }
