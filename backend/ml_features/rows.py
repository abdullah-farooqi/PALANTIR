"""A parsed capture as the rows the feature code reads: the same columns the database has."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from workers.pcap.artifacts import _safe_parse, parse_dns_packet
from workers.pcap.extract import CaptureExtract, flow_columns
from workers.pcap.flows import session_columns


@dataclass(frozen=True)
class CaptureRows:
    flows: list[dict[str, Any]]
    sessions: list[dict[str, Any]]
    dns: list[dict[str, Any]]
    _first_session: dict[str, dict[str, Any]] = field(repr=False)

    def session_of(self, flow: dict[str, Any]) -> dict[str, Any] | None:
        """The flow's first session; a reused port gives a flow several."""
        return self._first_session.get(flow["flow_key"])


def rows_from_capture(found: CaptureExtract) -> CaptureRows:
    """shortcut: DNS over TCP is not read here, add it if a dataset turns out to carry much of it."""
    sessions, first = [], {}
    for key, entry in found.sessions:
        row = session_columns(entry, found.snaplen)
        sessions.append(row)
        if key not in first or row["first_seen"] < first[key]["first_seen"]:
            first[key] = row
    dns = []
    for key, payload in found.udp_dns:
        message = _safe_parse(parse_dns_packet, payload)
        if message and message.get("query_name"):
            flow = found.flows[key]
            dns.append({**message, "host": flow["src_ip"], "server": flow["dst_ip"]})
    return CaptureRows([flow_columns(flow) for flow in found.flows.values()], sessions, dns, first)
