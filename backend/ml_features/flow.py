"""Features of one connection."""
from __future__ import annotations

import math
from datetime import datetime
from typing import Any

from ml_features.schema import FLAGS, NAMED_PORTS, PROTOCOLS, STATES
from ml_features.stats import seconds, share

_MIN_SECONDS = 0.001  # a single packet has no duration; rates need a floor


def _port_features(port: int | None) -> dict[str, float]:
    other = port is not None and port not in NAMED_PORTS
    return {
        **{f"port_{named}": float(port == named) for named in NAMED_PORTS},
        "port_other_low": float(other and port < 1024),
        "port_registered": float(other and 1024 <= port < 49152),
        "port_ephemeral": float(other and port >= 49152),
    }


def _between(start: datetime | None, end: datetime | None) -> float:
    return max(0.0, (end - start).total_seconds()) if start and end else 0.0


def _session_features(session: dict[str, Any] | None) -> dict[str, float]:
    s = session or {}
    return {
        "has_session": float(bool(session)),
        **{f"state_{name}": float(s.get("state") == name) for name in STATES},
        "close_fin": float(s.get("close_reason") == "fin"),
        "close_rst": float(s.get("close_reason") == "rst"),
        "handshake_complete": float(bool(s.get("handshake_complete"))),
        "midstream": float(bool(s.get("is_midstream"))),
        "handshake_seconds": _between(s.get("syn_time"), s.get("established_time")),
        "seconds_to_close": _between(s.get("first_seen"), s.get("close_time")),
    }


def flow_features(flow: dict[str, Any], session: dict[str, Any] | None) -> dict[str, float]:
    """A pcap_flows row and the first tcp_sessions row of that flow, if it has one."""
    sent, received = flow["packet_count"], flow["reverse_packet_count"]
    bytes_out, bytes_in = flow["byte_count"], flow["reverse_byte_count"]
    duration = seconds(flow)
    flags = flow["flags"] or {}
    return {
        **{f"proto_{name}": float(flow["protocol"] == name) for name in PROTOCOLS},
        **_port_features(flow["dst_port"]),
        "log_packets_out": math.log1p(sent), "log_packets_in": math.log1p(received),
        "log_bytes_out": math.log1p(bytes_out), "log_bytes_in": math.log1p(bytes_in),
        "bytes_per_packet_out": share(bytes_out, sent), "bytes_per_packet_in": share(bytes_in, received),
        "bytes_in_share": share(bytes_in, bytes_out + bytes_in),
        "bidirectional": float(sent > 0 and received > 0),
        "log_seconds": math.log1p(duration),
        "packets_per_second": (sent + received) / max(duration, _MIN_SECONDS),
        "bytes_per_second": (bytes_out + bytes_in) / max(duration, _MIN_SECONDS),
        **{f"share_{name.lower()}": share(flags.get(name, 0), sent + received) for name in FLAGS},
        "fragmented": float(flow["fragment_count"] > 0), "dscp_set": float(bool(flow["dscp"])),
        **_session_features(session),
    }
