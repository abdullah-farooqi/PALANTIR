"""Names and order of every feature. A trained model is only valid for the exact schema it was trained on.

Nothing here identifies a machine, a date or a capture setting: no addresses, raw port numbers, times, ids, packet
length limit, or byte counters that depend on it. The "dns" features are the exception: they need whole packets, so a
capture whose packets were cut must not be scored with them.
"""
from __future__ import annotations

import hashlib
import json
import math
from array import array

# Raise this when a feature keeps its name but is calculated differently.
VERSION = 1

NAMED_PORTS = (21, 22, 23, 25, 53, 80, 110, 123, 143, 389, 443, 445, 3306, 3389, 5432, 6379, 8080)
PROTOCOLS = ("tcp", "udp", "icmp", "icmpv6")
FLAGS = ("SYN", "ACK", "FIN", "RST", "PSH", "URG")
STATES = ("open", "established", "closed", "reset", "half_open", "incomplete")

FEATURES: dict[str, dict[str, tuple[str, ...]]] = {
    "flow": {
        "protocol": tuple(f"proto_{name}" for name in PROTOCOLS),
        "port": (*(f"port_{port}" for port in NAMED_PORTS), "port_other_low", "port_registered", "port_ephemeral"),
        "volume": ("log_packets_out", "log_packets_in", "log_bytes_out", "log_bytes_in", "bytes_per_packet_out",
                   "bytes_per_packet_in", "bytes_in_share", "bidirectional"),
        "time": ("log_seconds", "packets_per_second", "bytes_per_second"),
        "flags": tuple(f"share_{name.lower()}" for name in FLAGS),
        "ip": ("fragmented", "dscp_set"),
        "session": ("has_session", *(f"state_{name}" for name in STATES), "close_fin", "close_rst", "handshake_complete",
                    "midstream", "handshake_seconds", "seconds_to_close"),
    },
    "source": {
        "reach": ("flows", "flows_per_second", "peak_flows_per_second", "distinct_hosts", "distinct_ports", "distinct_services"),
        "failure": ("failed_share", "reset_share", "tiny_flow_share", "stealth_probes"),
        "volume": ("log_bytes_out", "log_bytes_in", "bytes_out_share", "log_largest_flow_out"),
        "repeat": ("top_service_sessions", "top_service_mean_seconds", "top_service_seconds_spread", "top_service_mean_bytes",
                   "top_service_bytes_spread", "top_service_handshake_share"),
        "beacon": ("beacon_calls", "beacon_period", "beacon_jitter", "beacon_bytes_spread"),
        "dns": ("dns_queries", "dns_domains"),
        "icmp": ("icmp_packets", "icmp_mean_bytes"),
    },
    "destination": {
        "protocol": tuple(f"proto_{name}" for name in PROTOCOLS),
        "load": ("distinct_sources", "flows", "flows_per_second", "peak_flows_per_second", "packets_per_second", "mean_bytes_in_packet"),
        "answer": ("failed_share", "reply_share"),
    },
    "dns": {
        "volume": ("distinct_names", "queries", "queries_per_second", "hosts"),
        "label": ("mean_label_length", "max_label_length", "mean_label_entropy", "max_label_entropy", "digit_label_share",
                  "hex_label_share", "mean_labels"),
        "record": ("txt_share", "address_share", "cname_share", "log_mean_ttl"),
    },
}


def names(kind: str) -> tuple[str, ...]:
    return tuple(name for group in FEATURES[kind].values() for name in group)


def schema_hash(kind: str) -> str:
    """Stored with every model; a model whose hash differs from the running code must not be used."""
    return hashlib.sha256(json.dumps([VERSION, kind, names(kind)]).encode()).hexdigest()


def to_vector(kind: str, features: dict[str, float]) -> array:
    """The features as 32-bit floats in schema order. Refuses missing, unknown and non-finite values."""
    wrong = set(names(kind)) ^ set(features) or {name for name, value in features.items() if not math.isfinite(value)}
    if wrong:
        raise ValueError(f"Features for {kind} do not match the schema: {', '.join(sorted(wrong))}")
    return array("f", (features[name] for name in names(kind)))
