"""Features of one host, or one service, over a time window.

The rows passed in are the window: cutting a capture into windows, and leaving out PALANTIR's own traffic, is the
caller's job. Addresses only group the rows; they are never a feature.
"""
from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Callable, Iterable
from typing import Any

from ml_features.schema import PROTOCOLS
from ml_features.stats import mean, peak_per_second, seconds, share, spread
from workers.pcap.heuristics import BEACON_EXPECTED_PORTS, _parent_domain, call_regularity, is_failed_attempt, stealth_scan_kind

Row = dict[str, Any]


def _group(rows: Iterable[Row], key: Callable[[Row], Any]) -> dict[Any, list[Row]]:
    groups: dict[Any, list[Row]] = defaultdict(list)
    for row in rows:
        groups[key(row)].append(row)
    return groups


def _is_stealth_probe(flow: Row) -> bool:
    """The same test the stealth-scan detection applies to one flow."""
    replies = flow["reverse_packet_count"]
    return flow["protocol"] == "tcp" and flow["packet_count"] <= 2 and replies <= 1 \
        and stealth_scan_kind(flow["flags"], answered=bool(replies)) is not None


def _busiest_service(sessions: list[Row]) -> dict[str, float]:
    """The service with the most sessions: repeated, equal, short sessions are what password guessing looks like."""
    best = (0, 0.0, 0.0, 0.0, 0.0, 0.0)
    for group in _group(sessions, lambda s: (s["dst_ip"], s["dst_port"])).values():
        if len(group) < best[0]:
            continue
        lengths, sizes = [seconds(s) for s in group], [s["client_bytes"] + s["server_bytes"] for s in group]
        best = max(best, (len(group), mean(lengths), spread(lengths), mean(sizes), spread(sizes),
                          mean([float(s["handshake_complete"]) for s in group])))
    return dict(zip(("top_service_sessions", "top_service_mean_seconds", "top_service_seconds_spread",
                     "top_service_mean_bytes", "top_service_bytes_spread", "top_service_handshake_share"), map(float, best)))


def _steadiest_calls(flows: list[Row]) -> dict[str, float]:
    """The target called at the most regular interval. Not the busiest one: a beacon hides behind normal traffic."""
    candidates = []
    calls = [f for f in flows if f["protocol"] in ("tcp", "udp") and f["dst_port"] not in BEACON_EXPECTED_PORTS]
    for group in _group(calls, lambda f: (f["dst_ip"], f["dst_port"], f["protocol"])).values():
        start = min(f["first_seen"] for f in group)
        timing = call_regularity([(f["first_seen"] - start).total_seconds() for f in group])
        if timing:
            period, jitter = timing
            candidates.append((jitter, -len(group), period, spread([f["byte_count"] + f["reverse_byte_count"] for f in group])))
    jitter, count, period, size_spread = min(candidates, default=(0.0, 0, 0.0, 0.0))
    return {"beacon_calls": float(-count), "beacon_period": period, "beacon_jitter": jitter, "beacon_bytes_spread": size_spread}


def _one_source(flows: list[Row], sessions: list[Row], queries: list[Row], window_seconds: float) -> dict[str, float]:
    bytes_out, bytes_in = sum(f["byte_count"] for f in flows), sum(f["reverse_byte_count"] for f in flows)
    tcp = [f for f in flows if f["protocol"] == "tcp"]
    icmp = [f for f in flows if f["protocol"] in ("icmp", "icmpv6")]
    icmp_packets = sum(f["packet_count"] + f["reverse_packet_count"] for f in icmp)
    return {
        "flows": float(len(flows)), "flows_per_second": len(flows) / window_seconds,
        "peak_flows_per_second": float(peak_per_second(flows)),
        "distinct_hosts": float(len({f["dst_ip"] for f in flows})),
        "distinct_ports": float(len({f["dst_port"] for f in flows if f["dst_port"] is not None})),
        "distinct_services": float(len({(f["dst_ip"], f["dst_port"]) for f in flows if f["dst_port"] is not None})),
        "failed_share": share(sum(map(is_failed_attempt, sessions)), len(sessions)),
        "reset_share": share(sum(bool((f["flags"] or {}).get("RST")) for f in tcp), len(tcp)),
        "tiny_flow_share": share(sum(f["packet_count"] + f["reverse_packet_count"] <= 2 for f in flows), len(flows)),
        "stealth_probes": float(sum(map(_is_stealth_probe, flows))),
        "log_bytes_out": math.log1p(bytes_out), "log_bytes_in": math.log1p(bytes_in),
        "bytes_out_share": share(bytes_out, bytes_out + bytes_in),
        "log_largest_flow_out": math.log1p(max((f["byte_count"] for f in flows), default=0)),
        **_busiest_service(sessions),
        **_steadiest_calls(flows),
        "dns_queries": float(len(queries)), "dns_domains": float(len({_parent_domain(q["query_name"]) for q in queries})),
        "icmp_packets": float(icmp_packets),
        "icmp_mean_bytes": share(sum(f["byte_count"] + f["reverse_byte_count"] for f in icmp), icmp_packets),
    }


def source_features(flows: Iterable[Row], sessions: Iterable[Row], dns: Iterable[Row], window_seconds: float) -> dict[Any, dict[str, float]]:
    """Address of each host that opened a connection or asked for a name -> its features."""
    flows_of, sessions_of = _group(flows, lambda f: f["src_ip"]), _group(sessions, lambda s: s["src_ip"])
    queries_of = _group((q for q in dns if not q["is_response"]), lambda q: q["host"])
    return {host: _one_source(flows_of.get(host, []), sessions_of.get(host, []), queries_of.get(host, []), window_seconds)
            for host in dict.fromkeys([*flows_of, *queries_of])}


def destination_features(flows: Iterable[Row], sessions: Iterable[Row], window_seconds: float) -> dict[tuple, dict[str, float]]:
    """(address, port, protocol) of each service contacted -> its features."""
    sessions_of = _group(sessions, lambda s: (s["dst_ip"], s["dst_port"], "tcp"))
    found = {}
    for service, group in _group(flows, lambda f: (f["dst_ip"], f["dst_port"], f["protocol"])).items():
        tried = sessions_of.get(service, [])
        sent, replies = sum(f["packet_count"] for f in group), sum(f["reverse_packet_count"] for f in group)
        found[service] = {
            **{f"proto_{name}": float(service[2] == name) for name in PROTOCOLS},
            "distinct_sources": float(len({f["src_ip"] for f in group})), "flows": float(len(group)),
            "flows_per_second": len(group) / window_seconds, "peak_flows_per_second": float(peak_per_second(group)),
            "packets_per_second": sent / window_seconds,
            "mean_bytes_in_packet": share(sum(f["byte_count"] for f in group), sent),
            "failed_share": share(sum(map(is_failed_attempt, tried)), len(tried)),
            "reply_share": share(replies, sent + replies),
        }
    return found
