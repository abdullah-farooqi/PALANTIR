"""One pass over a capture: flows, TCP sessions and DNS payloads, held in memory.

Nothing here writes to the database or queues a task, so offline tools see exactly what the live analysis sees.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from core.config import settings
from workers.pcap import limits
from workers.pcap.artifacts import _HTTP_STARTS
from workers.pcap.capture import _CopyFilter, iter_capture_packets, normalize_flow_key, read_capture_header
from workers.pcap.flows import TCPStreamReassembler, _ByteBudget, _new_flow, _reverse_flow, _sender_is_initiator

_PROGRESS_EVERY_PACKETS = 5000


@dataclass
class CaptureExtract:
    flows: dict[str, dict[str, Any]]
    sessions: list[tuple[str, dict[str, Any]]]  # (flow key, entry); a reused port gives one flow several sessions
    udp_dns: list[tuple[str, bytes]]
    udp_dns_dropped: int
    packets_over_connection_cap: int
    skipped: dict[str, int]
    copies_removed: int
    packet_count: int
    truncated_packets: int
    wire_payload: int
    kept_payload: int
    interfaces_seen: bool
    snaplen: int


def flow_columns(flow: dict[str, Any]) -> dict[str, Any]:
    """A flow as the columns of pcap_flows, without the run it belongs to."""
    return {
        "duration_seconds": max(0.0, (flow["last_seen"] - flow["first_seen"]).total_seconds()),
        "bidirectional": flow["packet_count"] > 0 and flow["reverse_packet_count"] > 0,
        **{k: v for k, v in flow.items() if k not in ("flags", "syn_oriented")},
        "flags": flow["flags"] if flow["protocol"] == "tcp" else None,
    }


def extract_capture(capture: Path, on_progress: Callable[[int], None] | None = None) -> CaptureExtract:
    """Read an uncompressed capture once. on_progress gets the packet count every few thousand packets."""
    with capture.open("rb") as stream:
        snaplen, _linktype = read_capture_header(stream.read(4096))
    skipped: dict[str, int] = {}
    return extract_packets(iter_capture_packets(capture, skipped), snaplen, skipped, on_progress)


def extract_packets(packets: Iterable[dict[str, Any]], snaplen: int, skipped: dict[str, int],
                    on_progress: Callable[[int], None] | None = None) -> CaptureExtract:
    """The same for packets already decoded, such as one time window of a capture."""
    flows: dict[str, dict[str, Any]] = {}
    sessions: dict[str, dict[str, Any]] = {}
    retired: list[tuple[str, dict[str, Any]]] = []
    udp_dns: list[tuple[str, bytes]] = []
    udp_dns_dropped = 0
    packets_over_connection_cap = 0
    budget = _ByteBudget(limits._STREAM_BUDGET_BYTES)
    copies = _CopyFilter()
    # shortcut: fragments are matched to their first fragment by (addresses, protocol, id) only; a reused id could mix two datagrams.
    fragment_ports: dict[tuple, tuple[int, int]] = {}
    head_count = 0
    wire_payload = 0
    kept_payload = 0
    interfaces_seen = False
    stream_cap = 4 * settings.PCAP_ARTIFACT_MAX_SIZE_MB * 1024 * 1024
    packet_count = 0
    truncated_packets = 0

    for pkt in packets:
        packet_count += 1
        if on_progress and packet_count % _PROGRESS_EVERY_PACKETS == 0:
            on_progress(packet_count)
        interfaces_seen = interfaces_seen or pkt["capture_point"] is not None
        if copies.is_copy(pkt):
            continue
        if pkt["frag_id"] is not None:
            fragment = (pkt["src_ip"], pkt["dst_ip"], pkt["protocol"], pkt["frag_id"])
            if pkt["src_port"] is not None:
                if len(fragment_ports) < limits._MAX_FLOWS_PER_RUN:
                    fragment_ports[fragment] = (pkt["src_port"], pkt["dst_port"])
            elif fragment in fragment_ports:  # only the first fragment carries ports; count the rest in its flow
                pkt = {**pkt, "src_port": fragment_ports[fragment][0], "dst_port": fragment_ports[fragment][1],
                       "later_fragment": True}
        truncated_packets += pkt["truncated"]
        wire_payload += pkt["wire_payload_len"]
        kept_payload += len(pkt["payload"])

        flow_key, is_forward = normalize_flow_key(
            pkt["src_ip"], pkt["dst_ip"], pkt["src_port"], pkt["dst_port"], pkt["protocol"]
        )
        ts = pkt["timestamp"]
        flow = flows.get(flow_key)
        if flow is None:
            if len(flows) >= limits._MAX_FLOWS_PER_RUN:
                packets_over_connection_cap += 1
                continue
            flow = flows[flow_key] = _new_flow(pkt, flow_key, _sender_is_initiator(pkt))
        elif pkt["flags"].get("SYN") and not pkt["flags"].get("ACK") and not flow["syn_oriented"] \
                and (pkt["src_ip"], pkt["src_port"]) != (flow["src_ip"], flow["src_port"]):
            _reverse_flow(flow)
        if pkt["flags"].get("SYN") and not pkt["flags"].get("ACK"):
            flow["syn_oriented"] = True
        flow["first_seen"] = min(flow["first_seen"], ts)
        flow["last_seen"] = max(flow["last_seen"], ts)
        from_initiator = (pkt["src_ip"], pkt["src_port"]) == (flow["src_ip"], flow["src_port"])
        prefix = "" if from_initiator else "reverse_"
        flow[f"{prefix}packet_count"] += 1
        flow[f"{prefix}byte_count"] += pkt["length"]
        flow["fragment_count"] += pkt["fragment_count"]
        for flag, value in pkt["flags"].items():
            flow["flags"][flag] += value

        if pkt["src_port"] is None or pkt.get("later_fragment"):
            continue
        if pkt["protocol"] == "udp":
            if 53 in (pkt["src_port"], pkt["dst_port"]) and pkt["payload"]:
                if len(udp_dns) < limits._MAX_ARTIFACTS_PER_RUN:
                    udp_dns.append((flow_key, pkt["payload"]))
                else:
                    udp_dns_dropped += 1
            continue
        if pkt["protocol"] != "tcp":
            continue

        src = (pkt["src_ip"], pkt["src_port"])
        dst = (pkt["dst_ip"], pkt["dst_port"])
        is_syn = bool(pkt["flags"]["SYN"] and not pkt["flags"]["ACK"])
        entry = sessions.get(flow_key)
        # A fresh SYN with a new ISN is port reuse: never splice two connections.
        if entry is not None and is_syn and entry["reassembler"].client_isn not in (None, pkt["seq"]):
            retired.append((flow_key, sessions.pop(flow_key)))
            entry = None
        if entry is None:
            if len(sessions) + len(retired) >= limits._MAX_FLOWS_PER_RUN:
                packets_over_connection_cap += 1
                continue
            client, server = (src, dst) if _sender_is_initiator(pkt) else (dst, src)
            entry = sessions[flow_key] = {
                "client_ip": client[0], "client_port": client[1],
                "server_ip": server[0], "server_port": server[1],
                "first_seen": ts, "last_seen": ts, "truncated": False, "heads": [], "head_keys": set(),
                "reassembler": TCPStreamReassembler(snaplen=snaplen, max_bytes=stream_cap, budget=budget),
            }
        if is_syn:
            entry.update(client_ip=src[0], client_port=src[1], server_ip=dst[0], server_port=dst[1])
        entry["first_seen"] = min(entry["first_seen"], ts)
        entry["last_seen"] = max(entry["last_seen"], ts)
        entry["truncated"] = entry["truncated"] or pkt["truncated"]
        from_client = src == (entry["client_ip"], entry["client_port"])
        entry["reassembler"].add_packet(pkt, is_client=from_client)
        if pkt["payload"].startswith(_HTTP_STARTS) and head_count < limits._MAX_ARTIFACTS_PER_RUN \
                and (from_client, pkt["seq"]) not in entry["head_keys"]:
            head_count += 1
            entry["head_keys"].add((from_client, pkt["seq"]))
            entry["heads"].append((ts.isoformat(), from_client, pkt["payload"][:4096]))

    return CaptureExtract(
        flows=flows, sessions=retired + list(sessions.items()), udp_dns=udp_dns, udp_dns_dropped=udp_dns_dropped,
        packets_over_connection_cap=packets_over_connection_cap, skipped=skipped, copies_removed=copies.removed,
        packet_count=packet_count, truncated_packets=truncated_packets, wire_payload=wire_payload,
        kept_payload=kept_payload, interfaces_seen=interfaces_seen, snaplen=snaplen,
    )
