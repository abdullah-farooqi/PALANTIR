from __future__ import annotations

import logging
from datetime import datetime
from typing import Any
from models.pcap_analysis import (
    TcpSessions,
)

from workers.pcap import limits
from workers.pcap.community_id import community_id

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# TCP stream reassembly
# ─────────────────────────────────────────────────────────────────────────────

_SEQ_MASK = 0xFFFFFFFF
_SEQ_HALF = 0x80000000


class _ByteBudget:
    """Shared ceiling on buffered payload across every session of one run."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0

    def take(self, count: int) -> bool:
        if self.used + count > self.limit:
            return False
        self.used += count
        return True

    def release(self, count: int) -> None:
        self.used -= count


class TCPStreamReassembler:
    """Per-session TCP sequence tracking and bidirectional stream reassembly.

    A stream only ever holds contiguous bytes: after a gap or a ceiling hit nothing
    more is spliced on, so carved files are never silently corrupted.
    """

    def __init__(
        self,
        snaplen: int = 65535,
        max_bytes: int = 40 * 1024 * 1024,
        max_ooo_bytes: int = 2 * 1024 * 1024,
        max_ooo_segments: int = 1000,
        budget: _ByteBudget | None = None,
    ) -> None:
        self.snaplen = snaplen
        self.max_bytes = max_bytes
        self.max_ooo_bytes = max_ooo_bytes
        self.max_ooo_segments = max_ooo_segments
        self.budget = budget or _ByteBudget(limits._STREAM_BUDGET_BYTES)
        self.state = "open"
        self.syn_seen = False
        self.syn_ack_seen = False
        self.client_isn: int | None = None
        self.server_isn: int | None = None
        self.client_win: int = 0
        self.server_win: int = 0
        self.syn_time: datetime | None = None
        self.established_time: datetime | None = None
        self.close_time: datetime | None = None
        self.last_activity: datetime | None = None

        self.client_expected: int | None = None
        self.server_expected: int | None = None
        self.client_buffer: dict[int, bytes] = {}
        self.server_buffer: dict[int, bytes] = {}
        self.client_ooo_held = 0
        self.server_ooo_held = 0
        self.client_stream = bytearray()
        self.server_stream = bytearray()
        self.client_capped = False
        self.server_capped = False
        self.client_fin = False
        self.server_fin = False
        self.server_fin_seq: int | None = None  # where the server's data ends, per its FIN
        # Set once a snaplen-cut segment is appended: nothing after it can ever join the stream.
        self.client_cut = False
        self.server_cut = False
        self.client_islands: list[bytes] = []
        self.server_islands: list[bytes] = []

        self.client_packets = 0
        self.server_packets = 0
        self.client_bytes = 0
        self.server_bytes = 0

        self.total_bytes = 0
        self.reassembled_bytes = 0
        self.missing_bytes = 0
        self.retransmit_bytes = 0
        self.ooo_bytes = 0
        self.ooo_dropped_bytes = 0
        self.overlap_bytes = 0

    def add_packet(self, pkt: dict[str, Any], is_client: bool) -> None:
        ts = pkt["timestamp"]
        flags = pkt.get("flags") or {}
        seq = pkt.get("seq", 0)
        win = pkt.get("win", 0)
        payload = pkt.get("payload") or b""
        self.last_activity = ts

        length = pkt.get("length", len(payload))
        if is_client:
            self.client_packets += 1
            self.client_bytes += length
            self.client_win = win
            if flags.get("SYN") and not flags.get("ACK"):
                if not self.syn_seen:  # a repeated SYN must not rewind the stream
                    self.syn_time = ts
                    self.client_isn = seq
                    self.client_expected = (seq + 1) & _SEQ_MASK
                self.syn_seen = True
            elif flags.get("ACK") and self.syn_seen and self.syn_ack_seen and self.state == "half_open":
                self.state = "established"
                self.established_time = ts
        else:
            self.server_packets += 1
            self.server_bytes += length
            self.server_win = win
            if flags.get("SYN") and flags.get("ACK") and not self.syn_ack_seen:
                self.syn_ack_seen = True
                self.server_isn = seq
                self.server_expected = (seq + 1) & _SEQ_MASK
                self.state = "half_open"

        wire_len = max(len(payload), pkt.get("wire_payload_len", 0))
        if wire_len:
            self._reassemble_direction(payload, (seq + bool(flags.get("SYN"))) & _SEQ_MASK, is_client, wire_len)

        if flags.get("RST"):
            self.state = "reset"
            self.close_time = ts
        elif flags.get("FIN"):
            if is_client:
                self.client_fin = True
            else:
                self.server_fin = True
                self.server_fin_seq = (seq + wire_len) & _SEQ_MASK
            if self.close_time is None:
                self.close_time = ts
            if self.state != "reset" and (not self.syn_seen or (self.client_fin and self.server_fin)):
                self.state = "closed"

    def server_closed_whole(self) -> bool:
        """The server closed its side and every byte up to that close arrived, so a body that
        runs until the close is complete. A FIN after a hole proves nothing about the missing bytes."""
        if not self.server_fin or self.server_cut:
            return False
        return self.server_expected is None or self.server_expected == self.server_fin_seq

    def _reassemble_direction(self, payload: bytes, seq: int, is_client: bool, wire_len: int) -> None:
        side = "client" if is_client else "server"
        self.total_bytes += wire_len
        if getattr(self, f"{side}_cut"):
            self.missing_bytes += wire_len
            return
        lost = wire_len - len(payload)  # bytes the capture never kept
        if not payload:
            self.missing_bytes += lost
            setattr(self, f"{side}_cut", True)
            return
        expected = getattr(self, f"{side}_expected")
        if expected is None:
            expected = seq

        # Sequence comparisons are modulo 2^32 so streams survive wraparound.
        delta = (seq - expected) & _SEQ_MASK
        if delta >= _SEQ_HALF:  # starts before the expected byte
            behind = _SEQ_MASK + 1 - delta
            if behind >= len(payload):
                self.retransmit_bytes += len(payload)
                return
            self.retransmit_bytes += behind
            self.overlap_bytes += behind
            payload = payload[behind:]
            delta = 0

        if delta:
            self.missing_bytes += lost
            self._hold(side, (expected + delta) & _SEQ_MASK, payload)
        else:
            buf: dict[int, bytes] = getattr(self, f"{side}_buffer")
            expected = self._append(side, expected, payload)
            if lost:
                self.missing_bytes += lost
                setattr(self, f"{side}_cut", True)
                for held in buf.values():
                    self._unhold(side, len(held))
                buf.clear()
            while buf:
                key = expected if expected in buf else next(
                    (k for k in buf if (expected - k) & _SEQ_MASK < _SEQ_HALF), None
                )
                if key is None:
                    break
                chunk = buf.pop(key)
                self._unhold(side, len(chunk))
                skip = (expected - key) & _SEQ_MASK
                self.overlap_bytes += min(skip, len(chunk))
                if skip < len(chunk):
                    expected = self._append(side, expected, chunk[skip:])
        setattr(self, f"{side}_expected", expected)

    def _append(self, side: str, expected: int, payload: bytes) -> int:
        stream: bytearray = getattr(self, f"{side}_stream")
        if not getattr(self, f"{side}_capped"):
            room = max(0, self.max_bytes - len(stream))
            take = min(len(payload), room)
            if take and not self.budget.take(take):
                take = 0
            stream.extend(payload[:take])
            if take < len(payload):
                setattr(self, f"{side}_capped", True)
        self.reassembled_bytes += len(payload)
        return (expected + len(payload)) & _SEQ_MASK

    def _hold(self, side: str, seq: int, payload: bytes) -> None:
        """Buffer an out-of-order segment, bounded by segment count and byte volume."""
        buf: dict[int, bytes] = getattr(self, f"{side}_buffer")
        existing = len(buf.get(seq, b""))
        if existing >= len(payload):
            self.retransmit_bytes += len(payload)
            return
        self.ooo_bytes += len(payload)
        growth = len(payload) - existing
        if (
            (not existing and len(buf) >= self.max_ooo_segments)
            or getattr(self, f"{side}_ooo_held") + growth > self.max_ooo_bytes
            or not self.budget.take(growth)
        ):
            self.ooo_dropped_bytes += len(payload)
            return
        buf[seq] = payload
        setattr(self, f"{side}_ooo_held", getattr(self, f"{side}_ooo_held") + growth)

    def _unhold(self, side: str, count: int) -> None:
        setattr(self, f"{side}_ooo_held", getattr(self, f"{side}_ooo_held") - count)
        self.budget.release(count)

    def finalize(self) -> None:
        """Count the holes that never got filled. Data beyond a hole is kept apart as
        "islands" so later transactions can still be read without splicing."""
        for side in ("client", "server"):
            buf: dict[int, bytes] = getattr(self, f"{side}_buffer")
            if not buf:
                continue
            expected = getattr(self, f"{side}_expected")
            cursor = 0
            islands: list[bytearray] = []
            for offset, chunk in sorted(((k - expected) & _SEQ_MASK, v) for k, v in buf.items()):
                if offset > cursor or not islands:
                    self.missing_bytes += max(0, offset - cursor)
                    islands.append(bytearray(chunk))
                else:
                    islands[-1].extend(chunk[cursor - offset:])
                cursor = max(cursor, offset + len(chunk))
                self._unhold(side, len(chunk))
            setattr(self, f"{side}_islands", [bytes(island) for island in islands])
            buf.clear()


# ─────────────────────────────────────────────────────────────────────────────
# Steps 2-4: one pass over the capture feeds flows, TCP sessions and artifacts
# ─────────────────────────────────────────────────────────────────────────────

_SERVER_PORT_HINTS = {80, 443, 3000, 5000, 5432, 6379, 8000, 8080, 8081, 8443, 8888, 20000}


def _is_server_port(port: int | None) -> bool:
    return port is not None and (port < 1024 or port in _SERVER_PORT_HINTS)


def _sender_is_initiator(pkt: dict[str, Any]) -> bool:
    """Who opened the connection, judged from the first packet seen of it."""
    flags = pkt.get("flags") or {}
    if flags.get("SYN"):
        return not flags.get("ACK")  # SYN comes from the client, SYN-ACK from the server
    if _is_server_port(pkt["src_port"]) != _is_server_port(pkt["dst_port"]):
        return not _is_server_port(pkt["src_port"])
    # Joined mid-stream with no clue from ports: the lower port is usually the service.
    return (pkt["src_port"] or 0) >= (pkt["dst_port"] or 0)


def _reverse_flow(flow: dict[str, Any]) -> None:
    for left, right in (("src_ip", "dst_ip"), ("src_port", "dst_port"),
                        ("packet_count", "reverse_packet_count"), ("byte_count", "reverse_byte_count")):
        flow[left], flow[right] = flow[right], flow[left]


def _new_flow(pkt: dict[str, Any], flow_key: str, sender_first: bool) -> dict[str, Any]:
    return {
        "community_id": community_id(pkt["src_ip"], pkt["src_port"], pkt["dst_ip"], pkt["dst_port"], pkt["protocol"]),
        "syn_oriented": False,
        "src_ip": pkt["src_ip"] if sender_first else pkt["dst_ip"],
        "dst_ip": pkt["dst_ip"] if sender_first else pkt["src_ip"],
        "src_port": pkt["src_port"] if sender_first else pkt["dst_port"],
        "dst_port": pkt["dst_port"] if sender_first else pkt["src_port"],
        "protocol": pkt["protocol"],
        "flow_key": flow_key,
        "packet_count": 0,
        "byte_count": 0,
        "reverse_packet_count": 0,
        "reverse_byte_count": 0,
        "first_seen": pkt["timestamp"],
        "last_seen": pkt["timestamp"],
        "flags": {"SYN": 0, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0},
        "dscp": pkt.get("dscp"),
        "fragment_count": 0,
    }


def session_columns(entry: dict[str, Any], snaplen: int) -> dict[str, Any]:
    """A session as the columns of tcp_sessions, without the run and flow it belongs to."""
    r: TCPStreamReassembler = entry["reassembler"]
    r.finalize()
    if not r.syn_seen and r.state == "open":
        r.state = "incomplete"
    unique = r.total_bytes - r.retransmit_bytes  # resent bytes are not missing data
    quality = max(0.0, min(1.0, r.reassembled_bytes / unique)) if unique > 0 else 1.0
    truncated = snaplen <= 128 or entry["truncated"]
    if snaplen <= 128:
        confidence = "low"
    elif truncated or snaplen < 1500 or r.missing_bytes or r.ooo_dropped_bytes or r.client_capped or r.server_capped:
        confidence = "medium"
    else:
        confidence = "high"
    return dict(
        src_ip=entry["client_ip"], dst_ip=entry["server_ip"],
        src_port=entry["client_port"], dst_port=entry["server_port"],
        state=r.state,
        close_reason="rst" if r.state == "reset" else ("fin" if r.close_time else None),
        handshake_complete=bool(r.syn_seen and r.syn_ack_seen),
        is_midstream=bool(not r.syn_seen and r.state != "open"),
        client_packets=r.client_packets, server_packets=r.server_packets,
        client_bytes=r.client_bytes, server_bytes=r.server_bytes,
        server_isn=r.server_isn, client_isn=r.client_isn,
        server_win_size=r.server_win, client_win_size=r.client_win,
        total_bytes=r.total_bytes, reassembled_bytes=r.reassembled_bytes,
        missing_bytes=r.missing_bytes, retransmit_bytes=r.retransmit_bytes,
        ooo_bytes=r.ooo_bytes, overlap_bytes=r.overlap_bytes,
        reassembly_quality=round(quality, 4),
        syn_time=r.syn_time, established_time=r.established_time,
        close_time=r.close_time, last_activity=r.last_activity,
        snaplen=snaplen, payload_truncated=truncated, confidence=confidence,
        first_seen=entry["first_seen"], last_seen=entry["last_seen"],
        duration_seconds=max(0.0, (entry["last_seen"] - entry["first_seen"]).total_seconds()),
    )


def _session_row(run_id: str, evidence_id: int, flow_id: int | None, entry: dict[str, Any],
                 snaplen: int) -> TcpSessions:
    return TcpSessions(run_id=run_id, evidence_id=evidence_id, flow_id=flow_id, **session_columns(entry, snaplen))


def _add_in_batches(session: Any, rows: list[Any]) -> None:
    for i in range(0, len(rows), 500):
        session.add_all(rows[i:i + 500])
        session.flush()
