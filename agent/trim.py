"""Per-connection cutoff for aged capture segments.

Older traffic keeps the start of every connection, where requests, file headers,
TLS server names and commands are, and drops the bulk that follows. Kept packets
are never shortened. What was dropped is counted per connection so the real
transfer sizes survive the trim.
"""

from __future__ import annotations

import socket
import struct
from collections import OrderedDict
from typing import Any, BinaryIO

# Payload bytes kept per connection. Encrypted payload cannot be read, so only
# the handshake is worth keeping.
ENCRYPTED_LIMIT = 16 * 1024
PLAIN_LIMIT = 1024 * 1024
# shortcut: one fixed table size; a host with more live connections than this
# forgets the oldest, which then gets a fresh allowance.
MAX_TRACKED = 50_000
_IDLE_RESET_SECONDS = {6: 600, 17: 120}
# "-i any" records a packet once per interface it crosses. Same rule as the master's
# analyzer: identical, at a different capture point, within a few milliseconds.
_COPY_WINDOW_SECONDS = 0.005
_ALWAYS_KEEP_PORTS = {53, 5353}  # name lookups are small and explain everything else
_LINK_HEADER = {1: 14, 113: 16, 276: 20}
_RAW_IP_LINKS = {12, 101, 228, 229}
_IPV6_EXTENSIONS = {0, 43, 60}
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class TrimError(RuntimeError):
    """The input is not a capture this module can read."""


def read_header(stream: BinaryIO) -> tuple[bytes, str, int, int]:
    """Return (global header, endianness, timestamp scale, link type)."""
    header = stream.read(24)
    encoding = _MAGIC.get(header[:4])
    if len(header) < 24 or encoding is None:
        raise TrimError("not a classic pcap file")
    endian, scale = encoding
    return header, endian, scale, struct.unpack_from(endian + "I", header, 20)[0] & 0xFFFF


def iter_records(stream: BinaryIO, endian: str):
    """Yield (seconds, fraction, original length, record header, packet) until the data ends."""
    unpack = struct.Struct(endian + "IIII").unpack
    while True:
        head = stream.read(16)
        if len(head) < 16:
            return
        seconds, fraction, captured, original = unpack(head)
        if captured > 262144:
            return
        data = stream.read(captured)
        if len(data) < captured:
            return
        yield seconds, fraction, original, head, data


def _decode(link: int, data: bytes):
    """Return (protocol, source, destination, source port, destination port, flags, seq, payload offset, payload length, ip id) or None."""
    offset = _LINK_HEADER.get(link)
    if offset is None:
        if link not in _RAW_IP_LINKS:
            return None
        offset = 0
    elif link == 1:
        while len(data) >= offset + 4 and data[offset - 2:offset] in (b"\x81\x00", b"\x88\xa8"):
            offset += 4
    if len(data) < offset + 20:
        return None
    version = data[offset] >> 4
    ip_id = 0
    if version == 4:
        header = (data[offset] & 0x0F) * 4
        total = int.from_bytes(data[offset + 2:offset + 4], "big")
        if header < 20 or int.from_bytes(data[offset + 6:offset + 8], "big") & 0x1FFF:
            return None
        ip_id = int.from_bytes(data[offset + 4:offset + 6], "big")
        protocol = data[offset + 9]
        source, destination = data[offset + 12:offset + 16], data[offset + 16:offset + 20]
        transport = offset + header
        end = offset + total if total >= header else None  # 0 means segmentation offload
    elif version == 6:
        if len(data) < offset + 40:
            return None
        length = int.from_bytes(data[offset + 4:offset + 6], "big")
        protocol = data[offset + 6]
        source, destination = data[offset + 8:offset + 24], data[offset + 24:offset + 40]
        transport = offset + 40
        end = transport + length if length else None
        while protocol in _IPV6_EXTENSIONS and len(data) >= transport + 8:
            protocol, extension = data[transport], (data[transport + 1] + 1) * 8
            transport += extension
    else:
        return None
    if protocol == 6 and len(data) >= transport + 20:
        payload = transport + (data[transport + 12] >> 4) * 4
        flags = data[transport + 13]
        sequence = int.from_bytes(data[transport + 4:transport + 8], "big")
    elif protocol == 17 and len(data) >= transport + 8:
        payload, flags, sequence = transport + 8, 0, 0
    else:
        return None
    ports = struct.unpack_from("!HH", data, transport)
    # Length on the wire according to IP, so a short snap length does not hide traffic.
    length = max(0, (end if end is not None else len(data)) - payload)
    return protocol, source, destination, ports[0], ports[1], flags, sequence, payload, length, ip_id


def _looks_encrypted(protocol: int, ports: tuple[int, int], head: bytes) -> bool:
    if 22 in ports or (protocol == 17 and 443 in ports):
        return True
    if head[:4] == b"SSH-":
        return True
    return len(head) >= 3 and head[0] in (0x14, 0x15, 0x16, 0x17) and head[1] == 3 and head[2] <= 4


def _address(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


class _Connection:
    __slots__ = ("client", "last_seen", "encrypted", "highest", "kept", "recent", "report")

    def __init__(self, client: tuple[bytes, int]) -> None:
        self.client = client
        self.last_seen = 0
        self.encrypted = False
        self.highest: list[int | None] = [None, None]
        self.kept = 0
        self.recent: list[tuple] = []
        self.report: dict[str, Any] | None = None


class Trimmer:
    """Trim capture segments in time order, remembering each connection between them."""

    def __init__(self, encrypted_limit: int = ENCRYPTED_LIMIT, plain_limit: int = PLAIN_LIMIT) -> None:
        self.encrypted_limit = encrypted_limit
        self.plain_limit = plain_limit
        self._connections: OrderedDict[tuple, _Connection] = OrderedDict()
        self._seen: dict[tuple, tuple[float, set]] = {}

    def trim(self, source: BinaryIO, target: BinaryIO) -> dict[str, Any]:
        """Copy the packets worth keeping and return what was seen and dropped."""
        header, endian, scale, link = read_header(source)
        target.write(header)
        totals = {"packets_seen": 0, "packets_kept": 0, "bytes_seen": 0, "bytes_kept": 0, "copies_removed": 0}
        touched: list[_Connection] = []
        for seconds, fraction, original, head, data in iter_records(source, endian):
            totals["packets_seen"] += 1
            totals["bytes_seen"] += len(data)
            if self._is_copy(link, seconds + fraction / scale, data):
                totals["copies_removed"] += 1
                continue
            if self._keep(link, seconds, original, data, touched):
                target.write(head)
                target.write(data)
                totals["packets_kept"] += 1
                totals["bytes_kept"] += len(data)
        # Only connections that lost packets need a summary: the rest are complete in the file.
        cut = [dict(item.report) for item in touched if item.report["dropped_packets"]]
        for item in touched:
            item.report = None
        return {**totals, "connections": cut}

    def _is_copy(self, link: int, stamp: float, data: bytes) -> bool:
        if link == 276 and len(data) > 20:
            point = (data[4:8], data[10])
        elif link == 113 and len(data) > 16:
            point = data[0:2]
        else:
            return False
        decoded = _decode(link, data)
        if decoded is None:
            return False
        protocol, source, destination, *_rest, offset, length, ip_id = decoded
        transport = _LINK_HEADER[link] + (20 if len(source) == 4 else 40)
        # Ports, sequence numbers, flags and the first payload bytes; not the TTL or checksums of the IP header.
        key = (protocol, source, destination, ip_id, length, data[transport:offset - 4 if protocol == 6 else offset - 2],
               data[offset:offset + 32])
        previous = self._seen.get(key)
        if previous and abs(stamp - previous[0]) < _COPY_WINDOW_SECONDS:
            copy = point not in previous[1]
            previous[1].add(point)
        else:
            copy = False
            self._seen[key] = (stamp, {point})
            if len(self._seen) > 50_000:
                self._seen = {k: v for k, v in self._seen.items() if stamp - v[0] < 1.0}
                if len(self._seen) > 50_000:  # a burst: forget it all rather than rebuild on every packet
                    self._seen.clear()
        return copy

    def _keep(self, link: int, seconds: int, original: int, data: bytes, touched: list) -> bool:
        decoded = _decode(link, data)
        if decoded is None:
            return True  # ARP, ICMP, fragments and unknown framing are small and rare
        protocol, source, destination, sport, dport, flags, sequence, offset, length, ip_id = decoded
        a, b = (source, sport), (destination, dport)
        key = (protocol, a, b) if a <= b else (protocol, b, a)
        opening = protocol == 6 and flags & 0x12 == 0x02  # SYN without ACK
        state = self._connections.get(key)
        if state is not None and (
            seconds - state.last_seen > _IDLE_RESET_SECONDS[protocol]
            or (opening and (state.highest[0] is not None and state.highest[0] != (sequence + 1) & 0xFFFFFFFF))
        ):
            state = None  # the same addresses and ports are a new connection
        if state is None:
            # A SYN-ACK seen first means the other end opened the connection.
            state = _Connection(b if protocol == 6 and flags & 0x12 == 0x12 else a)
            self._connections[key] = state
            if len(self._connections) > MAX_TRACKED:
                self._connections.popitem(last=False)
        self._connections.move_to_end(key)
        state.last_seen = seconds
        direction = 0 if a == state.client else 1
        report = state.report
        if report is None:
            server = b if direction == 0 else a
            report = state.report = {
                "proto": "tcp" if protocol == 6 else "udp",
                "client_ip": _address(state.client[0]), "client_port": state.client[1],
                "server_ip": _address(server[0]), "server_port": server[1],
                "first_seen": seconds, "last_seen": seconds,
                "client_bytes": 0, "server_bytes": 0, "dropped_packets": 0, "dropped_bytes": 0,
            }
            touched.append(state)
        report["last_seen"] = seconds
        if length and not state.encrypted:
            state.encrypted = _looks_encrypted(protocol, (sport, dport), data[offset:offset + 4])
        before = state.kept
        new = self._new_payload(state, protocol, direction, flags, sequence, length, ip_id, data, offset)
        if new:
            report["client_bytes" if direction == 0 else "server_bytes"] += new
            state.kept += new
        if sport in _ALWAYS_KEEP_PORTS or dport in _ALWAYS_KEEP_PORTS:
            return True
        if before < (self.encrypted_limit if state.encrypted else self.plain_limit):
            return True
        if protocol == 6 and flags & 0x07:  # FIN, SYN and RST say how it ended
            return True
        report["dropped_packets"] += 1
        report["dropped_bytes"] += original
        return False

    @staticmethod
    def _new_payload(state: _Connection, protocol: int, direction: int, flags: int, sequence: int,
                     length: int, ip_id: int, data: bytes, offset: int) -> int:
        """Payload bytes not counted before, so copies and retransmits do not use up the allowance."""
        if protocol == 6:
            end = (sequence + length + (1 if flags & 0x02 else 0)) & 0xFFFFFFFF
            highest = state.highest[direction]
            if highest is None:
                state.highest[direction] = end
                return length
            advance = (end - highest) & 0xFFFFFFFF
            if not 0 < advance < 0x80000000:
                return 0
            state.highest[direction] = end
            return min(length, advance)
        if not length:
            return 0
        mark = (direction, ip_id, length, data[offset:offset + 24])
        if mark in state.recent:  # the same datagram seen on a second interface
            state.recent.remove(mark)
            return 0
        state.recent.append(mark)
        del state.recent[:-8]
        return length


def merge_connections(lists: list[list[dict[str, Any]]], limit: int) -> tuple[list[dict[str, Any]], int]:
    """Add per-segment summaries together; keep the largest ``limit`` and report the total count."""
    merged: dict[tuple, dict[str, Any]] = {}
    for rows in lists:
        for row in rows:
            key = (row["proto"], row["client_ip"], row["client_port"], row["server_ip"], row["server_port"])
            current = merged.get(key)
            if current is None:
                merged[key] = dict(row)
                continue
            current["first_seen"] = min(current["first_seen"], row["first_seen"])
            current["last_seen"] = max(current["last_seen"], row["last_seen"])
            for name in ("client_bytes", "server_bytes", "dropped_packets", "dropped_bytes"):
                current[name] += row[name]
    ranked = sorted(merged.values(), key=lambda row: row["client_bytes"] + row["server_bytes"], reverse=True)
    return ranked[:limit], len(ranked)
