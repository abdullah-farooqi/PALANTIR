from __future__ import annotations

import contextlib
import gzip
import ipaddress
import logging
import os
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator, Iterator


try:
    from celery import chain, shared_task
except ImportError:
    class chain:  # type: ignore
        def __init__(self, *tasks):
            self.tasks = tasks
        def apply_async(self, *args, **kwargs):
            return None

    def shared_task(*args, **kwargs):
        def decorator(fn):
            fn.delay = fn
            fn.apply_async = lambda *a, **k: fn(*a, **k)
            fn.s = lambda *a, **k: fn
            fn.si = lambda *a, **k: fn
            return fn
        return decorator

from core.config import settings
from core.storage import (
    PCAP_CLASSIC_MAGICS,
    PCAPNG_MAGIC,
)

logger = logging.getLogger(__name__)

# Scapy is only needed to walk PCAPNG block framing; packet decoding is native.
try:
    from scapy.utils import RawPcapNgReader
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


ENGINE_NAME = "Palantir Native DPI & Deep Stream Reassembly Engine"
_LINK_TYPES = {0: "BSD loopback", 1: "Ethernet", 12: "Raw IP", 101: "Raw IP", 113: "Linux cooked v1",
               228: "Raw IPv4", 229: "Raw IPv6", 276: "Linux cooked v2"}

# ─────────────────────────────────────────────────────────────────────────────
# Helper: Decompression context manager (raw, gzip, zstd)
# ─────────────────────────────────────────────────────────────────────────────

@contextlib.contextmanager
def open_decompressed_pcap(path: Path) -> Generator[Path, None, None]:
    """Yield a local uncompressed PCAP Path, decompressing zstd or gzip if needed."""
    resolved = path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"PCAP file not found: {resolved}")

    suffix = resolved.suffix.lower()
    if suffix not in {".zst", ".gz"}:
        yield resolved
        return

    # Create temporary file for decompressed capture
    fd, temp_path_str = tempfile.mkstemp(prefix="palantir_pcap_", suffix=".pcap")
    os.close(fd)
    temp_path = Path(temp_path_str)

    # shortcut: fixed 16x ratio cap on the upload limit, make it a setting if real captures exceed it
    cap = 16 * settings.PCAP_MAX_UPLOAD_MB * 1024 * 1024
    try:
        with contextlib.ExitStack() as stack:
            raw = stack.enter_context(resolved.open("rb"))
            if suffix == ".gz":
                src = stack.enter_context(gzip.GzipFile(fileobj=raw))
            else:
                import zstandard

                src = stack.enter_context(zstandard.ZstdDecompressor().stream_reader(raw, read_across_frames=True))
            dst = stack.enter_context(temp_path.open("wb"))
            written = 0
            while chunk := src.read(1024 * 1024):
                written += len(chunk)
                if written > cap:
                    raise ValueError(f"Capture decompresses to more than {cap} bytes; refusing decompression bomb")
                dst.write(chunk)

        yield temp_path
    finally:
        temp_path.unlink(missing_ok=True)


# ─────────────────────────────────────────────────────────────────────────────
# Native packet reader and decoder
# ─────────────────────────────────────────────────────────────────────────────

def _read_pure_python_packets(path: Path, stats: dict[str, int] | None = None) -> Iterator[dict[str, Any]]:
    """Stream decoded packets from a classic PCAP file (both endiannesses, us/ns)."""
    with path.open("rb") as f:
        header = f.read(24)
        if len(header) < 24 or header[:4] not in PCAP_CLASSIC_MAGICS:
            return

        magic = header[:4]
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        fraction_scale = 1_000_000_000 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1_000_000
        snaplen, linktype = struct.unpack(f"{endian}II", header[16:24])
        pkt_hdr = struct.Struct(f"{endian}IIII")

        while True:
            hdr_bytes = f.read(16)
            if len(hdr_bytes) < 16:
                break
            sec, frac, caplen, origlen = pkt_hdr.unpack(hdr_bytes)
            if caplen > 0x4000000:  # corrupt record header: refuse a 64 MB+ "packet"
                break
            data = f.read(caplen)
            if len(data) < caplen:
                break

            ts = datetime.fromtimestamp(sec + (frac / fraction_scale), timezone.utc)
            parsed = _parse_packet_bytes(data, linktype & 0xFFFF, ts, origlen)
            if parsed is None:
                _count_skipped(stats, data, linktype & 0xFFFF)
                continue
            parsed["snaplen"] = snaplen
            parsed["truncated"] = caplen < origlen
            yield parsed


_SKIPPED_ETHERTYPES = {0x0806: "arp", 0x8847: "mpls", 0x8848: "mpls", 0x8863: "pppoe", 0x8864: "pppoe"}
_SKIPPED_IP_PROTOCOLS = {47: "gre", 4: "ipip", 41: "ipip", 50: "ipsec", 51: "ipsec", 132: "sctp"}
_LINK_HEADER = {1: (12, 14), 113: (14, 16), 276: (0, 20)}  # linktype: (where the EtherType sits, header length)


def _skip_reason(data: bytes, linktype: int | None) -> str:
    """Name what a packet the decoder dropped was, from its first bytes; never raises."""
    where = _LINK_HEADER.get(linktype or -1)
    if where is None or len(data) < where[1]:
        return "other"
    eth_type = struct.unpack("!H", data[where[0]:where[0] + 2])[0]
    if eth_type <= 1500:  # an 802.3 length, not a type: spanning tree, LLDP-less LLC control frames
        return "l2_control"
    if eth_type == 0x0800 and len(data) >= where[1] + 10:
        return _SKIPPED_IP_PROTOCOLS.get(data[where[1] + 9], "other")
    return _SKIPPED_ETHERTYPES.get(eth_type, "other")


def _count_skipped(stats: dict[str, int] | None, data: bytes = b"", linktype: int | None = None) -> None:
    if stats is None:
        return
    stats["not_decoded"] = stats.get("not_decoded", 0) + 1
    key = f"skipped_{_skip_reason(data, linktype)}"
    stats[key] = stats.get(key, 0) + 1


def iter_capture_packets(path: Path, stats: dict[str, int] | None = None) -> Iterator[dict[str, Any]]:
    """Decode every supported packet of an uncompressed PCAP or PCAPNG file.

    Packets of other kinds (ARP, IPsec, GRE, SCTP, damaged ones) are skipped; stats["not_decoded"] counts them.
    """
    with path.open("rb") as f:
        magic = f.read(4)
    if magic != PCAPNG_MAGIC:
        yield from _read_pure_python_packets(path, stats)
        return
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy is required to read PCAPNG captures")
    with RawPcapNgReader(str(path)) as reader:
        for data, meta in reader:
            if meta.tshigh is None or not meta.tsresol:
                _count_skipped(stats)
                continue
            try:
                ts = datetime.fromtimestamp(((meta.tshigh << 32) + meta.tslow) / meta.tsresol, timezone.utc)
            except (ValueError, OverflowError, OSError):  # corrupt timestamp: drop the packet, not the run
                _count_skipped(stats)
                continue
            parsed = _parse_packet_bytes(data, meta.linktype, ts, meta.wirelen)
            if parsed is None:
                _count_skipped(stats, data, meta.linktype)
                continue
            parsed["truncated"] = len(data) < meta.wirelen
            yield parsed


def read_capture_header(head: bytes) -> tuple[int, int]:
    """Return (snaplen, linktype) from the leading bytes of a PCAP or PCAPNG file."""
    snaplen, linktype = 0, 1
    if head[:4] in PCAP_CLASSIC_MAGICS:
        if len(head) < 24:
            raise ValueError("PCAP file is smaller than minimum 24-byte header size")
        endian = "<" if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        snaplen, linktype = struct.unpack(f"{endian}II", head[16:24])
        linktype &= 0xFFFF
    else:
        if len(head) < 28:
            raise ValueError("PCAPNG file is too small to hold a section header")
        endian = "<" if head[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        offset = struct.unpack(f"{endian}I", head[4:8])[0]
        # The first Interface Description Block (type 1) carries linktype and snaplen.
        if offset >= 12 and len(head) >= offset + 16 and struct.unpack(f"{endian}I", head[offset:offset + 4])[0] == 1:
            linktype, _reserved, snaplen = struct.unpack(f"{endian}HHI", head[offset + 8:offset + 16])
    # 0 or 0xFFFFFFFF in the header means "unlimited"
    if snaplen == 0 or snaplen >= 0xFFFFFFFF:
        snaplen = 65535
    return snaplen, linktype


def _parse_packet_bytes(data: bytes, linktype: int, timestamp: datetime, orig_len: int) -> dict[str, Any] | None:
    """Parse raw bytes into a packet dictionary containing 5-tuple and metadata."""
    # "tcpdump -i any" records one packet once per interface it crosses. Only these
    # link types say where each copy was seen.
    capture_point = None
    if linktype == 276 and len(data) >= 20:
        capture_point = (data[4:8], data[10])
    elif linktype == 113 and len(data) >= 16:
        capture_point = (data[0:2],)
    ip_id = 0
    if linktype == 1:  # Ethernet, with optional stacked VLAN tags
        if len(data) < 14:
            return None
        eth_type = struct.unpack("!H", data[12:14])[0]
        offset = 14
        while eth_type in (0x8100, 0x88A8) and len(data) >= offset + 4:
            eth_type = struct.unpack("!H", data[offset + 2:offset + 4])[0]
            offset += 4
    elif linktype == 113:  # Linux cooked v1 (tcpdump -i any)
        if len(data) < 16:
            return None
        eth_type, offset = struct.unpack("!H", data[14:16])[0], 16
    elif linktype == 276:  # Linux cooked v2
        if len(data) < 20:
            return None
        eth_type, offset = struct.unpack("!H", data[0:2])[0], 20
    elif linktype in (0, 12, 101, 228, 229):  # loopback / raw IP
        offset = 4 if linktype == 0 else 0
        if len(data) <= offset:
            return None
        eth_type = {4: 0x0800, 6: 0x86DD}.get(data[offset] >> 4)
    else:
        return None

    src_port = None
    dst_port = None
    fragment_count = 0
    frag_id: int | None = None
    frag_offset = 0
    non_first_fragment = False
    flags: dict[str, int] = {}
    seq = 0
    ack = 0
    win = 0
    payload = b""
    wire_payload_len = 0
    l4_length = None  # upper-layer length according to the IP header

    if eth_type == 0x0800:  # IPv4
        if len(data) < offset + 20:
            return None
        v_ihl, tos, total_len, ip_id, flags_offset, _ttl, proto_num, _csum = struct.unpack("!BBHHHBBH", data[offset:offset + 12])
        ihl = (v_ihl & 0x0F) * 4
        if ihl < 20:
            return None
        dscp = (tos >> 2) & 0x3F
        frag_offset = flags_offset & 0x1FFF
        non_first_fragment = bool(frag_offset)
        if non_first_fragment or flags_offset & 0x2000:
            fragment_count = 1
            frag_id = ip_id
        src_ip = str(ipaddress.IPv4Address(data[offset + 12:offset + 16]))
        dst_ip = str(ipaddress.IPv4Address(data[offset + 16:offset + 20]))
        l4_offset = offset + ihl
        # Drop Ethernet trailer padding so it never enters a TCP stream. 0 means TSO offload.
        if total_len >= ihl:
            data = data[:offset + total_len]
            l4_length = total_len - ihl
    elif eth_type == 0x86DD:  # IPv6
        if len(data) < offset + 40:
            return None
        vtc_fl, payload_len, proto_num, _hop_limit = struct.unpack("!IHBB", data[offset:offset + 8])
        dscp = (vtc_fl >> 22) & 0x3F
        src_ip = str(ipaddress.IPv6Address(data[offset + 8:offset + 24]))
        dst_ip = str(ipaddress.IPv6Address(data[offset + 24:offset + 40]))
        l4_offset = offset + 40
        if payload_len:
            data = data[:l4_offset + payload_len]
            l4_length = payload_len
        ipv6_header_end = l4_offset
        # Walk extension headers to the real upper-layer protocol.
        for _ in range(16):
            if proto_num not in (0, 43, 44, 51, 60, 135, 139, 140) or len(data) < l4_offset + 8:
                break
            next_header = data[l4_offset]
            if proto_num == 44:  # Fragment
                fragment_count = 1
                frag_offset = struct.unpack("!H", data[l4_offset + 2:l4_offset + 4])[0] >> 3
                non_first_fragment = bool(frag_offset)
                frag_id = struct.unpack("!I", data[l4_offset + 4:l4_offset + 8])[0]
                header_len = 8
            elif proto_num == 51:  # Authentication Header counts 4-byte words
                header_len = (data[l4_offset + 1] + 2) * 4
            else:
                header_len = (data[l4_offset + 1] + 1) * 8
            proto_num = next_header
            l4_offset += header_len
        if l4_length is not None:
            l4_length -= l4_offset - ipv6_header_end
    else:
        return None
    if l4_length is None:  # offloaded or zero length field: trust the capture record
        l4_length = max(len(data), orig_len) - l4_offset

    proto = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"}.get(proto_num)
    if proto is None:
        return None

    # Only the first fragment carries the L4 header.
    if proto == "tcp" and not non_first_fragment and len(data) >= l4_offset + 20:
        src_port, dst_port, seq, ack, data_offset_flags, win = struct.unpack("!HHIIHH", data[l4_offset:l4_offset + 16])
        tcp_header_len = max(20, ((data_offset_flags >> 12) & 0x0F) * 4)
        flags = {
            name: 1 if data_offset_flags & bit else 0
            for name, bit in (("FIN", 0x01), ("SYN", 0x02), ("RST", 0x04), ("PSH", 0x08), ("ACK", 0x10), ("URG", 0x20))
        }
        payload = data[l4_offset + tcp_header_len:]
        wire_payload_len = max(len(payload), l4_length - tcp_header_len)
    elif proto == "udp" and not non_first_fragment and len(data) >= l4_offset + 8:
        src_port, dst_port, udp_len = struct.unpack("!HHH", data[l4_offset:l4_offset + 6])
        payload = data[l4_offset + 8:l4_offset + udp_len] if udp_len >= 8 else data[l4_offset + 8:]
        # A first fragment holds only part of the datagram that the UDP length describes.
        wire_payload_len = max(len(payload), (l4_length if fragment_count else udp_len) - 8)

    return {
        "timestamp": timestamp,
        "length": orig_len,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto,
        "dscp": dscp,
        "fragment_count": fragment_count,
        "flags": flags,
        "seq": seq,
        "ack": ack,
        "win": win,
        "payload": payload,
        "wire_payload_len": wire_payload_len,
        "ip_id": ip_id,
        "frag_id": frag_id,
        "frag_offset": frag_offset,
        "capture_point": capture_point,
    }


class _CopyFilter:
    """Drop the extra copies of one packet: "-i any" records it as it crosses veth, bridge and NIC.

    A copy is an identical packet seen at a different capture point within a few milliseconds.
    The same packet twice at one point is real traffic (a duplicate ACK, a retransmission, a
    flood from one socket): the host agent already removes the overlap copies of its two
    recorders, so this filter never touches those.
    """

    WINDOW_SECONDS = 0.005

    def __init__(self) -> None:
        self.recent: dict[tuple, tuple[float, Any]] = {}
        self.removed = 0
        self._seen = 0

    def is_copy(self, pkt: dict[str, Any]) -> bool:
        point = pkt.get("capture_point")
        key = (
            pkt["src_ip"], pkt["dst_ip"], pkt["src_port"], pkt["dst_port"], pkt["protocol"], pkt["ip_id"],
            pkt["seq"], pkt["ack"], tuple(pkt["flags"].values()), pkt["wire_payload_len"], pkt["payload"][:32],
            pkt.get("frag_offset", 0),
        )
        now = pkt["timestamp"].timestamp()
        previous = self.recent.get(key)
        self.recent[key] = (now, previous[1] | {point} if previous and now - previous[0] < self.WINDOW_SECONDS else {point})
        self._seen += 1
        if self._seen % 50_000 == 0:
            self.recent = {k: v for k, v in self.recent.items() if now - v[0] < 1.0}
        gap = abs(now - previous[0]) if previous else None
        if gap is not None and gap < self.WINDOW_SECONDS and point is not None and point not in previous[1]:
            self.removed += 1
            return True
        return False


def normalize_flow_key(
    src_ip: str,
    dst_ip: str,
    src_port: int | None,
    dst_port: int | None,
    protocol: str,
) -> tuple[str, bool]:
    """Compute deterministic bidirectional flow key and direction indicator.
    Returns (flow_key, is_forward).
    """
    port_a = src_port if src_port is not None else 0
    port_b = dst_port if dst_port is not None else 0
    endpoint_a = (src_ip, port_a)
    endpoint_b = (dst_ip, port_b)

    if endpoint_a <= endpoint_b:
        return f"{protocol}:{src_ip}:{port_a}-{dst_ip}:{port_b}", True
    return f"{protocol}:{dst_ip}:{port_b}-{src_ip}:{port_a}", False
