"""PCAP Forensic Analysis Pipeline: validation, flow extraction, and session processing."""

from __future__ import annotations

import contextlib
import fnmatch
import functools
import gzip
import hashlib
import ipaddress
import logging
import mimetypes
import os
import re
import shutil
import struct
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Generator, Iterator
from uuid import uuid4
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from email.message import Message

import httpx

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
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy import delete, or_, select

from core.config import settings
from core.database import get_sync_session
from core.storage import (
    PCAP_CLASSIC_MAGICS,
    PCAPNG_MAGIC,
    compression_for_path,
    get_storage_backend,
    validate_pcap_magic,
)
from models.investigation_evidence import InvestigationEvidence
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from models.pcap_analysis import (
    PcapAnalysisRuns,
    PcapArtifacts,
    PcapCveMatches,
    PcapFlows,
    PcapIocAllowlist,
    PcapIocs,
    PcapSeverityScores,
    PcapThreatIntelCache,
    TcpSessions,
)
from services.pcap_views import collector_endpoints, internal_traffic
from services.threat_feeds import load_feeds, match_address, source_records
from workers.celery_app import celery_app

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
# shortcut: fixed per-run ceilings, make them settings if real captures hit them.
_STREAM_BUDGET_BYTES = 256 * 1024 * 1024
_MAX_ARTIFACTS_PER_RUN = 20_000
_HEARTBEAT_SECONDS = 3.0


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

    try:
        if suffix == ".gz":
            with gzip.open(resolved, "rb") as src, temp_path.open("wb") as dst:
                shutil.copyfileobj(src, dst, length=1024 * 1024)
        elif suffix == ".zst":
            decompressed = False
            try:
                import zstandard as zstd
                dctx = zstd.ZstdDecompressor()
                with resolved.open("rb") as src, temp_path.open("wb") as dst:
                    dctx.copy_stream(src, dst)
                decompressed = True
            except (ImportError, Exception) as zerr:
                logger.debug("zstandard library decompression failed (%s), trying zstd CLI", zerr)

            if not decompressed:
                if shutil.which("zstd") is not None:
                    res = subprocess.run(
                        ["zstd", "-d", "-q", "-c", str(resolved)],
                        stdout=temp_path.open("wb"),
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                    if res.returncode != 0:
                        raise RuntimeError(f"zstd command line decompress failed with exit code {res.returncode}")
                else:
                    raise RuntimeError("zstd decompression required but neither zstandard nor zstd CLI is available")

        yield temp_path
    finally:
        temp_path.unlink(missing_ok=True)


# ─────────────────────────────────────────────────────────────────────────────
# Native packet reader and decoder
# ─────────────────────────────────────────────────────────────────────────────

def _read_pure_python_packets(path: Path) -> Iterator[dict[str, Any]]:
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
            if parsed is not None:
                parsed["snaplen"] = snaplen
                parsed["truncated"] = caplen < origlen
                yield parsed


def iter_capture_packets(path: Path) -> Iterator[dict[str, Any]]:
    """Decode every supported packet of an uncompressed PCAP or PCAPNG file."""
    with path.open("rb") as f:
        magic = f.read(4)
    if magic != PCAPNG_MAGIC:
        yield from _read_pure_python_packets(path)
        return
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy is required to read PCAPNG captures")
    with RawPcapNgReader(str(path)) as reader:
        for data, meta in reader:
            if meta.tshigh is None or not meta.tsresol:
                continue
            ts = datetime.fromtimestamp(((meta.tshigh << 32) + meta.tslow) / meta.tsresol, timezone.utc)
            parsed = _parse_packet_bytes(data, meta.linktype, ts, meta.wirelen)
            if parsed is not None:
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
        non_first_fragment = bool(flags_offset & 0x1FFF)
        if non_first_fragment or flags_offset & 0x2000:
            fragment_count = 1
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
                non_first_fragment = bool(struct.unpack("!H", data[l4_offset + 2:l4_offset + 4])[0] >> 3)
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
        wire_payload_len = max(len(payload), udp_len - 8)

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
        "capture_point": capture_point,
    }


class _CopyFilter:
    """Drop the extra copies "-i any" records as a packet crosses veth, bridge and NIC.

    A copy must be identical AND seen at a different capture point within a few
    milliseconds, so real retransmissions (same interface) are never removed.
    """

    WINDOW_SECONDS = 0.005

    def __init__(self) -> None:
        self.recent: dict[tuple, tuple[float, Any]] = {}
        self.removed = 0
        self._seen = 0

    def is_copy(self, pkt: dict[str, Any]) -> bool:
        point = pkt.get("capture_point")
        if point is None:
            return False
        key = (
            pkt["src_ip"], pkt["dst_ip"], pkt["src_port"], pkt["dst_port"], pkt["protocol"], pkt["ip_id"],
            pkt["seq"], pkt["ack"], tuple(pkt["flags"].values()), pkt["wire_payload_len"], pkt["payload"][:32],
        )
        now = pkt["timestamp"].timestamp()
        previous = self.recent.get(key)
        self.recent[key] = (now, previous[1] | {point} if previous and now - previous[0] < self.WINDOW_SECONDS else {point})
        self._seen += 1
        if self._seen % 50_000 == 0:
            self.recent = {k: v for k, v in self.recent.items() if now - v[0] < 1.0}
        if previous and abs(now - previous[0]) < self.WINDOW_SECONDS and point not in previous[1]:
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


# ─────────────────────────────────────────────────────────────────────────────
# Step tracking: real durations, heartbeat and failure bookkeeping
# ─────────────────────────────────────────────────────────────────────────────

def _select_run(session: Any, run_id: str) -> Any:
    return session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one_or_none()


def _task_ids(prev_result_or_evidence_id: Any, run_id: str | None) -> tuple[int, str]:
    if isinstance(prev_result_or_evidence_id, dict):
        evidence_id = prev_result_or_evidence_id.get("evidence_id")
        run_id = prev_result_or_evidence_id.get("run_id", run_id)
    else:
        evidence_id = int(prev_result_or_evidence_id)
    if not run_id:
        raise ValueError("Missing run_id for PCAP analysis task")
    return evidence_id, run_id


def _heartbeat(run_id: str, step: str, **progress: Any) -> None:
    with get_sync_session() as session:
        run = _select_run(session, run_id)
        if run is None or run.status != "running":
            raise RuntimeError(f"Analysis run {run_id} is no longer active; aborting task")
        run.step_progress = {
            **(run.step_progress or {}),
            "step": step,
            "heartbeat_at": datetime.now(timezone.utc).isoformat(),
            **progress,
        }
        session.commit()


def _tracked_step(step: str, *, final: bool = False) -> Any:
    """Wrap a whole task body in _pipeline_step."""
    def decorator(fn: Any) -> Any:
        @functools.wraps(fn)
        def wrapper(self: Any, prev_result_or_evidence_id: Any, run_id: str | None = None, **kwargs: Any) -> Any:
            _evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)
            with _pipeline_step(run_id, step, final=final):
                return fn(self, prev_result_or_evidence_id, run_id=run_id, **kwargs)
        return wrapper
    return decorator


@contextlib.contextmanager
def _pipeline_step(run_id: str, step: str, *, final: bool = False) -> Generator[None, None, None]:
    """Mark a step active, then persist its measured monotonic duration or its failure."""
    with get_sync_session() as session:
        run = _select_run(session, run_id)
        if run is None:
            raise ValueError(f"Analysis run {run_id} not found in database")
        # A reaped or rolled back run must not be revived by a redelivered task.
        if run.status in ("failed", "rolled_back"):
            raise RuntimeError(f"Analysis run {run_id} is {run.status}; refusing to run {step}")
        now = datetime.now(timezone.utc).isoformat()
        run.status = "running"
        run.current_step = step
        run.step_progress = {"step": step, "started_at": now, "heartbeat_at": now}
        session.commit()

    started = time.monotonic()
    try:
        yield
    except Exception as exc:
        logger.warning("PCAP step %s failed for run %s: %s", step, run_id, exc)
        with get_sync_session() as session:
            run = _select_run(session, run_id)
            if run is not None and run.status == "running":
                run.status = "failed"
                run.error_step = step
                run.error_message = str(exc)[:1000]
                run.completed_at = datetime.now(timezone.utc)
                session.commit()
        raise

    with get_sync_session() as session:
        run = _select_run(session, run_id)
        if run is None:
            return
        run.step_durations = {**(run.step_durations or {}), step: round(time.monotonic() - started, 3)}
        if final:
            run.status = "complete"
            run.completed_at = datetime.now(timezone.utc)
            run.step_progress = None
        session.commit()


def _evidence_path(evidence_id: int) -> Path:
    with get_sync_session() as session:
        evidence = session.execute(
            select(InvestigationEvidence).where(InvestigationEvidence.id == evidence_id)
        ).scalar_one_or_none()
        if evidence is None or not evidence.storage_key:
            raise FileNotFoundError("Stored PCAP evidence record or storage reference is unavailable.")
        path = settings.PCAP_STORAGE_DIR / evidence.storage_key
    if not path.is_file():
        raise FileNotFoundError(f"Evidence capture file is missing from disk: {path.name}")
    return path


# ─────────────────────────────────────────────────────────────────────────────
# Step 1: PCAP Validation Task
# ─────────────────────────────────────────────────────────────────────────────

@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_validate")
def pcap_analysis_validate(self, evidence_id: int, run_id: str) -> dict[str, Any]:
    """Check the capture header only; packets are read once, by the parse task."""
    logger.info("Validating PCAP evidence %s for run %s", evidence_id, run_id)
    with _pipeline_step(run_id, "validate"):
        path = _evidence_path(evidence_id)
        snaplen, linktype = read_capture_header(validate_pcap_magic(path, compression_for_path(path)))
        if linktype not in _LINK_TYPES:
            raise ValueError(f"Unsupported capture link type {linktype}")
        with get_sync_session() as session:
            run = _select_run(session, run_id)
            run.snaplen = snaplen
            run.engine_versions = {
                "display_string": ENGINE_NAME,
                "ruleset": f"{len(CVE_SIGNATURES)} built-in CVE signatures",
            }
            session.commit()
    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "status": "valid",
        "snaplen": snaplen,
        "payload_available": snaplen > 128,
        "link_type": _LINK_TYPES[linktype],
        "file_size": path.stat().st_size,
    }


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
        self.budget = budget or _ByteBudget(_STREAM_BUDGET_BYTES)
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
                self.syn_seen = True
                self.syn_time = ts
                self.client_isn = seq
                self.client_expected = (seq + 1) & _SEQ_MASK
            elif flags.get("ACK") and self.syn_seen and self.syn_ack_seen and self.state == "half_open":
                self.state = "established"
                self.established_time = ts
        else:
            self.server_packets += 1
            self.server_bytes += length
            self.server_win = win
            if flags.get("SYN") and flags.get("ACK"):
                self.syn_ack_seen = True
                self.server_isn = seq
                self.server_expected = (seq + 1) & _SEQ_MASK
                self.state = "half_open"

        wire_len = max(len(payload), pkt.get("wire_payload_len", 0))
        if wire_len:
            self._reassemble_direction(payload, seq, is_client, wire_len)

        if flags.get("RST"):
            self.state = "reset"
            self.close_time = ts
        elif flags.get("FIN"):
            if is_client:
                self.client_fin = True
            else:
                self.server_fin = True
            if self.close_time is None:
                self.close_time = ts
            if self.state != "reset" and (not self.syn_seen or (self.client_fin and self.server_fin)):
                self.state = "closed"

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
# Application protocol parsers and file carving
# ─────────────────────────────────────────────────────────────────────────────

_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"%PDF", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x1f\x8b\x08", "application/gzip"),
    (b"BZh", "application/x-bzip2"),
    (b"\xfd7zXZ\x00", "application/x-xz"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
    (b"Rar!\x1a\x07", "application/vnd.rar"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"\x7fELF", "application/x-executable"),
    (b"#!", "text/x-shellscript"),
    (b"<?xml", "application/xml"),
)
_TYPE_EXTENSIONS = {
    "application/pdf": "pdf", "application/zip": "zip", "application/gzip": "gz",
    "application/x-bzip2": "bz2", "application/x-xz": "xz", "application/x-7z-compressed": "7z",
    "application/vnd.rar": "rar", "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif",
    "application/x-executable": "elf", "application/x-dosexec": "exe", "text/x-shellscript": "sh",
    "application/x-tar": "tar", "text/html": "html", "application/xml": "xml", "application/json": "json",
}
_BINARY_MAGIC = frozenset(_TYPE_EXTENSIONS) - {"text/html", "application/xml", "application/json"}


def _detect_magic_type(content: bytes) -> str | None:
    if not content:
        return None
    for prefix, mime in _MAGIC_PREFIXES:
        if content.startswith(prefix):
            return mime
    if content[257:262] == b"ustar":
        return "application/x-tar"
    # "MZ" alone is too common in text; require the PE header it points to.
    if content.startswith(b"MZ") and len(content) >= 64:
        pe_offset = struct.unpack("<I", content[60:64])[0]
        if content[pe_offset:pe_offset + 4] == b"PE\x00\x00":
            return "application/x-dosexec"
    if content[:14].lower().startswith((b"<!doctype html", b"<html")):
        return "text/html"
    if content[:1] in (b"{", b"[") and len(content) <= 1024 * 1024:
        try:
            json.loads(content.decode("utf-8"))
            return "application/json"
        except (UnicodeDecodeError, ValueError, RecursionError):
            pass
    return None


_HTTP_START = re.compile(
    rb"(?:(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS) +([^ \r\n]{1,8192}) +HTTP/(1\.[01])"
    rb"|HTTP/(1\.[01]) +(\d{3})(?: ([^\r\n]{0,512}))?)\r\n"
)
_CHUNK_SIZE = re.compile(rb"[0-9a-fA-F]{1,16}")
_MAX_HEADER_BYTES = 64 * 1024


def _parse_headers(block: bytes) -> dict[str, str]:
    headers: dict[str, str] = {}
    last: str | None = None
    for line in block.decode("latin-1").split("\r\n"):
        if line[:1] in (" ", "\t") and last:  # obsolete line folding
            headers[last] = f"{headers[last]} {line.strip()}"
        elif ":" in line:
            name, value = line.split(":", 1)
            name, value = name.strip().lower(), value.strip()
            if name in headers and not (name == "content-length" and headers[name] == value):
                value = f"{headers[name]}{'; ' if name == 'cookie' else ', '}{value}"
            headers[name] = value
            last = name
    return headers


def _read_chunked(stream: bytes, pos: int, limit: int) -> tuple[bytes, int, int, bool, dict[str, str]]:
    """Decode a chunked body. Returns (kept_body, wire_body_size, end_pos, complete, trailers)."""
    body = bytearray()
    total = 0
    while True:
        eol = stream.find(b"\r\n", pos)
        if eol < 0:
            return bytes(body), total, len(stream), False, {}
        token = stream[pos:eol].split(b";", 1)[0].strip()  # drop chunk extensions
        if not _CHUNK_SIZE.fullmatch(token):
            return bytes(body), total, eol, False, {}
        size = int(token, 16)
        pos = eol + 2
        if size == 0:
            if stream[pos:pos + 2] == b"\r\n":
                return bytes(body), total, pos + 2, True, {}
            end = stream.find(b"\r\n\r\n", pos)
            if end < 0:
                return bytes(body), total, len(stream), False, {}
            return bytes(body), total, end + 4, True, _parse_headers(stream[pos:end])
        chunk = stream[pos:pos + size]
        total += len(chunk)
        body.extend(chunk[:max(0, limit - len(body))])
        if len(chunk) < size or stream[pos + size:pos + size + 2] != b"\r\n":
            return bytes(body), total, len(stream), False, {}
        pos += size + 2


def _decode_content(body: bytes, encoding: str, limit: int) -> tuple[bytes, bool] | None:
    """Inflate gzip/deflate without exceeding the ceiling. Returns (data, truncated) or None."""
    if encoding in ("gzip", "x-gzip"):
        windows = (31,)
    elif encoding == "deflate":
        windows = (15, -15)
    else:
        return None
    for wbits in windows:
        try:
            inflater = zlib.decompressobj(wbits)
            data = inflater.decompress(body, limit + 1)
        except zlib.error:
            continue
        if len(data) > limit:
            return data[:limit], True
        return (data, False) if inflater.eof else None
    return None


_HTTP_PARTIAL = re.compile(
    rb"(?:(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS) +(/[^ \r\n]*|https?://[^ \r\n]*|\*)( +HTTP/(1\.[01]))?"
    rb"|HTTP/(1\.[01]) +(\d{3})(?: ([^\r\n]*))?)"
)
_HTTP_STARTS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ", b"HTTP/1.")


def parse_http_head(data: bytes) -> dict[str, Any] | None:
    """Read whatever is visible of one HTTP message head, even when it is cut off.

    Only whole header lines are reported. Cut values are never guessed.
    """
    end = data.find(b"\r\n\r\n")
    lines = (data[:end] if end >= 0 else data).split(b"\r\n")
    match = _HTTP_PARTIAL.match(lines[0])
    if not match:
        return None
    # Without the blank line, the last piece may be half a header.
    whole = lines[1:] if end >= 0 else lines[1:-1]
    headers = _parse_headers(b"\r\n".join(whole))
    message: dict[str, Any] = {
        "headers": headers,
        "trailers": {},
        "content_type": headers.get("content-type"),
        "content_length": int(headers["content-length"]) if headers.get("content-length", "").isdigit() else None,
        "decoded_content_encoding": None,
        "headers_truncated": end < 0,
        "complete": False,
        "truncated": False,
        "body": b"",
    }
    if match.group(1):
        uri = match.group(2).decode("latin-1")
        path, _, query = uri.partition("?")
        message.update(
            type="http_request", method=match.group(1).decode(), uri=uri, path=path, query=query or None,
            version=(match.group(4) or b"").decode() or None,
            uri_truncated=match.group(3) is None,
        )
    else:
        message.update(
            type="http_response", status_code=int(match.group(6)), request_method=None,
            version=match.group(5).decode(), reason=(match.group(7) or b"").decode("latin-1"),
        )
    return message


def parse_http_messages(
    stream: bytes,
    *,
    max_body: int | None = None,
    request_methods: list[str] | None = None,
    stream_closed: bool = False,
) -> list[dict[str, Any]]:
    """Walk a reassembled TCP stream and return every HTTP request/response in order.

    request_methods (from the opposite direction) tells HEAD responses apart, and
    stream_closed says whether a close-delimited body is known to be whole.
    """
    limit = max_body if max_body is not None else settings.PCAP_ARTIFACT_MAX_SIZE_MB * 1024 * 1024
    results: list[dict[str, Any]] = []
    pos = 0
    response_index = 0
    while pos < len(stream):
        match = _HTTP_START.search(stream, pos)
        if not match:
            if stream.startswith(_HTTP_STARTS, pos):
                partial = parse_http_head(stream[pos:pos + _MAX_HEADER_BYTES])
                if partial and b"\r\n" not in stream[pos:pos + _MAX_HEADER_BYTES]:
                    results.append(partial)
            break
        # Start the header search on the start line's CRLF so header-less messages work.
        # The search is windowed so a stream full of start lines cannot go quadratic.
        window_end = match.start() + _MAX_HEADER_BYTES
        header_end = stream.find(b"\r\n\r\n", match.end() - 2, window_end)
        if header_end < 0:
            if window_end >= len(stream):  # the data ends inside the header block
                partial = parse_http_head(stream[match.start():])
                if partial:
                    results.append(partial)
                break
            pos = match.end()  # oversized header block: not a message
            continue
        headers = _parse_headers(stream[match.end():header_end])
        body_start = header_end + 4
        method, target, version = match.group(1), match.group(2), match.group(3) or match.group(4)
        status_code = int(match.group(5)) if match.group(5) else None

        bodyless = False
        request_method = None
        if status_code is not None:
            if request_methods and response_index < len(request_methods):
                request_method = request_methods[response_index]
            if status_code >= 200:
                response_index += 1
            bodyless = status_code < 200 or status_code in (204, 304) or request_method == "HEAD"

        trailers: dict[str, str] = {}
        complete = True
        raw_length = headers.get("content-length")
        if bodyless:
            body, total, end = b"", 0, body_start
        elif "chunked" in headers.get("transfer-encoding", "").lower():
            body, total, end, complete, trailers = _read_chunked(stream, body_start, limit)
        elif raw_length is not None:
            if raw_length.isascii() and raw_length.isdigit():
                declared = int(raw_length)
                total = min(declared, len(stream) - body_start)
                complete = total == declared
                end = body_start + total
                body = stream[body_start:body_start + min(total, limit)]
            else:  # conflicting or garbage framing: keep nothing, resync on the next start line
                body, total, end, complete = b"", 0, body_start, False
        elif status_code is not None:  # response delimited by connection close
            total, end, complete = len(stream) - body_start, len(stream), stream_closed
            body = stream[body_start:body_start + limit]
        else:
            body, total, end = b"", 0, body_start

        truncated = total > limit
        encoding = headers.get("content-encoding", "").strip().lower()
        decoded_from = None
        if body and complete and not truncated:
            decoded = _decode_content(body, encoding, limit)
            if decoded is not None:
                body, truncated = decoded
                decoded_from = encoding

        message: dict[str, Any] = {
            "version": version.decode(),
            "headers": headers,
            "trailers": trailers,
            "content_type": headers.get("content-type"),
            "content_length": total,
            "decoded_content_encoding": decoded_from,
            "complete": complete,
            "truncated": truncated,
            "body": body,
        }
        if status_code is None:
            uri = target.decode("latin-1")
            path, _, query = uri.partition("?")
            message.update(
                type="http_request", method=method.decode(), uri=uri, path=path, query=query or None,
            )
        else:
            message.update(
                type="http_response", status_code=status_code, request_method=request_method,
                reason=(match.group(6) or b"").decode("latin-1"),
            )
        results.append(message)
        pos = max(end, body_start)
    return results


def _safe_filename(name: str | None) -> str | None:
    if not name:
        return None
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in name if c.isprintable()).strip()
    return name[:255] if name not in ("", ".", "..") else None


def _disposition(headers: dict[str, str]) -> tuple[str | None, bool]:
    """Return (filename, is_attachment) from Content-Disposition, including RFC 2231 names."""
    value = headers.get("content-disposition")
    if not value:
        return None, False
    message = Message()
    message["content-disposition"] = value
    try:
        name = message.get_filename()
    except (ValueError, LookupError):
        name = None
    return _safe_filename(name), value.strip().lower().startswith("attachment")


def _is_carvable_file(content_type: str, detected: str | None, filename: str | None, attachment: bool) -> bool:
    if filename or attachment or detected in _BINARY_MAGIC:
        return True
    if not content_type or content_type.startswith("text/"):
        return False
    return not any(token in content_type for token in ("json", "xml", "javascript", "x-www-form-urlencoded"))


def _artifact_extension(detected: str | None, filename: str | None, content_type: str) -> str:
    if detected in _TYPE_EXTENSIONS:
        return _TYPE_EXTENSIONS[detected]
    if filename and "." in filename:
        suffix = re.sub(r"[^a-z0-9]", "", filename.rsplit(".", 1)[-1].lower())[:10]
        if suffix:
            return suffix
    return (mimetypes.guess_extension(content_type) or ".bin").lstrip(".") if content_type else "bin"


def _clean(value: Any) -> Any:
    """PostgreSQL text and JSONB reject NUL, which hostile captures can contain."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def parse_dns_packet(payload: bytes) -> dict[str, Any] | None:
    """Parse standard DNS queries and responses from packet payload bytes."""
    if len(payload) < 12:
        return None
    tid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    is_response = bool(flags & 0x8000)
    offset = 12

    # Parse query name
    labels = []
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            offset += 2
            break
        offset += 1
        if offset + length > len(payload):
            break
        labels.append(payload[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length

    qname = ".".join(labels)
    if offset + 4 <= len(payload):
        qtype, _qclass = struct.unpack("!HH", payload[offset:offset + 4])
        offset += 4
    else:
        qtype = 1

    answers = []
    for _ in range(ancount):
        if offset >= len(payload):
            break
        if (payload[offset] & 0xC0) == 0xC0:
            offset += 2
        else:
            while offset < len(payload) and payload[offset] != 0:
                offset += 1 + payload[offset]
            offset += 1
        if offset + 10 <= len(payload):
            atype, _aclass, ttl, rdlen = struct.unpack("!HHIH", payload[offset:offset + 10])
            offset += 10
            rdata_bytes = payload[offset:offset + rdlen]
            offset += rdlen
            if atype == 1 and len(rdata_bytes) == 4:
                import socket
                try:
                    rdata = socket.inet_ntoa(rdata_bytes)
                except (OSError, ValueError):
                    rdata = rdata_bytes.hex()
            elif atype == 28 and len(rdata_bytes) == 16:
                import socket
                try:
                    rdata = socket.inet_ntop(socket.AF_INET6, rdata_bytes)
                except (OSError, ValueError):
                    rdata = rdata_bytes.hex()
            else:
                rdata = rdata_bytes.hex()
            answers.append({"type": atype, "ttl": ttl, "rdata": rdata})

    return {
        "transaction_id": tid,
        "is_response": is_response,
        "query_name": qname,
        "query_type": qtype,
        "answers": answers,
    }


def parse_tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    """Extract SNI hostname, supported groups, and compute JA3 hash from ClientHello."""
    if len(payload) < 44 or payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
        return None

    ver = (payload[9] << 8) | payload[10]
    sess_id_len = payload[43]
    offset = 44 + sess_id_len
    if len(payload) < offset + 2:
        return None

    ciphers_len = struct.unpack("!H", payload[offset:offset + 2])[0]
    offset += 2
    ciphers = []
    for i in range(0, ciphers_len, 2):
        if offset + i + 2 > len(payload):
            break
        c = struct.unpack("!H", payload[offset + i:offset + i + 2])[0]
        if (c & 0x0F0F) != 0x0A0A:  # Filter GREASE ciphers
            ciphers.append(c)
    offset += ciphers_len

    if len(payload) < offset + 1:
        return None
    comp_len = payload[offset]
    offset += 1 + comp_len

    if len(payload) < offset + 2:
        return None
    exts_len = struct.unpack("!H", payload[offset:offset + 2])[0]
    offset += 2

    extensions = []
    curves = []
    points = []
    sni = None
    ext_end = min(len(payload), offset + exts_len)

    while offset + 4 <= ext_end:
        etype, elen = struct.unpack("!HH", payload[offset:offset + 4])
        offset += 4
        edata = payload[offset:offset + elen]
        offset += elen

        if (etype & 0x0F0F) != 0x0A0A:
            extensions.append(etype)
        if etype == 0:  # Server Name Indication (SNI)
            if len(edata) >= 5:
                name_len = struct.unpack("!H", edata[3:5])[0]
                sni = edata[5:5 + name_len].decode("utf-8", errors="replace")
        elif etype == 10:  # Supported groups / Elliptic Curves
            if len(edata) >= 2:
                g_len = struct.unpack("!H", edata[:2])[0]
                for j in range(2, min(len(edata), 2 + g_len), 2):
                    g = struct.unpack("!H", edata[j:j + 2])[0]
                    if (g & 0x0F0F) != 0x0A0A:
                        curves.append(g)
        elif etype == 11:  # EC Point Formats
            if len(edata) >= 1:
                p_len = edata[0]
                points = list(edata[1:1 + p_len])

    ja3_str = f"{ver},{'-'.join(map(str, ciphers))},{'-'.join(map(str, extensions))},{'-'.join(map(str, curves))},{'-'.join(map(str, points))}"
    ja3_hash = hashlib.md5(ja3_str.encode()).hexdigest()
    return {"sni": sni, "ja3_hash": ja3_hash, "ja3_string": ja3_str, "version": hex(ver)}


def _client_hello_bytes(stream: bytes) -> bytes:
    """Rejoin a ClientHello that spans several TLS handshake records."""
    if len(stream) < 9 or stream[0] != 0x16 or stream[5] != 0x01:
        return stream
    needed = 4 + int.from_bytes(stream[6:9], "big")
    handshake = bytearray()
    pos = 0
    while len(handshake) < needed and pos + 5 <= len(stream) and stream[pos] == 0x16:
        record_len = int.from_bytes(stream[pos + 3:pos + 5], "big")
        handshake.extend(stream[pos + 5:pos + 5 + record_len])
        pos += 5 + record_len
    return stream[:3] + min(len(handshake), 0xFFFF).to_bytes(2, "big") + bytes(handshake)


def _iter_dns_tcp_messages(stream: bytes) -> Iterator[bytes]:
    """Split a DNS-over-TCP stream on its 2-byte length prefixes."""
    pos = 0
    while pos + 2 <= len(stream):
        size = int.from_bytes(stream[pos:pos + 2], "big")
        if size < 12 or pos + 2 + size > len(stream):
            return
        yield stream[pos + 2:pos + 2 + size]
        pos += 2 + size


def _safe_parse(parser: Any, payload: bytes) -> dict[str, Any] | None:
    try:
        return parser(payload)
    except (struct.error, IndexError, ValueError):
        return None


def _body_missing_reason(message: dict[str, Any], body: bytes) -> str | None:
    """Say why a response that should have a body has none, instead of showing an empty one."""
    if body or message.get("request_method") == "HEAD" or message["status_code"] in (204, 304) or message["status_code"] < 200:
        return None
    if message.get("headers_truncated"):
        return "Packet cut inside the headers; body never recorded."
    if message.get("content_length"):
        return "Body declared but not in the capture."
    return None


class _ArtifactCollector:
    """Builds pcap_artifacts rows and stores carved bytes for one run."""

    def __init__(self, run_id: str, evidence_id: int) -> None:
        self.run_id = run_id
        self.evidence_id = evidence_id
        self.prefix = f"analysis-{run_id}"
        self.storage = get_storage_backend()
        self.rows: list[PcapArtifacts] = []
        self.dropped = 0

    def add(self, artifact_type: str, ids: tuple[int | None, int | None], metadata: dict[str, Any],
            size_bytes: int, **columns: Any) -> None:
        if len(self.rows) >= _MAX_ARTIFACTS_PER_RUN:
            self.dropped += 1
            return
        self.rows.append(PcapArtifacts(
            run_id=self.run_id, evidence_id=self.evidence_id, flow_id=ids[0], session_id=ids[1],
            artifact_type=artifact_type, storage_prefix=self.prefix,
            metadata_json=_clean(metadata), size_bytes=size_bytes, **_clean(columns),
        ))

    def store(self, body: bytes, extension: str) -> dict[str, Any]:
        columns: dict[str, Any] = {
            "sha256": hashlib.sha256(body).hexdigest(),
            "md5": hashlib.md5(body).hexdigest(),
        }
        if len(self.rows) >= _MAX_ARTIFACTS_PER_RUN:
            return columns
        try:
            columns["storage_key"], _ = self.storage.save_artifact(self.prefix, body, extension)
        except Exception as exc:
            logger.warning("Failed to store artifact body for run %s: %s", self.run_id, exc)
            columns["extraction_error"] = f"Carved bytes could not be stored: {exc}"[:500]
        return columns

    def dns(self, payload: bytes, ids: tuple[int | None, int | None], transport: str, flow_key: str) -> None:
        info = _safe_parse(parse_dns_packet, payload)
        if info and info.get("query_name"):
            self.add(
                "dns_response" if info["is_response"] else "dns_query", ids,
                {**info, "transport": transport, "flow_key": flow_key}, len(payload), source_protocol="dns",
            )

    def tls(self, stream: bytes, ids: tuple[int | None, int | None], flow_key: str) -> None:
        info = _safe_parse(parse_tls_client_hello, _client_hello_bytes(stream[:70_000]))
        if not info:
            return
        info["flow_key"] = flow_key
        record_size = min(len(stream), 5 + int.from_bytes(stream[3:5], "big"))
        self.add("tls_client_hello", ids, info, record_size, source_protocol="tls")
        self.add(
            "tls_ja3", ids,
            {"ja3_hash": info["ja3_hash"], "ja3_string": info["ja3_string"], "flow_key": flow_key},
            len(info["ja3_hash"]), source_protocol="tls",
        )

    def http(self, client: bytes, server: bytes, ids: tuple[int | None, int | None], flow_key: str,
             closed: bool, seen_at: str, after_gap: tuple[list[bytes], list[bytes]] = ([], [])) -> None:
        """Transactions from a reassembled stream, plus any readable data beyond gaps."""
        requests = [m for m in parse_http_messages(client) if m["type"] == "http_request"]
        responses = [
            m for m in parse_http_messages(
                server, request_methods=[r["method"] for r in requests], stream_closed=closed,
            )
            if m["type"] == "http_response"
        ]
        for kind, bucket, islands in (("http_request", requests, after_gap[0]), ("http_response", responses, after_gap[1])):
            for island in islands:
                bucket.extend({**m, "after_gap": True} for m in parse_http_messages(island) if m["type"] == kind)
        for message in requests + responses:
            message["seen_at"] = seen_at
        self._emit_http(requests, responses, ids, flow_key)

    def http_heads(self, heads: list[tuple[str, bool, bytes]], ids: tuple[int | None, int | None],
                   flow_key: str) -> None:
        """Transactions read packet by packet, for streams the capture cut short."""
        requests: list[dict[str, Any]] = []
        responses: list[dict[str, Any]] = []
        waiting: list[int] = []
        for seen_at, from_client, data in heads:  # already in capture order
            message = parse_http_head(data)
            if not message or (message["type"] == "http_request") != from_client:
                continue
            message["seen_at"] = seen_at
            if from_client:
                waiting.append(len(requests))
                requests.append(message)
            else:
                message["pair"] = None
                if waiting:  # HTTP/1.x answers requests in order
                    message["pair"] = waiting.pop(0) if message["status_code"] >= 200 else waiting[0]
                    message["request_method"] = requests[message["pair"]]["method"]
                responses.append(message)
        self._emit_http(requests, responses, ids, flow_key)

    def _emit_http(self, requests: list[dict[str, Any]], responses: list[dict[str, Any]],
                   ids: tuple[int | None, int | None], flow_key: str) -> None:
        exchanges: list[tuple[str, str]] = []  # (url, uri) per request, in pipeline order
        for index, message in enumerate(requests):
            body = message.pop("body")
            headers = message["headers"]
            host = headers.get("host")
            uri = message["uri"]
            url = f"http://{host}{uri}" if host and uri.startswith("/") else uri
            exchanges.append((url, uri))
            content_type = (headers.get("content-type") or "").split(";")[0].strip().lower()
            detected = _detect_magic_type(body)
            columns = self.store(body, _artifact_extension(detected, None, content_type)) if body else {}
            textual = body and detected not in _BINARY_MAGIC
            self.add(
                "http_request", ids,
                {
                    **message, "host": host, "user_agent": headers.get("user-agent"),
                    "cookies": headers.get("cookie"), "transaction_index": index, "flow_key": flow_key,
                    "body_preview": body[:4096].decode("latin-1") if textual else None,
                },
                len(body), content_type=content_type[:255] or None, detected_type=detected,
                content_length=message["content_length"], source_uri=url[:1024], source_protocol="http",
                is_complete=message["complete"] and not message["truncated"],
                max_size_exceeded=message["truncated"], **columns,
            )

        index = 0
        for message in responses:
            body = message.pop("body")
            headers = message["headers"]
            pair = message.pop("pair", index)  # per-packet heads carry their own pairing (or None)
            url, uri = exchanges[pair] if pair is not None and pair < len(exchanges) else (None, None)
            if message["status_code"] >= 200:
                index += 1
            content_type = (headers.get("content-type") or "").split(";")[0].strip().lower()
            detected = _detect_magic_type(body)
            filename, attachment = _disposition(headers)
            is_file = bool(body) and _is_carvable_file(content_type, detected, filename, attachment)
            extension = _artifact_extension(detected, filename, content_type)
            columns = self.store(body, extension) if body else {}
            if is_file and not filename:
                path = urllib.parse.unquote((uri or "").split("?", 1)[0])
                candidate = _safe_filename(path)
                filename = candidate if candidate and "." in candidate else f"carved-{columns['sha256'][:12]}.{extension}"
            self.add(
                "http_file" if is_file else "http_response", ids,
                {
                    **message, "filename": filename, "transaction_index": pair, "flow_key": flow_key,
                    "body_missing": _body_missing_reason(message, body),
                },
                len(body), filename=filename, content_type=content_type[:255] or None, detected_type=detected,
                content_length=message["content_length"], source_uri=url[:1024] if url else None,
                source_protocol="http", is_complete=message["complete"] and not message["truncated"],
                max_size_exceeded=message["truncated"], **columns,
            )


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


def _session_row(run_id: str, evidence_id: int, flow_id: int | None, entry: dict[str, Any],
                 snaplen: int) -> TcpSessions:
    r: TCPStreamReassembler = entry["reassembler"]
    r.finalize()
    if not r.syn_seen and r.state == "open":
        r.state = "incomplete"
    quality = max(0.0, min(1.0, r.reassembled_bytes / r.total_bytes)) if r.total_bytes else 1.0
    truncated = snaplen <= 128 or entry["truncated"]
    if snaplen <= 128:
        confidence = "low"
    elif truncated or snaplen < 1500 or r.missing_bytes or r.ooo_dropped_bytes or r.client_capped or r.server_capped:
        confidence = "medium"
    else:
        confidence = "high"
    return TcpSessions(
        run_id=run_id, evidence_id=evidence_id, flow_id=flow_id,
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


def _add_in_batches(session: Any, rows: list[Any]) -> None:
    for i in range(0, len(rows), 500):
        session.add_all(rows[i:i + 500])
        session.flush()


# This task does the work of three former tasks, so it gets three time budgets,
# kept below the Redis visibility timeout of one hour.
@celery_app.task(
    bind=True,
    name="workers.pcap_pipeline.pcap_analysis_parse_capture",
    soft_time_limit=min(3 * settings.PCAP_TASK_SOFT_TIME_LIMIT, 3000),
    time_limit=min(3 * settings.PCAP_TASK_TIME_LIMIT, 3300),
)
def pcap_analysis_parse_capture(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Read the capture once, then persist flows, TCP sessions and carved artifacts."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)
    logger.info("Parsing capture for evidence %s (run %s)", evidence_id, run_id)

    flows: dict[str, dict[str, Any]] = {}
    sessions: dict[str, dict[str, Any]] = {}
    retired: list[tuple[str, dict[str, Any]]] = []
    udp_dns: list[tuple[str, bytes]] = []
    udp_dns_dropped = 0
    budget = _ByteBudget(_STREAM_BUDGET_BYTES)
    copies = _CopyFilter()
    head_count = 0
    wire_payload = 0
    kept_payload = 0
    interfaces_seen = False
    stream_cap = 4 * settings.PCAP_ARTIFACT_MAX_SIZE_MB * 1024 * 1024
    packet_count = 0
    truncated_packets = 0

    # "extract_flows" covers the single packet pass, which also feeds reassembly.
    with _pipeline_step(run_id, "extract_flows"):
        pcap_path = _evidence_path(evidence_id)
        with open_decompressed_pcap(pcap_path) as capture:
            with capture.open("rb") as stream:
                snaplen, _linktype = read_capture_header(stream.read(4096))
            last_beat = time.monotonic()
            for pkt in iter_capture_packets(capture):
                packet_count += 1
                if packet_count % 5000 == 0 and time.monotonic() - last_beat >= _HEARTBEAT_SECONDS:
                    _heartbeat(run_id, "extract_flows", packets_processed=packet_count)
                    last_beat = time.monotonic()
                interfaces_seen = interfaces_seen or pkt["capture_point"] is not None
                if copies.is_copy(pkt):
                    continue
                truncated_packets += pkt["truncated"]
                wire_payload += pkt["wire_payload_len"]
                kept_payload += len(pkt["payload"])

                flow_key, is_forward = normalize_flow_key(
                    pkt["src_ip"], pkt["dst_ip"], pkt["src_port"], pkt["dst_port"], pkt["protocol"]
                )
                ts = pkt["timestamp"]
                flow = flows.get(flow_key)
                if flow is None:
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

                if pkt["src_port"] is None:
                    continue
                if pkt["protocol"] == "udp":
                    if 53 in (pkt["src_port"], pkt["dst_port"]) and pkt["payload"]:
                        if len(udp_dns) < _MAX_ARTIFACTS_PER_RUN:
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
                if pkt["payload"].startswith(_HTTP_STARTS) and head_count < _MAX_ARTIFACTS_PER_RUN \
                        and (from_client, pkt["seq"]) not in entry["head_keys"]:
                    head_count += 1
                    entry["head_keys"].add((from_client, pkt["seq"]))
                    entry["heads"].append((ts.isoformat(), from_client, pkt["payload"][:4096]))

        if not flows:
            raise ValueError("No supported network flows could be extracted from this capture")

        flow_rows = [
            PcapFlows(
                run_id=run_id, evidence_id=evidence_id,
                duration_seconds=max(0.0, (f["last_seen"] - f["first_seen"]).total_seconds()),
                bidirectional=f["packet_count"] > 0 and f["reverse_packet_count"] > 0,
                **{k: v for k, v in f.items() if k not in ("flags", "syn_oriented")},
                flags=f["flags"] if f["protocol"] == "tcp" else None,
            )
            for f in flows.values()
        ]
        with get_sync_session() as session:
            for model in (PcapArtifacts, TcpSessions, PcapFlows):
                session.execute(delete(model).where(model.run_id == run_id))
            _add_in_batches(session, flow_rows)
            flow_ids = {row.flow_key: row.id for row in flow_rows}
            run = _select_run(session, run_id)
            run.snaplen = snaplen
            run.is_truncated = truncated_packets > 0 or snaplen <= 128
            run.capture_summary = {
                "packets_in_file": packet_count,
                "duplicate_copies_removed": copies.removed,
                "packets_analysed": packet_count - copies.removed,
                "truncated_packets": truncated_packets,
                "snaplen": snaplen,
                "payload_bytes_on_wire": wire_payload,
                "payload_bytes_captured": kept_payload,
                "multi_interface": interfaces_seen,
            }
            session.commit()

    all_sessions = retired + list(sessions.items())
    linked: list[tuple[str, dict[str, Any], tuple[int | None, int | None]]] = []
    with _pipeline_step(run_id, "reconstruct_sessions"):
        rows = [
            _session_row(run_id, evidence_id, flow_ids.get(key), entry, snaplen)
            for key, entry in all_sessions
        ]
        with get_sync_session() as session:
            _add_in_batches(session, rows)
            linked = [(key, entry, (row.flow_id, row.id)) for (key, entry), row in zip(all_sessions, rows)]
            session.commit()

    with _pipeline_step(run_id, "carve_artifacts"):
        collector = _ArtifactCollector(run_id, evidence_id)
        for key, payload in udp_dns:
            collector.dns(payload, (flow_ids.get(key), None), "udp", key)

        last_beat = time.monotonic()
        for index, (key, entry, ids) in enumerate(linked):
            if time.monotonic() - last_beat >= _HEARTBEAT_SECONDS:
                _heartbeat(run_id, "carve_artifacts", streams_processed=index, streams_total=len(linked))
                last_beat = time.monotonic()
            r = entry["reassembler"]
            client, server = bytes(r.client_stream), bytes(r.server_stream)
            # Midstream captures can guess the direction wrong.
            if client.startswith(b"HTTP/1.") and not server.startswith(b"HTTP/1."):
                client, server = server, client
            if 53 in (entry["client_port"], entry["server_port"]):
                for data in (client, server):
                    for message in _iter_dns_tcp_messages(data):
                        collector.dns(message, ids, "tcp", key)
            elif client[:2] == b"\x16\x03":
                collector.tls(client, ids, key)
            elif (r.client_cut or r.server_cut) and entry["heads"]:
                # A cut stream cannot be continued, so read each message head from its own packet.
                collector.http_heads(entry["heads"], ids, key)
            else:
                collector.http(
                    client, server, ids, key, closed=r.server_fin, seen_at=entry["first_seen"].isoformat(),
                    after_gap=(r.client_islands, r.server_islands),
                )
            r.client_stream, r.server_stream = bytearray(), bytearray()

        reassemblers = [entry["reassembler"] for _key, entry in all_sessions]
        limits = {
            name: count
            for name, count in (
                ("artifacts_dropped", collector.dropped + udp_dns_dropped),
                ("capped_streams", sum(r.client_capped or r.server_capped for r in reassemblers)),
                ("ooo_dropped_bytes", sum(r.ooo_dropped_bytes for r in reassemblers)),
            )
            if count
        }
        if limits:
            logger.warning("Run %s results are partial: %s", run_id, limits)
        with get_sync_session() as session:
            _add_in_batches(session, collector.rows)
            _select_run(session, run_id).result_limits = limits or None
            session.commit()

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "packet_count": packet_count,
        "flow_count": len(flow_rows),
        "session_count": len(rows),
        "artifact_count": len(collector.rows),
        "artifacts_dropped": collector.dropped,
        "status": "complete",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Step 6: IOC Extraction & Threat Surface Mapping (Milestone 3)
# ─────────────────────────────────────────────────────────────────────────────

def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _host_addresses(session: Any, node_id: int) -> set[str]:
    """Interface addresses the captured host's own collector most recently reported."""
    data = session.execute(
        select(MetricSnapshot.data)
        .where(MetricSnapshot.node_id == node_id, MetricSnapshot.category == "network")
        .order_by(MetricSnapshot.collected_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    found: set[str] = set()
    pending: list[Any] = [data]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            addresses = value.get("addresses")
            if isinstance(addresses, list):
                found.update(str(a["address"]) for a in addresses if isinstance(a, dict) and a.get("address"))
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return found


def is_ioc_allowlisted(
    ioc_type: str,
    ioc_value: str,
    allowlist_entries: list[tuple[str, str, str]],
) -> tuple[bool, str | None]:
    """Evaluate an IOC against RFC standards and configured allowlist rules."""
    if ioc_type in ("ipv4", "ipv6"):
        try:
            ip = ipaddress.ip_address(ioc_value)
            if ip.is_private:
                return True, "RFC 1918 Private Network"
            if ip.is_loopback:
                return True, "Loopback Address"
            if ip.is_link_local:
                return True, "Link-Local Address"
            if ip.is_multicast:
                return True, "Multicast Address"
            if ip.is_reserved:
                return True, "IETF Reserved Address"

            for a_type, pattern, desc in allowlist_entries:
                if a_type in (ioc_type, "ip"):
                    try:
                        net = ipaddress.ip_network(pattern, strict=False)
                        if ip in net:
                            return True, desc or f"Matched allowlist CIDR {pattern}"
                    except ValueError:
                        if ioc_value == pattern:
                            return True, desc or f"Matched allowlist {pattern}"
        except ValueError:
            pass

    elif ioc_type == "domain":
        clean_domain = ioc_value.lower().strip(".")
        for a_type, pattern, desc in allowlist_entries:
            if a_type == "domain":
                clean_pat = pattern.lower().strip(".")
                if fnmatch.fnmatch(clean_domain, clean_pat):
                    return True, desc or f"Matched domain pattern {pattern}"
                if clean_pat.startswith("*.") and clean_domain.endswith(clean_pat[1:]):
                    return True, desc or f"Matched domain suffix {pattern}"

    elif ioc_type == "port":
        try:
            p = int(ioc_value)
            if p in (80, 443, 53, 22, 123, 8080):
                return True, "Standard well-known port"
            for a_type, pattern, desc in allowlist_entries:
                if a_type == "port" and str(p) == pattern:
                    return True, desc or f"Matched port allowlist {pattern}"
        except ValueError:
            pass

    return False, None


@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_extract_iocs")
@_tracked_step("extract_iocs")
def pcap_analysis_extract_iocs(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Extract public/private IPs, domains, URLs, JA3, ports, and match against allowlists."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)

    logger.info("Extracting IOCs for evidence %s (run %s)", evidence_id, run_id)

    with get_sync_session() as session:
        own_addresses = _host_addresses(session, _select_run(session, run_id).node_id)

        # Load allowlist
        allowlist_rows = session.execute(select(PcapIocAllowlist)).scalars().all()
        allowlist = [(row.ioc_type, row.pattern, row.description or "") for row in allowlist_rows]

        # Fetch flows and artifacts for this run
        flows = session.execute(
            select(PcapFlows).where(PcapFlows.run_id == run_id)
        ).scalars().all()

        artifacts = session.execute(
            select(PcapArtifacts).where(PcapArtifacts.run_id == run_id)
        ).scalars().all()

    candidates: dict[tuple[str, str], dict[str, Any]] = {}

    def add_ioc(ioc_type: str, ioc_val: str, ctx: dict[str, Any], flow_id: int | None = None, artifact_id: int | None = None) -> None:
        ioc_val = _clean(ioc_val).strip()[:512]
        if not ioc_val:
            return
        key = (ioc_type, ioc_val)
        if key not in candidates:
            if ioc_val in own_addresses:
                is_allow, match_desc = True, "This host's own address"
            else:
                is_allow, match_desc = is_ioc_allowlisted(ioc_type, ioc_val, allowlist)
            candidates[key] = {
                "ioc_type": ioc_type,
                "ioc_value": ioc_val,
                "flow_id": flow_id,
                "artifact_id": artifact_id,
                "occurrence_count": 1,
                "context": ctx,
                "is_allowlisted": is_allow,
                "threat_intel_match": {"allowlist_match": match_desc} if match_desc else None,
            }
        else:
            candidates[key]["occurrence_count"] += 1
            if not candidates[key]["flow_id"] and flow_id:
                candidates[key]["flow_id"] = flow_id
            if not candidates[key]["artifact_id"] and artifact_id:
                candidates[key]["artifact_id"] = artifact_id
            for k, v in ctx.items():
                if k not in candidates[key]["context"]:
                    candidates[key]["context"][k] = v

    SUSPICIOUS_PORTS = {
        4444, 1337, 31337, 6667, 8888, 5555, 9001, 7777, 2222, 6666, 9999, 12345
    }

    # 1. Flow IPs & Ports
    for fl in flows:
        if fl.src_ip:
            ip_str = str(fl.src_ip)
            itype = "ipv6" if ":" in ip_str else "ipv4"
            add_ioc(itype, ip_str, {"source": "flow", "protocol": fl.protocol, "role": "src"}, flow_id=fl.id)
        if fl.dst_ip:
            ip_str = str(fl.dst_ip)
            itype = "ipv6" if ":" in ip_str else "ipv4"
            add_ioc(itype, ip_str, {"source": "flow", "protocol": fl.protocol, "role": "dst"}, flow_id=fl.id)
        for p in (fl.src_port, fl.dst_port):
            if p and p in SUSPICIOUS_PORTS:
                add_ioc("port", str(p), {"source": "flow", "protocol": fl.protocol, "flow_key": fl.flow_key}, flow_id=fl.id)

    # 2. Artifact domains, URLs, JA3, Hashes
    for art in artifacts:
        meta = art.metadata_json or {}
        a_id = art.id
        f_id = art.flow_id
        if art.artifact_type in ("dns_query", "dns_response"):
            qname = meta.get("query_name")
            if qname:
                add_ioc("domain", qname, {"source": "dns", "type": art.artifact_type}, flow_id=f_id, artifact_id=a_id)
            for ans in meta.get("answers") or []:
                if ans.get("type") == 1 and ans.get("rdata"):
                    add_ioc("ipv4", ans["rdata"], {"source": "dns_answer", "domain": qname}, flow_id=f_id, artifact_id=a_id)

        elif art.artifact_type == "tls_client_hello":
            sni = meta.get("sni")
            if sni:
                add_ioc("domain", sni, {"source": "tls_sni"}, flow_id=f_id, artifact_id=a_id)
            ja3 = meta.get("ja3_hash")
            if ja3:
                add_ioc("ja3", ja3, {"source": "tls_ja3", "sni": sni}, flow_id=f_id, artifact_id=a_id)

        elif art.artifact_type == "tls_ja3":
            ja3 = meta.get("ja3_hash")
            if ja3:
                add_ioc("ja3", ja3, {"source": "tls_ja3"}, flow_id=f_id, artifact_id=a_id)

        elif art.artifact_type == "http_request":
            headers = meta.get("headers") or {}
            host = headers.get("host")
            host_domain = urllib.parse.urlsplit(f"//{host}").hostname if host else None
            if host_domain and not _is_ip_literal(host_domain):
                add_ioc("domain", host_domain, {"source": "http_host"}, flow_id=f_id, artifact_id=a_id)
            uri = meta.get("uri")
            if host and uri:
                add_ioc("url", f"http://{host}{uri}", {"source": "http_request", "method": meta.get("method")}, flow_id=f_id, artifact_id=a_id)

        elif art.artifact_type in ("http_response", "http_file"):
            # Extract domain/URL from the source_uri stored on the artifact
            if art.source_uri:
                add_ioc("url", art.source_uri, {"source": "http_response", "artifact_type": art.artifact_type}, flow_id=f_id, artifact_id=a_id)
                # Also extract hostname from the URI
                try:
                    parsed_uri = urllib.parse.urlparse(art.source_uri)
                    if parsed_uri.hostname and not _is_ip_literal(parsed_uri.hostname):
                        add_ioc("domain", parsed_uri.hostname, {"source": "http_response_host"}, flow_id=f_id, artifact_id=a_id)
                except Exception:
                    pass

        if art.sha256:
            add_ioc("sha256", art.sha256, {"source": "artifact", "artifact_type": art.artifact_type}, flow_id=f_id, artifact_id=a_id)

    iocs_to_insert = [
        PcapIocs(
            run_id=run_id,
            evidence_id=evidence_id,
            flow_id=c.get("flow_id"),
            artifact_id=c.get("artifact_id"),
            ioc_type=c["ioc_type"],
            ioc_value=c["ioc_value"],
            occurrence_count=c.get("occurrence_count", 1),
            context=c["context"],
            is_allowlisted=c["is_allowlisted"],
            threat_intel_match=c["threat_intel_match"],
        )
        for c in candidates.values()
    ]

    allowlisted_count = sum(1 for c in candidates.values() if c["is_allowlisted"])
    public_ips = sum(1 for c in candidates.values() if c["ioc_type"] in ("ipv4", "ipv6") and not c["is_allowlisted"])

    with get_sync_session() as session:
        session.execute(delete(PcapIocs).where(PcapIocs.run_id == run_id))
        _add_in_batches(session, iocs_to_insert)
        session.commit()

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "ioc_count": len(iocs_to_insert),
        "public_ip_count": public_ips,
        "allowlisted_count": allowlisted_count,
        "status": "complete",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Step 7: External threat-intel enrichment (AbuseIPDB + OTX, optional)
# ─────────────────────────────────────────────────────────────────────────────

def _is_adverse(match: dict[str, Any]) -> bool:
    """A provider answering "no reports" is not a threat hit."""
    return bool(match.get("score"))


def _match_blocklists(run_id: str, feeds: list[Any]) -> int:
    if not feeds:
        return 0
    with get_sync_session() as session:
        rows = session.execute(
            select(PcapIocs).where(
                PcapIocs.run_id == run_id,
                PcapIocs.is_allowlisted.is_(False),
                PcapIocs.ioc_type.in_(("ipv4", "ipv6")),
            )
        ).scalars().all()
        listed = 0
        for ioc in rows:
            matches = match_address(ioc.ioc_value, feeds)
            if matches:
                ioc.threat_intel_match = {
                    "providers": matches,
                    "description": "; ".join(m["description"] for m in matches),
                }
                listed += 1
        session.commit()
    return listed


def _record_intel_sources(run_id: str, sources: list[dict[str, Any]]) -> None:
    with get_sync_session() as session:
        run = _select_run(session, run_id)
        run.engine_versions = {**(run.engine_versions or {}), "intel_sources": sources}
        session.commit()


def _cache_get(session: Any, ioc_type: str, ioc_value: str, provider: str) -> dict[str, Any] | None:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    row = session.execute(
        select(PcapThreatIntelCache).where(
            PcapThreatIntelCache.ioc_type == ioc_type,
            PcapThreatIntelCache.ioc_value == ioc_value,
            PcapThreatIntelCache.provider == provider,
            PcapThreatIntelCache.fetched_at >= cutoff,
        )
    ).scalar_one_or_none()
    return dict(row.payload) if row and isinstance(row.payload, dict) else None


def _cache_put(session: Any, ioc_type: str, ioc_value: str, provider: str, payload: dict[str, Any]) -> None:
    # One statement, so two runs caching the same value at once cannot collide.
    now = datetime.now(timezone.utc)
    session.execute(
        pg_insert(PcapThreatIntelCache)
        .values(ioc_type=ioc_type, ioc_value=ioc_value, provider=provider, payload=payload, fetched_at=now)
        .on_conflict_do_update(constraint="uq_pcap_threat_intel_cache", set_={"payload": payload, "fetched_at": now})
    )


def _lookup_abuseipdb(ip: str, api_key: str) -> dict[str, Any] | None:
    try:
        resp = httpx.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=10.0,
        )
        if resp.status_code != 200:
            return None
        data = resp.json().get("data") or {}
        score = data.get("abuseConfidenceScore")
        return {
            "provider": "abuseipdb",
            "score": score,
            "tags": data.get("usageType") and [str(data.get("usageType"))] or [],
            "description": f"AbuseIPDB confidence {score}",
            "raw": {"abuseConfidenceScore": score, "totalReports": data.get("totalReports")},
        }
    except Exception as exc:
        logger.warning("AbuseIPDB lookup failed for %s: %s", ip, exc)
        return None


def _lookup_otx(ioc_type: str, ioc_value: str, api_key: str) -> dict[str, Any] | None:
    section = {
        "ipv4": "IPv4",
        "ipv6": "IPv6",
        "domain": "domain",
        "sha256": "file",
    }.get(ioc_type)
    if not section:
        return None
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{ioc_value}/general"
        resp = httpx.get(url, headers={"X-OTX-API-KEY": api_key}, timeout=10.0)
        if resp.status_code != 200:
            return None
        data = resp.json()
        pulse = (data.get("pulse_info") or {}).get("count") or 0
        return {
            "provider": "otx",
            "score": pulse,
            "tags": [t.get("name") for t in ((data.get("pulse_info") or {}).get("pulses") or [])[:5] if isinstance(t, dict)],
            "description": f"OTX pulses {pulse}",
            "raw": {"pulse_count": pulse},
        }
    except Exception as exc:
        logger.warning("OTX lookup failed for %s: %s", ioc_value, exc)
        return None


@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_enrich_iocs")
@_tracked_step("enrich_iocs")
def pcap_analysis_enrich_iocs(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Enrich non-allowlisted IOCs via AbuseIPDB/OTX with 24h cache and ~10/min rate limit."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)

    abuse_key = (settings.ABUSEIPDB_API_KEY or "").strip()
    otx_key = (settings.OTX_API_KEY or "").strip()
    feeds = load_feeds()
    listed = _match_blocklists(run_id, feeds)
    _record_intel_sources(run_id, source_records(feeds) + [
        {"name": name} for name, key in (("AbuseIPDB", abuse_key), ("AlienVault OTX", otx_key)) if key
    ])
    if not abuse_key and not otx_key:
        return {
            "run_id": run_id,
            "evidence_id": evidence_id,
            "enriched": listed,
            "blocklist_matches": listed,
            "skipped": "no_api_keys",
            "status": "complete",
        }

    rate = max(1, int(settings.PCAP_THREAT_INTEL_RATE_PER_MIN or 10))
    min_interval = 60.0 / rate
    last_call = 0.0
    enriched = 0

    def _throttle() -> None:
        nonlocal last_call
        elapsed = time.monotonic() - last_call
        if last_call and elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        last_call = time.monotonic()

    with get_sync_session() as session:
        iocs = session.execute(
            select(PcapIocs).where(
                PcapIocs.run_id == run_id,
                PcapIocs.is_allowlisted.is_(False),
                PcapIocs.ioc_type.in_(("ipv4", "ipv6", "domain", "sha256")),
            )
        ).scalars().all()

        last_beat = time.monotonic()
        for ioc in iocs:
            if time.monotonic() - last_beat >= _HEARTBEAT_SECONDS:
                _heartbeat(run_id, "enrich_iocs", iocs_enriched=enriched)
                last_beat = time.monotonic()
            matches: list[dict[str, Any]] = []
            providers: list[tuple[str, Any]] = []
            if ioc.ioc_type in ("ipv4", "ipv6") and abuse_key:
                providers.append(("abuseipdb", lambda v=ioc.ioc_value: _lookup_abuseipdb(v, abuse_key)))
            if otx_key and ioc.ioc_type in ("ipv4", "ipv6", "domain", "sha256"):
                providers.append(
                    ("otx", lambda t=ioc.ioc_type, v=ioc.ioc_value: _lookup_otx(t, v, otx_key))
                )

            for provider, fetcher in providers:
                cached = _cache_get(session, ioc.ioc_type, ioc.ioc_value, provider)
                if cached is not None:
                    matches.append({**cached, "cached": True})
                    continue
                _throttle()
                payload = fetcher()
                if payload is None:
                    continue
                _cache_put(session, ioc.ioc_type, ioc.ioc_value, provider, payload)
                matches.append({**payload, "cached": False})

            if matches:
                earlier = (ioc.threat_intel_match or {}).get("providers") or []  # blocklist hits
                matches = earlier + [m for m in matches if _is_adverse(m)] or earlier
            if matches:
                ioc.threat_intel_match = {
                    "providers": matches,
                    "description": ", ".join(
                        m.get("description") or m.get("provider", "") for m in matches
                    ),
                }
                enriched += 1

        session.commit()

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "enriched": enriched,
        "status": "complete",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Step 8: Passive CVE Matching & Signature Detection (Milestone 4)
# ─────────────────────────────────────────────────────────────────────────────

CVE_SIGNATURES = [
    {
        "cve_id": "CVE-2021-44228",
        "title": "Apache Log4j Remote Code Execution (Log4Shell)",
        "cvss": 10.0,
        "severity": "critical",
        "pattern": re.compile(r"(\$\{jndi:(?:ldap[s]?|rmi|dns|nis|iiop|corba)://|\$\{lower:|\$\{upper:)", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Log4j JNDI lookup payload injection attempt detected in HTTP request.",
    },
    {
        "cve_id": "CVE-2021-41773",
        "title": "Apache HTTP Server Path Traversal & RCE",
        "cvss": 7.5,
        "severity": "high",
        "pattern": re.compile(r"(\.%2e/|\.%2e%2e/|/cgi-bin/\.%2e/)", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Apache 2.4.49 path traversal sequence detected in URI path.",
    },
    {
        "cve_id": "CVE-2014-6271",
        "title": "GNU Bash Remote Code Execution (Shellshock)",
        "cvss": 9.8,
        "severity": "critical",
        "pattern": re.compile(r"\(\)\s*\{\s*[:;]\s*\};", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Shellshock trailing function definition detected in request headers/body.",
    },
    {
        "cve_id": "CVE-2022-22965",
        "title": "Spring Framework RCE (Spring4Shell)",
        "cvss": 9.8,
        "severity": "critical",
        "pattern": re.compile(r"class\.module\.classLoader", re.IGNORECASE),
        "match_type": "payload_signature",
        "confidence": "high",
        "description": "Spring4Shell classLoader manipulation parameter detected.",
    },
    {
        "cve_id": "CVE-2014-0160",
        "title": "OpenSSL TLS Heartbeat Information Disclosure (Heartbleed)",
        "cvss": 7.5,
        "severity": "high",
        "pattern": re.compile(r"OpenSSL/1\.0\.1[a-f]?(?![0-9a-z])", re.IGNORECASE),
        "match_type": "banner",
        "confidence": "medium",
        "description": "Vulnerable OpenSSL 1.0.1 branch version observed in server banner.",
    },
]


@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_match_cve")
@_tracked_step("match_cve")
def pcap_analysis_match_cve(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Scan HTTP artifacts, banners, and flows for known CVE vulnerability signatures."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)

    logger.info("Scanning for CVE matches for evidence %s (run %s)", evidence_id, run_id)

    with get_sync_session() as session:
        artifacts = session.execute(
            select(PcapArtifacts).where(PcapArtifacts.run_id == run_id)
        ).scalars().all()

    matches_to_insert: list[PcapCveMatches] = []
    seen_cves: set[str] = set()
    artifact_labels = {"http_request": "HTTP request", "http_response": "HTTP response", "http_file": "HTTP file transfer"}

    for art in artifacts:
        if art.artifact_type not in artifact_labels:
            continue
        meta = art.metadata_json or {}
        scan: list[tuple[str, str]] = [
            (f"header {name}", f"{name}: {value}") for name, value in (meta.get("headers") or {}).items()
        ]
        # A response only echoes its request's URL, so URLs are scanned once, on the request.
        if art.artifact_type == "http_request":
            scan += [("URI", str(meta.get("uri") or "")), ("body", str(meta.get("body_preview") or ""))]

        for location, text in scan:
            for sig in CVE_SIGNATURES:
                found = sig["pattern"].search(text)
                if not found:
                    continue
                cve_key = f"{sig['cve_id']}:{art.id}"
                if cve_key in seen_cves:
                    continue
                seen_cves.add(cve_key)
                matches_to_insert.append(
                    PcapCveMatches(
                        run_id=run_id,
                        evidence_id=evidence_id,
                        flow_id=art.flow_id,
                        artifact_id=art.id,
                        cve_id=sig["cve_id"],
                        cvss_score=sig["cvss"],
                        severity=sig["severity"],
                        match_type=sig["match_type"],
                        confidence=sig["confidence"],
                        description=sig["description"],
                        matched_data={
                            "title": sig["title"],
                            "location": f"{artifact_labels[art.artifact_type]} {location}",
                            "matched_sample": text[max(0, found.start() - 100):found.start() + 200],
                            "pattern": sig["pattern"].pattern,
                        },
                    )
                )

    with get_sync_session() as session:
        session.execute(delete(PcapCveMatches).where(PcapCveMatches.run_id == run_id))
        _add_in_batches(session, matches_to_insert)
        session.commit()

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "cve_match_count": len(matches_to_insert),
        "status": "complete",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Step 9: Severity Scoring & Final Reporting (Milestone 4)
# ─────────────────────────────────────────────────────────────────────────────

def _sample(values: list[str], count: int = 3) -> str:
    extra = len(values) - count
    return ", ".join(values[:count]) + (f" (+{extra} more)" if extra > 0 else "")


_MIN_FAILED_ATTEMPTS = 5


def _failed_attempts(sessions: list[Any]) -> int:
    """SYNs that never completed. Sessions joined mid-stream ("incomplete") are not failures."""
    return sum(1 for s in sessions if s.state == "half_open" or (s.state == "open" and s.client_isn is not None))


def _share_points(total: int, weights: list[float]) -> list[int]:
    """Split whole points in proportion to weights so the parts add up exactly."""
    whole = sum(weights)
    if not total or not whole:
        return [0] * len(weights)
    exact = [total * weight / whole for weight in weights]
    points = [int(value) for value in exact]
    for index in sorted(range(len(exact)), key=lambda k: exact[k] - points[k], reverse=True)[:total - sum(points)]:
        points[index] += 1
    return points


_KNOWN_MALWARE_SCORE = 7.0


def _risk_factors(overall_score: float, cve_matches: list[Any], intel_hits: list[Any], susp_ports: list[Any],
                  public_ips: list[Any], susp_domains: list[Any], sessions: list[Any], flows: list[Any], *,
                  weights: dict[str, float], ioc_parts: dict[str, float],
                  anomaly_parts: dict[str, float]) -> list[dict[str, Any]]:
    """Describe what was observed. Points add up to the 0-100 score; context carries none."""
    scored: list[tuple[float, dict[str, Any]]] = []
    context: list[dict[str, Any]] = []

    def add(share: float, severity: str, title: str, tab: str) -> None:
        factor = {"severity": severity, "title": title, "points": 0, "target_tab": tab}
        if share > 0:
            scored.append((share, factor))
        else:
            context.append({**factor, "severity": "info"})

    ranked = sorted(cve_matches, key=lambda c: float(c.cvss_score or 0), reverse=True)
    for position, match in enumerate(ranked):
        data = match.matched_data or {}
        label = data.get("title") or match.description or "signature match"
        where = f" in {data['location']}" if data.get("location") else ""
        # Only the highest CVSS contributes to the score.
        add(weights["cvss"] if position == 0 else 0, match.severity,
            f"{match.cve_id}: {label}{where}", "cve_matches")

    ioc_total = sum(ioc_parts.values()) or 1
    if intel_hits:
        add(weights["iocs"] * ioc_parts["intel"] / ioc_total, "high",
            f"{len(intel_hits)} indicator(s) on a threat list: {_sample([i.ioc_value for i in intel_hits])}", "iocs")
    if susp_ports:
        add(weights["iocs"] * ioc_parts["ports"] / ioc_total, "medium",
            f"{len(susp_ports)} watch-listed port(s) in use: {_sample([i.ioc_value for i in susp_ports])}", "iocs")

    anomaly_total = sum(anomaly_parts.values()) or 1
    half_open = _failed_attempts(sessions)
    total_bytes = sum(s.total_bytes for s in sessions)
    texts = {
        "half_open": (f"{half_open} of {len(sessions)} TCP sessions are connection attempts that never completed", "sessions", "medium"),
        "retransmits": (f"{sum(s.retransmit_bytes for s in sessions) / (total_bytes or 1):.0%} of TCP payload bytes "
                        "were retransmitted", "sessions", "low"),
        "fragments": (f"IP fragmentation observed in {sum(1 for f in flows if f.fragment_count > 0)} flow(s)",
                      "connections", "low"),
    }
    for name, part in anomaly_parts.items():
        if part:
            title, tab, severity = texts[name]
            add(weights["anomalies"] * part / anomaly_total, severity, title, tab)

    # Context an analyst may want, which is not evidence of anything by itself.
    truncated = [s for s in sessions if s.payload_truncated]
    if truncated:
        add(0, "info", f"Capture truncation (snaplen {min(s.snaplen for s in truncated)}) affects "
                       f"{len(truncated)} TCP session(s)", "sessions")
    if public_ips:
        add(0, "info", f"{len(public_ips)} public IP address(es) contacted: "
                       f"{_sample([i.ioc_value for i in public_ips])}", "iocs")
    if susp_domains:
        add(0, "info", f"{len(susp_domains)} domain(s) seen: {_sample([i.ioc_value for i in susp_domains])}", "iocs")

    for (_share, factor), points in zip(
        scored, _share_points(round(overall_score * 10), [share for share, _ in scored])
    ):
        factor["points"] = points
    return sorted((factor for _, factor in scored), key=lambda f: f["points"], reverse=True) + context


@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_score_severity")
@_tracked_step("score_severity", final=True)
def pcap_analysis_score_severity(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Compute multidimensional risk score combining CVSS, IOCs, and network anomalies."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)
    result = compute_severity(evidence_id, run_id)
    from workers.hash_reputation import prepare_file_checks  # imports this module
    prepare_file_checks(run_id)
    return result


def compute_severity(evidence_id: int, run_id: str) -> dict[str, Any]:
    """Score a run from what is stored. Safe to repeat when file check results arrive later."""
    logger.info("Computing severity score for evidence %s (run %s)", evidence_id, run_id)

    with get_sync_session() as session:
        inv_id = _select_run(session, run_id).investigation_id

        cve_matches = session.execute(
            select(PcapCveMatches).where(PcapCveMatches.run_id == run_id)
        ).scalars().all()

        iocs = session.execute(
            select(PcapIocs).where(PcapIocs.run_id == run_id)
        ).scalars().all()

        own_traffic = collector_endpoints(session.execute(select(MonitoredNode.collector_url)).scalars())
        sessions = session.execute(
            select(TcpSessions).where(
                TcpSessions.run_id == run_id, ~internal_traffic(TcpSessions, own_traffic)
            )
        ).scalars().all()

        flows = session.execute(
            select(PcapFlows).where(PcapFlows.run_id == run_id, ~internal_traffic(PcapFlows, own_traffic))
        ).scalars().all()

    # 1. CVSS Base Max
    cvss_scores = [float(c.cvss_score) for c in cve_matches if c.cvss_score is not None]
    cvss_base_max = max(cvss_scores) if cvss_scores else 0.0

    # Only evidence scores. A public address or domain on its own is normal traffic.
    public_ips = [i for i in iocs if i.ioc_type in ("ipv4", "ipv6") and not i.is_allowlisted]
    susp_ports = [i for i in iocs if i.ioc_type == "port" and not i.is_allowlisted]
    susp_domains = [i for i in iocs if i.ioc_type == "domain" and not i.is_allowlisted]
    intel_hits = [i for i in iocs if not i.is_allowlisted and (i.threat_intel_match or {}).get("providers")]

    ioc_parts = {"intel": len(intel_hits) * 7.0, "ports": len(susp_ports) * 3.0}
    ioc_risk_score = min(10.0, round(sum(ioc_parts.values()), 1))

    # 3. Anomaly score, ignoring PALANTIR's own polling. Capture truncation is not an anomaly.
    half_open_count = _failed_attempts(sessions)
    retrans_total = sum(s.retransmit_bytes for s in sessions)
    bytes_total = sum(s.total_bytes for s in sessions)
    fragmented = sum(1 for f in flows if f.fragment_count > 0)
    anomaly_parts = {
        "half_open": 3.0 if half_open_count >= _MIN_FAILED_ATTEMPTS and half_open_count / len(sessions) > 0.3 else 0.0,
        "retransmits": 3.0 if bytes_total and retrans_total / bytes_total > 0.15 else 0.0,
        "fragments": 1.5 if fragmented else 0.0,
    }
    anomaly_score = min(10.0, round(sum(anomaly_parts.values()), 1))

    # 4. Overall Weighted Score
    overall_score = round(
        min(10.0, max(0.0, 0.45 * cvss_base_max + 0.35 * ioc_risk_score + 0.20 * anomaly_score)),
        1,
    )

    # A file known to be malware is high risk whatever else the capture shows.
    known_malware = [i for i in intel_hits if any(
        m.get("strong") for m in (i.threat_intel_match or {}).get("providers", []))]
    measured_score = overall_score
    if known_malware:
        overall_score = max(overall_score, _KNOWN_MALWARE_SCORE)

    if overall_score >= 9.0:
        overall_severity = "critical"
    elif overall_score >= 7.0:
        overall_severity = "high"
    elif overall_score >= 4.0:
        overall_severity = "medium"
    else:
        overall_severity = "low"

    factors = {
        "cvss_base_max": cvss_base_max,
        "cve_match_count": len(cve_matches),
        "ioc_risk_score": ioc_risk_score,
        "threat_intel_hit_count": len(intel_hits),
        "public_ip_count": len(public_ips),
        "suspicious_port_count": len(susp_ports),
        "suspicious_domain_count": len(susp_domains),
        "anomaly_score": anomaly_score,
        "retransmit_bytes": retrans_total,
        "half_open_sessions": half_open_count,
        "truncation_observed": any(s.payload_truncated for s in sessions),
    }

    top_risk_factors = _risk_factors(
        measured_score, cve_matches, intel_hits, susp_ports, public_ips, susp_domains, sessions, flows,
        weights={"cvss": cvss_base_max * 4.5, "iocs": ioc_risk_score * 3.5, "anomalies": anomaly_score * 2.0},
        ioc_parts=ioc_parts, anomaly_parts=anomaly_parts,
    )

    if overall_score > measured_score:
        top_risk_factors.insert(0, {
            "severity": "high", "target_tab": "iocs",
            "points": round(overall_score * 10) - round(measured_score * 10),
            "title": f"Known malware file: {known_malware[0].threat_intel_match['description']}",
        })

    composite_weights = {
        "cvss": {"weight_pct": 45, "points": round(cvss_base_max * 4.5, 1)},
        "iocs": {"weight_pct": 35, "points": round(ioc_risk_score * 3.5, 1)},
        "anomalies": {"weight_pct": 20, "points": round(anomaly_score * 2.0, 1)},
    }

    with get_sync_session() as session:
        session.execute(delete(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id))
        session.add(
            PcapSeverityScores(
                run_id=run_id,
                evidence_id=evidence_id,
                investigation_id=inv_id,
                overall_score=overall_score,
                overall_severity=overall_severity,
                cvss_base_max=cvss_base_max,
                ioc_risk_score=ioc_risk_score,
                anomaly_score=anomaly_score,
                factors=factors,
                top_risk_factors=top_risk_factors,
                composite_weights=composite_weights,
            )
        )
        session.commit()

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "overall_score": float(overall_score),
        "overall_severity": overall_severity,
        "cvss_base_max": float(cvss_base_max),
        "status": "complete",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Resiliency & Rollback Handler (Milestone 5)
# ─────────────────────────────────────────────────────────────────────────────

def _purge_run_child_rows(session: Any, run_id: str) -> None:
    """Delete partial analysis rows for a failed run. Evidence file stays untouched."""
    session.execute(delete(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id))
    session.execute(delete(PcapCveMatches).where(PcapCveMatches.run_id == run_id))
    session.execute(delete(PcapIocs).where(PcapIocs.run_id == run_id))
    session.execute(delete(PcapArtifacts).where(PcapArtifacts.run_id == run_id))
    session.execute(delete(TcpSessions).where(TcpSessions.run_id == run_id))
    session.execute(delete(PcapFlows).where(PcapFlows.run_id == run_id))


_TASK_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


@celery_app.task(bind=True, name="workers.pcap_pipeline.handle_chain_failure")
def handle_chain_failure(
    self,
    *args: Any,
    run_id: str | None = None,
    evidence_id: int | None = None,
    **kwargs: Any,
) -> None:
    """Purge staged artifacts and partial DB rows upon pipeline failure."""
    exc = None
    if len(args) >= 2:
        exc = args[1]
    elif args:
        exc = args[0]
    elif "exc" in kwargs:
        exc = kwargs["exc"]

    if not run_id and "run_id" in kwargs:
        run_id = kwargs["run_id"]
    if not evidence_id and "evidence_id" in kwargs:
        evidence_id = kwargs["evidence_id"]

    logger.error("PCAP pipeline execution failed for run %s: %s", run_id, exc)
    if not run_id:
        return

    # For this handler signature Celery passes the failed task's ID, not the exception.
    if isinstance(exc, str) and _TASK_ID.fullmatch(exc):
        exc = None
    rollback_run(run_id, str(exc) if exc else "Pipeline task error")


def rollback_run(run_id: str, message: str, exit_code: str | None = None) -> None:
    """Purge a dead run's staged files and partial rows, then mark it rolled back."""
    with get_sync_session() as session:
        run = _select_run(session, run_id)
        # Redis redelivers a killed task about an hour later. Its failure must not rewrite
        # why the run was rolled back, because the automatic re-run limit counts that.
        if run is not None and run.status == "rolled_back":
            return
    started = datetime.now(timezone.utc)
    deleted = get_storage_backend().purge_prefix(f"analysis-{run_id}")
    logger.info("Purged %d staged files for run %s", deleted, run_id)

    with get_sync_session() as session:
        _purge_run_child_rows(session, run_id)
        run = _select_run(session, run_id)
        if run:
            now = datetime.now(timezone.utc)
            # The failing step already recorded the real exception; never overwrite it.
            if run.error_step and run.error_message:
                message = run.error_message
            run.error_step = run.error_step or run.current_step
            if exit_code is None:
                text = message.lower()
                oom = "memory" in text or "137" in text or re.search(r"\boom\b", text)
                exit_code = "137 (SIGKILL / OOM)" if oom else "1 (PIPELINE_ERROR)"
            run.status = "rolled_back"
            run.rollback_started_at = started
            run.rollback_completed_at = now
            run.rollback_id = f"rb_{run_id[:8]}"
            run.exit_code = exit_code
            run.purged_scratch_files = deleted
            run.error_message = message[:1000]
            run.step_progress = None
            run.completed_at = now
            session.commit()


# ─────────────────────────────────────────────────────────────────────────────
# Dispatcher: Entry point for analysis chain
# ─────────────────────────────────────────────────────────────────────────────

def start_pcap_analysis(evidence_id: int, run_id: str | None = None, force: bool = False,
                        countdown: int | None = None) -> dict[str, Any]:
    """Initialize analysis run and launch the Celery task chain through all phases."""
    with get_sync_session() as session:
        evidence = session.execute(
            select(InvestigationEvidence)
            .where(InvestigationEvidence.id == evidence_id)
            .with_for_update()
        ).scalar_one_or_none()
        if evidence is None:
            raise ValueError(f"Evidence {evidence_id} not found")
        if evidence.status != "complete" or not evidence.storage_key:
            raise ValueError("PCAP evidence transfer must complete before analysis starts")

        if run_id is not None:
            existing = session.execute(
                select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)
            ).scalar_one_or_none()
            if existing is not None:
                if existing.evidence_id != evidence_id:
                    raise ValueError("Analysis run ID is already attached to different evidence")
                return {"run_id": existing.run_id, "reused": True, "status": existing.status}

        active = session.execute(
            select(PcapAnalysisRuns)
            .where(
                PcapAnalysisRuns.evidence_id == evidence_id,
                PcapAnalysisRuns.status.in_(("pending", "running")),
            )
            .order_by(PcapAnalysisRuns.started_at.desc(), PcapAnalysisRuns.id.desc())
            .limit(1)
        ).scalar_one_or_none()
        if active is not None:
            return {"run_id": active.run_id, "reused": True, "status": active.status}

        if not force:
            fingerprint = evidence.sha256 or evidence.collector_sha256
            if fingerprint:
                prior = session.execute(
                    select(PcapAnalysisRuns)
                    .join(InvestigationEvidence, InvestigationEvidence.id == PcapAnalysisRuns.evidence_id)
                    .where(
                        PcapAnalysisRuns.status == "complete",
                        # Another investigation's run is not visible here, so it cannot stand in.
                        PcapAnalysisRuns.investigation_id == evidence.investigation_id,
                        or_(
                            InvestigationEvidence.sha256 == fingerprint,
                            InvestigationEvidence.collector_sha256 == fingerprint,
                        ),
                    )
                    .order_by(PcapAnalysisRuns.completed_at.desc().nullslast(), PcapAnalysisRuns.id.desc())
                    .limit(1)
                ).scalar_one_or_none()
                if prior is not None:
                    return {"run_id": prior.run_id, "reused": True, "status": prior.status}

        run_id = run_id or uuid4().hex

        analysis_run = PcapAnalysisRuns(
            run_id=run_id,
            evidence_id=evidence_id,
            investigation_id=evidence.investigation_id,
            node_id=evidence.node_id,
            status="pending",
            current_step="validate",
            started_at=datetime.now(timezone.utc),
        )
        session.add(analysis_run)
        session.commit()

    pipeline_chain = chain(
        pcap_analysis_validate.s(evidence_id, run_id),
        pcap_analysis_parse_capture.s(run_id=run_id),
        pcap_analysis_extract_iocs.s(run_id=run_id),
        pcap_analysis_enrich_iocs.s(run_id=run_id),
        pcap_analysis_match_cve.s(run_id=run_id),
        pcap_analysis_score_severity.s(run_id=run_id),
    )
    pipeline_chain.link_error(handle_chain_failure.s(run_id=run_id, evidence_id=evidence_id))
    try:
        pipeline_chain.apply_async(countdown=countdown)
    except Exception as exc:
        with get_sync_session() as session:
            failed_run = session.execute(
                select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)
            ).scalar_one_or_none()
            if failed_run is not None:
                failed_run.status = "failed"
                failed_run.error_step = "dispatch"
                failed_run.error_message = "PCAP analysis could not be submitted to the worker queue."
                failed_run.completed_at = datetime.now(timezone.utc)
                session.commit()
        raise RuntimeError("PCAP analysis could not be submitted to the worker queue") from exc
    logger.info("Enqueued full PCAP analysis pipeline for evidence %s with run_id %s", evidence_id, run_id)
    return {"run_id": run_id, "reused": False, "status": "pending"}
