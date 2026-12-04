"""Merge the capture files of one snapshot into a single capture.

The collector splits a snapshot into several files (older trimmed minutes, then full ones, and by size).
Analysing them separately cuts a download or connection in two where two files meet, so the master
joins them in time order first. The 1.5 second overlap between neighbouring minutes can leave the same
packet at the end of one file and the start of the next; exact repeats inside a short window are dropped.
Streaming throughout: only the next record of each file is held in memory.
"""

from __future__ import annotations

import contextlib
import gzip
import heapq
import struct
from collections import deque
from pathlib import Path
from typing import Iterator, NamedTuple

import zstandard

# First four bytes -> (byte order, True when timestamps carry nanoseconds).
_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}
_HEADER_LEN = 24
_RECORD_LEN = 16
_MAX_RECORD = 262144 + 4096  # the snaplen ceiling plus link-layer slack
# shortcut: duplicates are only looked for within this window, which covers the segment overlap.
DUPLICATE_WINDOW_NS = 3_000_000_000


class MergeError(Exception):
    """The files cannot be merged safely (different formats, damaged); analyse them separately instead."""


class Header(NamedTuple):
    raw: bytes
    order: str
    nano: bool
    snaplen: int
    linktype: int


class MergeStats(NamedTuple):
    packets_in: int
    packets_out: int
    duplicates: int
    raw_bytes: int
    snaplen: int
    first_ns: int | None
    last_ns: int | None


def parse_header(raw: bytes) -> Header:
    if len(raw) < _HEADER_LEN or raw[:4] not in _MAGICS:
        raise MergeError("not a classic pcap capture")
    order, nano = _MAGICS[raw[:4]]
    snaplen, linktype = struct.unpack(order + "II", raw[16:24])
    return Header(raw[:_HEADER_LEN], order, nano, snaplen, linktype)


@contextlib.contextmanager
def open_stream(path: Path):
    suffix = path.suffix.lower()
    with path.open("rb") as raw:
        if suffix == ".zst":
            with zstandard.ZstdDecompressor().stream_reader(raw, read_across_frames=True) as stream:
                yield stream
        elif suffix == ".gz":
            with gzip.GzipFile(fileobj=raw) as stream:
                yield stream
        else:
            yield raw


def _read_exact(stream, count: int) -> bytes:
    out = b""
    while len(out) < count:
        chunk = stream.read(count - len(out))
        if not chunk:
            break
        out += chunk
    return out


def iter_records(stream, header: Header) -> Iterator[tuple[int, int, int, int, int, bytes]]:
    """(timestamp in ns, seconds, fraction, captured length, original length, bytes) per packet."""
    scale = 1 if header.nano else 1000
    fmt = header.order + "IIII"
    while True:
        head = _read_exact(stream, _RECORD_LEN)
        if len(head) < _RECORD_LEN:
            return  # a capture stopped mid-write ends here; the partial record is dropped
        sec, frac, incl, orig = struct.unpack(fmt, head)
        if incl > _MAX_RECORD:
            raise MergeError("a packet record is larger than any capture can hold")
        data = _read_exact(stream, incl)
        if len(data) < incl:
            return
        yield sec * 1_000_000_000 + frac * scale, sec, frac, incl, orig, data


def merge_captures(sources: list[Path], destination: Path) -> MergeStats:
    """Write the sources, in time order and without repeated packets, as one zstd-compressed pcap."""
    if len(sources) < 2:
        raise MergeError("nothing to merge")
    with contextlib.ExitStack() as stack:
        streams = [stack.enter_context(open_stream(path)) for path in sources]
        headers = [parse_header(_read_exact(stream, _HEADER_LEN)) for stream in streams]
        first = headers[0]
        if any((h.order, h.nano, h.linktype) != (first.order, first.nano, first.linktype) for h in headers):
            raise MergeError("the files use different capture formats")
        snaplen = max(h.snaplen for h in headers)
        header = first.raw[:16] + struct.pack(first.order + "I", snaplen) + first.raw[20:24]
        out = stack.enter_context(destination.open("wb"))
        writer = stack.enter_context(zstandard.ZstdCompressor(level=3).stream_writer(out, closefd=False))
        writer.write(header)

        seen: dict[tuple[int, int, int], int] = {}
        recent: deque[tuple[int, tuple[int, int, int]]] = deque()
        packets_in = packets_out = duplicates = 0
        raw_bytes = len(header)
        first_ns = last_ns = None
        pack = struct.Struct(first.order + "IIII").pack
        merged = heapq.merge(*(iter_records(stream, h) for stream, h in zip(streams, headers)), key=lambda r: r[0])
        for ts_ns, sec, frac, incl, orig, data in merged:
            packets_in += 1
            while recent and recent[0][0] < ts_ns - DUPLICATE_WINDOW_NS:
                old_ts, old_key = recent.popleft()
                if seen.get(old_key) == old_ts:
                    del seen[old_key]
            key = (ts_ns, incl, hash(data))
            if key in seen:
                duplicates += 1
                continue
            seen[key] = ts_ns
            recent.append((ts_ns, key))
            writer.write(pack(sec, frac, incl, orig))
            writer.write(data)
            packets_out += 1
            raw_bytes += _RECORD_LEN + incl
            first_ns = ts_ns if first_ns is None else min(first_ns, ts_ns)
            last_ns = ts_ns if last_ns is None else max(last_ns, ts_ns)
        writer.flush(zstandard.FLUSH_FRAME)
    return MergeStats(packets_in, packets_out, duplicates, raw_bytes, snaplen, first_ns, last_ns)
