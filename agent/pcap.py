"""Bounded tcpdump capture manager used by the host collector."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import json
import mmap
import os
import re
import shutil
import signal
import struct
import subprocess
import threading
import time
from bisect import bisect_left
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, BinaryIO, Iterator
from uuid import uuid4

from trim import ENCRYPTED_LIMIT, PLAIN_LIMIT, TrimError, Trimmer, iter_records, merge_connections, read_header


_FILE_ID = re.compile(r"^capture_\d{8}T\d{6}Z_[0-9a-f]{12}\.pcap\d*$")
# The kernel hands packets to tcpdump in blocks, up to a second late, and a stopped tcpdump
# discards the block it has not read. The old recorder must outlive that delay.
_OVERLAP_SECONDS = 1.5
# shortcut: a fixed floor, not a setting; make it one if hosts need a different margin.
_MIN_FREE_BYTES = 512 * 1024 * 1024  # below this much free disk, history is given up and capture pauses
_DISK_RETRY_SECONDS = 10.0  # how often a paused capture checks the disk again
_TWIN_SECONDS = 0.0001  # the two recorders stamp one packet 3-8 µs apart
# Under load tcpdump splits files every fraction of a second, so a packet's twin can sit several files away.
_TWIN_WINDOW_SECONDS = 6.0
_PRUNE_EVERY = 100_000  # packets between sweeps of twin entries older than the window
_DROPPED = re.compile(r"(\d+) packets? dropped by (?:kernel|interface)")
_COMPRESSION_ALIASES = {"none": "none", "gz": "gzip", "gzip": "gzip", "zst": "zstd", "zstd": "zstd"}


class PCapError(RuntimeError):
    """A capture operation failed or is unavailable."""


class PCapFileNotReady(PCapError):
    """A capture exists but has not finished compression yet."""


def normalize_compression(value: str | None) -> str:
    """Map collector suffix/config aliases to the contract vocabulary."""
    if not value:
        return "none"
    try:
        return _COMPRESSION_ALIASES[value]
    except KeyError as exc:
        raise ValueError(f"unsupported PCAP compression: {value}") from exc


MAX_USER_FILTER = 512
# Words, numbers and the punctuation BPF uses. No quotes, backslashes, semicolons, backticks, dollar signs or control characters.
_USER_FILTER_CHARS = re.compile(r"^[A-Za-z0-9 .:/_\-()!=<>&|\[\],*%]+$")


def build_bpf_filter(exclude_expression: str, include_expression: str = "") -> str:
    """The collector's own exclusion, and what the person chose to keep, as one BPF expression. Built for argv, never a shell."""
    exclude, include = exclude_expression.strip(), include_expression.strip()
    if include and exclude:
        return f"({include}) and not ({exclude})"
    return f"({include})" if include else (f"not ({exclude})" if exclude else "")


def validate_user_filter(expression: str, *, interface: str = "any", compile_check: bool = True) -> str:
    """A filter the person typed, tidied, or ValueError saying why it was refused. Blank means no filter.

    The character check keeps shell and option syntax out; tcpdump then compiles it (-d prints the program and exits),
    so a filter that cannot work is refused here and not discovered when capture fails to start.
    """
    if any(ord(char) < 32 for char in expression):
        raise ValueError("The filter cannot contain line breaks or control characters")
    tidy = " ".join(expression.split())
    if not tidy:
        return ""
    if len(tidy) > MAX_USER_FILTER:
        raise ValueError(f"The filter is longer than {MAX_USER_FILTER} characters")
    if tidy.startswith("-") or not _USER_FILTER_CHARS.fullmatch(tidy):
        raise ValueError("The filter may use words, numbers and BPF operators ( ) ! = < > & | [ ] , . : / * % only")
    if compile_check:
        if shutil.which("tcpdump") is None:
            raise ValueError("tcpdump is not installed, so the filter cannot be checked")
        # Compiled for the link type alone: opening the interface would need capture rights and fail while it is down.
        for link_type in (("LINUX_SLL2", "LINUX_SLL") if interface == "any" else ("EN10MB",)):
            done = subprocess.run(["tcpdump", "-n", "-y", link_type, "-d", "--", tidy], capture_output=True, text=True, timeout=10)
            if done.returncode == 0:
                break
            if "data link type" not in done.stderr.lower():
                break  # a refusal of the expression itself; another link type would say the same
        if done.returncode != 0:
            lines = done.stderr.strip().splitlines()
            raise ValueError((lines[-1] if lines else "tcpdump could not compile the filter")[:200])
    return tidy


def _pcap_packet_info(path: Path) -> tuple[tuple[datetime, datetime] | None, int | None]:
    """Read packet bounds and count from a classic pcap without loading payloads."""
    try:
        with path.open("rb") as stream:
            if path.stat().st_size < 24:
                return None, None
            with mmap.mmap(stream.fileno(), length=0, access=mmap.ACCESS_READ) as data:
                formats = {
                    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
                    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
                    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
                    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
                }
                encoding = formats.get(data[:4])
                if encoding is None:
                    return None, None
                endian, fraction_scale = encoding
                packet_header = struct.Struct(f"{endian}IIII")
                file_size = len(data)
                offset = 24
                first_timestamp = last_timestamp = None
                packet_count = 0
                while offset + packet_header.size <= file_size:
                    seconds, fraction, captured_length, _original_length = packet_header.unpack_from(data, offset)
                    packet_offset = offset + packet_header.size
                    if captured_length > 262144 or packet_offset + captured_length > file_size:
                        return None, None
                    timestamp = seconds + fraction / fraction_scale
                    if first_timestamp is None:
                        first_timestamp = timestamp
                    last_timestamp = timestamp
                    packet_count += 1
                    offset = packet_offset + captured_length
                if first_timestamp is None or last_timestamp is None:
                    return None, packet_count
                bounds = (
                    datetime.fromtimestamp(first_timestamp, timezone.utc),
                    datetime.fromtimestamp(last_timestamp, timezone.utc),
                )
                return bounds, packet_count
    except (OSError, OverflowError, ValueError, struct.error):
        return None, None


def _twin_key(link: int | None, data: bytes) -> int:
    """Identify one packet recorded by both tcpdumps while one replaces the other.

    A Linux cooked header (``-i any``) has an 8-byte address field that holds a 6-byte MAC;
    the last 2 bytes are left uninitialised and differ between the two recorders.
    """
    if link == 276 and len(data) >= 20:
        return hash(data[:12 + min(data[11], 8)] + data[20:])
    if link == 113 and len(data) >= 16:
        return hash(data[:6 + min(int.from_bytes(data[4:6], "big"), 8)] + data[14:])
    return hash(data)


def _pcap_packet_bounds(path: Path) -> tuple[datetime, datetime] | None:
    return _pcap_packet_info(path)[0]


class PCapManager:
    """Own a tcpdump process and keep a layered rolling history of its captures.

    Capture is recorded in short segments. A new tcpdump starts before the old one
    stops, so rotating loses no packets. Recent segments stay complete; older ones
    are cut down per connection (see trim.py) so a long history fits in little disk.
    Segments are removed by age, and the oldest first when the disk limit is hit.

    A snapshot merges the segments into a few evidence files, pins them until the
    master has fetched them, and leaves the rolling history running.
    """

    def __init__(
        self,
        *,
        enabled: bool,
        interface: str,
        snaplen: int,
        rotation_seconds: int,
        max_size_mb: int,
        filter_exclude: str,
        storage_dir: Path,
        compression: str,
        history_seconds: int = 3600,
        full_seconds: int = 300,
        trim_enabled: bool = True,
        snapshot_ttl_seconds: int = 21600,
        max_active_snapshots: int = 6,
        alert_snaplen: int | None = None,
        alert_window_seconds: int = 10,
        max_total_bytes: int = 300 * 1024 * 1024,
        max_pinned_bytes: int | None = None,
        bundle_bytes: int = 128 * 1024 * 1024,
        user_filter: str = "",
    ) -> None:
        if not interface or len(interface) > 64:
            raise ValueError("PCAP_INTERFACE must be a non-empty interface name")
        if not 64 <= snaplen <= 262144:
            raise ValueError("PCAP_SNAPLEN must be between 64 and 262144")
        if not 10 <= rotation_seconds <= 3600:
            raise ValueError("PCAP_ROTATION_SECONDS must be between 10 and 3600")
        if not 1 <= max_size_mb <= 4096:
            raise ValueError("PCAP_MAX_SIZE_MB must be between 1 and 4096")
        if compression not in {"zstd", "gzip", "none"}:
            raise ValueError("PCAP_COMPRESSION must be zstd, gzip, or none")
        if not 60 <= history_seconds <= 7 * 86400:
            raise ValueError("PCAP_HISTORY_SECONDS must be between 60 and 604800")
        if not 0 <= full_seconds <= history_seconds:
            raise ValueError("PCAP_FULL_SECONDS must be between 0 and PCAP_HISTORY_SECONDS")
        if not 1 <= max_active_snapshots <= 100:
            raise ValueError("PCAP_MAX_ACTIVE_SNAPSHOTS must be between 1 and 100")
        alert_snaplen = alert_snaplen if alert_snaplen is not None else snaplen
        if not snaplen <= alert_snaplen <= 262144:
            raise ValueError("PCAP_ALERT_SNAPLEN must be between PCAP_SNAPLEN and 262144")
        if not 1 <= alert_window_seconds <= 30:
            raise ValueError("PCAP_ALERT_WINDOW_SECONDS must be between 1 and 30")
        if max_total_bytes < 1024 * 1024:
            raise ValueError("PCAP_MAX_TOTAL_SIZE_MB must be at least 1")

        self.enabled = enabled
        self.interface = interface
        self.snaplen = snaplen
        self.rotation_seconds = rotation_seconds
        self.max_size_mb = max_size_mb
        self.filter_exclude = filter_exclude
        self.user_filter = validate_user_filter(user_filter, interface=interface, compile_check=False)
        self._running_filter: str | None = None  # what the tcpdump now recording was started with
        self.storage_dir = storage_dir
        self.compression = compression
        self.history_seconds = history_seconds
        self.full_seconds = full_seconds
        self.trim_enabled = trim_enabled
        self.snapshot_ttl_seconds = max(60, snapshot_ttl_seconds)
        self.max_active_snapshots = max_active_snapshots
        self.default_snaplen = snaplen
        self.alert_snaplen = alert_snaplen
        self.alert_window_seconds = alert_window_seconds
        self.max_total_bytes = max_total_bytes
        self.max_pinned_bytes = max_pinned_bytes if max_pinned_bytes is not None else max_total_bytes
        self.bundle_bytes = bundle_bytes
        self.settings_source = "environment"  # "saved" once the master has changed the history settings

        self._lock = threading.RLock()
        # Held while ring files are rewritten, deleted or merged.
        self._ring_lock = threading.RLock()
        self._snapshot_call_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._maintain_event = threading.Event()
        self._rotate_requested = threading.Event()
        self._rotated = threading.Event()
        self._alert_requested = threading.Event()
        self._alert_started = threading.Event()
        self._alert_until: float | None = None
        self._segments: dict[str, dict[str, Any]] = {}
        self._pins: dict[str, dict[str, Any]] = {}
        self._trimmer = Trimmer(ENCRYPTED_LIMIT, PLAIN_LIMIT)
        self._thread: threading.Thread | None = None
        self._maintenance_thread: threading.Thread | None = None
        self._process: subprocess.Popen | None = None
        self._current_prefix: Path | None = None
        self._current_started_at: datetime | None = None
        self._last_error: str | None = None
        self._last_exit: dict[str, str] | None = None
        self._dropped_files = 0
        self._last_started_at: str | None = None
        self._runtime_enabled = enabled

        self.ring_dir = self.storage_dir / "ring"
        self._pins_dir = self.storage_dir / ".snapshots"
        self._load_pins()
        self._load_segments()

    # ── lifecycle ────────────────────────────────────────────────────────────

    def start(self) -> bool:
        """Start capture if the process is not already running."""
        with self._lock:
            if self._thread and self._thread.is_alive():
                if self._stop_event.is_set():
                    self._last_error = "Packet capture is still stopping; retry shortly"
                    return False
                self._runtime_enabled = True
                return True
            if shutil.which("tcpdump") is None:
                self._last_error = "tcpdump is not installed in the collector image"
                return False
            try:
                self._prepare_storage()
            except OSError as exc:
                self._last_error = f"PCAP storage is not writable: {exc}"
                return False
            self._runtime_enabled = True
            self.snaplen = self.default_snaplen
            self._alert_until = None
            for event in (self._alert_requested, self._alert_started, self._stop_event,
                          self._rotate_requested, self._rotated):
                event.clear()
        with self._ring_lock:
            self._recover_storage()
        with self._lock:
            self._thread = threading.Thread(target=self._run, name="palantir-pcap", daemon=True)
            self._thread.start()
        self.start_maintenance()
        return True

    def stop(self, timeout: float = 10.0) -> None:
        """Stop tcpdump gracefully and close the active capture file."""
        with self._lock:
            thread = self._thread
            self._runtime_enabled = False
            self._stop_event.set()
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=max(0.1, timeout))
        with self._lock:
            if thread and thread.is_alive():
                self._last_error = "Timed out while stopping tcpdump; capture may still be shutting down"
                return
            self._thread = None
        self._maintain_event.set()

    def _prepare_storage(self) -> None:
        """Captures hold whatever crossed the network, so only the collector may read them."""
        for directory in (self.storage_dir, self.ring_dir, self._pins_dir):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            directory.chmod(0o700)

    # ── snapshots ────────────────────────────────────────────────────────────

    def snapshot(self, timeout: float = 25.0, trigger_type: str = "manual",
                 window_seconds: int | None = None) -> dict[str, Any]:
        """Close the active segment and return a pinned manifest of evidence files.

        ``window_seconds`` limits the history to the most recent part; by default
        everything retained is included.
        """
        if trigger_type not in {"manual", "alert", "anomaly"}:
            raise PCapError("Unknown PCAP snapshot trigger type")
        if not self.status()["running"]:
            raise PCapError("Packet capture is not running")
        with self._snapshot_call_lock:
            self._expire_pins()
            with self._lock:
                if len(self._pins) >= self.max_active_snapshots:
                    raise PCapError("PCAP snapshot limit reached; waiting for an earlier evidence transfer to finish")
            if trigger_type == "alert" and self.alert_snaplen > self.default_snaplen:
                self._alert_started.clear()
                self._alert_requested.set()
                if not self._alert_started.wait(timeout=8.0):
                    raise PCapError("Timed out while starting the alert capture window")
                with self._lock:
                    alert_until = self._alert_until
                if alert_until is not None:
                    time.sleep(max(0.0, alert_until - time.monotonic()))
            self._rotated.clear()
            self._rotate_requested.set()
            if not self._rotated.wait(timeout=max(10.0, timeout)):
                raise PCapError("Timed out while finalizing the active PCAP segment")
            snapshot_id = uuid4().hex
            with self._ring_lock:
                file_ids = self._build_bundles(window_seconds)
                expires_at = datetime.now(timezone.utc) + timedelta(seconds=self.snapshot_ttl_seconds)
                earlier = self._pinned_bytes(excluding=set(file_ids))
                if earlier and earlier + self._bundle_size(file_ids) > self.max_pinned_bytes:
                    self._delete_bundles(file_ids)
                    raise PCapError(
                        "This host's space for evidence waiting to be fetched is full. "
                        "Wait for earlier transfers to finish, or raise PCAP_MAX_PINNED_SIZE_MB."
                    )
                if not self._pin(snapshot_id, file_ids, expires_at):
                    self._delete_bundles(file_ids)
                    raise PCapError(self._last_error or "The collector could not create a PCAP snapshot")
            files = self.files(snapshot_id)
            return {
                "snapshot_id": snapshot_id,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": expires_at.isoformat(),
                "coverage_seconds": self._coverage_seconds(files),
                "files": files,
                "trigger_type": trigger_type,
            }

    def _build_bundles(self, window_seconds: int | None) -> list[str]:
        """Merge retained segments, oldest first, into as few evidence files as the size limit allows."""
        cutoff = time.time() - window_seconds if window_seconds else None
        chosen = [item for item in self._ordered_segments()
                  if cutoff is None or item["recorded_to"] >= cutoff]
        groups: list[list[dict[str, Any]]] = []
        size = 0
        for segment in chosen:
            previous = groups[-1][-1] if groups else None
            # Trimmed and complete minutes stay in separate files so each is labelled truthfully,
            # and one file can only hold one snap length and one link type (the interface decides it).
            if (previous is None or size + segment["raw_bytes"] > self.bundle_bytes
                    or previous["trimmed"] != segment["trimmed"] or previous["snaplen"] != segment["snaplen"]
                    or (previous.get("interface") or self.interface) != (segment.get("interface") or self.interface)):
                groups.append([])
                size = 0
            groups[-1].append(segment)
            size += segment["raw_bytes"]
        file_ids = []
        written: dict[int, list[float]] = {}  # shared: a twin can land in the next file when the layer changes
        for group in groups:
            try:
                file_id = self._write_bundle(group, written)
            except (OSError, PCapError, TrimError) as exc:
                self._delete_bundles(file_ids)
                raise PCapError(f"Could not prepare the evidence files: {exc}") from exc
            if file_id:
                file_ids.append(file_id)
        return file_ids

    def _write_bundle(self, group: list[dict[str, Any]], written: dict[int, list[float]]) -> str | None:
        started = datetime.fromtimestamp(group[0]["recorded_from"], timezone.utc)
        file_id = f"capture_{started.strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:12]}.pcap"
        path = self.storage_dir / (file_id + self._suffix())
        temporary = Path(f"{path}.partial")
        packets = raw_bytes = 0
        first: float | None = None
        last: float | None = None
        link: int | None = None
        with self._compressed_writer(temporary) as target:
            for segment in group:
                with self._open_segment(segment) as source:
                    header, endian, scale, segment_link = read_header(source)
                    if link is None:
                        link = segment_link
                        target.write(header)
                        raw_bytes += len(header)
                    elif link != segment_link:
                        raise PCapError("capture segments use different link types")
                    fresh: dict[int, list[float]] = {}  # this file's packets: its own packets are never twins of each other
                    for seconds, fraction, _original, head, data in iter_records(source, endian):
                        stamp = seconds + fraction / scale
                        digest = _twin_key(link, data)
                        # Both tcpdumps record the packets seen while one replaces the other, stamped
                        # microseconds apart. A twin always sits in another file: the same bytes twice in
                        # one file are real traffic (duplicate ACKs, retransmissions), so they stay.
                        twins = written.get(digest)
                        if twins:
                            at = bisect_left(twins, stamp - _TWIN_SECONDS)
                            if at < len(twins) and abs(twins[at] - stamp) < _TWIN_SECONDS:
                                del twins[at]
                                if not twins:
                                    del written[digest]
                                continue
                        fresh.setdefault(digest, []).append(stamp)
                        if packets and packets % _PRUNE_EVERY == 0 and last is not None:
                            floor = last - _TWIN_WINDOW_SECONDS
                            for d in [d for d, ts in written.items() if ts[-1] < floor]:
                                del written[d]
                        target.write(head)
                        target.write(data)
                        packets += 1
                        raw_bytes += len(head) + len(data)
                        first = stamp if first is None else min(first, stamp)
                        last = stamp if last is None else max(last, stamp)
                    for digest, stamps in fresh.items():
                        known = written.setdefault(digest, [])
                        known.extend(stamps)
                        known.sort()
        if not packets or first is None or last is None:
            temporary.unlink(missing_ok=True)
            return None
        os.replace(temporary, path)
        bounds = (datetime.fromtimestamp(first, timezone.utc), datetime.fromtimestamp(last, timezone.utc))
        self._write_json_atomic(self._metadata_path(file_id), {
            "file_id": file_id,
            "capture_started_at": bounds[0].isoformat(),
            "capture_finished_at": bounds[1].isoformat(),
            "duration_seconds": int(last - first),
            "original_size_bytes": raw_bytes,
            "interface": group[0].get("interface") or self.interface,
            "snaplen": group[0]["snaplen"],
            "packet_count": packets,
            "sha256": self._sha256(path),
            "hash_status": "complete",
            "stored_filename": path.name,
            "trim": self._trim_report(group),
            "dropped_packets": sum(item.get("dropped_packets", 0) for item in group),
        })
        return file_id

    def _trim_report(self, group: list[dict[str, Any]]) -> dict[str, Any] | None:
        reports = [item["trim"] for item in group if item.get("trim")]
        if not reports:
            return None
        connections, total = merge_connections([report["connections"] for report in reports], 1000)
        return {
            **{name: sum(report.get(name, 0) for report in reports)
               for name in ("packets_seen", "packets_kept", "bytes_seen", "bytes_kept", "copies_removed")},
            "encrypted_limit_bytes": self._trimmer.encrypted_limit,
            "plain_limit_bytes": self._trimmer.plain_limit,
            "connections_cut": total,
            "connections": connections,
        }

    def release_snapshot(self, snapshot_id: str) -> bool:
        """Delete the evidence files of a completed or expired transfer."""
        if not re.fullmatch(r"[0-9a-f]{32}", snapshot_id):
            return False
        with self._lock:
            record = self._pins.pop(snapshot_id, None)
        try:
            (self._pins_dir / f"{snapshot_id}.json").unlink(missing_ok=True)
        except OSError:
            pass
        if record is not None:
            self._delete_bundles(record.get("file_ids", []))
        return record is not None

    def _delete_bundles(self, file_ids: list[str]) -> None:
        with self._lock:
            still_pinned = {item for record in self._pins.values() for item in record.get("file_ids", [])}
        for file_id in file_ids:
            if file_id not in still_pinned:
                self._unlink_all(self.storage_dir, file_id)

    def _bundle_size(self, file_ids: list[str] | set[str]) -> int:
        total = 0
        for file_id in file_ids:
            for suffix in ("", ".zst", ".gz"):
                with contextlib.suppress(OSError):
                    total += (self.storage_dir / f"{file_id}{suffix}").stat().st_size
        return total

    def _pinned_bytes(self, excluding: set[str] = frozenset()) -> int:
        with self._lock:
            pinned = {item for record in self._pins.values() for item in record.get("file_ids", [])}
        return self._bundle_size(pinned - set(excluding))

    # ── evidence files ───────────────────────────────────────────────────────

    def files(self, snapshot_id: str | None = None) -> list[dict[str, Any]]:
        """List evidence files, optionally limited to one pinned snapshot."""
        self._expire_pins()
        with self._lock:
            if snapshot_id and snapshot_id not in self._pins:
                return []
            wanted = set(self._pins[snapshot_id]["file_ids"]) if snapshot_id else None
        results: list[dict[str, Any]] = []
        for metadata_path in sorted(self.storage_dir.glob("capture_*.pcap*.json")):
            try:
                metadata = json.loads(metadata_path.read_text())
                file_id = metadata.get("file_id")
                if not isinstance(file_id, str) or not _FILE_ID.fullmatch(file_id):
                    continue
                if wanted is not None and file_id not in wanted:
                    continue
                path = self.storage_dir / str(metadata.get("stored_filename"))
                if not path.name.startswith(file_id) or not path.is_file():
                    continue
                results.append({
                    "file_id": file_id,
                    "filename": path.name,
                    "size_bytes": path.stat().st_size,
                    "original_size_bytes": metadata.get("original_size_bytes"),
                    "capture_started_at": metadata.get("capture_started_at"),
                    "capture_finished_at": metadata.get("capture_finished_at"),
                    "duration_seconds": metadata.get("duration_seconds"),
                    "compression": normalize_compression(path.suffix.removeprefix(".") if path.suffix in {".zst", ".gz"} else None),
                    "status": "ready",
                    "interface": metadata.get("interface"),
                    "snaplen": metadata.get("snaplen"),
                    "packet_count": metadata.get("packet_count"),
                    "sha256": metadata.get("sha256"),
                    "hash_status": metadata.get("hash_status", "pending"),
                    "trim": metadata.get("trim"),
                    "dropped_packets": metadata.get("dropped_packets"),
                })
            except (OSError, ValueError, TypeError):
                continue
        return sorted(results, key=lambda item: item["capture_started_at"] or "")

    def file_path(self, file_id: str) -> tuple[Path, str]:
        """Resolve an opaque capture ID to an immutable, finalized artifact path."""
        if not _FILE_ID.fullmatch(file_id):
            raise FileNotFoundError("Invalid PCAP file ID")
        try:
            name = json.loads(self._metadata_path(file_id).read_text())["stored_filename"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise FileNotFoundError("PCAP file is not finalized") from exc
        path = self.storage_dir / str(name)
        try:
            path.resolve(strict=True).relative_to(self.storage_dir.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise FileNotFoundError("PCAP file not found") from exc
        if not path.name.startswith(file_id) or not path.is_file():
            raise FileNotFoundError("PCAP file not found")
        media_type = "application/zstd" if path.suffix == ".zst" else (
            "application/gzip" if path.suffix == ".gz" else "application/vnd.tcpdump.pcap"
        )
        return path, media_type

    def apply_history(self, *, history_seconds: int, max_total_bytes: int) -> None:
        """Change how long and how much is kept while recording. Everything in the window stays in full detail.

        Raises ValueError for values the host cannot honour. Shrinking removes the oldest segments on the next
        maintenance pass.
        """
        if not 60 <= history_seconds <= 7 * 86400:
            raise ValueError("History must be between 1 minute and 7 days")
        if max_total_bytes < 1024 * 1024:
            raise ValueError("The size limit must be at least 1 MB")
        try:
            free = shutil.disk_usage(self.storage_dir).free
        except OSError:
            free = None
        used = self._history()["stored_bytes"]
        # shortcut: 80% of what is free plus what the history already uses; tune if hosts share the disk with busy services.
        if free is not None and max_total_bytes > (free + used) * 0.8:
            raise ValueError(f"The size limit is more than 80% of the free disk space ({(free + used) * 0.8 / 1048576:.0f} MB can be used)")
        with self._lock:
            follows = self.max_pinned_bytes == self.max_total_bytes
            self.history_seconds = history_seconds
            self.full_seconds = history_seconds
            self.max_total_bytes = max_total_bytes
            if follows:
                self.max_pinned_bytes = max_total_bytes
            self.settings_source = "saved"
        self._maintain_event.set()

    def status(self) -> dict[str, Any]:
        self._expire_pins()
        history = self._history()
        try:
            usage = shutil.disk_usage(self.storage_dir)
            disk = {"total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free}
        except OSError:
            disk = None
        with self._lock:
            process = self._process
            running = bool(process and process.poll() is None)
            error = self._last_error
            last_exit = self._last_exit
            started = self._last_started_at
            enabled = self._runtime_enabled
            active_snapshots = len(self._pins)
            dropped_files = self._dropped_files
        return {
            "enabled": enabled,
            "configured_enabled": self.enabled,
            "running": running,
            "pid": process.pid if running and process else None,
            "interface": self.interface,
            "snaplen": self.snaplen,
            "alert_snaplen": self.alert_snaplen,
            "alert_window_seconds": self.alert_window_seconds,
            "rotation_seconds": self.rotation_seconds,
            "max_size_mb": self.max_size_mb,
            "max_total_bytes": self.max_total_bytes,
            "max_pinned_bytes": self.max_pinned_bytes,
            "pinned_bytes": self._pinned_bytes(),
            "dropped_files": dropped_files,
            "active_snapshots": active_snapshots,
            "max_active_snapshots": self.max_active_snapshots,
            "filter": build_bpf_filter(self.filter_exclude, self.user_filter),
            "user_filter": self.user_filter,
            "running_filter": self._running_filter if running else None,
            "compression": self.compression,
            "file_count": history["segments"],
            "retained_bytes": history["stored_bytes"],
            "disk": disk,
            "last_started_at": started,
            "last_error": error,
            "last_exit": last_exit,
            "coverage_seconds": history["covered_seconds"],
            "history": history,
            "settings_source": self.settings_source,
        }

    def _history(self) -> dict[str, Any]:
        """What is really retained, which can be less than the configured history."""
        segments = self._ordered_segments()
        full = [item for item in segments if not item["trimmed"]]
        return {
            "target_seconds": self.history_seconds,
            "full_target_seconds": self.full_seconds if self.trim_enabled else self.history_seconds,
            "trim_enabled": self.trim_enabled,
            "covered_seconds": self._covered(segments),
            "full_covered_seconds": self._covered(full),
            "oldest_at": datetime.fromtimestamp(segments[0]["recorded_from"], timezone.utc).isoformat() if segments else None,
            "stored_bytes": sum(item["stored_bytes"] for item in segments),
            "limit_bytes": self.max_total_bytes,
            "segments": len(segments),
            "trimmed_segments": len(segments) - len(full),
            "removed_for_space": self._dropped_files,
            "dropped_packets": sum(item.get("dropped_packets", 0) for item in segments),
        }

    @staticmethod
    def _covered(segments: list[dict[str, Any]]) -> int:
        """Seconds during which capture was running, without counting gaps or overlaps."""
        total = 0.0
        end: float | None = None
        for start, finish in sorted((item["recorded_from"], item["recorded_to"]) for item in segments):
            if end is None or start > end:
                total += finish - start
                end = finish
            elif finish > end:
                total += finish - end
                end = finish
        return int(total)

    # ── capture loop ─────────────────────────────────────────────────────────

    def _build_tcpdump_command(self, prefix: Path) -> list[str]:
        command = [
            "tcpdump", "-n", "-U", "-i", self.interface,
            "-s", str(self.snaplen), "-B", "4096",
            "-C", str(self.max_size_mb),
            "-Z", "root",  # otherwise tcpdump drops to a user that cannot write the private directory
            "-w", str(prefix),
        ]
        filter_expression = build_bpf_filter(self.filter_exclude, self.user_filter)
        if filter_expression:
            command += ["--", filter_expression]  # after "--" the expression can never be read as an option
        return command

    def apply_filter(self, expression: str) -> str:
        """Keep only what matches `expression` (blank keeps everything). It takes effect from the next capture segment."""
        tidy = validate_user_filter(expression, interface=self.interface)
        with self._lock:
            self.user_filter = tidy
        self._rotate_requested.set()  # start the next tcpdump now, instead of at the end of the segment
        return tidy

    def _spawn(self) -> tuple[subprocess.Popen, Path, datetime, int, float] | None:
        started_at = datetime.now(timezone.utc)
        prefix = self.ring_dir / f"capture_{started_at.strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:12]}.pcap"
        try:
            # tcpdump reports why it failed, and on exit how many packets the kernel dropped, on stderr.
            with open(os.open(self._stderr_path(prefix), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as stderr:
                process = subprocess.Popen(
                    self._build_tcpdump_command(prefix),
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr,
                    close_fds=True, umask=0o077,
                )
        except (OSError, ValueError) as exc:
            with self._lock:
                self._last_error = f"Could not start tcpdump: {exc}"
            return None
        self._running_filter = build_bpf_filter(self.filter_exclude, self.user_filter)
        return process, prefix, started_at, self.snaplen, time.monotonic()

    def _stderr_path(self, prefix: Path) -> Path:
        return self.ring_dir / f".{prefix.name}.stderr"  # the dot keeps it out of the capture_* globs

    def _recorder_report(self, prefix: Path) -> tuple[str, int]:
        """What a stopped tcpdump wrote to stderr, and the packets it says were dropped; the file is removed."""
        path = self._stderr_path(prefix)
        try:
            with path.open("rb") as stream:
                text = stream.read(65536).decode("utf-8", "replace")
        except OSError:
            text = ""
        path.unlink(missing_ok=True)
        return text, sum(int(n) for n in _DROPPED.findall(text))

    @staticmethod
    def _wait_until_recording(process: subprocess.Popen, prefix: Path, timeout: float = 2.0) -> bool:
        """tcpdump creates its output file only after the capture socket is open."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if process.poll() is not None:
                return False
            if prefix.exists():
                time.sleep(0.05)
                return True
            time.sleep(0.02)
        return process.poll() is None

    def _disk_low(self) -> bool:
        try:
            return shutil.disk_usage(self.storage_dir).free < _MIN_FREE_BYTES
        except OSError:
            return False

    def _active_bytes(self, prefix: Path) -> int:
        total = 0
        for path in self.ring_dir.glob(f"{prefix.name}*"):
            with contextlib.suppress(OSError):
                total += path.stat().st_size
        return total

    def _next_reason(self, current: tuple) -> str:
        """Block until the active segment should be closed, and say why."""
        process, prefix = current[0], current[1]
        deadline = time.monotonic() + self.rotation_seconds
        size_limit = max(1024 * 1024, self.max_total_bytes // 4)
        while True:
            if self._stop_event.wait(timeout=min(0.2, max(0.02, deadline - time.monotonic()))):
                return "stop"
            if self._alert_requested.is_set():
                self._alert_requested.clear()
                return "alert_start"
            if self._rotate_requested.is_set():
                return "snapshot"
            if process.poll() is not None:
                return "process_exit"
            with self._lock:
                alert_until = self._alert_until
            if alert_until is not None and time.monotonic() >= alert_until:
                return "alert_end"
            if self._disk_low():
                return "disk_low"
            if time.monotonic() >= deadline or self._active_bytes(prefix) >= size_limit:
                return "time"

    def _run(self) -> None:
        backoff = 1.0
        current = None
        while not self._stop_event.is_set():
            if current is None and self._disk_low():
                with self._lock:
                    self._process = self._current_prefix = self._current_started_at = None
                    self._last_error = f"Capture paused: less than {_MIN_FREE_BYTES // 1048576} MB free on the capture disk"
                self._maintain_event.set()  # give up history first
                self._stop_event.wait(_DISK_RETRY_SECONDS)
                continue
            if current is None:
                current = self._spawn()
                if current is None:
                    self._stop_event.wait(backoff)
                    backoff = min(30.0, backoff * 2)
                    continue
            self._set_current(current)
            reason = self._next_reason(current)
            process, prefix, started_at, snaplen, started_mono = current
            replacement = None
            if reason == "alert_start":
                with self._lock:
                    self.snaplen, self._alert_until = self.alert_snaplen, None
            elif reason == "alert_end":
                with self._lock:
                    self.snaplen, self._alert_until = self.default_snaplen, None
            if reason not in {"stop", "process_exit", "disk_low"}:
                # Start the next recorder first so no packet falls between segments.
                replacement = self._spawn()
                if replacement and not self._wait_until_recording(replacement[0], replacement[1]):
                    self._stop_process(replacement[0])
                    failed = self._recorder_report(replacement[1])[0].strip().splitlines()
                    with self._lock:
                        self._last_error = "Could not start the next recorder" + (f": {failed[-1][:200]}" if failed else "")
                    replacement = None
                if replacement:
                    self._stop_event.wait(_OVERLAP_SECONDS)
            self._stop_process(process)
            report, dropped = self._recorder_report(prefix)
            self._register_closed_files(prefix, started_at, snaplen, started_mono=started_mono, dropped=dropped)
            if reason == "alert_start":  # even without a replacement, so the snap length is still restored
                with self._lock:
                    self._alert_until = time.monotonic() + self.alert_window_seconds
                self._alert_started.set()
            if reason == "snapshot":
                self._rotate_requested.clear()
                self._rotated.set()
            current = replacement
            if reason == "process_exit":
                detail = [line for line in report.strip().splitlines() if "listening on" not in line]
                with self._lock:
                    self._last_error = (f"tcpdump exited unexpectedly with status {process.returncode}"
                                        + (f": {detail[-1][:200]}" if detail else ""))
                    # A restart clears last_error; keep the crash visible.
                    self._last_exit = {"at": datetime.now(timezone.utc).isoformat(), "detail": self._last_error}
                self._stop_event.wait(backoff)
                backoff = min(30.0, backoff * 2)
            elif reason != "stop":
                backoff = 1.0
        if current is not None:
            self._stop_process(current[0])
            _report, dropped = self._recorder_report(current[1])
            self._register_closed_files(current[1], current[2], current[3], started_mono=current[4], dropped=dropped)
        with self._lock:
            self._process = self._current_prefix = self._current_started_at = None

    def _set_current(self, current: tuple) -> None:
        with self._lock:
            self._process, self._current_prefix, self._current_started_at = current[:3]
            self._last_started_at = current[2].isoformat()
            self._last_error = None

    @staticmethod
    def _stop_process(process: subprocess.Popen) -> None:
        if process.poll() is not None:
            return
        try:
            process.send_signal(signal.SIGINT)
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        except OSError:
            pass

    # ── ring segments ────────────────────────────────────────────────────────

    def _register_closed_files(self, prefix: Path, started_at: datetime, snaplen: int | None = None,
                               finished_at: datetime | None = None, started_mono: float | None = None,
                               dropped: int = 0) -> None:
        finished_at = finished_at or datetime.now(timezone.utc)
        # The wall clock can jump (NTP step, a resumed VM); how long tcpdump really ran cannot.
        earliest = (finished_at.timestamp() - (time.monotonic() - started_mono)
                    if started_mono is not None else started_at.timestamp())
        for path in sorted(self.ring_dir.glob(f"{prefix.name}*")):
            if not path.is_file() or not _FILE_ID.fullmatch(path.name):
                continue
            bounds, packet_count = _pcap_packet_info(path)
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size <= 24 or packet_count == 0:
                self._unlink_all(self.ring_dir, path.name)
                continue
            self._save_segment({
                "file_id": path.name,
                "stored_filename": path.name,
                # When tcpdump was recording, for coverage; packet times say when each part of a split file ran.
                "recorded_from": max(bounds[0].timestamp(), earliest) if bounds and path.name != prefix.name else earliest,
                "recorded_to": finished_at.timestamp(),
                "raw_bytes": size,
                "stored_bytes": size,
                "snaplen": snaplen or self.snaplen,
                "interface": self.interface,
                "compressed": False,
                "trimmed": False,
                "trim": None,
                "dropped_packets": dropped,  # tcpdump counts per run, not per file: the first kept file carries it
            })
            dropped = 0
        self._maintain_event.set()

    def _save_segment(self, segment: dict[str, Any]) -> None:
        try:
            self._write_json_atomic(self.ring_dir / f"{segment['file_id']}.json", segment)
        except OSError as exc:
            with self._lock:
                self._last_error = f"Could not save PCAP metadata: {exc}"
        with self._lock:
            self._segments[segment["file_id"]] = segment

    def _load_segments(self) -> None:
        for path in self.ring_dir.glob("capture_*.pcap*.json"):
            try:
                segment = json.loads(path.read_text())
                if (_FILE_ID.fullmatch(segment["file_id"])
                        and str(segment["stored_filename"]).startswith(segment["file_id"])
                        and (self.ring_dir / segment["stored_filename"]).is_file()):
                    self._segments[segment["file_id"]] = segment
                else:
                    path.unlink(missing_ok=True)
            except (OSError, ValueError, KeyError, TypeError):
                continue

    def _recover_storage(self) -> None:
        """After a crash or upgrade, return every loose capture to the rolling history."""
        for leftover in (*self.storage_dir.glob("*.partial"), *self.ring_dir.glob("*.partial"),
                         *self.ring_dir.glob(".capture_*.stderr")):
            leftover.unlink(missing_ok=True)
        with self._lock:
            pinned = {item for record in self._pins.values() for item in record.get("file_ids", [])}
        # Captures made by an older collector sit beside the evidence files.
        for path in list(self.storage_dir.glob("capture_*.pcap*")):
            match = re.match(r"^(capture_.*?\.pcap\d*)(\.zst|\.gz)?$", path.name)
            if not match or match.group(1) in pinned or not path.is_file():
                continue
            os.replace(path, self.ring_dir / path.name)
            self._metadata_path(match.group(1)).unlink(missing_ok=True)
        for path in sorted(self.ring_dir.glob("capture_*.pcap*")):
            match = re.match(r"^(capture_(\d{8}T\d{6}Z)_[0-9a-f]{12}\.pcap\d*)(\.zst|\.gz)?$", path.name)
            if not match or match.group(1) in self._segments or not path.is_file():
                continue
            started = datetime.strptime(match.group(2), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
            try:
                finished = max(path.stat().st_mtime, started.timestamp())
                raw_bytes = path.stat().st_size
                if match.group(3):
                    segment = {"stored_filename": path.name}
                    with self._open_segment(segment) as source:
                        raw_bytes = sum(len(chunk) for chunk in iter(lambda: source.read(1024 * 1024), b""))
            except (OSError, PCapError):
                self._unlink_all(self.ring_dir, match.group(1))
                continue
            self._save_segment({
                "file_id": match.group(1), "stored_filename": path.name,
                "recorded_from": started.timestamp(), "recorded_to": finished,
                "raw_bytes": raw_bytes, "stored_bytes": path.stat().st_size,
                "snaplen": self.default_snaplen, "compressed": bool(match.group(3)),
                "trimmed": False, "trim": None,
            })

    def _ordered_segments(self) -> list[dict[str, Any]]:
        with self._lock:
            return sorted(self._segments.values(), key=lambda item: (item["recorded_from"], item["file_id"]))

    def start_maintenance(self) -> None:
        with self._lock:
            if self._maintenance_thread and self._maintenance_thread.is_alive():
                return
            self._maintenance_thread = threading.Thread(
                target=self._maintenance_loop, name="palantir-pcap-history", daemon=True
            )
            self._maintenance_thread.start()

    def _maintenance_loop(self) -> None:
        while True:
            self._maintain_event.wait(timeout=10.0)
            self._maintain_event.clear()
            try:
                self.maintain()
                self._expire_pins()
            except Exception as exc:  # one bad segment must not stop retention
                with self._lock:
                    self._last_error = f"PCAP history maintenance failed: {exc}"

    def maintain(self, now: float | None = None) -> None:
        """Apply age limits, compress and trim, then enforce the disk limit."""
        now = now or time.time()
        with self._ring_lock:
            for segment in self._ordered_segments():
                if segment["recorded_to"] < now - self.history_seconds:
                    self._delete_segment(segment)
        # One segment per lock hold: after a restart the whole backlog is rewritten, and a snapshot
        # (an alert's evidence) must not wait for all of it.
        for listed in self._ordered_segments():
            with self._ring_lock:
                with self._lock:
                    segment = self._segments.get(listed["file_id"])
                if segment is None:  # deleted or replaced while another segment was being rewritten
                    continue
                aged = self.trim_enabled and not segment["trimmed"] and segment["recorded_to"] < now - self.full_seconds
                if aged or (not segment["compressed"] and self.compression != "none"):
                    self._rewrite(segment, trim=aged)
        with self._ring_lock:
            self._enforce_space()

    def _enforce_space(self) -> None:
        def fits() -> bool:
            # Evidence waiting to be fetched shares the limit: it is never removed here, so history gives way.
            used = sum(item["stored_bytes"] for item in self._ordered_segments()) + self._pinned_bytes()
            return used <= self.max_total_bytes

        # Give up detail before history: trim early, keeping only the newest segment complete.
        if self.trim_enabled:
            for segment in self._ordered_segments()[:-1]:
                if fits():
                    return
                if not segment["trimmed"]:
                    self._rewrite(segment, trim=True)
        # The newest segment stays even when it alone is over the limit: during a flood it is the evidence.
        # It can exceed the limit by at most one segment (tcpdump splits files at max_size_mb).
        for segment in self._ordered_segments()[:-1]:
            if fits():
                return
            self._delete_segment(segment)
            with self._lock:
                self._dropped_files += 1

    def _rewrite(self, segment: dict[str, Any], *, trim: bool) -> None:
        """Recompress a segment, optionally trimming it, and swap it in atomically."""
        file_id = segment["file_id"]
        old = self.ring_dir / segment["stored_filename"]
        new = self.ring_dir / (file_id + self._suffix())
        temporary = Path(f"{new}.rewrite.partial")
        report = None
        try:
            with self._open_segment(segment) as source, self._compressed_writer(temporary) as target:
                if trim:
                    counted = _CountingWriter(target)
                    report = self._trimmer.trim(source, counted)
                    report["connections"] = merge_connections([report["connections"]], 1000)[0]
                    raw_bytes = counted.count
                else:
                    shutil.copyfileobj(source, target, length=1024 * 1024)
                    raw_bytes = segment["raw_bytes"]
            os.replace(temporary, new)
        except (OSError, PCapError, TrimError) as exc:
            temporary.unlink(missing_ok=True)
            with self._lock:
                self._last_error = f"Could not {'trim' if trim else 'compress'} PCAP segment {file_id}: {exc}"
            if isinstance(exc, TrimError):
                segment["trimmed"] = True  # unreadable: keep it as it is and age it out
            return
        if old != new:
            old.unlink(missing_ok=True)
        self._save_segment({
            **segment, "stored_filename": new.name, "compressed": self.compression != "none",
            "raw_bytes": raw_bytes, "stored_bytes": new.stat().st_size,
            "trimmed": segment["trimmed"] or trim, "trim": report or segment.get("trim"),
        })

    def _delete_segment(self, segment: dict[str, Any]) -> None:
        with self._lock:
            self._segments.pop(segment["file_id"], None)
        self._unlink_all(self.ring_dir, segment["file_id"])

    @staticmethod
    def _unlink_all(directory: Path, file_id: str) -> None:
        for suffix in ("", ".zst", ".gz", ".json"):
            with contextlib.suppress(OSError):
                (directory / f"{file_id}{suffix}").unlink(missing_ok=True)

    # ── compression ──────────────────────────────────────────────────────────

    def _suffix(self) -> str:
        return {"zstd": ".zst", "gzip": ".gz", "none": ""}[self.compression]

    @contextlib.contextmanager
    def _open_segment(self, segment: dict[str, Any]) -> Iterator[BinaryIO]:
        path = self.ring_dir / segment["stored_filename"]
        if path.suffix == ".gz":
            with gzip.open(path, "rb") as stream:
                yield stream
            return
        if path.suffix != ".zst":
            with path.open("rb") as stream:
                yield stream
            return
        process = subprocess.Popen(["zstd", "-d", "-q", "-c", str(path)],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            yield process.stdout
            # Drain what the reader did not need so zstd can report whether the file is intact.
            while process.stdout.read(1024 * 1024):
                pass
            if process.wait(timeout=60) != 0:
                raise PCapError(f"zstd could not read {path.name}")
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait()

    @contextlib.contextmanager
    def _compressed_writer(self, path: Path) -> Iterator[BinaryIO]:
        """Write a private file through the configured compressor and flush it to disk."""
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(descriptor, "wb") as target:
            if self.compression == "gzip":
                with gzip.GzipFile(fileobj=target, mode="wb", compresslevel=1, mtime=0) as zipped:
                    yield zipped
            elif self.compression == "none":
                yield target
            else:
                if shutil.which("zstd") is None:
                    raise PCapError("zstd compression requested but zstd is not installed")
                process = subprocess.Popen(["zstd", "-3", "-q", "-c"], stdin=subprocess.PIPE,
                                           stdout=target, stderr=subprocess.DEVNULL)
                try:
                    yield process.stdin
                    process.stdin.close()
                    if process.wait(timeout=120) != 0:
                        raise PCapError(f"zstd exited with status {process.returncode}")
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
            target.flush()
            os.fsync(target.fileno())

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest()

    # ── pins ─────────────────────────────────────────────────────────────────

    def _pin(self, snapshot_id: str, file_ids: list[str], expires_at: datetime) -> bool:
        self._expire_pins()
        with self._lock:
            if len(self._pins) >= self.max_active_snapshots:
                self._last_error = "PCAP snapshot limit reached; waiting for an earlier evidence transfer to finish"
                return False
        record = {"snapshot_id": snapshot_id, "file_ids": file_ids, "expires_at": expires_at.isoformat()}
        try:
            self._write_json_atomic(self._pins_dir / f"{snapshot_id}.json", record)
        except OSError as exc:
            with self._lock:
                self._last_error = f"Could not persist PCAP snapshot pin: {exc}"
            return False
        with self._lock:
            self._pins[snapshot_id] = record
        return True

    def _load_pins(self) -> None:
        for path in self._pins_dir.glob("[0-9a-f]" * 32 + ".json"):
            try:
                record = json.loads(path.read_text())
                snapshot_id = record["snapshot_id"]
                datetime.fromisoformat(record["expires_at"])
                file_ids = record["file_ids"]
                if re.fullmatch(r"[0-9a-f]{32}", snapshot_id) and all(_FILE_ID.fullmatch(item) for item in file_ids):
                    self._pins[snapshot_id] = record
                else:
                    path.unlink(missing_ok=True)
            except (OSError, ValueError, KeyError, TypeError):
                continue
        self._expire_pins()

    def _expire_pins(self) -> None:
        now = datetime.now(timezone.utc)
        with self._lock:
            expired = [snapshot_id for snapshot_id, record in self._pins.items()
                       if datetime.fromisoformat(record["expires_at"]) <= now]
        for snapshot_id in expired:
            self.release_snapshot(snapshot_id)

    def _coverage_seconds(self, files: list[dict[str, Any]]) -> int:
        starts = []
        finishes = []
        for item in files:
            try:
                started = datetime.fromisoformat(item["capture_started_at"])
                finished = datetime.fromisoformat(item["capture_finished_at"])
            except (KeyError, TypeError, ValueError):
                continue
            starts.append(started)
            finishes.append(finished)
        if not starts or not finishes:
            return 0
        return max(0, int((max(finishes) - min(starts)).total_seconds()))

    def _metadata_path(self, file_id: str) -> Path:
        return self.storage_dir / f"{file_id}.json"

    @staticmethod
    def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = path.with_suffix(path.suffix + ".partial")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(descriptor, "w") as stream:
            stream.write(json.dumps(data, separators=(",", ":")))
        os.replace(temporary, path)


class _CountingWriter:
    def __init__(self, target: BinaryIO) -> None:
        self.target = target
        self.count = 0

    def write(self, data: bytes) -> None:
        self.target.write(data)
        self.count += len(data)
