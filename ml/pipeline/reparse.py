"""Turn accepted captures into feature tables, one row per connection, host, service or domain and time window.

    python -m ml.pipeline.reparse --dataset ds-0001 --home 147.32.0.0/16

A host's rows are built only from traffic that host sent or received, because that is what a collector on it records.
Captures already built with the same settings are skipped.
"""

import argparse
import hashlib
import ipaddress
import json
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import groupby
from multiprocessing import get_context
from pathlib import Path
from typing import Any

import polars as pl

from ml.intake.pseudonymize import Pseudonymizer, refuse_raw_names
from ml.intake.verify import DATA_DIR, REPO
from ml_features import schema
from ml_features.dns import domain_features
from ml_features.entity import destination_features, source_features
from ml_features.flow import flow_features
from ml_features.rows import CaptureRows, rows_from_capture
from workers.pcap.capture import iter_capture_packets, open_decompressed_pcap, read_capture_header
from workers.pcap.extract import CaptureExtract, extract_packets

LAYOUT = 1  # raise when the tables change without a feature changing, so that they are built again
DEFAULT_WINDOWS = (60, 300, 900)
ROWS_IN_MEMORY = 50_000  # per table; a connection row takes about 2 KB
PRIVATE_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
SECOND = timedelta(seconds=1)
MAX_LATE_SHARE = 0.01  # packets that arrive after their window was finished

_TIME = pl.Datetime("us", "UTC")
_WINDOW = {"dataset": pl.String, "capture": pl.String, "window_start": _TIME, "window_seconds": pl.Float64}
KEYS: dict[str, dict[str, Any]] = {  # which row this is; never an input to a model
    "flow": {"src": pl.String, "dst": pl.String, "src_port": pl.Int32, "dst_port": pl.Int32, "protocol": pl.String,
             "first_seen": _TIME, "last_seen": _TIME},
    "source": {"host": pl.String, "entity": pl.String},
    "destination": {"host": pl.String, "entity": pl.String, "port": pl.Int32, "protocol": pl.String},
    "dns": {"host": pl.String, "entity": pl.String},
}


@dataclass(frozen=True)
class Settings:
    out: Path
    home: tuple[str, ...]
    windows: tuple[int, ...]


def _windows(capture: Path, start: datetime, size: timedelta, wanted: set[int], counts: Counter) -> Iterator[tuple[int, CaptureExtract]]:
    """Parse the wanted windows, counted from the start, in one pass over the file."""
    with capture.open("rb") as stream:
        snaplen, _linktype = read_capture_header(stream.read(4096))
    newest = -1

    def in_order() -> Iterator[tuple[int, dict[str, Any]]]:
        nonlocal newest
        for packet in iter_capture_packets(capture):
            counts["packets"] += 1
            window = (packet["timestamp"] - start) // size
            if window < newest:
                counts["late"] += 1
                continue
            newest = window
            yield window, packet

    for window, group in groupby(in_order(), key=lambda item: item[0]):
        if window in wanted:
            yield window, extract_packets((packet for _, packet in group), snaplen, {})
    if counts["late"] > MAX_LATE_SHARE * counts["packets"]:
        raise ValueError("the packets are not in time order; sort the file with reordercap first")


def _views(rows: CaptureRows, is_home: Any) -> dict[str, tuple[list, list, list]]:
    """Home host -> the connections, sessions and DNS messages a collector on it would have recorded."""
    sent = {f["src_ip"] for f in rows.flows if f["packet_count"]} | {f["dst_ip"] for f in rows.flows if f["reverse_packet_count"]}
    views: dict[str, tuple[list, list, list]] = defaultdict(lambda: ([], [], []))
    for place, table, ends in ((0, rows.flows, ("src_ip", "dst_ip")), (1, rows.sessions, ("src_ip", "dst_ip")), (2, rows.dns, ("host", "server"))):
        for row in table:
            for host in dict.fromkeys((row[ends[0]], row[ends[1]])):  # a set would order rows differently in every run
                if host in sent and is_home(host):
                    views[host][place].append(row)
    return views


def _window_rows(rows: CaptureRows, seconds: float, is_home: Any, codes: Pseudonymizer) -> Iterator[tuple[str, tuple]]:
    """(table, key columns + features) for one window."""
    for f in rows.flows:
        key = (codes.address(f["src_ip"]), codes.address(f["dst_ip"]), f["src_port"], f["dst_port"], f["protocol"], f["first_seen"], f["last_seen"])
        yield "flow", (*key, *schema.to_vector("flow", flow_features(f, rows.session_of(f))))
    for address, (flows, sessions, dns) in _views(rows, is_home).items():
        host = codes.address(address)
        for source, features in source_features(flows, sessions, dns, seconds).items():
            yield "source", (host, codes.address(source), *schema.to_vector("source", features))
        for (target, port, protocol), features in destination_features(flows, sessions, seconds).items():
            yield "destination", (host, codes.address(target), port, protocol, *schema.to_vector("destination", features))
        for domain, features in domain_features(dns, seconds).items():
            yield "dns", (host, codes.domain(domain), *schema.to_vector("dns", features))


class _Table:
    """One output file. Rows go to disk in pieces, so a long capture does not have to fit in memory."""

    def __init__(self, kind: str, path: Path) -> None:
        self.path, self.count = path, 0
        self._columns = {**_WINDOW, **KEYS[kind], **dict.fromkeys(schema.names(kind), pl.Float32)}
        self._rows: list[tuple] = []
        self._pieces: list[Path] = []
        path.parent.mkdir(parents=True, exist_ok=True)

    def add(self, row: tuple) -> None:
        self._rows.append(row)
        self.count += 1
        if len(self._rows) >= ROWS_IN_MEMORY:
            self._write_piece()

    def _write_piece(self) -> None:
        table = pl.DataFrame(self._rows, schema=self._columns, orient="row")
        refuse_raw_names(table)
        piece = self.path.with_suffix(f".{len(self._pieces)}.tmp")
        self._pieces.append(piece)
        table.write_parquet(piece)
        self._rows = []

    def save(self) -> None:
        if self._rows or not self._pieces:
            self._write_piece()
        joined = self.path.with_suffix(".tmp")
        self._pieces.append(joined)
        pl.scan_parquet(self._pieces[:-1]).sink_parquet(joined)
        joined.replace(self.path)

    def clean_up(self) -> None:
        for piece in self._pieces:
            piece.unlink(missing_ok=True)


def _build_size(capture: Path, entry: dict[str, Any], seconds: int, is_home: Any, codes: Pseudonymizer, tables: dict[str, _Table]) -> dict[str, int]:
    """Add all rows for one window size. A window that reaches a parser limit is read again in halves, so nothing is lost."""
    start, end = datetime.fromisoformat(entry["first_packet"]), datetime.fromisoformat(entry["last_packet"])
    size, wanted = seconds * SECOND, set(range((end - start) // (seconds * SECOND)))  # an unfinished window would show too low rates
    report = Counter(windows=0, windows_split=0, windows_lost=0)
    while wanted:
        counts: Counter = Counter()
        split = set()
        for window, found in _windows(capture, start, size, wanted, counts):
            if found.udp_dns_dropped or found.packets_over_connection_cap:
                split.add(window)
                continue
            report["windows"] += 1
            place = (entry["dataset"], entry["sha256"][:16], start + window * size, size / SECOND)
            for kind, row in _window_rows(rows_from_capture(found), size / SECOND, is_home, codes):
                tables[kind].add((*place, *row))
        report.update(packets_read=counts["packets"], packets_late=counts["late"])
        if size < 2 * SECOND:
            report["windows_lost"] = len(split)
            break
        report["windows_split"] += len(split)
        wanted, size = {half for window in split for half in (2 * window, 2 * window + 1)}, size / 2
    return dict(report)


def build_capture(entry: dict[str, Any], settings: Settings) -> str:
    """Build every table of one capture. Returns a line for the operator; raises ValueError when the capture cannot be used."""
    codes = Pseudonymizer.from_environment()
    capture_id, folder = entry["sha256"][:16], settings.out / entry["dataset"]
    done = folder / f"{capture_id}.json"
    used = {"layout": LAYOUT, "schema": {kind: schema.schema_hash(kind) for kind in KEYS}, "home": list(settings.home),
            "windows": list(settings.windows), "key_id": codes.key_id}
    if done.exists() and json.loads(done.read_text(encoding="utf-8"))["settings"] == used:
        return "already built"
    path = Path(entry["file"])
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != entry["sha256"]:
            raise ValueError("the file has changed since it was checked; run ml.intake.verify again")
    networks = [ipaddress.ip_network(network) for network in settings.home]
    known: dict[str, bool] = {}

    def is_home(address: str) -> bool:
        if address not in known:
            known[address] = any(ipaddress.ip_address(address) in network for network in networks)
        return known[address]

    began, sizes = time.monotonic(), {}
    with open_decompressed_pcap(path) as capture:
        for seconds in settings.windows:
            tables = {kind: _Table(kind, folder / kind / f"w{seconds}" / f"{capture_id}.parquet") for kind in KEYS}
            try:
                report = _build_size(capture, entry, seconds, is_home, codes, tables)
                if report["windows"] and not tables["source"].count:
                    raise ValueError("no host of the home network sent anything; check --home")
                for table in tables.values():
                    table.save()
            finally:
                for table in tables.values():
                    table.clean_up()
            sizes[str(seconds)] = {**report, "rows": {kind: table.count for kind, table in tables.items()}}
    if not any(size["windows"] for size in sizes.values()):
        raise ValueError(f"the capture is shorter than the smallest window ({min(settings.windows)} s)")
    took = time.monotonic() - began
    packets = sum(size["packets_read"] for size in sizes.values() if "packets_read" in size)
    done.write_text(json.dumps({"settings": used, "seconds": round(took, 1), "packets_per_second": round(packets / took), "sizes": sizes}, indent=2),
                    encoding="utf-8")
    lost = sum(size["windows_lost"] for size in sizes.values())
    return f"{sum(sum(size['rows'].values()) for size in sizes.values()):,} rows in {took:.0f} s" + (f"; {lost} WINDOWS LOST to parser limits" if lost else "")


def _outcome(entry: dict[str, Any], settings: Settings) -> bool:
    """Build one capture and say how it went; one bad capture must not stop the others."""
    try:
        print(f"{entry['sha256'][:16]} {build_capture(entry, settings)}", flush=True)
        return True
    except (OSError, ValueError) as exc:
        print(f"{entry['sha256'][:16]} FAILED: {exc}", flush=True)
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build feature tables from the accepted captures of a dataset.")
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--home", nargs="+", default=PRIVATE_NETWORKS, help="networks whose hosts would run a collector")
    parser.add_argument("--windows", nargs="+", type=int, default=DEFAULT_WINDOWS, help="window lengths in seconds")
    parser.add_argument("--jobs", type=int, default=1, help="captures built at the same time")
    parser.add_argument("--register", type=Path, default=DATA_DIR / "register.jsonl")
    parser.add_argument("--out", type=Path, default=REPO / "ml" / "data" / "features")
    args = parser.parse_args(argv)
    Pseudonymizer.from_environment()  # stop before any work when the key is missing
    entries = [json.loads(line) for line in args.register.read_text(encoding="utf-8").splitlines()]
    entries = [entry for entry in entries if entry["dataset"] == args.dataset and entry["status"] == "accepted"]
    if not entries:
        parser.error(f"{args.dataset} has no accepted captures in {args.register}")
    settings = Settings(args.out, tuple(args.home), tuple(sorted(set(args.windows))))
    if args.jobs == 1:
        outcomes = [_outcome(entry, settings) for entry in entries]
    else:
        # A forked worker hangs once polars has started its threads, so workers start fresh.
        with ProcessPoolExecutor(args.jobs, mp_context=get_context("spawn")) as pool:
            outcomes = list(pool.map(_outcome, entries, [settings] * len(entries)))
    return int(not all(outcomes))


if __name__ == "__main__":
    raise SystemExit(main())
