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
from ml.pipeline.labels import BinetflowIndex, reduce_categories
from ml_features import schema
from ml_features.dns import domain_features
from ml_features.entity import destination_features, source_features
from ml_features.flow import flow_features
from ml_features.rows import CaptureRows, rows_from_capture
from workers.pcap.capture import iter_capture_packets, open_decompressed_pcap, read_capture_header
from workers.pcap.extract import CaptureExtract, extract_packets

LAYOUT = 2  # raise when the tables change without a feature changing, so that they are built again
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
LABEL_COLUMNS = {"label": pl.String, "label_source": pl.String}  # ground truth, from --labels; never an input to a model
LABELED_KINDS = ("flow", "source", "destination")  # dns rows have no sensible per-domain binetflow match


@dataclass(frozen=True)
class Settings:
    out: Path
    home: tuple[str, ...]
    windows: tuple[int, ...]
    labels: Path | None = None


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


def _window_rows(rows: CaptureRows, seconds: float, is_home: Any, codes: Pseudonymizer,
                  labels: BinetflowIndex | None) -> Iterator[tuple[str, tuple]]:
    """(table, key columns + features) for one window."""
    def category(flow: dict[str, Any]) -> str:
        if not labels:
            return "unknown"
        return labels.category(flow["src_ip"], flow["dst_ip"], flow["src_port"], flow["dst_port"], flow["protocol"],
                                flow["first_seen"], flow["last_seen"])
    label_source = "public_gt" if labels else "none"

    for f in rows.flows:
        key = (codes.address(f["src_ip"]), codes.address(f["dst_ip"]), f["src_port"], f["dst_port"], f["protocol"], f["first_seen"], f["last_seen"])
        yield "flow", (*key, category(f), label_source, *schema.to_vector("flow", flow_features(f, rows.session_of(f))))
    for address, (flows, sessions, dns) in _views(rows, is_home).items():
        host = codes.address(address)
        # each flow's category is looked up once, not once per source/destination group it could belong to
        by_source: dict[str, list[str]] = defaultdict(list)
        by_destination: dict[tuple, list[str]] = defaultdict(list)
        for f in flows:
            cat = category(f)
            by_source[f["src_ip"]].append(cat)
            by_destination[(f["dst_ip"], f["dst_port"], f["protocol"])].append(cat)
        for source, features in source_features(flows, sessions, dns, seconds).items():
            label = reduce_categories(by_source.get(source, []))
            yield "source", (host, codes.address(source), label, label_source, *schema.to_vector("source", features))
        for (target, port, protocol), features in destination_features(flows, sessions, seconds).items():
            label = reduce_categories(by_destination.get((target, port, protocol), []))
            yield "destination", (host, codes.address(target), port, protocol, label, label_source,
                                   *schema.to_vector("destination", features))
        for domain, features in domain_features(dns, seconds).items():
            yield "dns", (host, codes.domain(domain), *schema.to_vector("dns", features))


class _Table:
    """One output file. Rows go to disk in pieces, so a long capture does not have to fit in memory."""

    def __init__(self, kind: str, path: Path) -> None:
        self.path, self.count = path, 0
        self._columns = {**_WINDOW, **KEYS[kind], **(LABEL_COLUMNS if kind in LABELED_KINDS else {}),
                          **dict.fromkeys(schema.names(kind), pl.Float32)}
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


def _build_size(capture: Path, entry: dict[str, Any], seconds: int, is_home: Any, codes: Pseudonymizer, tables: dict[str, _Table],
                 labels: BinetflowIndex | None) -> dict[str, int]:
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
            for kind, row in _window_rows(rows_from_capture(found), size / SECOND, is_home, codes, labels):
                tables[kind].add((*place, *row))
        report.update(packets_read=counts["packets"], packets_late=counts["late"])
        if size < 2 * SECOND:
            report["windows_lost"] = len(split)
            break
        report["windows_split"] += len(split)
        wanted, size = {half for window in split for half in (2 * window, 2 * window + 1)}, size / 2
    return dict(report)


def used_settings(settings: Settings, key_id: str) -> dict[str, Any]:
    """What a capture was built with; a capture already built with the same settings is skipped."""
    labels_hash = None
    if settings.labels:
        with settings.labels.open("rb") as stream:
            labels_hash = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"layout": LAYOUT, "schema": {kind: schema.schema_hash(kind) for kind in KEYS}, "home": list(settings.home),
            "windows": list(settings.windows), "key_id": key_id, "labels": labels_hash}


def already_built(entry: dict[str, Any], settings: Settings, used: dict[str, Any]) -> bool:
    done = settings.out / entry["dataset"] / f"{entry['sha256'][:16]}.json"
    return done.exists() and json.loads(done.read_text(encoding="utf-8"))["settings"] == used


def _build_one_size(entry: dict[str, Any], settings: Settings, seconds: int, codes: Pseudonymizer,
                     labels: BinetflowIndex | None) -> tuple[dict[str, int], float]:
    """Build and save every table of one window size for one capture. Returns (report, seconds taken)."""
    capture_id, folder = entry["sha256"][:16], settings.out / entry["dataset"]
    networks = [ipaddress.ip_network(network) for network in settings.home]
    known: dict[str, bool] = {}

    def is_home(address: str) -> bool:
        if address not in known:
            known[address] = any(ipaddress.ip_address(address) in network for network in networks)
        return known[address]

    began = time.monotonic()
    tables = {kind: _Table(kind, folder / kind / f"w{seconds}" / f"{capture_id}.parquet") for kind in KEYS}
    try:
        with open_decompressed_pcap(Path(entry["file"])) as capture:
            report = _build_size(capture, entry, seconds, is_home, codes, tables, labels)
        if report["windows"] and not tables["source"].count:
            raise ValueError("no host of the home network sent anything; check --home")
        for table in tables.values():
            table.save()
    finally:
        for table in tables.values():
            table.clean_up()
    return {**report, "rows": {kind: table.count for kind, table in tables.items()}}, time.monotonic() - began


def _build_task(entry: dict[str, Any], seconds: int, settings: Settings) -> tuple[str, int, dict[str, int] | None, float, str | None]:
    """One (capture, window size) unit of work: safe to run in its own process alongside any other."""
    codes = Pseudonymizer.from_environment()
    capture_id = entry["sha256"][:16]
    try:
        labels = BinetflowIndex.load(settings.labels) if settings.labels else None
        report, took = _build_one_size(entry, settings, seconds, codes, labels)
        return capture_id, seconds, report, took, None
    except (OSError, ValueError, TypeError) as exc:
        return capture_id, seconds, None, 0.0, str(exc)


def _verify_unchanged(entry: dict[str, Any]) -> None:
    with Path(entry["file"]).open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != entry["sha256"]:
            raise ValueError("the file has changed since it was checked; run ml.intake.verify again")


def _finish_capture(entry: dict[str, Any], settings: Settings, used: dict[str, Any],
                     per_size: dict[int, tuple[dict[str, int] | None, float, str | None]]) -> str:
    """Write the done marker for one capture from its finished window-size tasks, or report why it failed."""
    capture_id = entry["sha256"][:16]
    errors = {seconds: error for seconds, (_, _, error) in per_size.items() if error}
    if errors:
        raise ValueError("; ".join(f"w{seconds}: {error}" for seconds, error in sorted(errors.items())))
    sizes = {str(seconds): report for seconds, (report, _, _) in per_size.items()}
    if not any(size["windows"] for size in sizes.values()):
        raise ValueError(f"the capture is shorter than the smallest window ({min(settings.windows)} s)")
    took = max(elapsed for _, elapsed, _ in per_size.values())
    packets = sum(size["packets_read"] for size in sizes.values() if "packets_read" in size)
    done = settings.out / entry["dataset"] / f"{capture_id}.json"
    done.write_text(json.dumps({"settings": used, "seconds": round(took, 1), "packets_per_second": round(packets / took), "sizes": sizes}, indent=2),
                     encoding="utf-8")
    lost = sum(size["windows_lost"] for size in sizes.values())
    rows = sum(sum(size["rows"].values()) for size in sizes.values())
    return f"{rows:,} rows in {took:.0f} s" + (f"; {lost} WINDOWS LOST to parser limits" if lost else "")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build feature tables from the accepted captures of a dataset.")
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--home", nargs="+", default=PRIVATE_NETWORKS, help="networks whose hosts would run a collector")
    parser.add_argument("--windows", nargs="+", type=int, default=DEFAULT_WINDOWS, help="window lengths in seconds")
    parser.add_argument("--jobs", type=int, default=1, help="(capture, window size) units built at the same time")
    parser.add_argument("--register", type=Path, default=DATA_DIR / "register.jsonl")
    parser.add_argument("--out", type=Path, default=REPO / "ml" / "data" / "features")
    parser.add_argument("--labels", type=Path, default=None,
                         help="binetflow file with ground-truth labels for every capture of this dataset, if any")
    args = parser.parse_args(argv)
    key_id = Pseudonymizer.from_environment().key_id  # stop before any work when the key is missing
    entries = [json.loads(line) for line in args.register.read_text(encoding="utf-8").splitlines()]
    entries = [entry for entry in entries if entry["dataset"] == args.dataset and entry["status"] == "accepted"]
    if not entries:
        parser.error(f"{args.dataset} has no accepted captures in {args.register}")
    settings = Settings(args.out, tuple(args.home), tuple(sorted(set(args.windows))), args.labels)
    used = used_settings(settings, key_id)

    pending = []  # one (entry, seconds) task per capture that still needs building, for every window size at once
    ok = True
    for entry in entries:
        capture_id = entry["sha256"][:16]
        if already_built(entry, settings, used):
            print(f"{capture_id} already built", flush=True)
            continue
        try:
            _verify_unchanged(entry)
        except ValueError as exc:
            ok = False
            print(f"{capture_id} FAILED: {exc}", flush=True)
            continue
        pending.extend((entry, seconds) for seconds in settings.windows)

    if pending:
        # Parallel over (capture, window size), not just capture, so one large capture still uses several cores.
        # A forked worker hangs once polars has started its threads, so workers start fresh.
        if args.jobs == 1:
            results = [_build_task(entry, seconds, settings) for entry, seconds in pending]
        else:
            with ProcessPoolExecutor(args.jobs, mp_context=get_context("spawn")) as pool:
                results = list(pool.map(_build_task, [entry for entry, _ in pending], [seconds for _, seconds in pending],
                                         [settings] * len(pending)))
        by_capture: dict[str, dict[int, tuple[dict[str, int] | None, float, str | None]]] = defaultdict(dict)
        entries_by_id = {entry["sha256"][:16]: entry for entry, _ in pending}
        for capture_id, seconds, report, took, error in results:
            by_capture[capture_id][seconds] = (report, took, error)
        for capture_id, per_size in by_capture.items():
            try:
                print(f"{capture_id} {_finish_capture(entries_by_id[capture_id], settings, used, per_size)}", flush=True)
            except ValueError as exc:
                ok = False
                print(f"{capture_id} FAILED: {exc}", flush=True)
    return int(not ok)


if __name__ == "__main__":
    raise SystemExit(main())
