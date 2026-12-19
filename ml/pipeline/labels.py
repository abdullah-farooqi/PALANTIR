"""Ground truth labels for a capture, from its CTU-13 binetflow file.

A binetflow row is one Argus-aggregated flow: its own address+port+protocol+time, not the flow boundaries
reparse.py builds. Matching is by that same 5-tuple (either direction) with the overlapping time range, before
the flow is pseudonymized.
"""
from __future__ import annotations

import csv
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

_CTU13_TZ = ZoneInfo("Europe/Prague")  # Argus wrote StartTime in local time where the capture was taken, not UTC

CATEGORIES = ("malicious", "normal", "background")  # priority order when a group, or a time tie, mixes categories
_RANK = {category: index for index, category in enumerate(CATEGORIES)}
_CATEGORY_IN_LABEL = re.compile(r"(botnet|normal|background)", re.IGNORECASE)
_NEAR_SECONDS = 2.0  # a flow with no true overlap still counts if the gap to the nearest candidate is within this


def _category(label: str | None) -> str:
    match = _CATEGORY_IN_LABEL.search(label) if label else None
    return "malicious" if match and match.group(1).lower() == "botnet" else match.group(1).lower() if match else "unknown"


def _port(value: str) -> int | None:
    """An ICMP row's "port" is really its hex type/code, which we treat as absent, like our own ICMP flows."""
    return int(value) if value and not value.lower().startswith("0x") else None


def _key(ip_a: str, port_a: int | None, ip_b: str, port_b: int | None, protocol: str) -> tuple:
    return frozenset({(ip_a, -1 if port_a is None else port_a), (ip_b, -1 if port_b is None else port_b)}), protocol.lower()


def _distance(a_start: float, a_end: float, b_start: float, b_end: float) -> float:
    """<= 0 when the intervals touch, more negative the more they overlap; otherwise the size of the gap between them."""
    return max(a_start, b_start) - min(a_end, b_end)


@dataclass(frozen=True)
class _Record:
    start: float
    end: float
    category: str


class BinetflowIndex:
    """The category of a raw flow, looked up by address, port, protocol and time."""

    def __init__(self, records: dict[tuple, list[_Record]]) -> None:
        self._records = records

    @classmethod
    def load(cls, path: Path) -> "BinetflowIndex":
        records: dict[tuple, list[_Record]] = defaultdict(list)
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                start = datetime.strptime(row["StartTime"], "%Y/%m/%d %H:%M:%S.%f").replace(tzinfo=_CTU13_TZ).timestamp()
                key = _key(row["SrcAddr"], _port(row["Sport"]), row["DstAddr"], _port(row["Dport"]), row["Proto"])
                records[key].append(_Record(start, start + float(row["Dur"] or 0.0), _category(row["Label"])))
        for group in records.values():
            group.sort(key=lambda r: r.start)
        return cls(dict(records))

    def category(self, src_ip: str, dst_ip: str, src_port: int | None, dst_port: int | None, protocol: str,
                 first_seen: datetime, last_seen: datetime) -> str:
        """The ground-truth category of one flow, or "unknown" if nothing in the binetflow matches it."""
        candidates = self._records.get(_key(src_ip, src_port, dst_ip, dst_port, protocol))
        if not candidates:
            return "unknown"
        start, end = first_seen.timestamp(), last_seen.timestamp()
        # closest (most negative = most overlap) first; a tie breaks toward the worst category, not the earliest record
        best = min(candidates, key=lambda r: (_distance(r.start, r.end, start, end), _RANK.get(r.category, len(CATEGORIES))))
        return best.category if _distance(best.start, best.end, start, end) <= _NEAR_SECONDS else "unknown"


def reduce_categories(categories: list[str]) -> str:
    """The category of a group of flows: the worst one present, "unknown" if none are known."""
    present = set(categories)
    return next((category for category in CATEGORIES if category in present), "unknown")
