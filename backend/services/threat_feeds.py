"""Free public IP blocklists, matched offline. No capture data ever leaves the server.

Spamhaus DROP: free to use with credit to The Spamhaus Project; keep its date and
copyright with the data; download at most once a day (https://www.spamhaus.org/drop/terms/).
FireHOL level1: aggregate list; some component lists carry their own terms, and it
includes private/bogon ranges, so only globally routable addresses are matched.

If a download fails the last good copy stays in use. With no copy at all, analysis
runs normally and reports that nothing was checked.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import json
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from core.config import settings

logger = logging.getLogger(__name__)

FEED_DIR_NAME = ".threat-feeds"
REFRESH_AFTER = timedelta(hours=24)
RETRY_AFTER = timedelta(hours=1)
MAX_BYTES = 10 * 1024 * 1024
MIN_ENTRIES = 20  # fewer means an error page or a truncated download


@dataclass(frozen=True)
class Feed:
    key: str
    name: str
    credit: str
    urls: tuple[str, ...]


FEEDS = (
    Feed("spamhaus_drop", "Spamhaus DROP", "(c) The Spamhaus Project",
         ("https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json")),
    Feed("firehol_level1", "FireHOL level1", "FireHOL and its source lists",
         ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",)),
)


def feed_dir() -> Path:
    return settings.PCAP_STORAGE_DIR / FEED_DIR_NAME


def parse_feed(text: str) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]]:
    """Accept Spamhaus JSON lines or a netset (one CIDR per line, # comments)."""
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        reference = ""
        try:
            if line.startswith("{"):
                record = json.loads(line)
                if "cidr" not in record:  # the trailing metadata record
                    continue
                line, reference = record["cidr"], str(record.get("sblid") or "")
            network = ipaddress.ip_network(line, strict=False)
        except (ValueError, TypeError, AttributeError):
            continue
        if network.prefixlen >= 3:  # never accept "match nearly everything"
            entries.append((network, reference))
    return entries


class FeedIndex:
    def __init__(self, entries: list[tuple[Any, str]]) -> None:
        self.tables: dict[int, tuple[list[int], list[tuple[int, str, str]]]] = {}
        for version in (4, 6):
            rows = []
            for start, end, network, ref in sorted(
                (int(n.network_address), -int(n.broadcast_address), str(n), ref)
                for n, ref in entries if n.version == version
            ):
                if not rows or -end > rows[-1][1]:  # a nested range is already covered by its parent
                    rows.append((start, -end, network, ref))
            self.tables[version] = ([r[0] for r in rows], [r[1:] for r in rows])
        self.size = len(entries)

    def lookup(self, value: str) -> tuple[str, str] | None:
        """Return (matching network, reference) for a public address on the list."""
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        if not address.is_global or address.is_multicast:
            return None
        starts, rows = self.tables[address.version]
        position = bisect.bisect_right(starts, int(address)) - 1
        if position >= 0 and int(address) <= rows[position][0]:
            return rows[position][1], rows[position][2]
        return None


def _read_state(feed: Feed) -> dict[str, Any]:
    try:
        return json.loads((feed_dir() / f"{feed.key}.json").read_text())
    except (OSError, ValueError):
        return {}


def _write_atomic(path: Path, content: str) -> None:
    temporary = path.with_name(path.name + ".partial")
    temporary.write_text(content, encoding="utf-8")
    os.replace(temporary, path)


def _download(url: str) -> str:
    chunks, size = [], 0
    with httpx.stream("GET", url, timeout=30.0, follow_redirects=False,
                      headers={"User-Agent": "palantir-threat-feeds"}) as response:
        if response.status_code != 200:
            raise ValueError(f"HTTP {response.status_code}")
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError("download exceeds the size limit")
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _age(stamp: str | None, now: datetime) -> timedelta:
    try:
        return now - datetime.fromisoformat(stamp)
    except (TypeError, ValueError):
        return timedelta.max


def refresh_feeds(now: datetime | None = None) -> dict[str, str]:
    """Download any feed older than a day. Safe to call often; it rate-limits itself."""
    if not settings.PCAP_THREAT_FEEDS_ENABLED:
        return {}
    now = now or datetime.now(timezone.utc)
    feed_dir().mkdir(parents=True, exist_ok=True)
    outcome: dict[str, str] = {}
    for feed in FEEDS:
        state = _read_state(feed)
        if _age(state.get("fetched_at"), now) < REFRESH_AFTER or _age(state.get("attempted_at"), now) < RETRY_AFTER:
            outcome[feed.key] = "current"
            continue
        state["attempted_at"] = now.isoformat()
        try:
            content = "\n".join(_download(url) for url in feed.urls)
            entries = parse_feed(content)
            if len(entries) < MIN_ENTRIES:
                raise ValueError(f"only {len(entries)} usable entries")
            _write_atomic(feed_dir() / f"{feed.key}.list", content)  # raw text keeps the notices
            state.update(fetched_at=now.isoformat(), entries=len(entries), error=None)
            outcome[feed.key] = "updated"
        except Exception as exc:
            logger.warning("Threat feed %s not updated, keeping the previous copy: %s", feed.name, exc)
            state["error"] = str(exc)[:300]
            outcome[feed.key] = "failed"
        _write_atomic(feed_dir() / f"{feed.key}.json", json.dumps(state))
    return outcome


def load_feeds() -> list[tuple[Feed, dict[str, Any], FeedIndex]]:
    """Every feed with a usable local copy."""
    if not settings.PCAP_THREAT_FEEDS_ENABLED:
        return []
    loaded = []
    for feed in FEEDS:
        try:
            entries = parse_feed((feed_dir() / f"{feed.key}.list").read_text(encoding="utf-8"))
        except OSError:
            continue
        if entries:
            loaded.append((feed, _read_state(feed), FeedIndex(entries)))
    return loaded


def match_address(value: str, feeds: list[tuple[Feed, dict[str, Any], FeedIndex]]) -> list[dict[str, Any]]:
    matches = []
    for feed, state, index in feeds:
        found = index.lookup(value)
        if found:
            network, reference = found
            matches.append({
                "provider": feed.name,
                "description": f"Listed by {feed.name} ({network}{', ' + reference if reference else ''})",
                "network": network,
                "list_date": state.get("fetched_at"),
                "credit": feed.credit,
            })
    return matches


_EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
# The harmless anti-virus test file, served bare or with a line ending. Checked offline, with no key.
TEST_FILES = {hashlib.sha256(_EICAR + ending).hexdigest(): "EICAR anti-virus test file"
              for ending in (b"", b"\n", b"\r\n")}
BUILT_IN = "Built-in signatures"


def match_file(sha256: str) -> list[dict[str, Any]]:
    name = TEST_FILES.get(sha256.lower())
    return [{"provider": BUILT_IN, "description": f"{BUILT_IN}: {name} (harmless; anti-virus treats it as malware)",
             "score": 1, "strong": True}] if name else []


def source_records(feeds: list[tuple[Feed, dict[str, Any], FeedIndex]]) -> list[dict[str, Any]]:
    return [
        {"name": feed.name, "updated": state.get("fetched_at"), "covers": "IP addresses", "credit": feed.credit}
        for feed, state, _index in feeds
    ]
