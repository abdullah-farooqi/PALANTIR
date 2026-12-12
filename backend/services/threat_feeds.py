"""Free public IP blocklists, matched offline. No capture data ever leaves the server.

Spamhaus DROP: free to use with credit to The Spamhaus Project; keep its date and
copyright with the data; download at most once a day (https://www.spamhaus.org/drop/terms/).
FireHOL level1: aggregate list; some component lists carry their own terms, and it
includes private/bogon ranges, so only globally routable addresses are matched.

abuse.ch SSLBL (JA3 fingerprints, certificates) is free and key-free. abuse.ch ThreatFox and URLhaus
exports need a free Auth-Key (the same one as MALWAREBAZAAR_API_KEY); without it they are skipped and said so.
The key is sent only to abuse.ch, inside the request address, and is kept out of every file, log line and message.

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
import time
from dataclasses import dataclass
from functools import lru_cache
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from core.config import settings
from services.threat_indicators import (
    Entries, Indicators, parse_custom, parse_sslbl_certs, parse_sslbl_ja3, parse_threatfox, parse_urlhaus,
)

logger = logging.getLogger(__name__)

FEED_DIR_NAME = ".threat-feeds"
REFRESH_AFTER = timedelta(hours=24)
RETRY_AFTER = timedelta(hours=1)
MAX_BYTES = 64 * 1024 * 1024  # the URLhaus export alone is about 31 MB
MAX_SECONDS = 300  # abuse.ch serves it at roughly 300 KB/s; a slower source is abandoned, and the last good copy stays
MIN_LISTED_FILE_BYTES = 1024  # shortcut: a flat size floor for list hits on files; upgrade to a content check (error pages, empty bodies) if small real samples matter
CUSTOM_FILE = "custom-indicators.csv"  # the operator's own list: type,value,label (see threat_indicators.parse_custom)
CUSTOM_NAME = "Custom indicators"
KEY_HELP = "needs a free abuse.ch Auth-Key (auth.abuse.ch) in MALWAREBAZAAR_API_KEY"
MIN_ENTRIES = 20  # fewer means an error page or a truncated download


@dataclass(frozen=True)
class Feed:
    key: str
    name: str
    credit: str
    urls: tuple[str, ...]
    kind: str = "ip"
    covers: str = "IP addresses"
    keyed: bool = False  # the address holds {key}
    min_entries: int = MIN_ENTRIES  # the format-specific readers need no guard against an error page being read as a list


FEEDS = (
    Feed("spamhaus_drop", "Spamhaus DROP", "(c) The Spamhaus Project",
         ("https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json")),
    Feed("firehol_level1", "FireHOL level1", "FireHOL and its source lists",
         ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",)),
    Feed("sslbl_ja3", "abuse.ch SSLBL JA3", "abuse.ch (CC0)", ("https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",),
         kind="sslbl_ja3", covers="TLS client fingerprints (JA3); the list was last updated by abuse.ch in 2021", min_entries=1),
    Feed("sslbl_certs", "abuse.ch SSLBL certificates", "abuse.ch (CC0)", ("https://sslbl.abuse.ch/blacklist/sslblacklist.csv",),
         kind="sslbl_certs", covers="TLS certificates of botnet command servers", min_entries=1),
    Feed("threatfox", "abuse.ch ThreatFox", "abuse.ch (CC0)", ("https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv",),
         kind="threatfox", covers="IP addresses, domains and file hashes (recent, confidence 75 and up)", keyed=True, min_entries=1),
    Feed("urlhaus", "abuse.ch URLhaus", "abuse.ch (CC0)", ("https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",),
         kind="urlhaus", covers="IP addresses hosting malware downloads (recent)", keyed=True, min_entries=1),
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


def _parse_ip(text: str) -> Entries:
    return Entries(networks=parse_feed(text))


_PARSERS = {"ip": _parse_ip, "sslbl_ja3": parse_sslbl_ja3, "sslbl_certs": parse_sslbl_certs, "threatfox": parse_threatfox, "urlhaus": parse_urlhaus,
            "custom": parse_custom}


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
    return _download_bytes(url).decode("utf-8", errors="replace")


def _download_bytes(url: str) -> bytes:
    chunks, size, started = [], 0, time.monotonic()
    with httpx.stream("GET", url, timeout=30.0, follow_redirects=False,
                      headers={"User-Agent": "palantir-threat-feeds"}) as response:
        if response.status_code != 200:
            raise ValueError(f"HTTP {response.status_code}")
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError("download exceeds the size limit")
            if time.monotonic() - started > MAX_SECONDS:
                raise ValueError("download too slow")
            chunks.append(chunk)
    return b"".join(chunks)


def _age(stamp: str | None, now: datetime) -> timedelta:
    try:
        return now - datetime.fromisoformat(stamp)
    except (TypeError, ValueError):
        return timedelta.max


def _key() -> str:
    return (settings.MALWAREBAZAAR_API_KEY or "").strip()


def refresh_feeds(now: datetime | None = None) -> dict[str, str]:
    """Download any feed older than a day. Safe to call often; it rate-limits itself."""
    if not settings.PCAP_THREAT_FEEDS_ENABLED:
        return {}
    now = now or datetime.now(timezone.utc)
    feed_dir().mkdir(parents=True, exist_ok=True)
    key = _key()
    outcome: dict[str, str] = {}
    for feed in FEEDS:
        if feed.keyed and not key:
            outcome[feed.key] = "no_key"  # nothing is requested without a key
            continue
        state = _read_state(feed)
        if _age(state.get("fetched_at"), now) < REFRESH_AFTER or _age(state.get("attempted_at"), now) < RETRY_AFTER:
            outcome[feed.key] = "current"
            continue
        state["attempted_at"] = now.isoformat()
        try:
            content = "\n".join(_download(url.replace("{key}", key)) for url in feed.urls)
            entries = _PARSERS[feed.kind](content)
            if len(entries) < feed.min_entries:
                raise ValueError(f"only {len(entries)} usable entries")
            _write_atomic(feed_dir() / f"{feed.key}.list", content)  # raw text keeps the notices
            state.update(fetched_at=now.isoformat(), entries=len(entries), error=None)
            outcome[feed.key] = "updated"
        except Exception as exc:
            reason = str(exc)[:300].replace(key, "<key>") if key else str(exc)[:300]  # the key is in the address, and errors can quote it
            logger.warning("Threat feed %s not updated, keeping the previous copy: %s", feed.name, reason)
            state["error"] = reason
            outcome[feed.key] = "failed"
        _write_atomic(feed_dir() / f"{feed.key}.json", json.dumps(state))
    return outcome


@lru_cache(maxsize=16)
def _parsed(kind: str, path: str, mtime_ns: int, size: int) -> Entries:
    """One list read and parsed, kept until the file changes (the analysis stages and the metrics page all ask)."""
    entries = _PARSERS[kind](Path(path).read_text(encoding="utf-8", errors="replace"))
    entries.index = FeedIndex(entries.networks) if entries.networks else None
    return entries


def _entries(kind: str, path: Path) -> Entries | None:
    try:
        stat = path.stat()
        return _parsed(kind, str(path), stat.st_mtime_ns, stat.st_size)
    except OSError:
        return None


def load_feeds() -> list[tuple[Feed, dict[str, Any], FeedIndex]]:
    """Every feed with a usable local copy that lists addresses."""
    if not settings.PCAP_THREAT_FEEDS_ENABLED:
        return []
    loaded = []
    for feed in FEEDS:
        entries = _entries(feed.kind, feed_dir() / f"{feed.key}.list")
        if entries and entries.index:
            loaded.append((feed, _read_state(feed), entries.index))
    return loaded


def load_indicators() -> Indicators:
    """Exact fingerprints, certificates, domains and file hashes from every local copy and the operator's own file (which wins)."""
    if not settings.PCAP_THREAT_FEEDS_ENABLED:
        return Indicators([])
    loaded: list[tuple[dict[str, Any], Entries]] = []
    custom = _entries("custom", feed_dir() / CUSTOM_FILE)
    if custom:
        loaded.append(({"name": CUSTOM_NAME, "updated": None, "covers": "whatever the file lists", "credit": None}, custom))
    for feed in FEEDS:
        entries = _entries(feed.kind, feed_dir() / f"{feed.key}.list")
        if entries:
            loaded.append(({"name": feed.name, "updated": _read_state(feed).get("fetched_at"), "covers": feed.covers, "credit": feed.credit}, entries))
    return Indicators(loaded)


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


def match_file(sha256: str, indicators: Indicators | None = None, size: int | None = None) -> list[dict[str, Any]]:
    name = TEST_FILES.get(sha256.lower())
    matches = [{"provider": BUILT_IN, "description": f"{BUILT_IN}: {name} (harmless; anti-virus treats it as malware)",
                "score": 1, "strong": True}] if name else []
    found = indicators.lookup("sha256", sha256) if indicators else None
    if found:
        # Found live: ThreatFox lists the hash of Python's stock 404 page. A hash proves "this exact file", which says nothing about malice for a
        # stub or error page, so a tiny file from a public list is a note. The operator's own list is always taken at its word.
        small = size is not None and size < MIN_LISTED_FILE_BYTES and found[0] != CUSTOM_NAME
        note = f"; the file is only {size} bytes, too small to call it malware from its hash alone (error pages and stubs are often reported)" if small else ""
        matches.append({"provider": found[0], "description": f"Listed by {found[0]} ({found[1]}){note}", "score": 1, "strong": not small, "small": small})
    return matches


def match_domain(name: str, indicators: Indicators) -> list[dict[str, Any]]:
    found = indicators.lookup_domain(name)
    if not found:
        return []
    listed, source, label = found
    via = "" if listed == str(name).strip().lower().rstrip(".") else f"; a subdomain of {listed}"
    # a command-and-control name is the strongest thing a domain list says
    return [{"provider": source, "description": f"Listed by {source} ({label}{via})", "domain": listed,
             "severity": "high" if "botnet_cc" in label else "medium"}]


def source_records(feeds: list[tuple[Feed, dict[str, Any], FeedIndex]], indicators: Indicators | None = None) -> list[dict[str, Any]]:
    records = [{"name": feed.name, "updated": state.get("fetched_at"), "covers": feed.covers, "credit": feed.credit} for feed, state, _index in feeds]
    names = {r["name"] for r in records}
    records += [r for r in (indicators.sources if indicators else []) if r["name"] not in names]
    if settings.PCAP_THREAT_FEEDS_ENABLED and not _key():  # said plainly, so "no matches" is not read as "checked and clean"
        records += [{"name": feed.name, "covers": feed.covers, "credit": feed.credit, "unavailable": KEY_HELP}
                    for feed in FEEDS if feed.keyed and feed.name not in names | {r["name"] for r in records}]
    return records
