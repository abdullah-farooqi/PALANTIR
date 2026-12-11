"""Readers for the public indicator lists (abuse.ch SSLBL, ThreatFox, URLhaus) and the operator's own file.

Pure parsing, no network or disk. Every reader accepts any text and never raises: a line it cannot read costs that line.
Layouts were checked against the real exports on 2026-12-10; a layout change shows up as "no usable entries", which
keeps the previous good copy (see threat_feeds.refresh_feeds).
"""

from __future__ import annotations

import csv
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

MAX_LINE = 4096  # a longer line is not a record of these lists
MIN_CONFIDENCE = 75  # ThreatFox: 50 is the entry level anyone can submit at; vetted entries start at 75
# Entries that are a shared platform rather than one operator's host: matching their subdomains would flag unrelated customers.
SHARED_PARENTS = frozenset({
    "duckdns.org", "ddns.net", "no-ip.org", "no-ip.com", "hopto.org", "zapto.org", "sytes.net", "serveo.net", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "github.io", "githubusercontent.com", "github.com", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "herokuapp.com",
    "azurewebsites.net", "cloudfront.net", "amazonaws.com", "googleusercontent.com", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com",
    "onion.ly", "sslip.io", "nip.io",
})
GENERIC_LABELS = frozenset({"", "none", "adware", "malware", "ransomware", "trojan", "botnet", "unknown", "listed"})

_HEX = {"ja3": 32, "ja3s": 32, "cert_sha1": 40, "sha256": 64}
_JA4 = re.compile(r"^[a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}$")
_HOST = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$")
KINDS = ("ja3", "ja3s", "ja4", "cert_sha1", "domain", "sha256")


@dataclass
class Entries:
    """What one list holds: address ranges (matched by FeedIndex) and exact values by kind."""
    networks: list[tuple[Any, str]] = field(default_factory=list)
    values: dict[str, dict[str, str]] = field(default_factory=dict)
    index: Any = None  # the address index, built once per parsed copy (threat_feeds fills it)

    def __len__(self) -> int:
        return len(self.networks) + sum(len(v) for v in self.values.values())

    def put(self, kind: str, value: str, label: str) -> None:
        self.values.setdefault(kind, {}).setdefault(value, label)


def _rows(text: str):
    for line in str(text).splitlines():
        if not line or line.startswith("#") or len(line) > MAX_LINE:
            continue
        try:
            yield next(csv.reader([line], skipinitialspace=True))
        except (csv.Error, StopIteration):
            continue


def _hex(value: str, length: int) -> str | None:
    value = value.strip().lower()
    return value if len(value) == length and all(c in "0123456789abcdef" for c in value) else None


def hostname(value: str) -> str | None:
    """A lower-case host name with at least two labels, or None (addresses, bare suffixes and junk)."""
    name = str(value).strip().lower().rstrip(".")
    if not name or len(name) > 253 or not _HOST.match(name):
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        return name


def _address(value: str) -> Any:
    """'1.2.3.4:80', '[2001:db8::1]:443' or a bare address, as a single-host network."""
    host = value.strip()
    if host.startswith("["):
        host = host[1:].partition("]")[0]
    elif host.count(":") == 1:
        host = host.partition(":")[0]
    return ipaddress.ip_network(ipaddress.ip_address(host))


def _port(value: str) -> str:
    port = value.rpartition("]:")[2] if value.startswith("[") else value.partition(":")[2] if value.count(":") == 1 else ""
    return port if port.isdigit() else ""


def parse_sslbl_ja3(text: str) -> Entries:
    """ja3_md5,Firstseen,Lastseen,Listingreason"""
    entries = Entries()
    for row in _rows(text):
        ja3 = _hex(row[0], 32) if row else None
        if ja3:
            entries.put("ja3", ja3, (row[3].strip() if len(row) > 3 else "") or "listed")
    return entries


def parse_sslbl_certs(text: str) -> Entries:
    """Listingdate,SHA1,Listingreason"""
    entries = Entries()
    for row in _rows(text):
        sha1 = _hex(row[1], 40) if len(row) > 1 else None
        if sha1:
            entries.put("cert_sha1", sha1, (row[2].strip() if len(row) > 2 else "") or "listed")
    return entries


def parse_threatfox(text: str) -> Entries:
    """first_seen,ioc_id,ioc_value,ioc_type,threat_type,fk_malware,malware_alias,malware_printable,last_seen,confidence,..."""
    entries = Entries()
    for row in _rows(text):
        if len(row) < 10:
            continue
        try:
            if int(row[9]) < MIN_CONFIDENCE:
                continue
        except ValueError:
            continue
        value, kind = row[2].strip(), row[3].strip()
        what = f"{row[7].strip() or row[5].strip() or 'listed'} {row[4].strip()}".strip()
        try:
            if kind == "ip:port":
                port = _port(value)
                entries.networks.append((_address(value), f"{what}, port {port}" if port else what))
            elif kind == "domain":
                name = hostname(value)
                if name and name not in SHARED_PARENTS:
                    entries.put("domain", name, what)
            elif kind == "sha256_hash":
                sha256 = _hex(value, 64)
                if sha256:
                    entries.put("sha256", sha256, what)
        except ValueError:
            continue
    return entries


def parse_urlhaus(text: str) -> Entries:
    """id,dateadded,url,url_status,last_online,threat,tags,... Only hosts that are addresses: 21,000 of the listed URLs sit on github.com."""
    entries = Entries()
    for row in _rows(text):
        if len(row) < 7:
            continue
        try:
            host = urlsplit(row[2]).hostname
            if not host:
                continue
            network = ipaddress.ip_network(ipaddress.ip_address(host))
        except ValueError:
            continue
        tags = row[6].strip()
        entries.networks.append((network, row[5].strip() + (f", {tags}" if tags and tags != "None" else "")))
    return entries


def parse_custom(text: str) -> Entries:
    """The operator's own file, one 'type,value,label' per line; types: ja3, ja3s, ja4, cert_sha1, domain, sha256, ip."""
    entries = Entries()
    for row in _rows(text):
        if len(row) < 2:
            continue
        kind, value, label = row[0].strip().lower(), row[1].strip(), (row[2].strip() if len(row) > 2 else "") or "listed"
        try:
            if kind in _HEX:
                value = _hex(value, _HEX[kind])
            elif kind == "ja4":
                value = value.lower() if _JA4.match(value.lower()) else None
            elif kind == "domain":
                value = hostname(value)
            elif kind == "ip":
                network = ipaddress.ip_network(value, strict=False)
                if network.prefixlen >= 3:  # never accept "match nearly everything"
                    entries.networks.append((network, label))
                continue
            else:
                continue
        except ValueError:
            continue
        if value:
            entries.put(kind, value, label)
    return entries


class Indicators:
    """Exact-value lookups over every loaded list. Earlier sources win when two list the same value."""

    def __init__(self, loaded: list[tuple[dict[str, Any], Entries]]) -> None:
        self.sources = [meta for meta, _entries in loaded]
        self._values: dict[str, dict[str, tuple[str, str]]] = {kind: {} for kind in KINDS}
        for meta, entries in loaded:
            for kind, table in entries.values.items():
                target = self._values.setdefault(kind, {})
                for value, label in table.items():
                    target.setdefault(value, (meta["name"], label))

    def lookup(self, kind: str, value: Any) -> tuple[str, str] | None:
        return self._values.get(kind, {}).get(value.strip().lower()) if isinstance(value, str) and len(value) <= 128 else None

    def lookup_domain(self, name: Any) -> tuple[str, str, str] | None:
        """(listed name, source, label) for a listed name or any subdomain of one."""
        host = hostname(name) if isinstance(name, str) else None
        if host is None:
            return None
        labels, table = host.split("."), self._values["domain"]
        for start in range(len(labels) - 1):
            found = table.get(".".join(labels[start:]))
            if found:
                return (".".join(labels[start:]), *found)
        return None

    def __bool__(self) -> bool:
        return any(self._values.values())
