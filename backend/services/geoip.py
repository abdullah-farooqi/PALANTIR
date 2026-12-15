"""Country and network owner of public addresses, read from MaxMind's free GeoLite2 files on this server.

Off until GEOIP_ACCOUNT_ID and GEOIP_LICENSE_KEY are set (a free MaxMind account). Addresses are looked up in the local
files and never sent anywhere; the result is added when a page is read and never stored.
"""
from __future__ import annotations

import io
import ipaddress
import logging
import os
import tarfile
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx

try:
    import maxminddb
except ImportError:  # shortcut: a checkout without the library runs with lookups off
    maxminddb = None

from core.config import settings
from services.threat_feeds import feed_dir

logger = logging.getLogger(__name__)

COUNTRY, ASN = "GeoLite2-Country", "GeoLite2-ASN"
URL = "https://download.maxmind.com/geoip/databases/{edition}/download?suffix=tar.gz"
REFRESH_AFTER_SECONDS = 24 * 3600  # MaxMind updates twice a week and limits downloads per day
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_DOWNLOAD_SECONDS = 120
SEPARATOR = " · "


def enabled() -> bool:
    return bool(settings.GEOIP_ACCOUNT_ID and settings.GEOIP_LICENSE_KEY and maxminddb is not None)


def db_file(edition: str) -> Path:
    return feed_dir() / "geoip" / f"{edition}.mmdb"


@lru_cache(maxsize=4)
def _open(path: str, changed_ns: int) -> Any:  # shortcut: a replaced file leaves its old reader to be collected, twice a week at most
    return maxminddb.open_database(path)


def _reader(edition: str) -> Any | None:
    path = db_file(edition)
    try:
        return _open(str(path), path.stat().st_mtime_ns) if maxminddb is not None else None
    except (OSError, ValueError, maxminddb.InvalidDatabaseError):
        return None


def lookup(address: str | None) -> str | None:
    """"US · AS15169 GOOGLE" for a public address, or None for a private one, a bad one, or when nothing is loaded."""
    try:
        ip = ipaddress.ip_address(str(address))
    except ValueError:
        return None
    if not ip.is_global:
        return None
    parts: list[str] = []
    try:
        if (country := _reader(COUNTRY)) is not None:
            record = country.get(str(ip)) or {}
            code = (record.get("country") or record.get("registered_country") or {}).get("iso_code")
            if code:
                parts.append(str(code)[:2])
        if (network := _reader(ASN)) is not None:
            record = network.get(str(ip)) or {}
            if record.get("autonomous_system_number"):
                parts.append(f"AS{record['autonomous_system_number']} {record.get('autonomous_system_organization') or ''}".strip()[:64])
    except (ValueError, maxminddb.InvalidDatabaseError):
        return None
    return SEPARATOR.join(parts) or None


def annotate(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add client_geo and server_geo to connection rows. Nothing is added when lookups are off."""
    if enabled():
        for item in items:
            item["client_geo"], item["server_geo"] = lookup(item.get("client_ip")), lookup(item.get("server_ip"))
    return items


def _download(edition: str) -> bytes:
    """The archive for one edition. The account key goes to MaxMind only: the redirect to its file host carries none."""
    auth = (settings.GEOIP_ACCOUNT_ID, settings.GEOIP_LICENSE_KEY)
    started = time.monotonic()
    with httpx.Client(timeout=30.0, follow_redirects=False, headers={"User-Agent": "palantir-geoip"}) as client:
        response = client.get(URL.format(edition=edition), auth=auth)
        if response.is_redirect:
            target = response.headers["location"]
            if not target.startswith("https://"):
                raise ValueError("redirected to a page that is not https")
            body = b""
            with client.stream("GET", target) as final:
                if final.status_code != 200:
                    raise ValueError(f"HTTP {final.status_code}")
                for chunk in final.iter_bytes():
                    body += chunk
                    if len(body) > MAX_ARCHIVE_BYTES or time.monotonic() - started > MAX_DOWNLOAD_SECONDS:
                        raise ValueError("download too large or too slow")
            return body
        raise ValueError(f"HTTP {response.status_code}")


def _install(edition: str, archive: bytes) -> None:
    """Unpack the .mmdb in memory, check it opens as the right kind of database, then replace the old file in one step."""
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        member = next((m for m in tar if m.isfile() and m.name.endswith(".mmdb") and m.size <= MAX_ARCHIVE_BYTES), None)
        if member is None:
            raise ValueError("no database in the archive")
        data = tar.extractfile(member).read()
    destination = db_file(edition)
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".partial")
    partial.write_bytes(data)
    try:
        with maxminddb.open_database(str(partial)) as reader:
            if edition.split("-")[1] not in reader.metadata().database_type:
                raise ValueError("not the database that was asked for")
        os.replace(partial, destination)
    finally:
        partial.unlink(missing_ok=True)


def refresh() -> str:
    """Fetch each file when ours is over a day old. A failed download leaves the last good file in place."""
    if not enabled():
        return "disabled"
    outcome = "current"
    for edition in (COUNTRY, ASN):
        path = db_file(edition)
        if path.is_file() and time.time() - path.stat().st_mtime < REFRESH_AFTER_SECONDS:
            continue
        try:
            _install(edition, _download(edition))
            outcome = "updated"
        except Exception as exc:  # never include the key: httpx errors carry the URL, not the credentials
            logger.warning("GeoIP %s not updated, keeping the previous copy: %s", edition, str(exc)[:300])
            outcome = "failed"
    return outcome
