"""Tell the master this host's current address, so DHCP, Wi-Fi or VPN changes don't lose it.

Off unless PALANTIR_MASTER_URL is set. The agent token is never transmitted: each
report is signed with it, and the master verifies the signature with its own copy.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import socket
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

INTERVAL_SECONDS = 60


def sign(token: str, machine_id: str, collector_url: str, timestamp: int) -> str:
    message = f"{machine_id}\n{collector_url}\n{timestamp}".encode()
    return hmac.new(token.encode(), message, hashlib.sha256).hexdigest()


def _source_address(host: str, port: int) -> str:
    family, _type, _proto, _name, target = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        probe.connect(target)
        return probe.getsockname()[0]


def local_address_towards(master_url: str) -> str:
    """The source address this host would use to reach the master. Sends no packet."""
    parts = urlsplit(master_url)
    address = _source_address(parts.hostname, parts.port or 443)
    if ipaddress.ip_address(address).is_loopback:
        # Master on this same machine: the route is loopback, which the master rejects.
        # Report the address the default route uses, which is what other machines see.
        return _source_address("192.0.2.1", 9)
    return address


def advertised_url(master_url: str, port: int, override: str = "") -> str:
    if override:
        return override.rstrip("/")
    address = local_address_towards(master_url)
    return f"http://[{address}]:{port}" if ":" in address else f"http://{address}:{port}"


def build_report(token: str, machine_id: str, collector_url: str, now: float | None = None) -> dict[str, Any]:
    timestamp = int(now if now is not None else time.time())
    return {
        "machine_id": machine_id,
        "collector_url": collector_url,
        "timestamp": timestamp,
        "signature": sign(token, machine_id, collector_url, timestamp),
    }


def run(stop: threading.Event, *, master_url: str, token: str, machine_id: Callable[[], str], port: int,
        override: str = "", ca_file: str = "", log: Callable[[str], None] = print) -> None:
    endpoint = f"{master_url.rstrip('/')}/api/v1/nodes/heartbeat"
    last_problem = None
    while not stop.is_set():
        try:
            report = build_report(token, machine_id(), advertised_url(master_url, port, override))
            response = httpx.post(endpoint, json=report, timeout=10.0, verify=ca_file or True)
            problem = None if response.status_code == 200 else f"master answered HTTP {response.status_code}"
        except Exception as exc:  # no network, DNS failure, master asleep: try again later
            problem = f"{type(exc).__name__}"
        if problem != last_problem:  # log changes only, not every minute
            log(f"[palantir-collector] heartbeat: {problem or 'delivered'}")
            last_problem = problem
        stop.wait(INTERVAL_SECONDS)


def start(**options: Any) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=run, args=(stop,), kwargs=options, name="palantir-heartbeat", daemon=True).start()
    return stop
