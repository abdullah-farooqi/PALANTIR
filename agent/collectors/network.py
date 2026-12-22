from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from typing import Any

import psutil

import agent_config
from collectors import kernel_stats
from common import _host_net_file, _parse_proc_net_dev, _read_first_line, _status_data
from samplers import _RATE_SAMPLER


def _interface_details() -> dict[str, dict[str, Any]]:
    """Link state, speed, MTU, MAC, wired/wireless/virtual kind and IP addresses per interface."""
    details: dict[str, dict[str, Any]] = {}
    base = agent_config.HOST_SYS / "class/net"
    try:
        names = sorted(item.name for item in base.iterdir())
    except OSError:
        return details
    try:
        addresses = psutil.net_if_addrs()
    except (OSError, RuntimeError):
        addresses = {}
    for name in names:
        link = base / name
        speed = _read_first_line(link / "speed", 16)
        mtu = _read_first_line(link / "mtu", 16)
        real = os.path.realpath(link)
        if name == "lo":
            kind = "loopback"
        elif (link / "wireless").exists() or (link / "phy80211").exists():
            kind = "wireless"
        elif "/devices/virtual/" in real:
            kind = "virtual"
        else:
            kind = "ethernet"
        details[name] = {
            "state": _read_first_line(link / "operstate", 32),
            "speed_mbps": int(speed) if speed and speed.lstrip("-").isdigit() and int(speed) > 0 else None,
            "mtu": int(mtu) if mtu and mtu.isdigit() else None,
            "mac": _read_first_line(link / "address", 32),
            "kind": kind,
            "addresses": [{"family": "ipv6" if item.family == socket.AF_INET6 else "ipv4", "address": item.address.split("%")[0], "netmask": item.netmask}
                          for item in addresses.get(name, []) if item.family in (socket.AF_INET, socket.AF_INET6)],
        }
    return details


def collect_network() -> dict[str, Any]:
    interfaces = _parse_proc_net_dev()
    if not interfaces:
        try:
            for name, counters in psutil.net_io_counters(pernic=True, nowrap=True).items():
                interfaces[name] = {
                    "bytes_sent": counters.bytes_sent,
                    "bytes_recv": counters.bytes_recv,
                    "packets_sent": counters.packets_sent,
                    "packets_recv": counters.packets_recv,
                    "errors_in": counters.errin,
                    "errors_out": counters.errout,
                    "drops_in": counters.dropin,
                    "drops_out": counters.dropout,
                }
        except (OSError, RuntimeError):
            pass
    rates = _RATE_SAMPLER.network_rates()
    details = _interface_details()
    for name, counters in interfaces.items():
        counters.update(rates.get(name, {}))  # rx/tx_bytes_per_sec, rx/tx_packets_per_sec when measured
        counters.update(details.get(name, {}))
    protocols = {}
    pending_headers: dict[str, list[str]] = {}
    for line in _host_net_file("snmp").splitlines():
        fields = line.split()
        if len(fields) > 1 and fields[0].endswith(":"):
            protocol = fields[0][:-1]
            columns = fields[1:]
            if protocol not in pending_headers:
                pending_headers[protocol] = columns
                continue
            names = pending_headers.pop(protocol)
            protocols[protocol] = {
                name: int(value) if value.lstrip("-").isdigit() else value
                for name, value in zip(names, columns)
            }
    return _status_data(
        {"interfaces": interfaces, "protocol_counters": protocols, "firewall": _firewall_state(), **kernel_stats.network_stats()},
        "available" if interfaces else "partial",
    )


def _firewall_state_uncached() -> dict[str, Any]:
    # Report rules only when the host's nft binary and network namespace are usable.
    nft = shutil.which("nft")
    nsenter = shutil.which("nsenter")
    host_net = agent_config.HOST_PROC / "1/ns/net"
    try:
        host_net_namespace_available = host_net.exists()
        # Under --net=host nft can read the rules directly; nsenter would need CAP_SYS_ADMIN.
        inside_host_net = os.stat("/proc/self/ns/net").st_ino == os.stat(host_net).st_ino
    except OSError:
        # Container proc mounts can hide namespace links or deny stat access.
        # Capability discovery should report that limitation instead of failing.
        host_net_namespace_available = inside_host_net = False
    if not nft or not host_net_namespace_available or not (inside_host_net or nsenter):
        return {"status": "unavailable", "reason": "nftables or host network namespace is unavailable or inaccessible"}
    command = [nft, "-j", "list", "ruleset"]
    try:
        result = subprocess.run(
            command if inside_host_net else [nsenter, f"--net={host_net}", *command],
            capture_output=True, text=True, timeout=3, check=False,
        )
        if result.returncode:
            return {"status": "permission_denied", "reason": result.stderr.strip()[:300]}
        return {"status": "available", "ruleset": json.loads(result.stdout)}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return {"status": "unavailable", "reason": str(exc)[:300]}


_FIREWALL_CACHE: dict[str, Any] = {"at": 0.0, "value": None}


_FIREWALL_TTL_SECONDS = 300.0


def _firewall_state() -> dict[str, Any]:
    # `nft list ruleset` is comparatively expensive; the ruleset rarely changes, so reuse it for a few minutes.
    now = time.monotonic()
    if _FIREWALL_CACHE["value"] is not None and now - _FIREWALL_CACHE["at"] < _FIREWALL_TTL_SECONDS:
        return _FIREWALL_CACHE["value"]
    value = _firewall_state_uncached()
    _FIREWALL_CACHE.update(at=now, value=value)
    return value
