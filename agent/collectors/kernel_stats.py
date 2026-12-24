"""Small kernel readers a security reader wants: pressure stalls, open files, entropy, connection tracking, sockets, time sync.

Each reader returns {"status": "available", ...} or {"status": "unsupported", "reason": ...}. A file the kernel does not
provide is never turned into a zero, because "no pressure" and "no pressure data" mean different things to an analyst.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import agent_config
from collectors import windows
from common import _read_first_line

COMMAND_TIMEOUT_SECONDS = 2  # under the 4 s a category may take, so one stuck command cannot make it stale
TIME_SYNC_CACHE_SECONDS = 60
_PRESSURE_RESOURCES = ("cpu", "memory", "io")
_PRESSURE_FIELD = re.compile(r"(avg10|avg60|avg300|total)=([0-9.]+)")


def _unsupported(reason: str) -> dict[str, Any]:
    return {"status": "unsupported", "reason": reason}


def _read_int(path: Path) -> int | None:
    text = _read_first_line(path, 64)
    return int(text.strip()) if text and text.strip().isdigit() else None


def _parse_pressure(text: str) -> dict[str, dict[str, float | int]] | None:
    lines: dict[str, dict[str, float | int]] = {}
    for line in text.splitlines():
        kind, _, rest = line.partition(" ")
        if kind not in {"some", "full"}:
            continue
        fields = dict(_PRESSURE_FIELD.findall(rest))
        if {"avg10", "avg60", "avg300", "total"} <= fields.keys():
            lines[kind] = {"avg10": float(fields["avg10"]), "avg60": float(fields["avg60"]),
                           "avg300": float(fields["avg300"]), "total_us": int(float(fields["total"]))}
    return lines if "some" in lines else None


def read_pressure() -> dict[str, Any]:
    """Pressure stall information: the share of time tasks waited for cpu, memory or io (kernel 4.20+ with PSI enabled)."""
    found: dict[str, Any] = {}
    for resource in _PRESSURE_RESOURCES:
        try:
            parsed = _parse_pressure((agent_config.HOST_PROC / "pressure" / resource).read_text())
        except OSError:
            continue
        if parsed:
            found[resource] = parsed
    if not found:
        return _unsupported("This kernel does not expose /proc/pressure (it needs 4.20 or newer with PSI enabled).")
    return {"status": "available" if len(found) == len(_PRESSURE_RESOURCES) else "partial", **found}


def read_file_handles() -> dict[str, Any]:
    parts = (_read_first_line(agent_config.HOST_PROC / "sys/fs/file-nr", 128) or "").split()
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return _unsupported("/proc/sys/fs/file-nr is missing or unreadable.")
    allocated, unused, maximum = (int(part) for part in parts)
    return {"status": "available", "allocated": allocated, "unused": unused, "max": maximum}


def read_entropy() -> dict[str, Any]:
    bits = _read_int(agent_config.HOST_PROC / "sys/kernel/random/entropy_avail")
    return _unsupported("/proc/sys/kernel/random/entropy_avail is missing.") if bits is None else {"status": "available", "bits": bits}


def read_conntrack() -> dict[str, Any]:
    base = agent_config.HOST_PROC / "sys/net/netfilter"
    count, maximum = _read_int(base / "nf_conntrack_count"), _read_int(base / "nf_conntrack_max")
    if count is None or maximum is None:
        return _unsupported("The nf_conntrack module is not loaded, so there is no connection tracking table.")
    return {"status": "available", "count": count, "max": maximum, "percent": round(count / maximum * 100, 2) if maximum else None}


def _sockstat_line(text: str, label: str) -> dict[str, int]:
    for line in text.splitlines():
        name, _, rest = line.partition(":")
        if name == label:
            words = rest.split()
            return {words[i]: int(words[i + 1]) for i in range(0, len(words) - 1, 2) if words[i + 1].isdigit()}
    return {}


def read_sockstat() -> dict[str, Any]:
    try:
        v4 = (agent_config.HOST_PROC / "net/sockstat").read_text()
    except OSError:
        return _unsupported("/proc/net/sockstat is missing.")
    try:
        v6 = (agent_config.HOST_PROC / "net/sockstat6").read_text()
    except OSError:
        v6 = ""  # IPv6 can be switched off; that is not a failure of the v4 numbers
    tcp = _sockstat_line(v4, "TCP")
    return {
        "status": "available",
        "used": _sockstat_line(v4, "sockets").get("used"),
        "tcp": {"inuse": tcp.get("inuse"), "orphan": tcp.get("orphan"), "time_wait": tcp.get("tw"), "allocated": tcp.get("alloc")},
        "udp_inuse": _sockstat_line(v4, "UDP").get("inuse"),
        "tcp6_inuse": _sockstat_line(v6, "TCP6").get("inuse"),
        "udp6_inuse": _sockstat_line(v6, "UDP6").get("inuse"),
    }


_time_sync_cache: tuple[float, dict[str, Any]] | None = None  # one host, one clock: cleared only by tests


def read_time_sync() -> dict[str, Any]:
    """The clock state, asked of the host once a minute: it does not change faster, and a stuck timedated must not
    slow every refresh of the system category."""
    global _time_sync_cache
    now = time.monotonic()
    if _time_sync_cache is None or now - _time_sync_cache[0] >= TIME_SYNC_CACHE_SECONDS:
        _time_sync_cache = (now, _read_time_sync())
    return dict(_time_sync_cache[1])


def _read_time_sync() -> dict[str, Any]:
    """Is the clock disciplined? Log timestamps from an unsynchronised host cannot be lined up with other hosts'."""
    if agent_config.WINDOWS:
        return windows.time_sync()
    tool = shutil.which("timedatectl")
    if tool:
        try:
            result = subprocess.run([tool, "show", "-p", "NTP", "-p", "NTPSynchronized"], capture_output=True, text=True,
                                    timeout=COMMAND_TIMEOUT_SECONDS, check=False)
        except (OSError, subprocess.TimeoutExpired):
            result = None
        values = dict(line.split("=", 1) for line in (result.stdout.splitlines() if result else []) if "=" in line)
        if "NTPSynchronized" in values:
            return {"status": "available", "synchronized": values["NTPSynchronized"] == "yes",
                    "ntp_enabled": values.get("NTP") == "yes", "source": "timedatectl"}
    if (agent_config.HOST_ROOT / "run/systemd/timesync/synchronized").exists():
        return {"status": "available", "synchronized": True, "ntp_enabled": None, "source": "systemd-timesyncd marker"}
    return _unsupported("timedatectl is not available and systemd-timesyncd has not marked the clock synchronised.")


def system_stats() -> dict[str, Any]:
    if agent_config.WINDOWS:
        return {**{name: windows.unsupported(name) for name in ("pressure", "file_handles", "entropy")},
                "time_sync": read_time_sync()}
    return {"pressure": read_pressure(), "file_handles": read_file_handles(), "entropy": read_entropy(), "time_sync": read_time_sync()}


def network_stats() -> dict[str, Any]:
    if agent_config.WINDOWS:
        return {"conntrack": windows.unsupported("conntrack"), "sockets": windows.socket_counts()}
    return {"conntrack": read_conntrack(), "sockets": read_sockstat()}
