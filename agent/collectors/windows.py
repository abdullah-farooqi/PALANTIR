"""Readers for Windows. Importable everywhere: winreg is only touched when a value is read.

Every external command has a fixed argument list (nothing read from the host is put into it) and a time limit.
This module imports no other collector, so any of them can import it.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time
from collections import Counter
from typing import Any, Callable

import psutil

_CRYPTOGRAPHY_KEY = r"SOFTWARE\Microsoft\Cryptography"
_CURRENT_VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
_BIOS_KEY = r"HARDWARE\DESCRIPTION\System\BIOS"
_CPU_KEY = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
_SESSION_MANAGER = r"SYSTEM\CurrentControlSet\Control\Session Manager"
_REBOOT_KEYS = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
)
_COMMAND_TIMEOUT_SECONDS = 3  # under the 4 s a category may take
_BACKGROUND_TIMEOUT_SECONDS = 20  # PowerShell, which nothing waits for
_MAX_OUTPUT_CHARS = 1_000_000
_MAX_SERVICES = 3000  # a terminal server has many per-user services


# --- registry ---------------------------------------------------------------------------------------------------------

def _registry_value(path: str, name: str) -> object | None:
    """One value under HKEY_LOCAL_MACHINE (the 64-bit view), or None when it is not there or cannot be read."""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return winreg.QueryValueEx(key, name)[0]
    except (ImportError, OSError):
        return None


def _registry_key_exists(path: str) -> bool | None:
    """True, False, or None when we are not allowed to look."""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
            return True
    except FileNotFoundError:
        return False
    except (ImportError, OSError):
        return None


def _text(path: str, name: str, limit: int = 128) -> str:
    return " ".join(str(_registry_value(path, name) or "").split())[:limit]


# --- commands ---------------------------------------------------------------------------------------------------------

def _system32(*parts: str) -> str:
    # A full path: a bare name would also be looked for in the current folder.
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", *parts)


def _run(argv: list[str], timeout: float) -> str | None:
    """The command's output, or None when it is missing, fails or takes too long."""
    try:
        done = subprocess.run(argv, capture_output=True, timeout=timeout, check=False,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode:
        return None
    return done.stdout.decode("utf-8", errors="replace")[:_MAX_OUTPUT_CHARS]


def _powershell_rows(script: str) -> list[dict[str, Any]] | None:
    """Run one of the fixed scripts below and read its ConvertTo-Json output, or None."""
    out = _run([_system32("WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command",
                f"[Console]::OutputEncoding=[Text.Encoding]::UTF8; {script} | ConvertTo-Json -Compress"],
               _BACKGROUND_TIMEOUT_SECONDS)
    try:
        found = json.loads(out.strip().lstrip("\ufeff")) if out else None
    except (ValueError, RecursionError):
        return None
    rows = [found] if isinstance(found, dict) else found
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else None


class _Slow:
    """A reading that takes seconds: taken in the background, reused for `ttl` seconds, never waited for."""

    def __init__(self, read: Callable[[], Any], ttl: float, keep_last: bool = False) -> None:
        self._read, self._ttl, self._keep_last = read, ttl, keep_last  # keep_last: for what does not change by failing to be read
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._value, self._at, self._thread = None, None, None

    def get(self) -> tuple[bool, Any]:
        """(has any attempt finished, its answer)."""
        with self._lock:
            running = self._thread is not None and self._thread.is_alive()
            if not running and (self._at is None or time.monotonic() - self._at >= self._ttl):
                self._thread = threading.Thread(target=self._refresh, name="palantir-windows", daemon=True)
                self._thread.start()
            return self._at is not None, self._value

    def _refresh(self) -> None:
        try:
            value = self._read()
        except Exception:  # a background reading that fails is "unavailable", not a dead thread and a retry storm
            value = None
        with self._lock:
            if value is None and self._keep_last:
                value = self._value
            self._value, self._at = value, time.monotonic()


# --- critical processes -----------------------------------------------------------------------------------------------

# Windows stops with a blue screen, or logs everybody out, when one of these ends. Compared without ".exe", any case.
# psutil says "MemCompression" where Task Manager says "Memory Compression".
CRITICAL_NAMES = frozenset({"system idle process", "system", "registry", "memcompression", "memory compression",
                            "secure system", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso",
                            "svchost", "palantir-collector"})


def is_protected(pid: int | None, name: str | None) -> bool:
    """What the process list marks as not to be ended. The terminate route refuses these, and the collector's parents."""
    if pid in (0, 4) or pid == os.getpid() or not name:  # a name that cannot be read is most likely protected
        return True
    return name.lower().removesuffix(".exe") in CRITICAL_NAMES


# --- identity and system ----------------------------------------------------------------------------------------------

def machine_id() -> str | None:
    """Windows' own installation id. The network card's address, the other candidate, changes with adapters."""
    value = str(_registry_value(_CRYPTOGRAPHY_KEY, "MachineGuid") or "").strip().lower()
    return value if 16 <= len(value) <= 128 else None


def hostname() -> str:
    return socket.gethostname()


def _build() -> str | None:
    build = _text(_CURRENT_VERSION, "CurrentBuildNumber", 16)
    if not build.isdigit():
        return None
    revision = _registry_value(_CURRENT_VERSION, "UBR")
    return f"{build}.{revision}" if isinstance(revision, int) else build


def os_release() -> dict[str, str]:
    """The keys of Linux's /etc/os-release, filled from the registry."""
    product, build = _text(_CURRENT_VERSION, "ProductName"), _build()
    if not product or not build:
        return {"ID": "windows", "NAME": "Windows"}
    number = int(build.split(".")[0])
    words = product.split()
    if "Server" in words:
        major = next((word for word in words if word.isdigit()), "")
    else:
        major = "11" if number >= 22000 else "10"
        product = product.replace("Windows 10", f"Windows {major}")  # the registry never stopped saying 10
    release = {"ID": "windows", "NAME": "Windows", "PRETTY_NAME": f"{product} (build {build})", "BUILD_ID": build}
    if major:
        release["VERSION_ID"] = major
    if version := _text(_CURRENT_VERSION, "DisplayVersion", 16):
        release["VERSION"] = version
    return release


def kernel() -> str | None:
    build = _build()
    major = _registry_value(_CURRENT_VERSION, "CurrentMajorVersionNumber")
    minor = _registry_value(_CURRENT_VERSION, "CurrentMinorVersionNumber")
    return f"{major}.{minor}.{build}" if build and isinstance(major, int) and isinstance(minor, int) else None


def cpu_model() -> str | None:
    return _text(_CPU_KEY, "ProcessorNameString") or None


def bios_labels() -> tuple[str | None, str | None]:
    return _text(_BIOS_KEY, "SystemManufacturer") or None, _text(_BIOS_KEY, "SystemProductName") or None


def uptime_seconds() -> float | None:
    try:
        return round(max(0.0, time.time() - psutil.boot_time()), 1)
    except (psutil.Error, OSError):
        return None


def batteries() -> list[dict[str, Any]]:
    read = getattr(psutil, "sensors_battery", None)
    try:
        battery = read() if read else None
    except (psutil.Error, OSError, RuntimeError):
        battery = None
    if battery is None:
        return []
    status = "Full" if battery.power_plugged and battery.percent >= 99.5 else "Charging" if battery.power_plugged else "Discharging"
    return [{"name": "battery", "percent": int(round(battery.percent)), "status": status}]


def reboot_required() -> bool | None:
    found = [_registry_key_exists(path) for path in _REBOOT_KEYS]
    pending = _registry_value(_SESSION_MANAGER, "PendingFileRenameOperations")
    if pending or any(answer is True for answer in found):
        return True
    return None if None in found else False


# --- cloud labels -----------------------------------------------------------------------------------------------------

_CHASSIS_TAG = {"value": ""}


def read_dmi() -> dict[str, str]:
    """The names collectors.identity reads from /sys/class/dmi/id on Linux."""
    values = {"sys_vendor": "SystemManufacturer", "product_name": "SystemProductName",
              "product_version": "SystemVersion", "bios_vendor": "BIOSVendor"}
    found = {name: _text(_BIOS_KEY, value) for name, value in values.items()}
    return {**found, "board_asset_tag": "", "chassis_asset_tag": _CHASSIS_TAG["value"]}


def refresh_chassis_tag() -> None:
    """Azure marks its machines only here, and only PowerShell can read it. Called from the background refresher."""
    rows = _powershell_rows("Get-CimInstance Win32_SystemEnclosure | Select-Object SMBIOSAssetTag")
    if rows:
        _CHASSIS_TAG["value"] = str(rows[0].get("SMBIOSAssetTag") or "")[:128]


# --- clock ------------------------------------------------------------------------------------------------------------

def time_sync() -> dict[str, Any]:
    """`w32tm /query /status`, read by line position: the labels are translated, the order and numbers are not."""
    out = _run([_system32("w32tm.exe"), "/query", "/status"], _COMMAND_TIMEOUT_SECONDS)
    values = [line.partition(":")[2].strip() for line in (out or "").splitlines() if ":" in line]
    if len(values) < 6 or not values[0][:1].isdigit():
        return {"status": "unsupported", "reason": "The Windows Time service did not answer w32tm (it may be stopped)."}
    # Leap indicator 3 = not synchronised. "LOCL" (0x4C4F434C) = running free on the board's own clock.
    synchronized = values[0][0] != "3" and not values[5].upper().startswith("0X4C4F434C")
    return {"status": "available", "synchronized": synchronized, "ntp_enabled": None, "source": "w32tm"}


# --- disks ------------------------------------------------------------------------------------------------------------

_REMOVABLE_BUSES = {"usb", "sd", "mmc", "7", "12", "13"}  # Get-PhysicalDisk gives names or their numbers
_VIRTUAL_BUSES = {"virtual", "file backed virtual", "14", "15"}


def _read_disks() -> list[dict[str, Any]] | None:
    rows = _powershell_rows("Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,Size,MediaType,BusType")
    if rows is None:
        return None
    devices = []
    for row in rows[:128]:
        number = str(row.get("DeviceId") or "")
        if not number.isdigit():
            continue
        media, bus, size = str(row.get("MediaType")).lower(), str(row.get("BusType")).lower(), row.get("Size")
        devices.append({
            "name": f"PhysicalDrive{number}",  # the name psutil's disk counters use
            "size_bytes": size if isinstance(size, int) and size >= 0 else None,
            "rotational": True if media in {"hdd", "3"} else False if media in {"ssd", "4"} else None,
            "removable": bus in _REMOVABLE_BUSES,
            "model": " ".join(str(row.get("FriendlyName") or "").split())[:128] or None,
            "kind": "nvme" if bus in {"nvme", "17"} else "virtual" if bus in _VIRTUAL_BUSES else "disk",
        })
    return devices


_DISKS = _Slow(_read_disks, 300, keep_last=True)


def block_devices() -> list[dict[str, Any]]:
    _, devices = _DISKS.get()
    return devices or []


# --- network ----------------------------------------------------------------------------------------------------------

# The DWORD positions in MIB_TCPSTATS, MIB_UDPSTATS and MIB_IPSTATS, under the names /proc/net/snmp uses.
_PROTOCOL_TABLES = {
    "Tcp": ("GetTcpStatisticsEx", {"ActiveOpens": 4, "PassiveOpens": 5, "AttemptFails": 6, "EstabResets": 7, "CurrEstab": 8,
                                   "InSegs": 9, "OutSegs": 10, "RetransSegs": 11, "InErrs": 12, "OutRsts": 13}),
    "Udp": ("GetUdpStatisticsEx", {"InDatagrams": 0, "NoPorts": 1, "InErrors": 2, "OutDatagrams": 3}),
    "Ip": ("GetIpStatisticsEx", {"InReceives": 2, "InHdrErrors": 3, "InAddrErrors": 4, "InDiscards": 7, "InDelivers": 8,
                                 "OutRequests": 9, "OutDiscards": 11, "OutNoRoutes": 12, "ReasmFails": 16, "FragFails": 18}),
}


def _statistics(function: str, family: int) -> list[int] | None:
    """One table from the IP Helper library: plain numbers, the same in every display language."""
    try:
        import ctypes

        table = (ctypes.c_uint32 * 64)()  # larger than any of the three
        failed = getattr(ctypes.windll.iphlpapi, function)(ctypes.byref(table), family)
    except (AttributeError, OSError):
        return None
    return None if failed else list(table)


def protocol_counters() -> dict[str, dict[str, int]]:
    """IPv4 and IPv6 added together, as Linux counts TCP. 32-bit counters: they wrap on a busy, long-running host."""
    counters = {}
    for protocol, (function, columns) in _PROTOCOL_TABLES.items():
        tables = [table for table in (_statistics(function, 2), _statistics(function, 23)) if table]
        if tables:
            counters[protocol] = {name: sum(table[index] for table in tables) for name, index in columns.items()}
    return counters


# --- the firewall and adapters ----------------------------------------------------------------------------------------

_ACTIONS = {0: "not_configured", 2: "allow", 4: "block"}


def _read_firewall() -> list[dict[str, Any]] | None:
    # ActiveStore is what is in force, Group Policy included; the default store is only what was set on this machine.
    rows = _powershell_rows("Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction")
    if not rows:
        return None
    return [{"name": str(row.get("Name") or "")[:32], "enabled": {0: False, 1: True}.get(row.get("Enabled")),
             "default_inbound": _ACTIONS.get(row.get("DefaultInboundAction")),
             "default_outbound": _ACTIONS.get(row.get("DefaultOutboundAction"))} for row in rows[:8]]


def _read_adapters() -> dict[str, str] | None:
    rows = _powershell_rows("Get-NetAdapter | Select-Object Name,HardwareInterface,NdisPhysicalMedium")
    if rows is None:
        return None
    kinds = {}
    for row in rows[:256]:
        physical = "wireless" if row.get("NdisPhysicalMedium") in (1, 9) else "ethernet"
        kinds[str(row.get("Name") or "")] = physical if row.get("HardwareInterface") is True else "virtual"
    return kinds


_FIREWALL = _Slow(_read_firewall, 300)
_ADAPTERS = _Slow(_read_adapters, 300)


def firewall_state() -> dict[str, Any]:
    done, profiles = _FIREWALL.get()
    if profiles:
        return {"status": "available", "ruleset": {"profiles": profiles}}
    reason = "Get-NetFirewallProfile did not answer." if done else "The firewall profiles are still being read."
    return {"status": "unavailable", "reason": reason}


def interface_details() -> dict[str, dict[str, Any]]:
    try:
        stats, addresses = psutil.net_if_stats(), psutil.net_if_addrs()
    except (psutil.Error, OSError, RuntimeError):
        return {}
    _, kinds = _ADAPTERS.get()
    details = {}
    for name, item in stats.items():
        found = addresses.get(name, [])
        mac = next((a.address for a in found if a.family == psutil.AF_LINK and a.address), None)
        if name.startswith("Loopback"):
            kind = "loopback"
        else:
            # An interface Get-NetAdapter does not list is a hidden or software one. None = not known yet.
            kind = kinds.get(name, "virtual") if kinds is not None else None
        details[name] = {
            "state": "up" if item.isup else "down",
            "speed_mbps": item.speed or None,
            "mtu": item.mtu or None,
            "mac": mac.replace("-", ":").lower() if mac else None,
            "kind": kind,
            "addresses": [{"family": "ipv6" if a.family == socket.AF_INET6 else "ipv4",
                           "address": a.address.split("%")[0], "netmask": a.netmask}
                          for a in found if a.family in (socket.AF_INET, socket.AF_INET6)],
        }
    return details


def socket_counts() -> dict[str, Any]:
    """The numbers /proc/net/sockstat gives on Linux, counted from the socket table."""
    try:
        found = psutil.net_connections("inet")
    except (psutil.AccessDenied, OSError):
        return {"status": "unsupported", "reason": "The socket table could not be read."}
    counts: Counter[tuple[str, str]] = Counter()
    for item in found:
        six = "6" if item.family == socket.AF_INET6 else ""
        if item.type != socket.SOCK_STREAM:
            counts["udp", six] += 1
        elif item.status == "TIME_WAIT":
            counts["time_wait", ""] += 1
        else:
            counts["tcp", six] += 1
    return {"status": "available", "used": len(found),
            "tcp": {"inuse": counts["tcp", ""], "orphan": None, "time_wait": counts["time_wait", ""], "allocated": None},
            "udp_inuse": counts["udp", ""], "tcp6_inuse": counts["tcp", "6"], "udp6_inuse": counts["udp", "6"]}


# --- services ---------------------------------------------------------------------------------------------------------

_ACTIVE = {"running": "active", "stopped": "inactive", "paused": "inactive", "start_pending": "activating",
           "continue_pending": "activating", "stop_pending": "deactivating", "pause_pending": "deactivating"}


def services() -> list[dict[str, str]] | None:
    """The Service Control Manager's list in the columns systemd gives, or None when it cannot be asked."""
    try:
        rows: list[dict[str, str]] = []
        for service in psutil.win_service_iter():
            if len(rows) >= _MAX_SERVICES:
                break
            try:
                name = str(service.name())[:256]
            except (psutil.Error, OSError):
                continue
            try:
                state, description = str(service.status()), str(service.display_name())[:256]
            except (psutil.Error, OSError):  # one service that refuses must not hide the others
                state, description = "unknown", ""
            try:
                start = str(service.start_type())  # automatic, manual or disabled
            except (psutil.Error, OSError):
                start = "unknown"
            rows.append({"unit": name, "load": "loaded", "active": _ACTIVE.get(state, "unknown"), "sub": state,
                         "description": description, "start": start})
        return rows
    except (psutil.Error, OSError, AttributeError):
        return None


def reset() -> None:
    """Forget everything remembered (tests)."""
    _FIREWALL.reset()
    _ADAPTERS.reset()
    _DISKS.reset()
    _CHASSIS_TAG["value"] = ""


# --- what Windows does not have ---------------------------------------------------------------------------------------

UNSUPPORTED = {
    "pressure": "Windows has no pressure stall information.",
    "file_handles": "Windows has no system-wide open file limit to report.",
    "entropy": "Windows does not report an entropy pool.",
    "conntrack": "Windows has no connection tracking table like Linux's.",
    "temperatures": "Windows offers no standard way to read temperature sensors.",
    "load_average": "Windows has no load average.",
    "raid": "RAID is not read on Windows.",
    "containers": "Containers are not collected on Windows yet.",
    "vms": "Virtual machines are not collected on Windows yet.",
}


def unsupported(name: str) -> dict[str, str]:
    return {"status": "unsupported", "reason": UNSUPPORTED[name]}
