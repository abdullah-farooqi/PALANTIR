from __future__ import annotations

import platform
import re
import shutil
import socket
from pathlib import Path
from typing import Any

import psutil

import agent_config
from collectors import identity, kernel_stats, windows
from common import _read_first_line, _read_text, _status_data
from samplers import _CPU_SAMPLER, _RATE_SAMPLER


def _disk_io() -> list[dict[str, Any]]:
    try:
        stats = psutil.disk_io_counters(perdisk=True, nowrap=True)
    except (OSError, RuntimeError):
        stats = None
    rates = _RATE_SAMPLER.disk_rates()
    # shortcut: psutil 7.2.2 gives these in seconds on Windows despite the field names; check when the pin moves.
    scale = 1000 if agent_config.WINDOWS else 1
    rows = []
    for name, item in sorted((stats or {}).items()):
        row = {
            "device": name,
            "read_bytes": item.read_bytes,
            "write_bytes": item.write_bytes,
            "read_count": item.read_count,
            "write_count": item.write_count,
            "read_time_ms": item.read_time * scale,
            "write_time_ms": item.write_time * scale,
        }
        row.update(rates.get(name, {}))  # *_per_sec / *_iops, only present when measured
        rows.append(row)
    return rows


def _parse_mdstat(mdstat: str) -> list[dict[str, Any]]:
    arrays: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in mdstat.splitlines():
        header = re.match(r"^(md\d+)\s*:\s*(\w+)\s*(.*)$", line)
        if header:
            current = {
                "name": header.group(1),
                "state": header.group(2),
                "level": next((part for part in header.group(3).split() if part.startswith("raid")), None),
                "devices": [],
                "active_devices": None,
                "total_devices": None,
                "degraded": None,
                "sync": None,
            }
            current["devices"] = [
                {"name": device, "slot": int(slot), "failed": failed == "F"}
                for device, slot, failed in re.findall(r"([^\s\[\]]+)\[(\d+)\](?:\(([A-Z])\))?", header.group(3))
            ]
            arrays.append(current)
            continue
        if current is None:
            continue
        count_match = re.search(r"\[(\d+)/(\d+)\]\s*\[([U_]+)\]", line)
        if count_match:
            current["active_devices"] = int(count_match.group(1))
            current["total_devices"] = int(count_match.group(2))
            current["degraded"] = "_" in count_match.group(3) or count_match.group(1) != count_match.group(2)
        sync_match = re.search(r"(resync|recovery|reshape|check)\s*=\s*([\d.]+)%", line)
        if sync_match:
            current["sync"] = {"operation": sync_match.group(1), "percent": float(sync_match.group(2))}
    return arrays


def _read_loadavg() -> list[float]:
    """1/5/15 minute load averages from the HOST's /proc/loadavg (empty list when unavailable)."""
    parts = _read_text(agent_config.HOST_PROC / "loadavg", 512).split()
    try:
        return [float(item) for item in parts[:3]] if len(parts) >= 3 else []
    except ValueError:
        return []


_CPU_MODEL_CACHE: list[str | None] = []


def _cpu_model() -> str | None:
    if _CPU_MODEL_CACHE:
        return _CPU_MODEL_CACHE[0]
    if agent_config.WINDOWS:
        _CPU_MODEL_CACHE.append(windows.cpu_model())
        return _CPU_MODEL_CACHE[0]
    found: dict[str, str] = {}
    for line in _read_text(agent_config.HOST_PROC / "cpuinfo", 1_000_000).splitlines():
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), re.sub(r"\s+", " ", value.strip())
        if value and key in {"model name", "hardware", "model", "cpu model"} and key not in found:
            found[key] = value
    # x86 reports the marketing name in "model name"; a bare "model" there is a numeric id, ARM boards use Hardware/Model.
    model = found.get("model name") or found.get("hardware") or found.get("cpu model")
    if model is None and found.get("model") and not found["model"].isdigit():
        model = found["model"]
    _CPU_MODEL_CACHE.append(model)
    return model


def _read_os_release() -> dict[str, str]:
    if agent_config.WINDOWS:
        return windows.os_release()
    for os_file in (agent_config.HOST_ROOT / "etc/os-release", agent_config.HOST_ROOT / "usr/lib/os-release", Path("/etc/os-release"), Path("/usr/lib/os-release")):
        text = _read_text(os_file, 16_000)
        if not text:
            continue
        values: dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"')
        if values.get("ID") or values.get("NAME"):
            return values
    return {}


_PACKAGE_MANAGERS = {
    "debian": "apt", "ubuntu": "apt", "rhel": "dnf", "fedora": "dnf", "centos": "dnf", "rocky": "dnf", "almalinux": "dnf",
    "amzn": "dnf", "suse": "zypper", "opensuse": "zypper", "sles": "zypper", "alpine": "apk", "arch": "pacman",
    "void": "xbps", "gentoo": "emerge",
}


def _package_manager(os_release: dict[str, str]) -> str | None:
    """The distro's package manager, from ID then each ID_LIKE family. Releases that predate dnf say yum."""
    if agent_config.WINDOWS:
        # shortcut: winget is installed per user, so a service account usually does not see it and reports null.
        return "winget" if shutil.which("winget") else None
    distro = os_release.get("ID", "")
    names = [distro, *os_release.get("ID_LIKE", "").split()]
    major = os_release.get("VERSION_ID", "").split(".")[0]
    old_red_hat_family = distro != "fedora" and bool({"rhel", "centos", "fedora"} & set(names)) and major in {"5", "6", "7"}
    if old_red_hat_family or (distro == "amzn" and major in {"2", "2018"}):  # Amazon Linux 1 and 2 are yum too
        return "yum"
    for name in names:
        if name in _PACKAGE_MANAGERS:
            return _PACKAGE_MANAGERS[name]
    return None


def _reboot_required(os_release: dict[str, str]) -> bool | None:
    """True or False only where the host publishes /run/reboot-required; otherwise unknown, not False.
    That is the Debian family with update-notifier-common (Ubuntu has it; plain Debian often does not): without the
    package a missing marker says nothing, so it is not read as "no reboot needed".
    shortcut: the RHEL family needs `needs-restarting -r`, a slow dnf call that does not exist in the container."""
    if agent_config.WINDOWS:
        return windows.reboot_required()
    if "debian" not in {os_release.get("ID", ""), *os_release.get("ID_LIKE", "").split()}:
        return None
    root = agent_config.HOST_ROOT
    if (root / "run/reboot-required").exists():
        return True
    return False if (root / "usr/share/update-notifier/notify-reboot-required").exists() else None


def _host_hostname() -> str:
    """The HOST's name.  Inside a container socket.gethostname() is the container id, so prefer /etc/hostname."""
    if agent_config.WINDOWS:
        return windows.hostname()
    for path in (agent_config.HOST_ROOT / "etc/hostname", Path("/etc/hostname")):
        name = _read_first_line(path, 256)
        if name:
            return name
    return socket.gethostname()


def _host_machine_id() -> str:
    """Unique persistent machine ID for this OS / VM / bare-metal host."""
    if agent_config.WINDOWS and (guid := windows.machine_id()):
        return guid
    for path in () if agent_config.WINDOWS else (
        agent_config.HOST_ROOT / "etc/machine-id",
        Path("/etc/machine-id"),
        agent_config.HOST_ROOT / "var/lib/dbus/machine-id",
        Path("/var/lib/dbus/machine-id"),
    ):
        val = _read_first_line(path, 128)
        if val and len(val) >= 16:
            return val.strip().lower()

    dmi_uuid = _read_first_line(agent_config.HOST_SYS / "class/dmi/id/product_uuid", 128)
    if dmi_uuid and len(dmi_uuid) >= 16:
        return dmi_uuid.strip().lower()

    # Fallback to persistent primary interface MAC address
    try:
        import uuid
        mac = uuid.getnode()
        if (mac >> 40) % 2 == 0:  # Valid non-random MAC
            return f"mac-{mac:012x}"
    except Exception:
        pass

    return f"host-{_host_hostname()}"


_VIRT_MARKERS = (
    ("kvm", "KVM"), ("qemu", "QEMU/KVM"), ("vmware", "VMware"), ("virtualbox", "VirtualBox"), ("innotek", "VirtualBox"),
    ("xen", "Xen"), ("hyper-v", "Hyper-V"), ("virtual machine", "Hyper-V"), ("amazon ec2", "AWS EC2 (Nitro/KVM)"),
    ("google compute", "Google Compute Engine"), ("digitalocean", "DigitalOcean"), ("openstack", "OpenStack"),
    ("parallels", "Parallels"), ("bochs", "Bochs"), ("bhyve", "bhyve"), ("proxmox", "Proxmox/KVM"),
)


def _hypervisor(vendor: str | None, product: str | None) -> str | None:
    haystack = f"{vendor or ''} {product or ''}".lower()
    return next((label for marker, label in _VIRT_MARKERS if marker in haystack), None)


def _virtualization() -> dict[str, Any]:
    """Is this machine itself a virtual machine (and on what)?  is_virtual is None when it cannot be told."""
    if agent_config.WINDOWS:
        vendor, product = windows.bios_labels()
        hypervisor = _hypervisor(vendor, product)
        # shortcut: no CPU hypervisor flag to read (Windows' own flag is set on real hardware with VBS), so a
        # virtual machine with made-up labels reads as physical.
        virtual = True if hypervisor else False if vendor and product else None
        return {"is_virtual": virtual, "hypervisor": hypervisor, "vendor": vendor, "product": product}
    cpuinfo = _read_text(agent_config.HOST_PROC / "cpuinfo", 1_000_000)
    flags_line = next((line for line in cpuinfo.splitlines() if line.lower().startswith(("flags", "features"))), "")
    dmi = agent_config.HOST_SYS / "class/dmi/id"
    vendor = _read_first_line(dmi / "sys_vendor")
    product = _read_first_line(dmi / "product_name")
    hypervisor = _hypervisor(vendor, product)
    flagged = " hypervisor" in f" {flags_line}"
    if flagged or hypervisor:
        return {"is_virtual": True, "hypervisor": hypervisor, "vendor": vendor, "product": product}
    if cpuinfo:
        return {"is_virtual": False, "hypervisor": None, "vendor": vendor, "product": product}
    return {"is_virtual": None, "hypervisor": None, "vendor": vendor, "product": product}


def _temperatures() -> list[dict[str, Any]]:
    readings: list[dict[str, Any]] = []
    base = agent_config.HOST_SYS / "class/hwmon"
    try:
        chips = sorted(base.iterdir())
    except OSError:
        return readings
    for chip in chips:
        chip_name = _read_first_line(chip / "name") or chip.name
        try:
            inputs = sorted(item for item in chip.iterdir() if re.fullmatch(r"temp\d+_input", item.name))
        except OSError:
            continue
        for item in inputs:
            raw = _read_first_line(item, 32)
            try:
                celsius = int(raw) / 1000.0 if raw is not None else None
            except ValueError:
                celsius = None
            if celsius is None or not -60.0 <= celsius <= 200.0:
                continue  # unplugged / broken sensor
            readings.append({"sensor": chip_name, "label": _read_first_line(chip / item.name.replace("_input", "_label")) or item.name.replace("_input", ""), "celsius": round(celsius, 1)})
        if len(readings) >= 60:
            break
    return readings[:60]


def _batteries() -> list[dict[str, Any]]:
    if agent_config.WINDOWS:
        return windows.batteries()
    batteries: list[dict[str, Any]] = []
    try:
        supplies = sorted((agent_config.HOST_SYS / "class/power_supply").iterdir())
    except OSError:
        return batteries
    for supply in supplies:
        if _read_first_line(supply / "type") != "Battery":
            continue
        capacity = _read_first_line(supply / "capacity", 16)
        batteries.append({"name": supply.name, "percent": int(capacity) if capacity and capacity.isdigit() else None, "status": _read_first_line(supply / "status", 32)})
    return batteries


def _kernel() -> str | None:
    if agent_config.WINDOWS:
        return windows.kernel()
    return _read_first_line(agent_config.HOST_PROC / "sys/kernel/osrelease", 128)


def _uptime_seconds() -> float | None:
    if agent_config.WINDOWS:
        return windows.uptime_seconds()
    first = _read_first_line(agent_config.HOST_PROC / "uptime", 128)
    try:
        return round(float(first.split()[0]), 1) if first else None
    except (ValueError, IndexError):
        return None


def _cpu_times(times: dict[str, float]) -> dict[str, float]:
    # Windows counts only these; the sampler's zeros for the others would be graphed as measurements.
    return {key: value for key, value in times.items() if key in {"user", "system", "idle"}} if agent_config.WINDOWS else times


def collect_system() -> dict[str, Any]:
    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    cpu = _CPU_SAMPLER.current()

    vmstat: dict[str, int] = {}
    for line in _read_text(agent_config.HOST_PROC / "vmstat", 256_000).splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in {"oom_kill", "pgmajfault", "pswpin", "pswpout"}:
            try:
                vmstat[parts[0]] = int(parts[1])
            except ValueError:
                pass

    meminfo: dict[str, int] = {}
    for line in _read_text(agent_config.HOST_PROC / "meminfo", 256_000).splitlines():
        key, _, rest = line.partition(":")
        fields = rest.split()
        if fields and fields[0].isdigit():
            meminfo[key.strip()] = int(fields[0]) * 1024  # kB -> bytes

    logical = len(cpu["cores"]) if cpu and cpu["cores"] else (psutil.cpu_count(logical=True) or None)
    physical = psutil.cpu_count(logical=False) or logical

    os_release = _read_os_release()
    data = {
        "cpu_count": physical,
        "cpu_logical_count": logical,
        "cpu_model": _cpu_model(),
        # Current CPU = mean of the last few 1-second samples. None (not 0) when unavailable.
        "cpu_pct": cpu["cpu_pct"] if cpu else None,
        "cpu_cores_pct": cpu["cores"] if cpu else [],
        "cpu_times": _cpu_times(cpu["times"]) if cpu else {},
        "cpu_window_seconds": round(cpu["window_samples"] * agent_config.CPU_SAMPLE_INTERVAL, 1) if cpu else None,
        # last 60 one-second samples, oldest first
        "cpu_history": _CPU_SAMPLER.history(60),
        "cpu_history_interval_seconds": agent_config.CPU_SAMPLE_INTERVAL,
        "memory": {
            "total_bytes": mem.total,
            "available_bytes": mem.available,
            "used_bytes": mem.used,  # total - available, i.e. what is really in use
            # Windows reports "free" as the same number as "available": no figure rather than a repeated one.
            "free_bytes": None if agent_config.WINDOWS else mem.free,
            "buffers_bytes": getattr(mem, "buffers", meminfo.get("Buffers")),
            "cached_bytes": getattr(mem, "cached", meminfo.get("Cached")),
            "active_bytes": getattr(mem, "active", meminfo.get("Active")),
            "inactive_bytes": getattr(mem, "inactive", meminfo.get("Inactive")),
            "slab_bytes": getattr(mem, "slab", meminfo.get("Slab")),
            "percent": mem.percent,
        },
        "swap": {
            "total_bytes": swap.total,
            "used_bytes": swap.used,
            "percent": swap.percent if swap.total else None,  # no swap configured -> no percentage
        },
        "load_average": _read_loadavg(),
        "hostname": _host_hostname(),
        "kernel": _kernel(),
        "architecture": platform.machine(),
        "uptime_seconds": _uptime_seconds(),
        "virtualization": _virtualization(),
        "cloud": identity.snapshot(),
        "temperatures": _temperatures(),
        "batteries": _batteries(),
        "vmstat": vmstat,
        "os_release": os_release,
        "package_manager": _package_manager(os_release),
        "reboot_required": _reboot_required(os_release),
        **kernel_stats.system_stats(),
    }
    return _status_data(data, "available" if cpu else "partial")
