from __future__ import annotations

import re
import shutil
from typing import Any

import psutil

import agent_config
from collectors.system import _disk_io, _parse_mdstat
from common import _proc_mount_path, _read_first_line, _read_text, _status_data


_PSEUDO_FS = {
    "squashfs", "overlay", "tmpfs", "devtmpfs", "ramfs", "proc", "sysfs", "cgroup", "cgroup2", "binfmt_misc",
    "efivarfs", "bpf", "pstore", "fusectl", "configfs", "debugfs", "tracefs", "autofs", "devpts", "mqueue",
    "hugetlbfs", "securityfs", "selinuxfs", "nsfs", "rpc_pipefs", "fuse.gvfsd-fuse", "fuse.portal", "fuse.lxcfs",
    "iso9660", "udf", "aufs",
}


_NETWORK_FS = {"nfs", "nfs4", "cifs", "smb3", "smbfs", "ceph", "glusterfs", "fuse.sshfs", "9p", "virtiofs"}


_SKIP_MOUNT_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/snap", "/var/snap", "/var/lib/docker", "/var/lib/containers",
                        "/var/lib/kubelet", "/var/lib/lxd", "/var/lib/lxcfs")


def _unescape_mount(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def _host_mounts() -> list[dict[str, str]]:
    """Mounted filesystems of the HOST (PID 1's mount namespace), not of this container."""
    for source in (agent_config.HOST_PROC / "1/mounts", agent_config.HOST_PROC / "mounts"):
        text = _read_text(source, 1_000_000)
        if text.strip():
            break
    else:
        text = ""
    mounts: list[dict[str, str]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        mounts.append({"device": _unescape_mount(parts[0]), "mountpoint": _unescape_mount(parts[1]), "filesystem": parts[2], "options": parts[3]})
    if mounts:
        return mounts
    try:
        return [{"device": p.device, "mountpoint": p.mountpoint, "filesystem": p.fstype, "options": p.opts}
                for p in psutil.disk_partitions(all=False)]
    except (OSError, RuntimeError):
        return []


def _block_devices() -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    try:
        entries = sorted((agent_config.HOST_SYS / "block").iterdir())
    except OSError:
        return devices
    for entry in entries:
        if re.match(r"^(loop|ram|zram|fd|sr)\d*", entry.name):
            continue
        sectors = _read_first_line(entry / "size", 32)
        rotational = _read_first_line(entry / "queue/rotational", 4)
        devices.append({
            "name": entry.name,
            "size_bytes": int(sectors) * 512 if sectors and sectors.isdigit() else None,
            "rotational": (rotational == "1") if rotational in {"0", "1"} else None,
            "removable": _read_first_line(entry / "removable", 4) == "1",
            "model": _read_first_line(entry / "device/model", 128),
            "kind": "nvme" if entry.name.startswith("nvme") else "virtual" if entry.name.startswith(("vd", "xvd")) else "disk",
        })
    return devices


def collect_storage() -> dict[str, Any]:
    filesystems: list[dict[str, Any]] = []
    seen_devices: set[str] = set()
    candidates = sorted(_host_mounts(), key=lambda item: (len(item["mountpoint"]), item["mountpoint"]))
    for mount in candidates:
        mountpoint, device, fstype = mount["mountpoint"], mount["device"], mount["filesystem"]
        if fstype in _PSEUDO_FS or mountpoint.startswith(_SKIP_MOUNT_PREFIXES):
            continue
        is_block = device.startswith("/dev/") and not re.match(r"^/dev/(loop|zram|ram)\d*", device)
        if not (is_block or fstype in _NETWORK_FS or fstype == "zfs"):
            continue
        if device in seen_devices:
            continue  # bind mounts / btrfs subvolumes of a device we already reported
        try:
            usage = shutil.disk_usage(_proc_mount_path(mountpoint))
        except OSError:
            continue
        if usage.total <= 0:
            continue
        seen_devices.add(device)
        capacity = usage.used + usage.free  # same basis as `df`: reserved blocks are not counted
        filesystems.append({
            "device": device,
            "mountpoint": mountpoint,
            "filesystem": fstype,
            "options": mount["options"],
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
            "percent": round(usage.used / capacity * 100, 2) if capacity else None,
            "status": "available",
        })

    mdstat = _read_text(agent_config.HOST_PROC / "mdstat", 256_000)
    raid_arrays = _parse_mdstat(mdstat)
    return _status_data({
        "filesystems": filesystems,
        "disk_io": _disk_io(),
        "block_devices": _block_devices(),
        "raid": {"detected": bool(raid_arrays), "arrays": raid_arrays, "mdstat_raw": mdstat},
    }, "available" if filesystems else "partial")
