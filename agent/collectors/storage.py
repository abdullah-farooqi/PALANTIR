from __future__ import annotations

import os
import re
from concurrent.futures import Future, ThreadPoolExecutor, wait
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


# One thread per mount that can hang: a dead NFS server blocks statvfs in the kernel and nothing can cancel it.
_STAT_POOL = ThreadPoolExecutor(max_workers=16, thread_name_prefix="palantir-statvfs")
_STAT_PENDING: dict[str, Future] = {}  # mountpoint -> a call that has not come back yet; never asked twice
_statvfs = getattr(os, "statvfs", None)  # POSIX only; Windows passes its own `stat` below


def _stat_mounts(mountpoints: list[str], stat: Any = None, path: Any = _proc_mount_path) -> tuple[dict[str, Any], list[str]]:
    """statvfs for every mount at once, within one shared deadline.

    Returns (answers by mountpoint, mountpoints that did not answer in time). A mount whose earlier call is
    still stuck is reported unresponsive without a new call, so a dead server costs one thread, not one per cycle.
    shortcut: more than 16 stuck mounts would starve the pool; none seen, raise the pool if that changes.
    """
    futures: dict[str, Future] = {}
    unresponsive: list[str] = []
    for mountpoint in mountpoints:
        stuck = _STAT_PENDING.get(mountpoint)
        if stuck is not None and not stuck.done():
            unresponsive.append(mountpoint)
            continue
        _STAT_PENDING.pop(mountpoint, None)
        futures[mountpoint] = _STAT_POOL.submit(stat or _statvfs, path(mountpoint))
    wait(futures.values(), timeout=agent_config.STORAGE_STAT_TIMEOUT_SECONDS)
    answers: dict[str, Any] = {}
    for mountpoint, future in futures.items():
        if not future.done():
            _STAT_PENDING[mountpoint] = future
            unresponsive.append(mountpoint)
        elif future.exception() is None:
            answers[mountpoint] = future.result()
        # An OSError (gone, permission denied) is skipped as before: the mount is just not listed.
    return answers, unresponsive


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


def _is_reportable(mount: dict[str, str]) -> bool:
    mountpoint, device, fstype = mount["mountpoint"], mount["device"], mount["filesystem"]
    if fstype in _PSEUDO_FS or mountpoint.startswith(_SKIP_MOUNT_PREFIXES):
        return False
    is_block = device.startswith("/dev/") and not re.match(r"^/dev/(loop|zram|ram)\d*", device)
    return is_block or fstype in _NETWORK_FS or fstype == "zfs"


def _filesystem_entry(mount: dict[str, str], stat: Any) -> dict[str, Any]:
    # The same numbers `df` shows: reserved blocks count as used, and are not usable free space.
    total = stat.f_blocks * stat.f_frsize
    used = (stat.f_blocks - stat.f_bfree) * stat.f_frsize
    free = stat.f_bavail * stat.f_frsize
    capacity = used + free
    inodes_used = stat.f_files - stat.f_ffree
    return {
        "device": mount["device"],
        "mountpoint": mount["mountpoint"],
        "filesystem": mount["filesystem"],
        "options": mount["options"],
        "total_bytes": total,
        "used_bytes": used,
        "free_bytes": free,
        "percent": round(used / capacity * 100, 2) if capacity else None,
        "inodes_total": stat.f_files,
        "inodes_used": inodes_used,
        "inodes_percent": round(inodes_used / stat.f_files * 100, 2) if stat.f_files else None,  # btrfs and others have none
        "status": "available",
    }


def collect_storage() -> dict[str, Any]:
    filesystems: list[dict[str, Any]] = []
    seen_devices: set[str] = set()
    candidates = sorted(_host_mounts(), key=lambda item: (len(item["mountpoint"]), item["mountpoint"]))
    reportable = [mount for mount in candidates if _is_reportable(mount)]
    answers, unresponsive = _stat_mounts([mount["mountpoint"] for mount in reportable])
    for mount in reportable:
        stat = answers.get(mount["mountpoint"])
        if stat is None or stat.f_blocks <= 0 or mount["device"] in seen_devices:
            continue  # no answer, an empty filesystem, or a bind mount / btrfs subvolume already reported
        seen_devices.add(mount["device"])
        filesystems.append(_filesystem_entry(mount, stat))

    mdstat = _read_text(agent_config.HOST_PROC / "mdstat", 256_000)
    raid_arrays = _parse_mdstat(mdstat)
    return _status_data({
        "filesystems": filesystems,
        "unresponsive_mounts": sorted(unresponsive),
        "disk_io": _disk_io(),
        "block_devices": _block_devices(),
        "raid": {"detected": bool(raid_arrays), "arrays": raid_arrays, "mdstat_raw": mdstat},
    }, "available" if filesystems and not unresponsive else "partial")
