"""The Windows collectors.

system, network, processes and connections are the shared collectors, which ask collectors.windows where the
answer differs. Storage, services, containers and vms differ enough to be written here.
"""

from __future__ import annotations

from typing import Any

import psutil

from collectors import windows
from collectors.connections import collect_connections
from collectors.network import collect_network
from collectors.processes import collect_processes
from collectors.storage import _stat_mounts
from collectors.system import _disk_io, collect_system
from common import _status_data

_LIST = "the list of drives"


def _partitions() -> tuple[list[Any], list[str]]:
    """The drives, asked under the same time limit as each one: listing them can hang on a dead drive too."""
    answers, unresponsive = _stat_mounts([_LIST], stat=lambda _: psutil.disk_partitions(all=False), path=lambda name: name)
    return answers.get(_LIST, []), unresponsive


def collect_storage() -> dict[str, Any]:
    found, unresponsive = _partitions()
    # A drive with no filesystem type is an empty card reader or optical drive.
    drives = {item.mountpoint: item for item in found if item.fstype and "cdrom" not in item.opts}
    answers, stuck = _stat_mounts(list(drives), stat=lambda path: psutil.disk_usage(path), path=lambda mount: mount)
    filesystems = [
        {"device": drive.device, "mountpoint": mount, "filesystem": drive.fstype, "options": drive.opts,
         "total_bytes": answers[mount].total, "used_bytes": answers[mount].used, "free_bytes": answers[mount].free,
         "percent": answers[mount].percent if answers[mount].total else None,
         "inodes_total": None, "inodes_used": None, "inodes_percent": None,  # NTFS has no inodes to run out of
         "status": "available"}
        for mount, drive in sorted(drives.items()) if mount in answers
    ]
    unresponsive = sorted(unresponsive + stuck)
    return _status_data({
        "filesystems": filesystems,
        "unresponsive_mounts": unresponsive,
        "disk_io": _disk_io(),
        "block_devices": windows.block_devices(),
        "raid": {"detected": False, "arrays": [], "mdstat_raw": "", "reason": windows.UNSUPPORTED["raid"]},
    }, "available" if filesystems and not unresponsive else "partial")


def collect_services() -> dict[str, Any]:
    rows = windows.services()
    if rows is None:
        return _status_data({"manager": "windows-scm", "services": [],
                             "reason": "The Service Control Manager could not be asked."}, "unavailable")
    return _status_data({"manager": "windows-scm", "services": rows, "truncated": len(rows) >= windows._MAX_SERVICES}, "available")


def collect_containers() -> dict[str, Any]:
    return _status_data({"containers": [], "sources": {}, "truncated": False,
                         "reason": windows.UNSUPPORTED["containers"]}, "unsupported")


def collect_vms() -> dict[str, Any]:
    return _status_data({"vms": [], "sources": {}, "reason": windows.UNSUPPORTED["vms"]}, "unsupported")


def build_collectors() -> dict:
    """A new table on every call, so a caller that edits its copy changes nothing for the next one."""
    return {
        "system": collect_system,
        "storage": collect_storage,
        "network": collect_network,
        "services": collect_services,
        "processes": collect_processes,
        "connections": collect_connections,
        "containers": collect_containers,
        "vms": collect_vms,
    }
