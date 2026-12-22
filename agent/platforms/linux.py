"""The Linux collectors: files under /proc and /sys, systemd, container and hypervisor sockets."""

from __future__ import annotations

from collectors.connections import collect_connections
from collectors.containers import collect_containers
from collectors.network import collect_network
from collectors.processes import collect_processes
from collectors.services import collect_services
from collectors.storage import collect_storage
from collectors.system import collect_system
from collectors.vms import collect_vms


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
