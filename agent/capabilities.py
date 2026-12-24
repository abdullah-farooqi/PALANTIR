from __future__ import annotations

import copy
import glob
import shutil
import threading
import time
from pathlib import Path
from typing import Any
from collectors import init_systems, windows
from collectors.containers import _discover_k8s_endpoint
from collectors.logs import journal_dirs
from collectors.network import _firewall_state
from collectors.vms import _qemu_processes
from routes.capture import _PCAP_MANAGER
from samplers import _CPU_SAMPLER
import agent_config


# Which runtimes, logs and hypervisors a host has changes rarely and costs a process walk, globs and socket checks,
# so the answer is reused for this long. Capture and CPU state are cheap and change every few seconds: never reused.
_HOST_PROBE_TTL_SECONDS = 30.0
_HOST_PROBE_LOCK = threading.Lock()
_HOST_PROBE: dict[str, Any] = {"at": None, "value": None}


def clear_cache() -> None:
    with _HOST_PROBE_LOCK:
        _HOST_PROBE.update(at=None, value=None)


def discover_capabilities() -> dict[str, Any]:
    with _HOST_PROBE_LOCK:
        now = time.monotonic()
        if _HOST_PROBE["value"] is None or now - _HOST_PROBE["at"] >= _HOST_PROBE_TTL_SECONDS:
            _HOST_PROBE.update(at=now, value=_probe_host())
        capabilities = copy.deepcopy(_HOST_PROBE["value"])
    return {**capabilities, **_live_capabilities()}


def _probe_windows() -> dict[str, Any]:
    capabilities = {name: {"status": "available", "source": "windows host collector"} for name in agent_config.CATEGORIES}
    capabilities["services"] = {"status": "available" if windows.services() is not None else "unavailable",
                                "source": "windows-scm", "reason": None}
    for name in ("containers", "vms", "temperatures", "load_average", "pressure", "raid"):
        capabilities[name] = windows.unsupported(name)
    capabilities["logs"] = {"status": "unavailable", "sources": [], "reason": "Windows event logs are not read yet."}
    capabilities["firewall"] = _firewall_state()
    return capabilities


def _probe_host() -> dict[str, Any]:
    if agent_config.WINDOWS:
        return _probe_windows()
    capabilities = {name: {"status": "available", "source": "linux host collector"} for name in agent_config.CATEGORIES}
    manager = init_systems.detect_manager()
    capabilities["services"] = {
        "status": {"systemd": "available", "openrc": "available", "runit": "available", "sysv": "partial"}.get(manager, "unsupported"),
        "source": manager,
        "reason": init_systems.UNSUPPORTED_REASON if manager == "none" else None,
    }
    journal_available = bool(shutil.which("journalctl") and journal_dirs())
    app_logs_available = any(glob.glob(pattern, recursive=True) for pattern in agent_config.APP_LOG_GLOBS)
    # Without a journal the classic syslog files are the host's log; with one they only repeat it.
    classic_available = not journal_available and any((agent_config.HOST_LOG / name).exists() for name in agent_config.SYSLOG_FILE_NAMES)
    logs_available = journal_available or app_logs_available or classic_available
    capabilities["logs"] = {
        "status": "available" if logs_available else "unavailable",
        "sources": ["systemd journal", "configured application log files", *(["classic syslog files"] if classic_available else [])],
        "reason": None if logs_available else "journal, classic syslog files and configured application log files are unavailable",
    }
    def is_socket(path: Path) -> bool:
        try:
            return path.exists() and path.is_socket()
        except OSError:
            return False

    docker_ok, lxd_ok = is_socket(agent_config.DOCKER_SOCKET), is_socket(agent_config.LXD_SOCKET)
    k8s_endpoint, _, _ = _discover_k8s_endpoint()
    kube_ok = bool(k8s_endpoint)
    podman_ok = is_socket(agent_config.DOCKER_SOCKET) and "podman" in str(agent_config.DOCKER_SOCKET).lower()
    legacy_lxc = (agent_config.HOST_ROOT / "var/lib/lxc").is_dir()
    capabilities["containers"] = {
        "status": "available" if (docker_ok or lxd_ok or kube_ok or legacy_lxc) else "not_configured",
        "sources": {"docker": docker_ok and not podman_ok, "podman": podman_ok,
                    "lxd": lxd_ok, "kubernetes": kube_ok, "lxc": legacy_lxc},
        "reason": None if (docker_ok or lxd_ok or kube_ok or legacy_lxc) else "No Docker/Podman/LXD socket, LXC directory or Kubernetes credentials found on this host",
    }
    containerd_socket = Path("/host/run/containerd/containerd.sock")
    capabilities["containerd"] = {
        "status": "not_configured" if containerd_socket.exists() else "unsupported",
        "reason": "containerd CRI collection is not configured" if containerd_socket.exists() else "containerd socket not present",
    }
    capabilities["lxc"] = {
        "status": "available" if legacy_lxc else "not_configured",
        "reason": "legacy LXC definitions found" if legacy_lxc else "legacy LXC is not present",
    }
    libvirt_ok = bool(shutil.which("virsh") and is_socket(agent_config.LIBVIRT_SOCKET))
    proxmox_ok = bool(agent_config.PROXMOX_API_URL and agent_config.PROXMOX_API_TOKEN)
    qemu_ok = bool(_qemu_processes())
    virtualbox_ok = bool(shutil.which("VBoxManage") or shutil.which("vboxmanage"))
    capabilities["vms"] = {
        "status": "available" if (libvirt_ok or proxmox_ok or qemu_ok or virtualbox_ok) else "not_configured",
        "sources": {"libvirt": libvirt_ok, "proxmox": proxmox_ok, "qemu_processes": qemu_ok,
                    "virtualbox": virtualbox_ok},
        "reason": None if (libvirt_ok or proxmox_ok or qemu_ok or virtualbox_ok) else "No hypervisor (libvirt / Proxmox / QEMU / VirtualBox) found on this host",
    }
    capabilities["firewall"] = _firewall_state()
    return capabilities


def _live_capabilities() -> dict[str, Any]:
    capabilities: dict[str, Any] = {}
    cpu_now = _CPU_SAMPLER.current()
    capabilities["cpu_sampling"] = {
        "status": "available" if cpu_now else "unavailable",
        "interval_seconds": agent_config.CPU_SAMPLE_INTERVAL,
        "buffer_seconds": round(agent_config.CPU_SAMPLE_BUFFER * agent_config.CPU_SAMPLE_INTERVAL),
        "reason": None if cpu_now else "CPU counters could not be sampled (/proc/stat unreadable or sampler not yet warmed up)",
    }
    pcap_state = _PCAP_MANAGER.status()
    capabilities["packet_capture"] = {
        "status": "available" if pcap_state["running"] else "not_configured" if not pcap_state["enabled"] else "unavailable",
        "enabled": pcap_state["enabled"],
        "running": pcap_state["running"],
        "interface": pcap_state["interface"],
        "snaplen": pcap_state["snaplen"],
        "coverage_seconds": pcap_state["coverage_seconds"],
        "last_error": pcap_state["last_error"],
    }
    return capabilities
