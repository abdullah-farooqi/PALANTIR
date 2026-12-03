from __future__ import annotations

import math
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import psutil
import httpx

import agent_config
from common import _status_data
from samplers import _CPU_SAMPLER, _RATE_SAMPLER


def _finite(value: Any) -> float | None:
    """VBoxManage prints numbers as strings; anything missing or non-finite becomes None."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _parse_kib_to_bytes(value: str | None) -> int | None:
    """'8192000 KiB' -> bytes (virsh dominfo style)."""
    if not value:
        return None
    parts = value.split()
    try:
        number = int(parts[0])
    except (ValueError, IndexError):
        return None
    unit = parts[1].lower() if len(parts) > 1 else "kib"
    if "gib" in unit or unit == "gb":
        return number * 1024 ** 3
    if "mib" in unit or unit == "mb":
        return number * 1024 ** 2
    if "kib" in unit or unit == "kb":
        return number * 1024
    return number


def _qemu_size_to_bytes(value: str) -> int | None:
    match = re.match(r"^(?:size=)?(\d+)([kKmMgGtT]?)", value.strip())
    if not match:
        return None
    factor = {"": 1024 ** 2, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}[match.group(2).lower()]
    return int(match.group(1)) * factor  # a bare number is MiB for QEMU's -m


def _qemu_processes() -> list[dict[str, Any]]:
    """Running QEMU/KVM guests, read from the HOST process table.

    Needs no socket or credentials, so it also finds Proxmox guests, hand-started QEMU and libvirt
    guests when the management API is not reachable.
    """
    rates = _RATE_SAMPLER.process_rates()
    cores = (len(_CPU_SAMPLER.current()["cores"]) if _CPU_SAMPLER.current() else 0) or psutil.cpu_count(logical=True) or 1
    guests: list[dict[str, Any]] = []
    for proc in psutil.process_iter(attrs=["pid", "name", "cmdline", "memory_info", "create_time"]):
        info = proc.info
        name = str(info.get("name") or "")
        if not (name.startswith("qemu-system") or name in {"kvm", "qemu-kvm", "qemu"}):
            continue
        args = info.get("cmdline") or []
        guest: dict[str, Any] = {"pid": info["pid"]}
        for index, arg in enumerate(args[:-1]):
            value = args[index + 1]
            if arg == "-name":
                first = value.split(",")[0]
                guest["name"] = first[6:] if first.startswith("guest=") else first
            elif arg == "-id" and value.isdigit():
                guest["vmid"] = int(value)
            elif arg == "-uuid":
                guest["uuid"] = value
            elif arg == "-smp":
                count = re.match(r"^(?:cpus=)?(\d+)", value)
                if count:
                    guest["cpu_count"] = int(count.group(1))
            elif arg == "-m":
                guest["max_memory"] = _qemu_size_to_bytes(value.split(",")[0])
        memory = info.get("memory_info")
        measured = rates.get(info["pid"])
        core_pct = measured[1] if measured and info.get("create_time") is not None and abs(float(info["create_time"]) - measured[0]) <= agent_config.PID_REUSE_TOLERANCE_SECONDS else None
        guest.update({
            "rss_bytes": memory.rss if memory else None,
            "cpu_core_pct": round(core_pct, 2) if core_pct is not None else None,
            "cpu_pct": round(min(100.0, core_pct / cores), 2) if core_pct is not None else None,
        })
        guest.setdefault("name", f"qemu-{info['pid']}")
        guests.append(guest)
    return guests


def _libvirt_domain(virsh: str, uri: str, name: str, qemu_by_name: dict[str, dict[str, Any]]) -> dict[str, Any]:
    info = subprocess.run([virsh, "--connect", uri, "dominfo", name], capture_output=True, text=True, timeout=5, check=False)
    parsed: dict[str, str] = {}
    for line in info.stdout.splitlines():
        key, separator, value = line.partition(":")
        if separator:
            parsed[key.strip().lower().replace(" ", "_")] = value.strip()

    raw_state = parsed.get("state", "unknown")
    max_mem_bytes = _parse_kib_to_bytes(parsed.get("max_memory"))
    used_mem_bytes = None
    if "running" in raw_state.lower():
        stat_res = subprocess.run([virsh, "--connect", uri, "dommemstat", name], capture_output=True, text=True, timeout=3, check=False)
        if stat_res.returncode == 0:
            stats: dict[str, int] = {}
            for sline in stat_res.stdout.splitlines():
                sparts = sline.split()
                if len(sparts) >= 2:
                    try:
                        stats[sparts[0].lower()] = int(sparts[1])
                    except ValueError:
                        pass
            if "available" in stats and "usable" in stats:
                used_mem_bytes = (stats["available"] - stats["usable"]) * 1024
            elif "actual" in stats and "unused" in stats:
                used_mem_bytes = (stats["actual"] - stats["unused"]) * 1024
            elif "rss" in stats:
                used_mem_bytes = stats["rss"] * 1024
            elif "actual" in stats:
                used_mem_bytes = stats["actual"] * 1024
        if used_mem_bytes is None:
            used_mem_bytes = _parse_kib_to_bytes(parsed.get("used_memory"))

    process = qemu_by_name.get(name) or qemu_by_name.get(parsed.get("uuid", ""))
    return {
        "runtime": "libvirt",
        "name": name,
        "state": raw_state,
        "cpu_count": parsed.get("cpu(s)"),
        "max_memory": max_mem_bytes,
        "used_memory": used_mem_bytes,
        "uuid": parsed.get("uuid"),
        "autostart": parsed.get("autostart"),
        "persistent": parsed.get("persistent"),
        # live host-side usage of the guest (from its QEMU process); None when not measured
        "cpu_pct": process.get("cpu_pct") if process else None,
        "rss_bytes": process.get("rss_bytes") if process else None,
        "pid": process.get("pid") if process else None,
    }


def _collect_libvirt(qemu: list[dict[str, Any]]) -> dict[str, Any]:
    virsh = shutil.which("virsh")
    if not agent_config.LIBVIRT_SOCKET.exists():
        return {"status": "not_configured", "vms": [], "reason": "libvirt socket not present"}
    if not virsh:
        return {"status": "unavailable", "vms": [], "reason": "virsh client is not installed in the collector image"}
    uri = f"qemu+unix:///system?socket={agent_config.LIBVIRT_SOCKET}"
    try:
        result = subprocess.run([virsh, "--connect", uri, "list", "--all", "--name"], capture_output=True, text=True, timeout=8, check=False)
        if result.returncode:
            return {"status": "unavailable", "vms": [], "reason": result.stderr.strip()[:300]}
        names = [name.strip() for name in result.stdout.splitlines() if name.strip()][:500]
        by_name = {guest["name"]: guest for guest in qemu}
        by_name.update({guest["uuid"]: guest for guest in qemu if guest.get("uuid")})
        with ThreadPoolExecutor(max_workers=8) as pool:
            vms = list(pool.map(lambda item: _libvirt_domain(virsh, uri, item, by_name), names))
        return {"status": "available", "vms": vms}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "unavailable", "vms": [], "reason": str(exc)[:300]}


def _virtualbox_processes() -> list[dict[str, Any]]:
    """Running Oracle VirtualBox VMs read directly from host process table (VBoxHeadless / VirtualBoxVM)."""
    rates = _RATE_SAMPLER.process_rates()
    cores = (len(_CPU_SAMPLER.current()["cores"]) if _CPU_SAMPLER.current() else 0) or psutil.cpu_count(logical=True) or 1
    guests: list[dict[str, Any]] = []

    for proc in psutil.process_iter(attrs=["pid", "name", "cmdline", "memory_info", "create_time"]):
        try:
            info = proc.info
            name = str(info.get("name") or "")
            args = info.get("cmdline") or []
            is_vbox = name.startswith("VBoxHeadless") or name.startswith("VirtualBoxVM") or any("VBoxHeadless" in str(a) or "VirtualBoxVM" in str(a) for a in args)
            if not is_vbox:
                continue

            vm_name = None
            vm_uuid = None
            for idx, arg in enumerate(args[:-1]):
                if arg == "--comment":
                    vm_name = args[idx + 1].strip("'\"")
                elif arg in ("--startvm", "-s", "-startvm"):
                    start_target = args[idx + 1].strip("'\"")
                    if re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", start_target):
                        vm_uuid = start_target
                    if not vm_name:
                        vm_name = start_target

            for arg in args:
                if str(arg).startswith("--startvm="):
                    start_target = str(arg).split("=", 1)[1].strip("'\"")
                    if re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", start_target):
                        vm_uuid = start_target
                    if not vm_name:
                        vm_name = start_target
                    break

            memory = info.get("memory_info")
            measured = rates.get(info["pid"])
            core_pct = measured[1] if measured and info.get("create_time") is not None and abs(float(info["create_time"]) - measured[0]) <= agent_config.PID_REUSE_TOLERANCE_SECONDS else None

            guests.append({
                "runtime": "virtualbox",
                "name": vm_name or f"virtualbox-{info['pid']}",
                "uuid": vm_uuid,
                "state": "running",
                "pid": info["pid"],
                "cpu_count": None,
                "max_memory": None,
                "used_memory": memory.rss if memory else None,
                "rss_bytes": memory.rss if memory else None,
                "cpu_pct": round(min(100.0, core_pct / cores), 2) if core_pct is not None else None,
                "cpu_core_pct": round(core_pct, 2) if core_pct is not None else None,
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return guests


def _vboxmanage_vms() -> list[dict[str, Any]]:
    """Query VBoxManage CLI if installed on the host."""
    vbox_cli = shutil.which("VBoxManage") or shutil.which("vboxmanage")
    if not vbox_cli:
        return []
    try:
        res = subprocess.run([vbox_cli, "list", "vms"], capture_output=True, text=True, timeout=5, check=False)
        running_res = subprocess.run([vbox_cli, "list", "runningvms"], capture_output=True, text=True, timeout=5, check=False)
        if res.returncode != 0:
            return []
        running_names = set()
        for line in running_res.stdout.splitlines():
            m = re.match(r'^"([^"]+)"', line.strip())
            if m:
                running_names.add(m.group(1))

        vms = []
        for line in res.stdout.splitlines():
            m = re.match(r'^"([^"]+)"\s+\{([^}]+)\}', line.strip())
            if m:
                vm_name = m.group(1)
                vm_uuid = m.group(2)
                # VirtualBox can retain broken registrations after a VM directory is removed.
                # They cannot be inspected or controlled, so keep them out of the live inventory.
                if vm_name == "<inaccessible>":
                    continue
                is_running = vm_name in running_names
                details = subprocess.run(
                    [vbox_cli, "showvminfo", vm_uuid, "--machinereadable"],
                    capture_output=True, text=True, timeout=5, check=False,
                )
                machine_info: dict[str, str] = {}
                for info_line in details.stdout.splitlines():
                    key, separator, value = info_line.partition("=")
                    if separator:
                        machine_info[key.strip()] = value.strip().strip('"')
                memory_mb = _finite(machine_info.get("memory"))
                cpu_count = machine_info.get("cpus")
                vms.append({
                    "runtime": "virtualbox",
                    "name": vm_name,
                    "uuid": vm_uuid,
                    "state": "running" if is_running or machine_info.get("VMState") == "running" else "poweroff",
                    "cpu_count": int(cpu_count) if cpu_count and cpu_count.isdigit() else None,
                    "max_memory": int(memory_mb * 1024 ** 2) if memory_mb is not None and memory_mb >= 0 else None,
                    "used_memory": None,
                })
        return vms
    except Exception:
        return []


def _merge_virtualbox_vms(
    manager_vms: list[dict[str, Any]], process_vms: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Enrich manager inventory with live process metrics without duplicating UUID rows."""
    by_name = {str(vm.get("name")): vm for vm in manager_vms if vm.get("name")}
    by_uuid = {str(vm.get("uuid")).lower(): vm for vm in manager_vms if vm.get("uuid")}
    merged = list(manager_vms)
    for process_vm in process_vms:
        process_uuid = str(process_vm.get("uuid") or process_vm.get("name") or "").lower()
        manager_vm = by_uuid.get(process_uuid) or by_name.get(str(process_vm.get("name")))
        if manager_vm is None:
            # VBoxManage cannot address a VM it does not list (another user's VM, or no VBoxManage here).
            merged.append({**process_vm, "controllable": False,
                           "control_reason": "Read-only: the collector's VBoxManage cannot reach this VM"})
            continue
        manager_name = manager_vm.get("name")
        manager_uuid = manager_vm.get("uuid")
        # Process sampling does not know the configured CPU or memory limit. Keep
        # those values from VBoxManage instead of overwriting them with nulls.
        manager_vm.update({key: value for key, value in process_vm.items() if value is not None})
        if manager_name:
            manager_vm["name"] = manager_name
        if manager_uuid:
            manager_vm["uuid"] = manager_uuid
        manager_vm["state"] = "running"
    return merged


def collect_vms() -> dict[str, Any]:
    qemu = _qemu_processes()
    libvirt = _collect_libvirt(qemu)
    proxmox = _collect_proxmox()
    vbox_procs = _virtualbox_processes()
    vbox_cli_vms = _vboxmanage_vms()

    virtualbox_vms = _merge_virtualbox_vms(vbox_cli_vms, vbox_procs)

    vms: list[dict[str, Any]] = list(libvirt["vms"]) + list(proxmox.get("vms", [])) + virtualbox_vms
    known_names = {str(vm.get("name")) for vm in vms}
    known_vmids = {vm.get("vmid") for vm in proxmox.get("vms", []) if vm.get("vmid") is not None}
    # Guests visible only as QEMU processes (Proxmox without API token, plain QEMU, libvirt without a socket)
    process_only = [guest for guest in qemu if guest["name"] not in known_names and guest.get("vmid") not in known_vmids]
    for guest in process_only:
        vms.append({
            "runtime": "proxmox-qemu" if guest.get("vmid") is not None else "qemu-process",
            "name": guest["name"], "vmid": guest.get("vmid"), "state": "running", "cpu_count": guest.get("cpu_count"),
            "max_memory": guest.get("max_memory"), "used_memory": guest.get("rss_bytes"),
            "cpu_pct": guest.get("cpu_pct"), "rss_bytes": guest.get("rss_bytes"), "pid": guest.get("pid"), "uuid": guest.get("uuid"),
            "controllable": False, "control_reason": "Read-only: seen as a QEMU process, with no libvirt or Proxmox API access",
        })

    sources = {
        "libvirt": {"status": libvirt["status"], "count": len(libvirt["vms"]), "reason": libvirt.get("reason")},
        "proxmox": {"status": proxmox["status"], "count": len(proxmox.get("vms", [])), "reason": proxmox.get("reason")},
        "virtualbox": {
            "status": "available" if virtualbox_vms else ("available" if shutil.which("VBoxManage") else "not_configured"),
            "count": len(virtualbox_vms),
            "reason": None if virtualbox_vms else "No VirtualBox VM process or VBoxManage detected"
        },
        "qemu_processes": {"status": "available" if qemu else "not_configured", "count": len(process_only),
                           "reason": None if qemu else "No QEMU/KVM guest process is running on this host"},
    }
    statuses = [item["status"] for item in sources.values()]
    if "available" in statuses:
        status = "available"
    elif "unavailable" in statuses:
        status = "unavailable"
    else:
        status = "not_configured"
    data: dict[str, Any] = {"sources": sources, "vms": vms}
    if status == "not_configured":
        data["reason"] = "No hypervisor (libvirt / Proxmox / VirtualBox / QEMU) is running on this host"
    return _status_data(data, status)


def _collect_proxmox() -> dict[str, Any]:
    if not agent_config.PROXMOX_API_URL or not agent_config.PROXMOX_API_TOKEN:
        return {"status": "not_configured", "vms": [], "reason": "Proxmox API URL/token not configured"}
    headers = {"Authorization": f"PVEAPIToken={agent_config.PROXMOX_API_TOKEN}"}
    verify: str | bool = False if agent_config.PROXMOX_INSECURE_TLS else (agent_config.PROXMOX_CA_CERT or True)
    try:
        nodes = httpx.get(f"{agent_config.PROXMOX_API_URL}/api2/json/nodes", headers=headers, verify=verify, timeout=5.0)
        nodes.raise_for_status()
        vms = []
        for node in nodes.json().get("data", []):
            node_name = node.get("node")
            for runtime in ("qemu", "lxc"):
                response = httpx.get(f"{agent_config.PROXMOX_API_URL}/api2/json/nodes/{node_name}/{runtime}", headers=headers, verify=verify, timeout=5.0)
                response.raise_for_status()
                for item in response.json().get("data", []):
                    cpu = item.get("cpu")
                    vms.append({
                        "runtime": "proxmox-" + runtime, "node": node_name, "vmid": item.get("vmid"), "name": item.get("name"),
                        "status": item.get("status"), "state": item.get("status"),
                        "cpu": cpu, "cpu_pct": round(cpu * 100, 2) if isinstance(cpu, (int, float)) else None,  # cpu is a 0-1 share of the VM's vCPUs
                        "cpu_count": item.get("cpus"),
                        "memory_bytes": item.get("mem"), "max_memory_bytes": item.get("maxmem"),
                        "used_memory": item.get("mem"), "max_memory": item.get("maxmem"),
                        "uptime_seconds": item.get("uptime"),
                    })
        return {"status": "available", "vms": vms}
    except (httpx.HTTPError, ValueError) as exc:
        return {"status": "unavailable", "vms": [], "reason": str(exc)[:300]}
