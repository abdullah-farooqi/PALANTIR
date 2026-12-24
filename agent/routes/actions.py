from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
from datetime import datetime, timezone
from typing import Any

import psutil
import httpx
from fastapi import APIRouter, Body, Header, HTTPException, Query

import agent_config
from auth import _guard, _guard_actions
from collectors.containers import _unix_request
from common import _iso_z


router = APIRouter()

# Plumbing a remote click must not be able to stop: it would cut the host off, or take PALANTIR down with it.
_PROTECTED_NAMES = {"dockerd", "containerd", "containerd-shim", "podman"}
_PROTECTED_CONTAINER_PREFIX = "palantir-"


# Windows stops with a blue screen, or logs everybody out, when one of these ends. Compared without ".exe", any case.
_WINDOWS_CRITICAL_NAMES = {"system idle process", "system", "registry", "memory compression", "secure system", "smss", "csrss",
                           "wininit", "winlogon", "services", "lsass", "lsaiso", "svchost", "palantir-collector"}


def _own_ancestors() -> set[int]:
    """Every process above the collector: from /proc on Linux, from psutil where there is none."""
    if agent_config.WINDOWS:
        try:
            return {parent.pid for parent in psutil.Process(os.getpid()).parents()}
        except psutil.Error:
            return {os.getppid()}
    found, current = set(), os.getpid()
    try:
        while current > 1 and len(found) < 64:
            with open(f"/proc/{current}/status") as status:
                current = int(next(line.split()[1] for line in status if line.startswith("PPid:")))
            found.add(current)
    except (OSError, StopIteration, ValueError):
        found.add(os.getppid())
    return found


def _protected_process_reason(pid: int) -> str | None:
    """Why this process may not be ended from here, or None. A process that has already gone is not protected."""
    try:
        if agent_config.WINDOWS and pid in (0, 4):
            return "part of Windows itself"
        if pid == os.getpid() or pid in _own_ancestors():
            return "the collector or something it runs under"
        target = psutil.Process(pid)
        try:
            name = target.name()
        except psutil.AccessDenied:
            # On Windows a name that cannot be read is most likely a protected process: refuse rather than guess.
            return "a process whose name cannot be read" if agent_config.WINDOWS else None
        if agent_config.WINDOWS:
            name = name.lower().removesuffix(".exe")
            if name in _WINDOWS_CRITICAL_NAMES:
                return f"{name}, which Windows or the collector depends on"
        if name in _PROTECTED_NAMES:
            return f"{name}, which the host's containers depend on"
        if name == "sshd" and target.ppid() == 1:
            return "the SSH listener, which would lock everyone out"
    except psutil.Error:
        return None
    return None


def _refuse_protected_container(container_id: str) -> None:
    """PALANTIR's own containers (collector, backend, database...) cannot be stopped from its own UI."""
    try:
        status, body = _unix_request(agent_config.DOCKER_SOCKET, f"/containers/{container_id}/json", timeout=3.0)
        name = str(json.loads(body).get("Name", "")).lstrip("/") if status == 200 else ""
    except Exception:
        return  # cannot tell; Docker will answer for a container that does not exist
    if name.startswith(_PROTECTED_CONTAINER_PREFIX):
        raise HTTPException(status_code=400, detail=f"Refusing to stop {name}: it is part of PALANTIR itself. Use docker on the host if you mean to.")


@router.post("/api/v1/containers/{container_id}/stop")
def stop_container(
    container_id: str,
    timeout_seconds: int = Query(default=10, ge=0, le=60),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_actions(x_palantir_agent_token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="Container control is disabled: start the collector with PALANTIR_AGENT_TOKEN set")
    if not agent_config.DOCKER_SOCKET.exists() or not agent_config.DOCKER_SOCKET.is_socket():
        raise HTTPException(status_code=400, detail="Docker/Podman socket is not mounted or available")

    clean_id = container_id.strip()
    if not clean_id or not re.match(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$", clean_id):
        raise HTTPException(status_code=400, detail="Invalid container identifier")
    _refuse_protected_container(clean_id)

    # Collect active container host PIDs before stopping it
    stopped_pids: list[int] = []
    try:
        top_status, top_body = _unix_request(agent_config.DOCKER_SOCKET, f"/containers/{clean_id}/top", timeout=3.0)
        if top_status == 200:
            top_data = json.loads(top_body)
            titles = [str(t).upper() for t in top_data.get("Titles", [])]
            pid_idx = titles.index("PID") if "PID" in titles else 1
            for proc in top_data.get("Processes", []):
                if len(proc) > pid_idx:
                    try:
                        p_val = int(proc[pid_idx])
                        if p_val > 1:
                            stopped_pids.append(p_val)
                    except (ValueError, TypeError):
                        pass
    except Exception:
        pass

    try:
        status, body = _unix_request(
            agent_config.DOCKER_SOCKET,
            f"/containers/{clean_id}/stop?t={timeout_seconds}",
            timeout=float(timeout_seconds + 5),
            method="POST",
        )
        if status in {204, 304}:
            return {
                "success": True,
                "container_id": clean_id,
                "status": "stopped" if status == 204 else "already_stopped",
                "stopped_pids": stopped_pids,
            }
        if status == 404:
            raise HTTPException(status_code=404, detail=f"Container {clean_id} not found")
        raise HTTPException(status_code=500, detail=f"Docker API error ({status}): {body.decode(errors='replace')[:200]}")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to stop container {clean_id}: {exc}")


_VM_STOPPED_STATES = {"shut off", "crashed", "poweroff", "saved", "aborted", "aborted-saved"}


def _run(argv: list[str], timeout: float = 30) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def _local_hypervisor_vm(target: str) -> tuple[str, list[str], bool] | None:
    """Which local hypervisor owns `target`: (runtime, CLI prefix, is_active), or None."""
    virsh = shutil.which("virsh")
    if virsh and agent_config.LIBVIRT_SOCKET.exists():
        base = [virsh, "--connect", f"qemu+unix:///system?socket={agent_config.LIBVIRT_SOCKET}"]
        res = _run(base + ["domstate", target], timeout=10)
        if res.returncode == 0:
            return "libvirt", base, res.stdout.strip().lower() not in _VM_STOPPED_STATES
    vbox = shutil.which("VBoxManage") or shutil.which("vboxmanage")
    if vbox:
        res = _run([vbox, "showvminfo", target, "--machinereadable"], timeout=10)
        if res.returncode == 0:
            state = re.search(r'^VMState="([^"]*)"', res.stdout, re.M)
            return "virtualbox", [vbox], (state.group(1) if state else "") not in _VM_STOPPED_STATES
    return None


def _proxmox_vm_action(target: str, subpath: str) -> dict[str, Any] | None:
    if not (agent_config.PROXMOX_API_URL and agent_config.PROXMOX_API_TOKEN):
        return None
    headers = {"Authorization": f"PVEAPIToken={agent_config.PROXMOX_API_TOKEN}"}
    verify: str | bool = False if agent_config.PROXMOX_INSECURE_TLS else (agent_config.PROXMOX_CA_CERT or True)
    try:
        nodes = httpx.get(f"{agent_config.PROXMOX_API_URL}/api2/json/nodes", headers=headers, verify=verify, timeout=5.0)
        if nodes.status_code == 200:
            for node_obj in nodes.json().get("data", []):
                for r_type in ("qemu", "lxc"):
                    r_post = httpx.post(
                        f"{agent_config.PROXMOX_API_URL}/api2/json/nodes/{node_obj.get('node')}/{r_type}/{target}/status/{subpath}",
                        headers=headers, verify=verify, timeout=10.0,
                    )
                    if r_post.status_code in {200, 204}:
                        return {"success": True, "vm_id": target, "action": subpath, "runtime": f"proxmox-{r_type}"}
    except httpx.TimeoutException:
        raise
    except Exception:
        pass
    return None


def _vm_action(vm_id: str, action: str, force: bool, token: str | None) -> dict[str, Any]:
    _guard_actions(token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="VM control is disabled: start the collector with PALANTIR_AGENT_TOKEN set")
    target = vm_id.strip()
    if not target or not re.match(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$", target):
        raise HTTPException(status_code=400, detail="Invalid VM identifier")

    found = _local_hypervisor_vm(target)
    if found:
        runtime, base, active = found
        # Already in the requested power state: report it instead of failing like `virsh start` on a running domain.
        if (action == "start" and active) or (action == "stop" and not active):
            return {"success": True, "vm_id": target, "action": action, "runtime": runtime,
                    "status": "already_running" if active else "already_stopped"}
        if action == "restart" and not active:
            raise HTTPException(status_code=409, detail=f"VM '{target}' is not running; start it instead")
        if runtime == "libvirt":
            verb = {"start": "start", "stop": "destroy" if force else "shutdown", "restart": "reset" if force else "reboot"}[action]
            args = [verb, target]
        else:
            verb = {"start": "start", "stop": "poweroff" if force else "acpipowerbutton", "restart": "reset" if force else "acpireboot"}[action]
            args = ["startvm", target, "--type", "headless"] if action == "start" else ["controlvm", target, verb]
        res = _run(base + args)
        if res.returncode == 0:
            return {"success": True, "vm_id": target, "action": verb, "runtime": runtime}
        message = (res.stderr or res.stdout).strip()[:300] or f"exit code {res.returncode}"
        agent_config.logger.warning("vm action failed", extra={"action": verb, "target": target, "runtime": runtime, "error": message})
        raise HTTPException(status_code=500, detail=f"{runtime} {verb} failed for VM '{target}': {message}")

    subpath = {"start": "start", "stop": "stop" if force else "shutdown", "restart": "reboot"}[action]
    result = _proxmox_vm_action(target, subpath)
    if result:
        return result
    raise HTTPException(status_code=404, detail=f"VM '{target}' was not found on libvirt, VirtualBox or Proxmox")


@router.post("/api/v1/vms/{vm_id}/stop")
def stop_vm(
    vm_id: str,
    force: bool = Query(default=False),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    return _vm_action(vm_id, "stop", force, x_palantir_agent_token)


def _demux_docker_logs(raw: bytes) -> str:
    lines: list[str] = []
    i = 0
    n = len(raw)
    while i + 8 <= n:
        stream_type = raw[i]
        if stream_type in (1, 2) and raw[i + 1 : i + 4] == b"\x00\x00\x00":
            size = int.from_bytes(raw[i + 4 : i + 8], byteorder="big")
            i += 8
            if i + size <= n:
                chunk = raw[i : i + size].decode(errors="replace")
                lines.append(chunk)
                i += size
                continue
            else:
                chunk = raw[i:].decode(errors="replace")
                lines.append(chunk)
                break
        else:
            return raw.decode(errors="replace")
    return "".join(lines) if lines else raw.decode(errors="replace")


@router.post("/api/v1/containers/{container_id}/start")
def start_container(
    container_id: str,
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_actions(x_palantir_agent_token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="Container control is disabled: start the collector with PALANTIR_AGENT_TOKEN set")
    if not agent_config.DOCKER_SOCKET.exists() or not agent_config.DOCKER_SOCKET.is_socket():
        raise HTTPException(status_code=400, detail="Docker/Podman socket is not mounted or available")

    clean_id = container_id.strip()
    if not clean_id or not re.match(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$", clean_id):
        raise HTTPException(status_code=400, detail="Invalid container identifier")

    try:
        status, body = _unix_request(
            agent_config.DOCKER_SOCKET,
            f"/containers/{clean_id}/start",
            timeout=15.0,
            method="POST",
        )
        if status in {204, 304}:
            return {
                "success": True,
                "container_id": clean_id,
                "status": "started" if status == 204 else "already_started",
            }
        if status == 404:
            raise HTTPException(status_code=404, detail=f"Container {clean_id} not found")
        raise HTTPException(status_code=500, detail=f"Docker API error ({status}): {body.decode(errors='replace')[:200]}")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to start container {clean_id}: {exc}")


@router.post("/api/v1/containers/{container_id}/restart")
def restart_container(
    container_id: str,
    timeout_seconds: int = Query(default=10, ge=0, le=60),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_actions(x_palantir_agent_token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="Container control is disabled: start the collector with PALANTIR_AGENT_TOKEN set")
    if not agent_config.DOCKER_SOCKET.exists() or not agent_config.DOCKER_SOCKET.is_socket():
        raise HTTPException(status_code=400, detail="Docker/Podman socket is not mounted or available")

    clean_id = container_id.strip()
    if not clean_id or not re.match(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$", clean_id):
        raise HTTPException(status_code=400, detail="Invalid container identifier")
    _refuse_protected_container(clean_id)

    try:
        status, body = _unix_request(
            agent_config.DOCKER_SOCKET,
            f"/containers/{clean_id}/restart?t={timeout_seconds}",
            timeout=float(timeout_seconds + 10),
            method="POST",
        )
        if status in {204, 304}:
            return {
                "success": True,
                "container_id": clean_id,
                "status": "restarted",
            }
        if status == 404:
            raise HTTPException(status_code=404, detail=f"Container {clean_id} not found")
        raise HTTPException(status_code=500, detail=f"Docker API error ({status}): {body.decode(errors='replace')[:200]}")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to restart container {clean_id}: {exc}")


@router.get("/api/v1/containers/{container_id}/logs")
def get_container_logs(
    container_id: str,
    tail: int = Query(default=200, ge=1, le=5000),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="Container inspection is disabled: start the collector with PALANTIR_AGENT_TOKEN set")
    if not agent_config.DOCKER_SOCKET.exists() or not agent_config.DOCKER_SOCKET.is_socket():
        raise HTTPException(status_code=400, detail="Docker/Podman socket is not mounted or available")

    clean_id = container_id.strip()
    if not clean_id or not re.match(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$", clean_id):
        raise HTTPException(status_code=400, detail="Invalid container identifier")

    try:
        status, body = _unix_request(
            agent_config.DOCKER_SOCKET,
            f"/containers/{clean_id}/logs?stdout=1&stderr=1&tail={tail}&timestamps=0",
            timeout=10.0,
            method="GET",
        )
        if status == 200:
            clean_text = _demux_docker_logs(body)
            return {
                "success": True,
                "container_id": clean_id,
                "tail": tail,
                "logs": clean_text,
            }
        if status == 404:
            raise HTTPException(status_code=404, detail=f"Container {clean_id} not found")
        raise HTTPException(status_code=500, detail=f"Docker API error ({status}): {body.decode(errors='replace')[:200]}")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to fetch logs for container {clean_id}: {exc}")


@router.post("/api/v1/vms/{vm_id}/start")
def start_vm(
    vm_id: str,
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    return _vm_action(vm_id, "start", False, x_palantir_agent_token)


@router.post("/api/v1/vms/{vm_id}/restart")
def restart_vm(
    vm_id: str,
    force: bool = Query(default=False),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    return _vm_action(vm_id, "restart", force, x_palantir_agent_token)


def _canonical_action_error(exc: HTTPException) -> HTTPException:
    code = {
        400: "invalid_request", 403: "permission_denied", 404: "not_found",
        409: "conflict", 503: "unavailable", 504: "timeout",
    }.get(exc.status_code, "action_failed")
    message = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
    return HTTPException(status_code=exc.status_code, detail={"code": code, "message": message})


def _audit_action(
    action: str,
    target: str,
    token: str | None,
    request_actor: str | None,
    parameters: dict[str, Any] | None = None,
) -> None:
    actor = (request_actor or ("token-authenticated-client" if token else "anonymous-client"))[:128]
    agent_config.logger.info("agent action requested", extra={
        "action": action, "target": target, "actor": actor, "parameters": parameters or {},
    })


@router.post("/v1/processes/{pid}/terminate")
def canonical_terminate_process(
    pid: int,
    request: dict[str, Any] = Body(default={}),
    x_palantir_agent_token: str | None = Header(default=None),
    x_palantir_user: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_actions(x_palantir_agent_token)
    if pid <= 1 or pid in {os.getpid(), os.getppid()}:
        raise HTTPException(status_code=400, detail={"code": "protected_pid", "message": "Refusing to terminate PID 1, the agent, or its parent."})
    signal_name = str(request.get("signal", "SIGTERM"))
    if signal_name not in {"SIGTERM", "SIGKILL"}:
        raise HTTPException(status_code=400, detail={"code": "invalid_signal", "message": "signal must be SIGTERM or SIGKILL."})
    expected_name = request.get("expected_process_name")
    expected_start = request.get("expected_start_time")
    if expected_start is None:  # a process number alone may already belong to another process
        raise HTTPException(status_code=400, detail={"code": "missing_start_time", "message": "expected_start_time is required: send the start time of the process you mean."})
    try:
        process = psutil.Process(pid)
        # First of all: it needs no access rights, unlike reading a protected Windows process.
        if reason := _protected_process_reason(pid):
            raise HTTPException(status_code=400, detail={"code": "protected_process", "message": f"Refusing to terminate a protected process: {reason}."})
        current_name = process.name()
        current_start = process.create_time()
        command_line = process.cmdline()
        if not command_line:
            raise HTTPException(status_code=400, detail={"code": "protected_process", "message": "Refusing to terminate kernel threads or processes without a command line."})
        if expected_name is not None and str(expected_name) != current_name:
            raise HTTPException(status_code=409, detail={"code": "process_identity_mismatch", "message": "The process name no longer matches the requested identity."})
        try:
            if abs(float(expected_start) - current_start) > agent_config.PID_REUSE_TOLERANCE_SECONDS:
                raise HTTPException(status_code=409, detail={"code": "process_identity_mismatch", "message": "The process start time no longer matches the requested identity."})
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail={"code": "invalid_start_time", "message": "expected_start_time must be a Unix timestamp."}) from exc
        # Re-read identity immediately before signaling to guard against PID reuse.
        if abs(psutil.Process(pid).create_time() - current_start) > agent_config.PID_REUSE_TOLERANCE_SECONDS:
            raise HTTPException(status_code=409, detail={"code": "process_identity_mismatch", "message": "The process identity changed before signaling."})
        # Terminate tree: every descendant as well, deepest first, so none is re-parented and missed.
        descendants = process.children(recursive=True) if request.get("tree") is True else []
        if any(_protected_process_reason(child.pid) for child in descendants):
            raise HTTPException(status_code=400, detail={"code": "protected_pid", "message": "Refusing to terminate a tree that contains a protected process."})
        _audit_action(f"terminate:{signal_name}", str(pid), x_palantir_agent_token, x_palantir_user,
                      {"tree": len(descendants)} if descendants else None)
        # Windows has no SIGKILL, and its "SIGTERM" already ends the process outright.
        sig = signal.SIGKILL if signal_name == "SIGKILL" and not agent_config.WINDOWS else signal.SIGTERM
        for child in reversed(descendants):
            try:
                child.send_signal(sig)
            except psutil.NoSuchProcess:
                pass  # exited on its own meanwhile
        process.send_signal(sig)
    except psutil.NoSuchProcess as exc:
        raise HTTPException(status_code=404, detail={"code": "not_found", "message": f"Process {pid} was not found."}) from exc
    except psutil.AccessDenied as exc:
        raise HTTPException(status_code=403, detail={"code": "permission_denied", "message": f"Permission denied for process {pid}."}) from exc
    except HTTPException:
        raise
    except OSError as exc:
        raise HTTPException(status_code=500, detail={"code": "signal_failed", "message": str(exc)[:300]}) from exc
    reply = {"schema_version": agent_config.SCHEMA_VERSION, "success": True, "pid": pid, "signal": signal_name,
             "descendants_signaled": len(descendants)}
    if agent_config.WINDOWS:
        reply["note"] = "Windows has no graceful signal: the process was ended at once."
    return reply


@router.post("/v1/containers/{container_id}/action")
def canonical_container_action(
    container_id: str,
    request: dict[str, Any] = Body(default={}),
    x_palantir_agent_token: str | None = Header(default=None),
    x_palantir_user: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_actions(x_palantir_agent_token)
    action = request.get("action")
    if action not in {"start", "stop", "restart"}:
        raise HTTPException(status_code=400, detail={"code": "invalid_action", "message": "action must be start, stop, or restart."})
    try:
        timeout_value = request.get("timeout_seconds", 10)
        if isinstance(timeout_value, bool) or not isinstance(timeout_value, int):
            raise ValueError("timeout_seconds must be an integer")
        timeout = min(60, max(0, timeout_value))
        _audit_action(str(action), container_id, x_palantir_agent_token, x_palantir_user, {"timeout_seconds": timeout})
        if action == "start":
            result = start_container(container_id, x_palantir_agent_token)
        elif action == "stop":
            result = stop_container(container_id, timeout, x_palantir_agent_token)
        else:
            result = restart_container(container_id, timeout, x_palantir_agent_token)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail={"code": "invalid_timeout", "message": "timeout_seconds must be an integer."}) from exc
    except (subprocess.TimeoutExpired, TimeoutError) as exc:
        raise HTTPException(status_code=504, detail={"code": "timeout", "message": "The container action timed out."}) from exc
    except HTTPException as exc:
        raise _canonical_action_error(exc) from exc
    return {"schema_version": agent_config.SCHEMA_VERSION, "success": True, "action": action, "result": result}


@router.post("/v1/vms/{vm_id}/action")
def canonical_vm_action(
    vm_id: str,
    request: dict[str, Any] = Body(default={}),
    x_palantir_agent_token: str | None = Header(default=None),
    x_palantir_user: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_actions(x_palantir_agent_token)
    action = request.get("action")
    if action not in {"start", "stop", "restart"}:
        raise HTTPException(status_code=400, detail={"code": "invalid_action", "message": "action must be start, stop, or restart."})
    force = request.get("force", False)
    if not isinstance(force, bool):
        raise HTTPException(status_code=400, detail={"code": "invalid_force", "message": "force must be a boolean."})
    try:
        _audit_action(str(action), vm_id, x_palantir_agent_token, x_palantir_user, {"force": force})
        if action == "start":
            result = start_vm(vm_id, x_palantir_agent_token)
        elif action == "stop":
            result = stop_vm(vm_id, force, x_palantir_agent_token)
        else:
            result = restart_vm(vm_id, force, x_palantir_agent_token)
    except HTTPException as exc:
        raise _canonical_action_error(exc) from exc
    except (subprocess.TimeoutExpired, httpx.TimeoutException, TimeoutError) as exc:
        raise HTTPException(status_code=504, detail={"code": "timeout", "message": "The VM action timed out."}) from exc
    return {"schema_version": agent_config.SCHEMA_VERSION, "success": True, "action": action, "result": result}


@router.get("/v1/containers/{container_id}/logs")
def canonical_container_logs(
    container_id: str,
    tail: int = Query(default=200, ge=1, le=5000),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="Container inspection requires PALANTIR_AGENT_TOKEN")
    try:
        result = get_container_logs(container_id, tail, x_palantir_agent_token)
    except HTTPException as exc:
        raise _canonical_action_error(exc) from exc
    return {
        "schema_version": agent_config.SCHEMA_VERSION,
        "collected_at": _iso_z(datetime.now(timezone.utc)),
        "status": {"state": "available", "reason": None, "source": "container-runtime"},
        "data": result,
    }
