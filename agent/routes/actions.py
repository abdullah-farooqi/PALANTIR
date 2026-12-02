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


@router.post("/api/v1/processes/{pid}/kill")
def kill_process(
    pid: int,
    signal_type: str = Query(default="SIGTERM", pattern="^(SIGTERM|SIGKILL|15|9)$"),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_actions(x_palantir_agent_token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        # Without a token anybody who can reach port 20000 could kill any host process.
        raise HTTPException(status_code=403, detail="Process control is disabled: start the collector with PALANTIR_AGENT_TOKEN set")
    sig = signal.SIGKILL if signal_type in {"SIGKILL", "9"} else signal.SIGTERM
    # Prevent accidental suicide or killing PID 1
    if pid <= 1:
        raise HTTPException(status_code=400, detail="Cannot terminate PID <= 1")
    try:
        os.kill(pid, sig)
        return {"success": True, "pid": pid, "signal": "SIGKILL" if sig == signal.SIGKILL else "SIGTERM"}
    except ProcessLookupError:
        raise HTTPException(status_code=404, detail=f"Process {pid} not found")
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=f"Permission denied killing process {pid}: {exc}")
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Failed to kill process {pid}: {exc}")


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
    if not clean_id or not re.match(r"^[a-zA-Z0-9_.-]+$", clean_id):
        raise HTTPException(status_code=400, detail="Invalid container identifier")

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


@router.post("/api/v1/vms/{vm_id}/stop")
def stop_vm(
    vm_id: str,
    force: bool = Query(default=False),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_actions(x_palantir_agent_token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="VM control is disabled: start the collector with PALANTIR_AGENT_TOKEN set")

    target = vm_id.strip()
    if not target or not re.match(r"^[a-zA-Z0-9_.-]+$", target):
        raise HTTPException(status_code=400, detail="Invalid VM identifier")

    virsh = shutil.which("virsh")
    if virsh and agent_config.LIBVIRT_SOCKET.exists():
        uri = f"qemu+unix:///system?socket={agent_config.LIBVIRT_SOCKET}"
        action = "destroy" if force else "shutdown"
        res = subprocess.run([virsh, "--connect", uri, action, target], capture_output=True, text=True, timeout=10, check=False)
        if res.returncode == 0:
            return {"success": True, "vm_id": target, "action": action, "runtime": "libvirt"}

    vbox_cli = shutil.which("VBoxManage") or shutil.which("vboxmanage")
    if vbox_cli:
        sub = "poweroff" if force else "acpipowerbutton"
        res = subprocess.run([vbox_cli, "controlvm", target, sub], capture_output=True, text=True, timeout=10, check=False)
        if res.returncode == 0:
            return {"success": True, "vm_id": target, "action": sub, "runtime": "virtualbox"}

    if agent_config.PROXMOX_API_URL and agent_config.PROXMOX_API_TOKEN:
        headers = {"Authorization": f"PVEAPIToken={agent_config.PROXMOX_API_TOKEN}"}
        verify: str | bool = False if agent_config.PROXMOX_INSECURE_TLS else (agent_config.PROXMOX_CA_CERT or True)
        subpath = "stop" if force else "shutdown"
        try:
            nodes = httpx.get(f"{agent_config.PROXMOX_API_URL}/api2/json/nodes", headers=headers, verify=verify, timeout=5.0)
            if nodes.status_code == 200:
                for node_obj in nodes.json().get("data", []):
                    n_name = node_obj.get("node")
                    for r_type in ("qemu", "lxc"):
                        r_post = httpx.post(
                            f"{agent_config.PROXMOX_API_URL}/api2/json/nodes/{n_name}/{r_type}/{target}/status/{subpath}",
                            headers=headers,
                            verify=verify,
                            timeout=10.0,
                        )
                        if r_post.status_code in {200, 204}:
                            return {"success": True, "vm_id": target, "action": subpath, "runtime": f"proxmox-{r_type}"}
        except Exception:
            pass

    raise HTTPException(status_code=404, detail=f"VM '{target}' could not be stopped (not found or hypervisor unreachable)")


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
    if not clean_id or not re.match(r"^[a-zA-Z0-9_.-]+$", clean_id):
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
    if not clean_id or not re.match(r"^[a-zA-Z0-9_.-]+$", clean_id):
        raise HTTPException(status_code=400, detail="Invalid container identifier")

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
    if not clean_id or not re.match(r"^[a-zA-Z0-9_.-]+$", clean_id):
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
    _guard_actions(x_palantir_agent_token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="VM control is disabled: start the collector with PALANTIR_AGENT_TOKEN set")

    target = vm_id.strip()
    if not target or not re.match(r"^[a-zA-Z0-9_.-]+$", target):
        raise HTTPException(status_code=400, detail="Invalid VM identifier")

    virsh = shutil.which("virsh")
    if virsh and agent_config.LIBVIRT_SOCKET.exists():
        uri = f"qemu+unix:///system?socket={agent_config.LIBVIRT_SOCKET}"
        res = subprocess.run([virsh, "--connect", uri, "start", target], capture_output=True, text=True, timeout=10, check=False)
        if res.returncode == 0:
            return {"success": True, "vm_id": target, "action": "start", "runtime": "libvirt"}

    vbox_cli = shutil.which("VBoxManage") or shutil.which("vboxmanage")
    if vbox_cli:
        res = subprocess.run([vbox_cli, "startvm", target, "--type", "headless"], capture_output=True, text=True, timeout=15, check=False)
        if res.returncode == 0:
            return {"success": True, "vm_id": target, "action": "start", "runtime": "virtualbox"}

    if agent_config.PROXMOX_API_URL and agent_config.PROXMOX_API_TOKEN:
        headers = {"Authorization": f"PVEAPIToken={agent_config.PROXMOX_API_TOKEN}"}
        verify: str | bool = False if agent_config.PROXMOX_INSECURE_TLS else (agent_config.PROXMOX_CA_CERT or True)
        try:
            nodes = httpx.get(f"{agent_config.PROXMOX_API_URL}/api2/json/nodes", headers=headers, verify=verify, timeout=5.0)
            if nodes.status_code == 200:
                for node_obj in nodes.json().get("data", []):
                    n_name = node_obj.get("node")
                    for r_type in ("qemu", "lxc"):
                        r_post = httpx.post(
                            f"{agent_config.PROXMOX_API_URL}/api2/json/nodes/{n_name}/{r_type}/{target}/status/start",
                            headers=headers,
                            verify=verify,
                            timeout=10.0,
                        )
                        if r_post.status_code in {200, 204}:
                            return {"success": True, "vm_id": target, "action": "start", "runtime": f"proxmox-{r_type}"}
        except Exception:
            pass

    raise HTTPException(status_code=404, detail=f"VM '{target}' could not be started (not found or hypervisor unreachable)")


@router.post("/api/v1/vms/{vm_id}/restart")
def restart_vm(
    vm_id: str,
    force: bool = Query(default=False),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_actions(x_palantir_agent_token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="VM control is disabled: start the collector with PALANTIR_AGENT_TOKEN set")

    target = vm_id.strip()
    if not target or not re.match(r"^[a-zA-Z0-9_.-]+$", target):
        raise HTTPException(status_code=400, detail="Invalid VM identifier")

    virsh = shutil.which("virsh")
    if virsh and agent_config.LIBVIRT_SOCKET.exists():
        uri = f"qemu+unix:///system?socket={agent_config.LIBVIRT_SOCKET}"
        action = "reset" if force else "reboot"
        res = subprocess.run([virsh, "--connect", uri, action, target], capture_output=True, text=True, timeout=10, check=False)
        if res.returncode == 0:
            return {"success": True, "vm_id": target, "action": action, "runtime": "libvirt"}

    vbox_cli = shutil.which("VBoxManage") or shutil.which("vboxmanage")
    if vbox_cli:
        sub = "reset" if force else "acpireboot"
        res = subprocess.run([vbox_cli, "controlvm", target, sub], capture_output=True, text=True, timeout=10, check=False)
        if res.returncode == 0:
            return {"success": True, "vm_id": target, "action": sub, "runtime": "virtualbox"}

    if agent_config.PROXMOX_API_URL and agent_config.PROXMOX_API_TOKEN:
        headers = {"Authorization": f"PVEAPIToken={agent_config.PROXMOX_API_TOKEN}"}
        verify: str | bool = False if agent_config.PROXMOX_INSECURE_TLS else (agent_config.PROXMOX_CA_CERT or True)
        try:
            nodes = httpx.get(f"{agent_config.PROXMOX_API_URL}/api2/json/nodes", headers=headers, verify=verify, timeout=5.0)
            if nodes.status_code == 200:
                for node_obj in nodes.json().get("data", []):
                    n_name = node_obj.get("node")
                    for r_type in ("qemu", "lxc"):
                        r_post = httpx.post(
                            f"{agent_config.PROXMOX_API_URL}/api2/json/nodes/{n_name}/{r_type}/{target}/status/reboot",
                            headers=headers,
                            verify=verify,
                            timeout=10.0,
                        )
                        if r_post.status_code in {200, 204}:
                            return {"success": True, "vm_id": target, "action": "reboot", "runtime": f"proxmox-{r_type}"}
        except Exception:
            pass

    raise HTTPException(status_code=404, detail=f"VM '{target}' could not be restarted (not found or hypervisor unreachable)")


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
    try:
        process = psutil.Process(pid)
        current_name = process.name()
        current_start = process.create_time()
        command_line = process.cmdline()
        if not command_line:
            raise HTTPException(status_code=400, detail={"code": "protected_process", "message": "Refusing to terminate kernel threads or processes without a command line."})
        if expected_name is not None and str(expected_name) != current_name:
            raise HTTPException(status_code=409, detail={"code": "process_identity_mismatch", "message": "The process name no longer matches the requested identity."})
        if expected_start is not None:
            try:
                if abs(float(expected_start) - current_start) > agent_config.PID_REUSE_TOLERANCE_SECONDS:
                    raise HTTPException(status_code=409, detail={"code": "process_identity_mismatch", "message": "The process start time no longer matches the requested identity."})
            except (TypeError, ValueError) as exc:
                raise HTTPException(status_code=400, detail={"code": "invalid_start_time", "message": "expected_start_time must be a Unix timestamp."}) from exc
        # Re-read identity immediately before signaling to guard against PID reuse.
        if abs(psutil.Process(pid).create_time() - current_start) > agent_config.PID_REUSE_TOLERANCE_SECONDS:
            raise HTTPException(status_code=409, detail={"code": "process_identity_mismatch", "message": "The process identity changed before signaling."})
        _audit_action(f"terminate:{signal_name}", str(pid), x_palantir_agent_token, x_palantir_user)
        process.send_signal(signal.SIGKILL if signal_name == "SIGKILL" else signal.SIGTERM)
    except psutil.NoSuchProcess as exc:
        raise HTTPException(status_code=404, detail={"code": "not_found", "message": f"Process {pid} was not found."}) from exc
    except psutil.AccessDenied as exc:
        raise HTTPException(status_code=403, detail={"code": "permission_denied", "message": f"Permission denied for process {pid}."}) from exc
    except HTTPException:
        raise
    except OSError as exc:
        raise HTTPException(status_code=500, detail={"code": "signal_failed", "message": str(exc)[:300]}) from exc
    return {"schema_version": agent_config.SCHEMA_VERSION, "success": True, "pid": pid, "signal": signal_name}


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
