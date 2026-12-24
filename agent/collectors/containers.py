from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

import agent_config
from common import _read_text, _redact_text, _status_data


_MAX_API_BYTES = 50_000_000


def _unix_request(socket_path: Path, request_path: str, timeout: float = 5.0, method: str = "GET") -> tuple[int, bytes]:
    import http.client

    class UnixConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(timeout)
            self.sock.connect(str(socket_path))

    connection = UnixConnection("localhost", timeout=timeout)
    try:
        connection.request(method, request_path, headers={"Host": "localhost"})
        response = connection.getresponse()
        return response.status, response.read(_MAX_API_BYTES)
    finally:
        connection.close()


def _docker_request(path: str, timeout: float = 5.0) -> Any:
    if not agent_config.DOCKER_SOCKET.exists() or not agent_config.DOCKER_SOCKET.is_socket():
        raise FileNotFoundError("Docker/Podman socket not mounted")
    status, body = _unix_request(agent_config.DOCKER_SOCKET, path, timeout)
    if status != 200:
        raise OSError(f"Docker API returned HTTP {status}")
    return json.loads(body)


def _container_stats(container_id: str) -> dict[str, Any]:
    try:
        stats = _docker_request(f"/containers/{container_id}/stats?stream=false", timeout=3.0)
        memory = stats.get("memory_stats") or {}
        cpu = stats.get("cpu_stats") or {}
        previous = stats.get("precpu_stats") or {}
        cpu_delta = (cpu.get("cpu_usage") or {}).get("total_usage", 0) - (previous.get("cpu_usage") or {}).get("total_usage", 0)
        system_delta = cpu.get("system_cpu_usage", 0) - previous.get("system_cpu_usage", 0)
        online = cpu.get("online_cpus") or len((cpu.get("cpu_usage") or {}).get("percpu_usage") or []) or 1
        cpu_pct = (cpu_delta / system_delta * online * 100) if system_delta > 0 and cpu_delta >= 0 else None

        usage = memory.get("usage")
        mem_stats = memory.get("stats") or {}
        # `docker stats` shows the working set: usage minus reclaimable page cache
        cache = mem_stats.get("inactive_file", mem_stats.get("total_inactive_file", mem_stats.get("cache")))
        working = usage - cache if isinstance(usage, (int, float)) and isinstance(cache, (int, float)) and usage >= cache else usage
        memory_limit = memory.get("limit")
        memory_percent = (
            round(working / memory_limit * 100, 2)
            if isinstance(working, (int, float)) and isinstance(memory_limit, (int, float)) and memory_limit > 0
            else None
        )

        networks = stats.get("networks") or {}
        block = (stats.get("blkio_stats") or {}).get("io_service_bytes_recursive") or []
        block_read = sum(item.get("value", 0) for item in block if str(item.get("op", "")).lower() == "read")
        block_write = sum(item.get("value", 0) for item in block if str(item.get("op", "")).lower() == "write")
        return {
            "memory_usage_bytes": working,
            "memory_raw_usage_bytes": usage,
            "memory_limit_bytes": memory_limit,
            "memory_percent": memory_percent,
            "cpu_percent": cpu_pct,
            "net_rx_bytes": sum(item.get("rx_bytes", 0) for item in networks.values()) if networks else None,
            "net_tx_bytes": sum(item.get("tx_bytes", 0) for item in networks.values()) if networks else None,
            "block_read_bytes": block_read if block else None,
            "block_write_bytes": block_write if block else None,
            "pids": (stats.get("pids_stats") or {}).get("current"),
        }
    except (OSError, json.JSONDecodeError, TypeError, ValueError, AttributeError):
        return {}


def collect_containers() -> dict[str, Any]:
    sources: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []
    docker_status = "not_configured"
    docker_reason = "Docker/Podman socket not present"
    try:
        containers = _docker_request("/containers/json?all=1", timeout=10.0)
        docker_status, docker_reason = "available", None
    except FileNotFoundError:
        containers = []
    except (OSError, json.JSONDecodeError) as exc:
        containers = []
        docker_status, docker_reason = "unavailable", str(exc)[:300]
    inventory_truncated = len(containers) > 500
    containers = containers[:500]
    all_running = [item for item in containers if item.get("State") == "running"]
    active = all_running[:16]
    with ThreadPoolExecutor(max_workers=16) as pool:
        stats_by_id = dict(zip(
            (item.get("Id", "") for item in active),
            pool.map(_container_stats, (item.get("Id", "") for item in active)),
        ))
    for container in containers:
        cid = container.get("Id", "")
        metrics = stats_by_id.get(cid, {})
        labels = container.get("Labels") or {}
        safe_labels = {key: "[REDACTED]" if agent_config.SENSITIVE_KEY.search(key) else value for key, value in labels.items()}
        ports = [{"private": port.get("PrivatePort"), "public": port.get("PublicPort"), "type": port.get("Type"), "ip": port.get("IP")} for port in (container.get("Ports") or []) if isinstance(port, dict)]
        rows.append({"runtime": "docker", "id": cid[:12], "name": (container.get("Names") or [""])[0].lstrip("/"), "image": container.get("Image"), "state": container.get("State"), "status": container.get("Status"), "created": container.get("Created"), "command": _redact_text(str(container.get("Command") or ""))[:300], "ports": ports, "networks": sorted(((container.get("NetworkSettings") or {}).get("Networks") or {}).keys()), "labels": safe_labels, "metrics": metrics})
    sources["docker"] = {
        "status": docker_status,
        "reason": docker_reason,
        "count": len(containers),
        "stats_count": len(active),
        "stats_truncated": len(all_running) > len(active),
    }

    lxd_path = agent_config.LXD_SOCKET
    if not lxd_path.exists():
        sources["lxd"] = {"status": "not_configured", "count": 0, "reason": "LXD socket not present"}
    else:
        try:
            lxd = _unix_http_get(lxd_path, "/1.0/instances?recursion=1")
            instances = lxd.get("metadata", []) if isinstance(lxd, dict) else []
            for item in instances:
                rows.append({"runtime": "lxd", "name": item.get("name"), "type": item.get("type"), "status": item.get("status"), "architecture": item.get("architecture"), "profiles": item.get("profiles", []), "config": {key: value for key, value in (item.get("config") or {}).items() if key.startswith("limits.")}})
            sources["lxd"] = {"status": "available", "count": len(instances)}
        except (FileNotFoundError, OSError, json.JSONDecodeError) as exc:
            sources["lxd"] = {"status": "unavailable", "count": 0, "reason": str(exc)[:300]}

    lxc_rows = _collect_legacy_lxc()
    if lxc_rows is not None:
        rows.extend(lxc_rows)
        sources["lxc"] = {"status": "available", "count": len(lxc_rows)}

    try:
        kube = _collect_kubernetes()
        if kube["status"] == "available":
            rows.extend(kube["pods"])
        sources["kubernetes"] = {"status": kube["status"], "reason": kube.get("reason"), "count": len(kube.get("pods", []))}
    except Exception as exc:
        sources["kubernetes"] = {"status": "unavailable", "reason": str(exc)[:300], "count": 0}
    source_statuses = [item.get("status") for item in sources.values()]
    # "available" = at least one runtime answered (even with 0 containers); a runtime that is present
    # but failing is "unavailable"; nothing present at all is "not_configured".
    if "available" in source_statuses:
        status = "available"
    elif "unavailable" in source_statuses:
        status = "unavailable"
    else:
        status = "not_configured"
    return _status_data({"containers": rows, "sources": sources, "truncated": inventory_truncated}, status)


def _running_lxc_names() -> set[str]:
    names: set[str] = set()
    try:
        entries = [entry for entry in os.scandir(agent_config.HOST_PROC) if entry.name.isdigit()]
    except OSError:
        return names
    for entry in entries:
        cmdline = _read_text(Path(entry.path) / "cmdline", 1024).replace("\x00", " ")
        match = re.search(r"\[lxc monitor\]\s+\S+\s+(\S+)", cmdline)
        if match:
            names.add(match.group(1))
    return names


def _collect_legacy_lxc() -> list[dict[str, Any]] | None:
    """Classic LXC / Proxmox-style containers defined under /var/lib/lxc (None when LXC is not used)."""
    base = agent_config.HOST_ROOT / "var/lib/lxc"
    try:
        names = sorted(item.name for item in base.iterdir() if (item / "config").is_file())
    except OSError:
        return None
    running = _running_lxc_names()
    return [{"runtime": "lxc", "id": name, "name": name, "image": None, "state": "running" if name in running else "stopped", "status": "running" if name in running else "stopped"} for name in names]


def _discover_k8s_endpoint() -> tuple[str, dict[str, str], str | bool | httpx.CertTypes]:
    """Discover Kubernetes API URL and authorization headers from env, in-cluster SA, minikube or kubeconfigs."""
    if agent_config.KUBERNETES_API_URL and agent_config.KUBERNETES_TOKEN:
        headers = {"Authorization": f"Bearer {agent_config.KUBERNETES_TOKEN}"}
        verify: str | bool = agent_config.KUBERNETES_CA_CERT or False
        return agent_config.KUBERNETES_API_URL, headers, verify

    if agent_config.WINDOWS:
        return "", {}, False  # the paths below would be user-creatable folders on C:\; only explicit settings count

    # In-cluster service account
    sa_token_path = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
    sa_ca_path = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
    if sa_token_path.is_file():
        try:
            token = sa_token_path.read_text().strip()
            ca = str(sa_ca_path) if sa_ca_path.is_file() else False
            return "https://kubernetes.default.svc", {"Authorization": f"Bearer {token}"}, ca
        except OSError:
            pass

    # Multi-path kubeconfig discovery (K3s, Kubeadm, Minikube, user kubeconfigs)
    candidates = [
        agent_config.HOST_ROOT / "etc/rancher/k3s/k3s.yaml",
        Path("/etc/rancher/k3s/k3s.yaml"),
        agent_config.HOST_ROOT / "etc/kubernetes/admin.conf",
        Path("/etc/kubernetes/admin.conf"),
        agent_config.HOST_ROOT / "root/.kube/config",
        Path("/root/.kube/config"),
        agent_config.HOST_ROOT / "var/snap/microk8s/current/credentials/client.config",
    ]

    # Search user home directories on host for .kube/config (supports regular user and minikube)
    for home_base in (agent_config.HOST_ROOT / "home", Path("/home")):
        if home_base.is_dir():
            try:
                for u_dir in home_base.iterdir():
                    cfg = u_dir / ".kube" / "config"
                    if cfg.is_file():
                        candidates.append(cfg)
            except (OSError, PermissionError):
                pass

    for cfg in candidates:
        try:
            if cfg.is_file():
                txt = cfg.read_text(encoding="utf-8", errors="ignore")
                s_match = re.search(r"server:\s*([^\s]+)", txt)
                t_match = re.search(r"token:\s*([^\s]+)", txt)
                server = s_match.group(1).strip() if s_match else ""
                token = t_match.group(1).strip() if t_match else ""
                if server and token:
                    return server.rstrip("/"), {"Authorization": f"Bearer {token}"}, False
                elif server:
                    # Check client cert and key for mutual TLS (standard minikube kubeconfig)
                    client_cert_match = re.search(r"client-certificate:\s*([^\s]+)", txt)
                    client_key_match = re.search(r"client-key:\s*([^\s]+)", txt)
                    ca_match = re.search(r"certificate-authority:\s*([^\s]+)", txt)

                    client_cert = client_cert_match.group(1).strip() if client_cert_match else None
                    client_key = client_key_match.group(1).strip() if client_key_match else None
                    ca_cert = ca_match.group(1).strip() if ca_match else None

                    # If paths are on host, remap with HOST_ROOT
                    def _resolve_host_path(p: str | None) -> str | None:
                        if not p:
                            return None
                        raw = Path(p)
                        if raw.is_file():
                            return str(raw)
                        remapped = agent_config.HOST_ROOT / p.lstrip("/")
                        if remapped.is_file():
                            return str(remapped)
                        return None

                    cert_file = _resolve_host_path(client_cert)
                    key_file = _resolve_host_path(client_key)
                    ca_file = _resolve_host_path(ca_cert) or False

                    if cert_file and key_file:
                        return server.rstrip("/"), {"_cert": f"{cert_file}:{key_file}"}, ca_file
                    return server.rstrip("/"), {}, False
        except OSError:
            continue

    # Also detect active minikube docker container or apiserver port if mapped
    return "", {}, False


def _collect_kubernetes() -> dict[str, Any]:
    api_url, headers, verify = _discover_k8s_endpoint()
    items = []
    pod_metrics: dict[tuple[str, str], Any] = {}

    # Attempt 1: Query API server if endpoint discovered
    if api_url:
        try:
            cert_val = None
            req_headers = dict(headers)
            if "_cert" in req_headers:
                cert_val = tuple(req_headers.pop("_cert").split(":", 1))
            with httpx.Client(cert=cert_val, verify=verify, timeout=5.0) as client:
                resp = client.get(f"{api_url}/api/v1/pods", headers=req_headers)
                if resp.status_code == 200:
                    items = resp.json().get("items", [])
                    try:
                        m_resp = client.get(f"{api_url}/apis/metrics.k8s.io/v1beta1/pods", headers=req_headers)
                        if m_resp.status_code == 200:
                            for metric in m_resp.json().get("items", []):
                                m_meta = metric.get("metadata", {})
                                pod_metrics[(m_meta.get("namespace", "default"), m_meta.get("name", ""))] = metric.get("containers", [])
                    except (httpx.HTTPError, ValueError):
                        pass
        except (httpx.HTTPError, ValueError):
            pass

    # Attempt 2: Local unauthenticated Kubelet read-only port (10255)
    if not items:
        try:
            k_resp = httpx.get("http://127.0.0.1:10255/pods", timeout=2.5)
            if k_resp.status_code == 200:
                items = k_resp.json().get("items", [])
        except (httpx.HTTPError, ValueError):
            pass

    # Attempt 3: CLI fallback (k3s kubectl or kubectl)
    if not items:
        for cli in ("kubectl", "k3s"):
            cmd = [cli, "get", "pods", "-A", "-o", "json"] if cli == "kubectl" else ["k3s", "kubectl", "get", "pods", "-A", "-o", "json"]
            if shutil.which(cli):
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                    if proc.returncode == 0 and proc.stdout:
                        items = json.loads(proc.stdout).get("items", [])
                        break
                except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
                    pass

    if not items and not api_url:
        return {"status": "not_configured", "pods": [], "reason": "Kubernetes API URL, kubeconfig, or Kubelet not found"}
    elif not items:
        return {"status": "unavailable", "pods": [], "reason": "Kubernetes endpoint found but returned no pods or connection refused"}

    pods = []
    for item in items[:1000]:
        metadata = item.get("metadata", {})
        spec = item.get("spec", {})
        status = item.get("status", {})
        namespace = metadata.get("namespace", "default")
        name = metadata.get("name", "")
        phase = status.get("phase", "Unknown")

        container_statuses = status.get("containerStatuses", [])
        containers_spec = spec.get("containers", [])
        image = ""
        if container_statuses and isinstance(container_statuses, list) and container_statuses[0].get("image"):
            image = container_statuses[0].get("image")
        elif containers_spec and isinstance(containers_spec, list) and containers_spec[0].get("image"):
            image = containers_spec[0].get("image")

        # Compute real readiness from container statuses
        is_ready = True
        if container_statuses:
            is_ready = all(bool(c.get("ready")) for c in container_statuses if isinstance(c, dict))
        computed_state = phase.lower()
        if phase.lower() == "running" and not is_ready:
            computed_state = "not_ready"

        pods.append({
            "id": metadata.get("uid") or name,
            "runtime": "kubernetes",
            "namespace": namespace,
            "name": name,
            "display_name": f"{namespace}/{name}",
            "node": spec.get("nodeName"),
            "phase": phase,
            "state": computed_state,
            "status": "not_ready (0/1)" if (phase.lower() == "running" and not is_ready) else phase.lower(),
            "is_ready": is_ready,
            "pod_ip": status.get("podIP"),
            "image": image,
            "containers": container_statuses,
            "created_at": metadata.get("creationTimestamp"),
            "resource_metrics": pod_metrics.get((namespace, name), []),
        })

    return {"status": "available", "pods": pods}


def _unix_http_get(path: Path, request_path: str) -> Any:
    if not path.exists() or not path.is_socket():
        raise FileNotFoundError(str(path))
    status, content = _unix_request(path, request_path, 5.0)
    if status != 200:
        raise OSError(f"runtime API returned HTTP {status}")
    payload = json.loads(content)
    if isinstance(payload, dict) and payload.get("type") == "async":
        operation = payload.get("operation", "").rstrip("/")
        if operation:
            return _unix_http_get(path, operation + "/wait")
    return payload
