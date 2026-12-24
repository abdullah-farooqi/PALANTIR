from __future__ import annotations

import os
import platform
import shutil
import time
from concurrent.futures import TimeoutError as FutureTimeout  # not the builtin before Python 3.11
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil
from fastapi import APIRouter, Header, HTTPException, Query

import agent_config
from auth import _guard
from canonical import COLLECTORS, PLATFORM, _CANONICAL_CACHE, _CANONICAL_LOCK, _canonical_collect, _canonical_envelope, _ensure_category_task
from capabilities import discover_capabilities
from collectors.logs import collect_logs, journal_dirs
from collectors.system import _cpu_model, _host_hostname, _host_machine_id, _read_os_release, _virtualization
from common import _iso_z, _now, _parse_proc_net_dev, _read_text, _status_data
from routes.capture import _PCAP_MANAGER
from samplers import _CPU_SAMPLER, _RATE_SAMPLER


router = APIRouter()


@router.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/api/v1/info")
def info(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    return {
        "name": PLATFORM.title,
        "version": agent_config.APP_VERSION,
        "hostname": _host_hostname(),
        "machine_id": _host_machine_id(),
        "os": platform.platform(),
        "os_release": _read_os_release(),
        "cpu_model": _cpu_model(),
        "schema_version": 1,
    }


@router.get("/api/v1/capabilities")
def capabilities(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    return {"schema_version": 1, "observed_at": _now(), "capabilities": discover_capabilities()}


@router.get("/api/v1/metrics/{category}")
def metrics(category: str, x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    collector = COLLECTORS.get(category)
    if collector is None:
        raise HTTPException(status_code=404, detail=f"Unknown category: {category}")
    try:
        payload = collector()
        return {"category": category, **payload}
    except Exception as exc:
        return {"category": category, **_status_data({"error": str(exc)[:300]}, "unavailable")}


@router.get("/v1/snapshot")
def canonical_snapshot(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    futures = {category: _ensure_category_task(category) for category in agent_config.CATEGORIES}
    deadline = time.monotonic() + agent_config.CATEGORY_TIMEOUT_SECONDS
    for future in futures.values():
        if future is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                future.result(timeout=remaining)
            except FutureTimeout:
                break
    categories = {
        "virtual_machines" if category == "vms" else category: _canonical_envelope(category)
        for category in agent_config.CATEGORIES
    }
    return {
        "schema_version": agent_config.SCHEMA_VERSION,
        "collector_version": agent_config.APP_VERSION,
        "collected_at": _iso_z(datetime.now(timezone.utc)),
        "categories": categories,
    }


@router.get("/v1/snapshot/{category}")
def canonical_snapshot_category(
    category: str,
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    internal = "vms" if category == "virtual_machines" else category
    if internal not in COLLECTORS:
        raise HTTPException(status_code=404, detail=f"Unknown category: {category}")
    return _canonical_collect(internal)


def capability_report() -> dict[str, Any]:
    """What this host can do, as /v1/capabilities answers it; the streaming sender sends the same."""
    discovered = discover_capabilities()
    entries: list[dict[str, Any]] = []
    for name, details in discovered.items():
        if name == "vms":
            name = "virtual_machines"
        details = details if isinstance(details, dict) else {"status": "unavailable"}
        entries.append({
            "name": name,
            "status": details.get("status", "unavailable"),
            "reason": details.get("reason"),
            "source": details.get("source", PLATFORM.source),
            "details": details,
        })
        nested = details.get("sources")
        if isinstance(nested, dict):
            for source_name, available in nested.items():
                entries.append({
                    "name": str(source_name),
                    "status": "available" if available else "not_configured",
                    "reason": None if available else f"{source_name} source is not configured or present",
                    "source": str(name),
                })
    return {
        "schema_version": agent_config.SCHEMA_VERSION,
        "collector_version": agent_config.APP_VERSION,
        "collected_at": _iso_z(datetime.now(timezone.utc)),
        "capabilities": entries,
    }


@router.get("/v1/capabilities")
def canonical_capabilities(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    return capability_report()


@router.get("/v1/health")
def canonical_health() -> dict[str, Any]:
    try:
        process = psutil.Process(os.getpid())
        memory_rss = process.memory_info().rss
        cpu_percent = process.cpu_percent(interval=0.05)
    except (OSError, psutil.Error):
        memory_rss, cpu_percent = None, None
    categories = {}
    for name in agent_config.CATEGORIES:
        with _CANONICAL_LOCK:
            item = _CANONICAL_CACHE.get(name)
            entry_exists = item is not None
        if entry_exists:
            category_status = _canonical_envelope(name)["status"]
        else:
            category_status = {"state": "unavailable", "last_success": None, "last_attempt": None}
        categories["virtual_machines" if name == "vms" else name] = {
            "state": category_status["state"],
            "last_success": category_status.get("last_success"),
            "last_attempt": category_status.get("last_attempt"),
        }
    return {
        "schema_version": agent_config.SCHEMA_VERSION,
        "collector_version": agent_config.APP_VERSION,
        "status": "ok",
        "checked_at": _iso_z(datetime.now(timezone.utc)),
        "uptime_seconds": round(time.monotonic() - agent_config.AGENT_STARTED_MONOTONIC, 2),
        "process": {"rss_bytes": memory_rss, "cpu_percent": cpu_percent},
        "categories": categories,
    }


@router.get("/api/v1/diagnostics")
def diagnostics(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    """Why is a number missing?  Shows what the collector can actually read on this host."""
    _guard(x_palantir_agent_token)
    cpu_now = _CPU_SAMPLER.current()
    return {
        "version": agent_config.APP_VERSION,
        "host_proc": str(agent_config.HOST_PROC),
        "host_root": str(agent_config.HOST_ROOT),
        "proc_stat_readable": bool(_read_text(agent_config.HOST_PROC / "stat", 4096)),
        "host_net_namespace_readable": bool(_read_text(agent_config.HOST_PROC / "1" / "net" / "dev", 4096)),
        "host_mounts_readable": bool(_read_text(agent_config.HOST_PROC / "1" / "mounts", 4096)),
        "cpu_sampler": {
            "thread_alive": bool(_CPU_SAMPLER._thread and _CPU_SAMPLER._thread.is_alive()),
            "samples_buffered": _CPU_SAMPLER.count(),
            "current_cpu_pct": cpu_now["cpu_pct"] if cpu_now else None,
            "last_error": _CPU_SAMPLER.last_error,
        },
        "rate_sampler": {
            "thread_alive": bool(_RATE_SAMPLER._thread and _RATE_SAMPLER._thread.is_alive()),
            "fresh": _RATE_SAMPLER.fresh(),
            "processes_measured": len(_RATE_SAMPLER.process_rates()),
            "last_error": _RATE_SAMPLER.last_error,
        },
        "interfaces": sorted(_parse_proc_net_dev()),
        "token_configured": bool(agent_config.AGENT_TOKEN),
        "sockets": {
            "docker": str(agent_config.DOCKER_SOCKET) if agent_config.DOCKER_SOCKET.exists() else None,
            "lxd": str(agent_config.LXD_SOCKET) if agent_config.LXD_SOCKET.exists() else None,
            "libvirt": str(agent_config.LIBVIRT_SOCKET) if agent_config.LIBVIRT_SOCKET.exists() else None,
            "dbus": None if agent_config.WINDOWS else next((str(path) for path in (Path("/host/run/dbus/system_bus_socket"), Path("/run/dbus/system_bus_socket")) if path.exists()), None),
        },
        "tools": {name: bool(shutil.which(name)) for name in ("busctl", "systemctl", "journalctl", "virsh", "nft", "tcpdump", "zstd")},
        "packet_capture": _PCAP_MANAGER.status(),
        "journal_dirs": [str(path) for path in journal_dirs()],
        "virtualization": _virtualization(),
    }


@router.get("/api/v1/samples/cpu")
def cpu_samples(
    since: float = Query(default=0, ge=0, description="Only samples newer than this Unix time (seconds)"),
    limit: int = Query(default=900, ge=1, le=agent_config.CPU_SAMPLE_BUFFER),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Per-second total-CPU samples ({t, cpu_pct}), oldest first. `now` lets the caller correct for clock skew."""
    _guard(x_palantir_agent_token)
    samples = _CPU_SAMPLER.since(since, limit)
    return {
        "schema_version": 1,
        "status": "available" if samples or _CPU_SAMPLER.current() else "unavailable",
        "now": time.time(),
        "interval_seconds": agent_config.CPU_SAMPLE_INTERVAL,
        "samples": samples,
    }


@router.get("/api/v1/logs")
def logs(
    since: float = Query(default=0, ge=0),
    limit: int = Query(default=5000, ge=1, le=5000),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    return collect_logs(since, limit)


@router.get("/v1/logs")
def canonical_logs(
    since_cursor: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=500, ge=1, le=5000),
    service: str | None = Query(default=None, max_length=255),
    severity: str | None = Query(default=None, max_length=32),
    contains: str | None = Query(default=None, max_length=512),
    pid: int | None = Query(default=None, ge=1),
    source: str | None = Query(default=None, max_length=255),
    since: float | None = Query(default=None, ge=0),
    until: float | None = Query(default=None, ge=0),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard(x_palantir_agent_token)
    cursor_time = since or 0.0
    cursor_event_id = None
    if since_cursor:
        try:
            raw_time, separator, raw_id = since_cursor.partition("|")
            cursor_time = max(cursor_time, float(raw_time))
            cursor_event_id = raw_id if separator else None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="since_cursor must be an epoch cursor optionally followed by |event_id") from exc
    if until is not None and since is not None and until < since:
        raise HTTPException(status_code=400, detail="until must be greater than or equal to since")

    legacy = collect_logs(cursor_time, limit, redact=not agent_config.UNREDACTED_LOGS)
    legacy_data = legacy.get("data") if isinstance(legacy.get("data"), dict) else {}
    candidates = legacy_data.get("events") if isinstance(legacy_data.get("events"), list) else []
    filtered = []
    wanted_severity = severity.lower() if severity else None
    for event in candidates:
        if not isinstance(event, dict):
            continue
        event_time = float(event.get("timestamp_epoch") or 0)
        if cursor_event_id and event_time == cursor_time and str(event.get("event_id")) <= cursor_event_id:
            continue
        if since is not None and event_time < since or until is not None and event_time > until:
            continue
        if service and service.lower() not in str(event.get("service") or "").lower():
            continue
        if source and source.lower() not in str(event.get("source") or "").lower():
            continue
        if wanted_severity and str(event.get("severity", "")).lower() != wanted_severity:
            continue
        if pid is not None and event.get("pid") != pid:
            continue
        if contains and contains.lower() not in str(event.get("message") or "").lower():
            continue
        filtered.append(event)
    filtered.sort(key=lambda event: (event.get("timestamp_epoch", 0), event.get("event_id", "")))
    # Never cut the list here: file lines are consumed when read, so a line cut off would be lost.
    events = filtered
    last = events[-1] if events else None
    next_cursor = (
        f"{last.get('timestamp_epoch')}|{last.get('event_id')}" if last else f"{legacy_data.get('next_since', cursor_time)}"
    )
    state = str(legacy.get("status", "unavailable"))
    return {
        "schema_version": agent_config.SCHEMA_VERSION,
        "collector_version": agent_config.APP_VERSION,
        "collected_at": _iso_z(datetime.now(timezone.utc)),
        "status": {
            "state": state,
            "reason": legacy_data.get("reason"),
            "source": "windows-event-log" if agent_config.WINDOWS else "journald-and-allowlisted-files",
            "last_success": _iso_z(datetime.now(timezone.utc)) if state == "available" else None,
            "last_attempt": _iso_z(datetime.now(timezone.utc)),
        },
        "data": {
            "events": [{key: value for key, value in event.items() if key != "timestamp_epoch"} for event in events],
            "next_cursor": next_cursor,
            "has_more": bool(legacy_data.get("has_more")),
            "dropped": 0,
            "redaction_applied": not agent_config.UNREDACTED_LOGS,
        },
    }
