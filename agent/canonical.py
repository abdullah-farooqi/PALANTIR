from __future__ import annotations

import copy
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout  # not the builtin before Python 3.11
from datetime import datetime, timedelta, timezone
from typing import Any

import psutil

import agent_config
import platforms
from common import _iso_z, _read_first_line


PLATFORM = platforms.select()


# A plain dict that tests may edit; each platform selection gets its own copy.
COLLECTORS = PLATFORM.collectors


# Canonical reads use independent category caches. A slow optional source cannot delay or
# overwrite a successful result from another category. The legacy endpoints below continue
# to call collectors directly and keep their original response shape.
_CANONICAL_EXECUTOR = ThreadPoolExecutor(max_workers=len(COLLECTORS), thread_name_prefix="palantir-category")


_CANONICAL_LOCK = threading.RLock()


# last_attempt and last_success are time.monotonic() readings: a wall clock stepped back must not freeze
# the cache or make old data look fresh. They become wall-clock times only when shown.
_CANONICAL_CACHE: dict[str, dict[str, Any]] = {}


def _refresh_interval(entry: dict[str, Any]) -> float:
    """Seconds to wait before asking this category again: the normal refresh, doubled for each miss in a row."""
    normal = agent_config.CATEGORY_REFRESH_SECONDS
    ceiling = max(normal, agent_config.CATEGORY_BACKOFF_MAX_SECONDS)
    return min(normal * 2 ** min(entry.get("misses", 0), 16), ceiling)


def _category_task(category: str) -> None:
    entry = _CANONICAL_CACHE[category]
    try:
        result = COLLECTORS[category]()
        state = str(result.get("status", "unavailable"))
        if category == "services" and state in {"unavailable", "permission_denied"}:
            init_name = _read_first_line(agent_config.HOST_PROC / "1/comm", 128).strip()
            if init_name not in {"systemd", "systemd-shutdown"}:
                state = "unsupported"
                result.setdefault("data", {})["reason"] = "The host is not running systemd."
        if state not in {"available", "partial", "not_configured", "unsupported", "permission_denied", "unavailable"}:
            state = "unavailable"
        with _CANONICAL_LOCK:
            entry["last_attempt"] = time.monotonic()
            entry["failure_reason"] = result.get("reason") or (
                result.get("data", {}).get("reason") if isinstance(result.get("data"), dict) else None
            )
            entry["failure_state"] = state
            if state in {"available", "partial"} and isinstance(result.get("data"), dict):
                entry["data"] = result["data"]
                entry["state"] = state
                entry["last_success"] = entry["last_attempt"]
                entry["failure_reason"] = None
                entry["misses"] = 0
            else:
                entry["misses"] = entry.get("misses", 0) + 1
            entry["future"] = None
    except Exception as exc:
        with _CANONICAL_LOCK:
            entry["last_attempt"] = time.monotonic()
            entry["failure_state"] = "unavailable"
            entry["failure_reason"] = f"{type(exc).__name__}: {exc}"[:300]
            entry["misses"] = entry.get("misses", 0) + 1
            entry["future"] = None


def _ensure_category_task(category: str):
    now = time.monotonic()
    with _CANONICAL_LOCK:
        entry = _CANONICAL_CACHE.setdefault(category, {
            "data": None, "state": "unavailable", "failure_state": "unavailable",
            "failure_reason": "No collection attempt has completed.", "last_attempt": None,
            "last_success": None, "future": None, "misses": 0,
        })
        future = entry.get("future")
        recently_attempted = entry["last_attempt"] is not None and (
            now - entry["last_attempt"] < _refresh_interval(entry)
        )
        if future is not None and not future.done():
            return future
        if recently_attempted:
            return None
        entry["last_attempt"] = now
        future = _CANONICAL_EXECUTOR.submit(_category_task, category)
        entry["future"] = future
        return future


def _canonical_data(category: str, original: dict[str, Any]) -> dict[str, Any]:
    data = copy.deepcopy(original)
    if category == "system":
        data.setdefault("system_info", {
            "hostname": data.get("hostname"), "kernel": data.get("kernel"),
            "architecture": data.get("architecture"), "os_release": data.get("os_release"),
            "uptime_seconds": data.get("uptime_seconds"),
        })
        data.setdefault("cpu", {
            "model": data.get("cpu_model"), "physical_cores": psutil.cpu_count(logical=False),
            "logical_cores": data.get("cpu_logical_count"), "utilization_percent": data.get("cpu_pct"),
            "per_core_percent": data.get("cpu_cores_pct", []), "load_average": data.get("load_average"),
            "times": data.get("cpu_times"),
        })
        memory = data.get("memory") if isinstance(data.get("memory"), dict) else {}
        data.setdefault("swap", {})
        data["memory"] = {**memory, "used_bytes": memory.get("total_bytes", 0) - memory.get("available_bytes", 0)
                           if memory.get("total_bytes") is not None and memory.get("available_bytes") is not None
                           else memory.get("used_bytes")}
    elif category == "network":
        interfaces = data.get("interfaces") if isinstance(data.get("interfaces"), dict) else {}
        interface_rows = [
            {"name": name, "is_loopback": name == "lo" or info.get("kind") == "loopback", **info}
            for name, info in interfaces.items() if isinstance(info, dict)
        ]
        data["interface_counters"] = interfaces
        data["interface_rows"] = interface_rows
        data["interfaces"] = interface_rows
    elif category == "storage":
        data["disks"] = data.get("disk_io", [])
        filesystems = data.get("filesystems") if isinstance(data.get("filesystems"), list) else []
        data["filesystems"] = [
            {**filesystem, "used_percent": filesystem.get("percent")}
            for filesystem in filesystems if isinstance(filesystem, dict)
        ]
        raid = data.get("raid") if isinstance(data.get("raid"), dict) else None
        if raid is not None and not raid.get("detected"):
            data["raid_details"] = raid
            data["raid"] = None
            data["raid_status"] = {"state": "unsupported", "reason": "No software RAID arrays were found in /proc/mdstat."}
        else:
            data["raid_status"] = {"state": "available", "reason": None}
    elif category == "services":
        units = data.get("services") if isinstance(data.get("services"), list) else []
        data["units"] = units
        data["summary"] = {
            "total": len(units),
            "active": sum(1 for row in units if row.get("active") == "active"),
            "failed": sum(1 for row in units if row.get("active") == "failed"),
            "manager": data.get("manager"),
        }
    elif category == "processes":
        rows = data.get("rows") if isinstance(data.get("rows"), list) else data.get("top_by_rss", [])
        data["rows"] = [
            {**row, "user": row.get("username"), "start_time": row.get("started_at"),
             "memory_bytes": row.get("rss_bytes")}
            for row in rows if isinstance(row, dict)
        ]
        data["total"] = data.get("process_count", len(data["rows"]))
    elif category == "connections":
        data.setdefault("total", data.get("count", len(data.get("sockets", []))))
        sockets = data.get("sockets") if isinstance(data.get("sockets"), list) else []
        data["sockets"] = [
            {**row, "owner_pid": row.get("pid"), "owner_name": row.get("process")}
            for row in sockets if isinstance(row, dict)
        ]
    elif category == "containers":
        containers = data.get("containers") if isinstance(data.get("containers"), list) else []
        normalized = []
        for row in containers:
            if not isinstance(row, dict):
                continue
            metrics = row.get("metrics") if isinstance(row.get("metrics"), dict) else {}
            for field in ("memory_usage_bytes", "memory_limit_bytes", "memory_percent", "cpu_percent",
                          "net_rx_bytes", "net_tx_bytes", "block_read_bytes", "block_write_bytes", "pids"):
                metrics.setdefault(field, None)
            status_text = str(row.get("state") or row.get("status") or "").lower()
            row = {**row, "metrics": metrics, "state": status_text.split()[0] if status_text else None}
            normalized.append(row)
        data["containers"] = normalized
        data["summary"] = {
            "total": len(normalized),
            "running": sum(1 for row in normalized if row.get("state") in {"running", "up"}),
        }
    elif category == "vms":
        vms = data.get("vms") if isinstance(data.get("vms"), list) else []
        data["virtual_machines"] = [
            {**vm, "source": vm.get("runtime"), "memory_used_bytes": vm.get("memory_bytes", vm.get("used_memory")),
             "memory_limit_bytes": vm.get("max_memory_bytes", vm.get("max_memory")),
             "virtual_cpus": vm.get("cpu_count")}
            for vm in vms if isinstance(vm, dict)
        ]
        data["summary"] = {
            "total": len(data["virtual_machines"]),
            "running": sum(1 for vm in data["virtual_machines"] if str(vm.get("state", "")).lower() == "running"),
        }
    return data


def _canonical_envelope(category: str, override_reason: str | None = None) -> dict[str, Any]:
    entry = _CANONICAL_CACHE[category]
    now, now_monotonic = datetime.now(timezone.utc), time.monotonic()
    with _CANONICAL_LOCK:
        data = entry.get("data")
        last_success = entry.get("last_success")
        last_attempt = entry.get("last_attempt")
        state = entry.get("state") if data is not None else entry.get("failure_state", "unavailable")
        reason = entry.get("failure_reason")
        future = entry.get("future")
    if override_reason:
        state = "stale" if data is not None else "unavailable"
        reason = override_reason
    elif future is not None and not future.done():
        state = "stale" if data is not None else "unavailable"
        reason = "Collection is still in progress."
    elif data is not None and last_success is not None and (
        now_monotonic - last_success > agent_config.CATEGORY_REFRESH_SECONDS * 3
    ):
        state, reason = "stale", "Last successful collection is older than three refresh intervals."
    elif data is not None and entry.get("failure_state") not in {"available", "partial"}:
        state = "stale"
    canonical_name = "virtual_machines" if category == "vms" else category
    last_success, last_attempt = (None if reading is None else now - timedelta(seconds=now_monotonic - reading)
                                  for reading in (last_success, last_attempt))
    return {
        "schema_version": agent_config.SCHEMA_VERSION,
        "category": canonical_name,
        "collector_version": agent_config.APP_VERSION,
        "collected_at": _iso_z(last_success or last_attempt) or _iso_z(now),
        # The collector's own clock at this moment, so a reader can work out the data's age without trusting both clocks to agree.
        "served_at": _iso_z(now),
        "status": {
            "state": state,
            "reason": reason,
            "source": PLATFORM.source,
            "last_success": _iso_z(last_success),
            "last_attempt": _iso_z(last_attempt),
        },
        "data": _canonical_data(category, data) if isinstance(data, dict) else None,
    }


def _canonical_collect(category: str, wait_seconds: float | None = agent_config.CATEGORY_TIMEOUT_SECONDS) -> dict[str, Any]:
    future = _ensure_category_task(category)
    if future is not None and wait_seconds is not None:
        try:
            future.result(timeout=wait_seconds)
        except FutureTimeout:
            return _canonical_envelope(category, "Category collection exceeded its time limit.")
    return _canonical_envelope(category)
