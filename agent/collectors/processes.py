from __future__ import annotations

import subprocess
from typing import Any

import psutil

import agent_config
from collectors import windows
from common import _read_text, _redact_text, _status_data
from samplers import _CPU_SAMPLER, _RATE_SAMPLER


_ATTRS = ("pid", "ppid", "name", "status", "memory_info", "num_threads", "username", "uids", "create_time", "cpu_times", "cmdline")


def _ppid_map() -> dict[int, int]:
    """Every process's parent from one snapshot. psutil on Windows takes a new snapshot per process when asked one
    by one (1.5 s for 270 processes, 3 ms for this). shortcut: a private psutil function; the version is pinned."""
    build = getattr(psutil, "_ppid_map", None)
    return build() if build else {}


def _process_infos():
    attrs = [name for name in _ATTRS if name != "uids" or hasattr(psutil.Process, "uids")]  # POSIX only
    if not agent_config.WINDOWS:
        yield from (proc.info for proc in psutil.process_iter(attrs=attrs))
        return
    # On Windows "status" costs most of a second and says "running" for nearly everything, so it is left unknown.
    parents = _ppid_map()
    # psutil keeps a process's name and start time for as long as its number lives, and Windows reuses numbers quickly.
    getattr(psutil.process_iter, "cache_clear", lambda: None)()
    for proc in psutil.process_iter(attrs=[name for name in attrs if name not in {"ppid", "status"}]):
        info = dict(proc.info)
        if info.get("pid") == 0:  # "System Idle Process" is the processor doing nothing, not a program using it
            continue
        info.setdefault("ppid", parents.get(info.get("pid")))
        yield info


def collect_processes() -> dict[str, Any]:
    rates = _RATE_SAMPLER.process_rates()  # % of ONE core, from two real reads; empty until measured
    cores = len(_CPU_SAMPLER.current()["cores"] or []) if _CPU_SAMPLER.current() else 0
    cores = cores or psutil.cpu_count(logical=True) or 1
    rows: list[dict[str, Any]] = []
    for item in _process_infos():
        try:
            pid = item.get("pid")
            memory = item.get("memory_info")
            cpu_times = item.get("cpu_times")
            created = item.get("create_time")
            total_cpu_time = (cpu_times.user + cpu_times.system) if cpu_times else None
            measured = rates.get(pid)
            core_pct = None
            if measured is not None and created is not None and abs(float(created) - measured[0]) <= agent_config.PID_REUSE_TOLERANCE_SECONDS:
                core_pct = measured[1]
            uids = item.get("uids")
            rows.append({
                "pid": pid, "ppid": item.get("ppid"), "name": item.get("name"), "status": item.get("status"),
                "elevated": uids.effective == 0 if uids else None,  # runs as root, Process Hacker's "Elevated"
                "rss_bytes": memory.rss if memory else None, "threads": item.get("num_threads"),
                "username": item.get("username"), "started_at": created,
                # Windows quoting is kept, so that a password with spaces is redacted whole.
                "command": _redact_text((subprocess.list2cmdline if agent_config.WINDOWS else " ".join)(item.get("cmdline") or []))[:2048]
                or item.get("name"),
                "cpu_time_seconds": total_cpu_time,
                # cpu_pct: share of the WHOLE machine (0-100, comparable with the system CPU figure).
                # cpu_core_pct: share of one core, like `top` (can exceed 100 for multi-threaded processes).
                # Both are None - not 0 - for a process that has not been measured twice yet.
                "cpu_pct": round(min(100.0, core_pct / cores), 2) if core_pct is not None else None,
                "cpu_core_pct": round(core_pct, 2) if core_pct is not None else None,
            })
            if agent_config.WINDOWS:
                rows[-1]["protected"] = windows.is_protected(pid, item.get("name"))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if agent_config.WINDOWS:  # Windows keeps the number of a parent that has exited, and may give it to someone else
        started = {row["pid"]: row["started_at"] for row in rows}
        for row in rows:
            parent_start = started.get(row["ppid"])
            if parent_start and row["started_at"] and parent_start > row["started_at"]:
                row["ppid"] = None
    by_rss = sorted(rows, key=lambda row: row.get("rss_bytes") or 0, reverse=True)
    by_cpu = sorted(rows, key=lambda row: row.get("cpu_core_pct") or 0, reverse=True)
    selected = {row["pid"]: row for row in (*by_rss[:agent_config.PROCESS_LIMIT], *by_cpu[:agent_config.PROCESS_LIMIT])}
    top = by_rss[:100]
    # Add the ancestors of every listed process, so the UI can draw a connected parent/child tree.
    by_pid = {row["pid"]: row for row in rows}
    listed = {row["pid"] for row in top}
    for row in list(top):
        parent = by_pid.get(row.get("ppid"))
        while parent is not None and parent["pid"] not in listed:
            listed.add(parent["pid"])
            top.append(parent)
            parent = by_pid.get(parent.get("ppid"))
    ranked = sorted(
        selected.values(),
        key=lambda row: ((row.get("cpu_pct") or 0.0), (row.get("rss_bytes") or 0)),
        reverse=True,
    )
    process_rows = ranked[:agent_config.PROCESS_LIMIT]

    oom = {}
    for line in _read_text(agent_config.HOST_PROC / "vmstat", 256_000).splitlines():
        key, _, value = line.partition(" ")
        if key in {"oom_kill", "oom_reaper"}:
            try:
                oom[key] = int(value.strip())
            except ValueError:
                pass
    return _status_data(
        {"process_count": len(rows), "top_by_rss": top, "rows": process_rows,
         "truncated": len(rows) > agent_config.PROCESS_LIMIT, "oom_counters": oom, "cpu_rates_measured": bool(rates)},
        "available" if rows else "partial",
    )
