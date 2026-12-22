"""Which service manager the host runs, and its services, without needing the manager's own commands.

systemd is listed by collectors/services.py (D-Bus). OpenRC and runit are read from the state folders they keep, so
the same code works natively and from the Docker image (host mounted at /host), where the host's commands do not exist.
SysV init has no state folder, so it is the one that runs a command, and its list is only best effort.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import agent_config
from common import _read_first_line

SERVICE_COMMAND_TIMEOUT_SECONDS = 5
MAX_UNIT_NAME_LENGTH = 128
_SYSTEMD_PID1_NAMES = {"systemd", "systemd-shutdown"}
_RUNIT_DIRECTORIES = ("etc/service", "var/service")
# The first folder a service is found in decides its state: during a change it can sit in two.
_OPENRC_STATES = (
    ("failed", "failed", "failed"),
    ("starting", "activating", "starting"),
    ("stopping", "deactivating", "stopping"),
    ("started", "active", "started"),
    ("inactive", "inactive", "inactive"),
)
_RUNIT_ACTIVE = {"run": "active", "finish": "deactivating"}
_SYSV_STATUS_LINE = re.compile(r"^\s*\[\s*([+\-?])\s*\]\s+(\S+)")
_SYSV_ACTIVE = {"+": ("active", "running"), "-": ("inactive", "stopped"), "?": ("unknown", "unknown")}
UNSUPPORTED_REASON = "The host has no supported service manager (systemd, OpenRC, runit or SysV init)."


def _row(unit: str, active: str, sub: str, description: str) -> dict[str, str]:
    return {"unit": unit[:MAX_UNIT_NAME_LENGTH], "load": "loaded", "active": active, "sub": sub, "description": description}


def _follow(path: Path) -> Path:
    """Follow a link as the host would: an absolute target is re-rooted when the host is mounted under /host."""
    for _ in range(4):
        if not path.is_symlink():
            return path
        target = Path(os.readlink(path))
        path = agent_config.HOST_ROOT / str(target).lstrip("/") if target.is_absolute() else path.parent / target
    return path


def _entries(directory: Path) -> list[Path]:
    try:
        return sorted(directory.iterdir())
    except OSError:
        return []


def _runit_directories() -> list[Path]:
    return [agent_config.HOST_ROOT / relative for relative in _RUNIT_DIRECTORIES]


def _runit_services() -> list[Path]:
    return [entry for directory in _runit_directories() for entry in _entries(directory) if _follow(entry / "supervise").is_dir()]


def detect_manager() -> str:
    """systemd, openrc, runit, sysv or none. First match wins."""
    root = agent_config.HOST_ROOT
    pid_1 = (_read_first_line(agent_config.HOST_PROC / "1/comm", 128) or "").strip()
    # /run/systemd/system is systemd's own "booted with systemd" test; it also holds in a container that cannot see PID 1.
    if pid_1 in _SYSTEMD_PID1_NAMES or (root / "run/systemd/system").is_dir():
        return "systemd"
    if (root / "run/openrc").is_dir():  # OpenRC's PID 1 is a plain "init", so its state folder is the signal
        return "openrc"
    if _runit_services():
        return "runit"
    if any(_entries(root / "etc/init.d")):
        return "sysv"
    return "none"


def list_openrc() -> list[dict[str, str]]:
    root = agent_config.HOST_ROOT
    runlevel_of: dict[str, str] = {}
    for level in _entries(root / "etc/runlevels"):
        for service in _entries(level):
            runlevel_of.setdefault(service.name, level.name)
    state_of: dict[str, tuple[str, str]] = {}
    for folder, active, sub in _OPENRC_STATES:
        for service in _entries(root / "run/openrc" / folder):
            state_of.setdefault(service.name, (active, sub))
    rows = []
    for name in sorted(runlevel_of.keys() | state_of.keys()):
        active, sub = state_of.get(name, ("inactive", "stopped"))
        level = runlevel_of.get(name)
        rows.append(_row(name, active, sub, f"OpenRC service, runlevel {level}" if level else "OpenRC service"))
    return rows


def list_runit() -> list[dict[str, str]]:
    rows: dict[str, dict[str, str]] = {}
    for service in _runit_services():
        stat = (_read_first_line(_follow(service / "supervise") / "stat", 32) or "").strip() or "unknown"
        rows.setdefault(service.name, _row(service.name, _RUNIT_ACTIVE.get(stat, "inactive"), stat, "runit service"))
    return list(rows.values())


def parse_sysv_status(output: str) -> list[dict[str, str]]:
    rows = []
    for line in output.splitlines():
        match = _SYSV_STATUS_LINE.match(line)
        if match:
            active, sub = _SYSV_ACTIVE[match.group(1)]
            rows.append(_row(match.group(2), active, sub, "SysV init script"))
    return rows


def _list_sysv() -> tuple[list[dict[str, str]], str]:
    command = shutil.which("service")
    if not command:
        return [], "unavailable"
    try:
        result = subprocess.run([command, "--status-all"], capture_output=True, text=True, timeout=SERVICE_COMMAND_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return [], "unavailable"
    # Some versions print the status lines on stderr.
    return parse_sysv_status(result.stdout + "\n" + result.stderr), "partial"


def list_services(manager: str) -> tuple[list[dict[str, str]], str, str | None]:
    """Rows, collector status and a reason, for every manager except systemd."""
    if manager == "openrc":
        return list_openrc(), "available", None
    if manager == "runit":
        return list_runit(), "available", None
    if manager == "sysv":
        rows, status = _list_sysv()
        return rows, status, "SysV init has no state folder; this list is best effort." if status == "partial" else None
    return [], "unsupported", UNSUPPORTED_REASON
