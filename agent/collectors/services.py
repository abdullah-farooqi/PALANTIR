from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any
from collectors import init_systems
from common import _status_data


def _service_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    return [row for row in rows if row["unit"].endswith(".service")]


def _systemd_via_busctl(bus: Path) -> list[dict[str, str]] | None:
    """Ask the HOST's systemd over D-Bus (works from a container, unlike systemctl)."""
    busctl = shutil.which("busctl")
    if not busctl:
        return None
    try:
        result = subprocess.run(
            [busctl, f"--address=unix:path={bus}", "call", "org.freedesktop.systemd1",
             "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "ListUnits", "--json=short"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if result.returncode:
            return None
        # ListUnits returns a(ssssssouso): name, description, load, active, sub, followed, path, job...
        units = json.loads(result.stdout)["data"][0]
        return _service_rows([
            {"unit": str(u[0]), "description": str(u[1]), "load": str(u[2]), "active": str(u[3]), "sub": str(u[4])}
            for u in units if isinstance(u, list) and len(u) >= 5
        ])
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError, IndexError, TypeError):
        return None


def _systemd_via_systemctl(bus: Path | None) -> tuple[list[dict[str, str]], str]:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return [], "unavailable"
    env = dict(os.environ)
    if bus is not None:
        env["DBUS_SYSTEM_BUS_ADDRESS"] = f"unix:path={bus}"
    try:
        result = subprocess.run(
            [systemctl, "--no-pager", "--all", "--type=service", "--output=json", "list-units"],
            capture_output=True, text=True, timeout=5, check=False, env=env,
        )
        if result.returncode:
            return [], "permission_denied"
        parsed = json.loads(result.stdout)
        if isinstance(parsed, dict):
            parsed = parsed.get("units", [])
        if not isinstance(parsed, list):
            return [], "unavailable"
        return _service_rows([
            {"unit": str(row.get("unit", "")), "load": str(row.get("load", "")), "active": str(row.get("active", "")),
             "sub": str(row.get("sub", "")), "description": str(row.get("description", ""))}
            for row in parsed if isinstance(row, dict)
        ]), "available"
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return [], "unavailable"


def _systemd_services() -> tuple[list[dict[str, str]], str]:
    bus = next((path for path in (Path("/host/run/dbus/system_bus_socket"), Path("/run/dbus/system_bus_socket"))
                if path.exists()), None)
    if bus is not None:
        # systemctl refuses to run inside a container ("Running in chroot, ignoring command"),
        # so talk to the host's systemd directly over its D-Bus socket first.
        services = _systemd_via_busctl(bus)
        if services is not None:
            return services, "available"
    # Bare-metal install (no container): plain systemctl still works.
    return _systemd_via_systemctl(bus)


def collect_services() -> dict[str, Any]:
    manager = init_systems.detect_manager()
    if manager == "systemd":
        services, status = _systemd_services()
        return _status_data({"manager": manager, "services": services}, status)
    services, status, reason = init_systems.list_services(manager)
    data: dict[str, Any] = {"manager": manager, "services": services}
    if reason:
        data["reason"] = reason
    return _status_data(data, status)
