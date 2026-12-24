from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import psutil

import agent_config


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_text(path: Path, limit: int = 2_000_000) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as stream:
            return stream.read(limit)
    except (OSError, PermissionError):
        return ""


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def _redact_text(value: str) -> str:
    for pattern in agent_config.SENSITIVE_VALUES:
        value = pattern.sub(r"\1[REDACTED]", value)
    return value


def _safe_fields(fields: dict[str, Any], redact: bool = True) -> dict[str, Any]:
    safe = {}
    for key, value in fields.items():
        if redact and agent_config.SENSITIVE_KEY.search(key):
            safe[key] = "[REDACTED]"
        elif isinstance(value, dict):
            safe[key] = _safe_fields(value, redact)
        elif isinstance(value, list):
            safe[key] = [
                _safe_fields(item, redact) if isinstance(item, dict)
                else _redact_text(item) if redact and isinstance(item, str)
                else item
                for item in value
            ]
        elif isinstance(value, str):
            safe[key] = _redact_text(value) if redact else value
        else:
            safe[key] = value
    return safe


def _status_data(data: Any, capability: str = "available") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "observed_at": _now(),
        "status": capability,
        "data": data,
    }


def _proc_mount_path(mountpoint: str) -> Path:
    relative = mountpoint.lstrip("/")
    return agent_config.HOST_ROOT / relative


def _read_first_line(path: Path, limit: int = 512) -> str | None:
    text = _read_text(path, limit).strip()
    return text.splitlines()[0].strip() if text else None


def _host_net_lines(name: str) -> Iterator[str]:
    """Lines of /proc/net/<name> as seen by the HOST, streamed: a busy host's socket table has no size cap.

    /host/proc/net is a symlink to `self/net`, i.e. the *collector container's own* network
    namespace (it only has eth0).  PID 1 lives in the host namespace, so /host/proc/1/net/<name>
    is the real host view (wlan0, enp3s0, ...).  Falls back to the container view if unreadable.
    """
    if agent_config.WINDOWS:
        return  # no /proc; C:\proc is not it
    for path in (agent_config.HOST_PROC / "1" / "net" / name, agent_config.HOST_PROC / "net" / name, Path("/proc/net") / name):
        try:
            with path.open("r", encoding="utf-8", errors="replace") as stream:
                first = stream.readline()
                if not first.strip():
                    continue
                yield first.rstrip("\n")
                for line in stream:
                    yield line.rstrip("\n")
                return
        except OSError:
            continue


def _host_net_file(name: str) -> str:
    return "\n".join(_host_net_lines(name))


def _parse_proc_net_dev() -> dict[str, dict[str, int]]:
    interfaces = {}
    content = _host_net_file("dev")
    for line in content.splitlines():
        if ":" not in line:
            continue
        iface, data = line.split(":", 1)
        iface = iface.strip()
        parts = data.split()
        if len(parts) >= 16:
            try:
                interfaces[iface] = {
                    "bytes_recv": int(parts[0]),
                    "packets_recv": int(parts[1]),
                    "errors_in": int(parts[2]),
                    "drops_in": int(parts[3]),
                    "bytes_sent": int(parts[8]),
                    "packets_sent": int(parts[9]),
                    "errors_out": int(parts[10]),
                    "drops_out": int(parts[11]),
                }
            except ValueError:
                continue
    return interfaces or _psutil_net_counters()


def _psutil_net_counters() -> dict[str, dict[str, int]]:
    """The same counters where there is no /proc/net/dev (Windows, macOS), so the rate sampler works there too."""
    try:
        counters = psutil.net_io_counters(pernic=True, nowrap=True)
    except (OSError, RuntimeError):
        return {}
    return {name: {"bytes_sent": item.bytes_sent, "bytes_recv": item.bytes_recv, "packets_sent": item.packets_sent,
                   "packets_recv": item.packets_recv, "errors_in": item.errin, "errors_out": item.errout,
                   "drops_in": item.dropin, "drops_out": item.dropout}
            for name, item in (counters or {}).items()}


def _iso_z(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z") if value else None
