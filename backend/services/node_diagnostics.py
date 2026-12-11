"""What the agent says it can read on its host, cut down to facts: no host paths, no secrets, and a size limit on everything."""
from __future__ import annotations

from typing import Any

from core.security import redact_sensitive_message

MAX_INTERFACES = 64
MAX_TOOLS = 32
_SOCKETS = ("docker", "lxd", "libvirt", "dbus")
_VIRTUALIZATION = ("vendor", "product", "hypervisor", "is_virtual")


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _sampler(raw: Any, extra: tuple[str, ...]) -> dict[str, Any]:
    raw = _dict(raw)
    error = raw.get("last_error")
    view = {"running": bool(raw.get("thread_alive")), "last_error": redact_sensitive_message(str(error)[:300]) if error else None}
    view.update({key: raw.get(key) for key in extra})
    return view


def diagnostics_view(raw: Any) -> dict[str, Any]:
    raw = _dict(raw)
    sockets, tools, virtual = _dict(raw.get("sockets")), _dict(raw.get("tools")), _dict(raw.get("virtualization"))
    interfaces = raw.get("interfaces") if isinstance(raw.get("interfaces"), list) else []
    return {
        "agent_version": str(raw.get("version"))[:40] if raw.get("version") is not None else None,
        "readable": {"cpu_counters": bool(raw.get("proc_stat_readable")), "network_counters": bool(raw.get("host_net_namespace_readable")),
                     "mounts": bool(raw.get("host_mounts_readable")), "journal": bool(raw.get("journal_dirs"))},
        "cpu_sampler": _sampler(raw.get("cpu_sampler"), ("samples_buffered", "current_cpu_pct")),
        "rate_sampler": _sampler(raw.get("rate_sampler"), ("fresh", "processes_measured")),
        "interfaces": [str(name)[:40] for name in interfaces[:MAX_INTERFACES]],
        "token_configured": bool(raw.get("token_configured")),
        "sockets": {name: bool(sockets.get(name)) for name in _SOCKETS},
        "tools": {str(name)[:40]: bool(found) for name, found in list(tools.items())[:MAX_TOOLS]},
        "virtualization": {key: virtual.get(key) for key in _VIRTUALIZATION},
    }
