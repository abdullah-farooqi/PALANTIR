from __future__ import annotations

import itertools
import os
from collections import Counter
import socket
from pathlib import Path
from typing import Any

import psutil

from common import _host_net_lines, _read_text, _status_data
import agent_config


_TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
               "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


_MAX_SOCKETS = agent_config.SOCKET_LIMIT


def _decode_socket_address(value: str, ipv6: bool) -> tuple[str, int] | None:
    try:
        host, port = value.split(":")
        raw = bytes.fromhex(host)
        if ipv6:
            raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            return socket.inet_ntop(socket.AF_INET6, raw), int(port, 16)
        return socket.inet_ntop(socket.AF_INET, raw[::-1]), int(port, 16)
    except (ValueError, OSError):
        return None


def _socket_inode_owners(wanted: set[str]) -> tuple[dict[str, int], int]:
    """Map socket inode -> pid with ONE pass over /proc/<pid>/fd.

    Also returns how many processes refused the read: without CAP_SYS_PTRACE in the HOST user
    namespace (rootless Docker, a non-root service) the kernel hides other processes' open files.
    """
    owners: dict[str, int] = {}
    denied = 0
    if not wanted:
        return owners, denied
    proc_dirs = [agent_config.HOST_PROC]
    if agent_config.HOST_PROC != Path("/proc") and Path("/proc").exists():
        proc_dirs.append(Path("/proc"))
    for proc_dir in proc_dirs:
        try:
            entries = [entry for entry in os.scandir(proc_dir) if entry.name.isdigit()]
        except OSError:
            continue
        for entry in entries:
            if len(owners) >= len(wanted):
                return owners, denied
            refused = False
            try:
                for fd in os.scandir(f"{entry.path}/fd"):
                    try:
                        target = os.readlink(fd.path)
                    except PermissionError:
                        refused = True  # listing works in a user namespace, reading the links does not
                        break
                    except OSError:
                        continue
                    if target.startswith("socket:[") and target[8:-1] in wanted:
                        owners.setdefault(target[8:-1], int(entry.name))
            except PermissionError:
                refused = True
            except OSError:
                continue
            denied += refused
    return owners, denied


def _process_name(pid: int) -> str | None:
    try:
        return psutil.Process(pid).name() or None
    except (psutil.Error, OSError):
        return None


def _psutil_connections() -> dict[str, Any]:
    """The same rows from psutil, for systems without /proc. A table we may not read is said so, never shown as empty."""
    try:
        found = psutil.net_connections("inet")
    except (psutil.AccessDenied, OSError) as exc:
        return _status_data({"count": None, "truncated": False, "sockets": [], "states": {},
                             "reason": f"The socket table could not be read: {type(exc).__name__}"}, "permission_denied")
    states: Counter[str] = Counter()
    names: dict[int, str | None] = {}
    rows: list[dict[str, Any]] = []
    for item in found:
        kind = "tcp" if item.type == socket.SOCK_STREAM else "udp"
        state = item.status if kind == "tcp" else "NONE"
        if kind == "tcp":
            states[state] += 1
        if len(rows) >= _MAX_SOCKETS or not item.laddr:
            continue
        pid = item.pid or None
        if pid is not None and pid not in names:
            names[pid] = _process_name(pid)
        rows.append({
            "pid": pid, "process": names.get(pid), "family": "ipv6" if item.family == socket.AF_INET6 else "ipv4", "type": kind,
            "local_address": item.laddr.ip, "local_port": item.laddr.port,
            "remote_address": item.raddr.ip if item.raddr else None,
            "remote_port": item.raddr.port if item.raddr else None,
            "state": state,
        })
    return _status_data({"count": len(found), "truncated": len(found) > len(rows), "sockets": rows, "states": dict(states)})


def collect_connections() -> dict[str, Any]:
    if agent_config.WINDOWS:
        return _psutil_connections()
    # Read the HOST's socket tables (not this container's) and resolve owners in a single pass.
    parsed: list[dict[str, Any]] = []
    total_count = 0
    states: Counter[str] = Counter()  # every TCP socket, so a SYN flood shows past the row limit
    for table, kind, ipv6 in (("tcp", "tcp", False), ("tcp6", "tcp", True), ("udp", "udp", False), ("udp6", "udp", True)):
        for line in itertools.islice(_host_net_lines(table), 1, None):
            fields = line.split()
            if len(fields) < 10:
                continue
            local = _decode_socket_address(fields[1], ipv6)
            remote = _decode_socket_address(fields[2], ipv6)
            if local is None:
                continue
            connected = remote is not None and remote[1] != 0
            item = {
                "family": "ipv6" if ipv6 else "ipv4", "type": kind, "local": local,
                "remote": remote if connected else None,
                "state": _TCP_STATES.get(fields[3].upper(), "UNKNOWN") if kind == "tcp" else "NONE",
                "inode": fields[9],
            }
            total_count += 1
            if kind == "tcp":
                states[item["state"]] += 1
            if len(parsed) < _MAX_SOCKETS:
                parsed.append(item)
    if not parsed:
        return _status_data({"count": total_count, "truncated": total_count > 0, "sockets": [], "states": dict(states)}, "partial")

    owners, denied = _socket_inode_owners({row["inode"] for row in parsed if row["inode"] != "0"})
    names: dict[int, str | None] = {}

    def process_name(pid: int | None) -> str | None:
        if pid is None:
            return None
        if pid not in names:
            text = _read_text(agent_config.HOST_PROC / str(pid) / "comm", 256).strip()
            if not text:
                cmd = _read_text(agent_config.HOST_PROC / str(pid) / "cmdline", 512).replace("\x00", " ").strip()
                if cmd:
                    text = Path(cmd.split()[0]).name
            names[pid] = text or None
        return names[pid]

    rows = []
    for row in parsed:
        pid = owners.get(row["inode"])
        rows.append({
            "pid": pid, "process": process_name(pid), "family": row["family"], "type": row["type"],
            "local_address": row["local"][0], "local_port": row["local"][1],
            "remote_address": row["remote"][0] if row["remote"] else None,
            "remote_port": row["remote"][1] if row["remote"] else None,
            "state": row["state"],
        })
    return _status_data({"count": total_count, "truncated": total_count > len(rows), "sockets": rows, "states": dict(states),
                         "owner_lookup_denied": denied})
