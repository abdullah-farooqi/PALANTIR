from __future__ import annotations

import functools
import hashlib
import itertools
import json
import math
import os
import re
import shutil
import stat
import subprocess
import time
import glob
import threading
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo
from collectors import windows_events
from common import _redact_text, _safe_fields, _status_data
import agent_config


_LOG_STATE_LOCK = threading.Lock()


try:
    _LOG_OFFSETS: dict[str, dict[str, int]] = json.loads(agent_config.LOG_STATE.read_text())
except (OSError, json.JSONDecodeError):
    _LOG_OFFSETS = {}


@functools.lru_cache(maxsize=1)
def _host_zone() -> tzinfo:
    """The host's own time zone; syslog writes local time. Read once: a zone change needs a collector restart."""
    try:
        with (agent_config.HOST_ROOT / "etc/localtime").open("rb") as stream:
            return ZoneInfo.from_file(stream)
    except (OSError, ValueError):
        return timezone.utc


def _syslog_time(text: str, now: float) -> float:
    """Epoch of a syslog time: RFC 3339, or the classic "Dec 19 10:00:00" in host local time with no year."""
    zone = _host_zone()
    if text[0].isdigit():
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=zone)).timestamp()
    year = datetime.fromtimestamp(now, zone).year
    parsed = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=zone)
    if parsed.timestamp() > now + 86_400:  # a December line read in January
        parsed = parsed.replace(year=year - 1)
    return parsed.timestamp()


# pino and bunyan number their levels in tens; syslog uses 0-7.
_NUMERIC_LEVELS = {10: "debug", 20: "debug", 30: "info", 40: "warning", 50: "error", 60: "critical"}

_CRI_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\S+)\s+(stdout|stderr)\s+([FP])\s(.*)$", re.DOTALL)
_AUDIT_STAMP = re.compile(r"\bmsg=audit\((\d{1,11}(?:\.\d{1,6})?):\d+\)")  # bounded: a longer number is not an epoch


def _container_service(path: str) -> str | None:
    """The container a log line belongs to: the id prefix for Docker, the container name for a Kubernetes pod log."""
    log = Path(path)
    if log.name.endswith("-json.log"):
        return log.name[: -len("-json.log")][:12]
    if log.parent.parent.parent.name == "pods":  # pods/<namespace>_<pod>_<uid>/<container>/<n>.log
        return log.parent.name
    return None


def _short_time(stamp: Any) -> Any:
    """Container runtimes write nanoseconds; older Pythons parse at most microseconds."""
    return re.sub(r"(\.\d{6})\d+", r"\1", stamp) if isinstance(stamp, str) else stamp


def _unwrap_docker_json(data: dict[str, Any], path: str) -> dict[str, Any]:
    if isinstance(data.get("log"), str) and "stream" in data:  # Docker json-file: {"log": ..., "stream": ..., "time": ...}
        return {"message": data["log"].rstrip("\r\n"), "timestamp": _short_time(data.get("time")),
                "stream": data["stream"], "service": _container_service(path)}
    return data


def _cri_line(raw: str, path: str) -> dict[str, Any]:
    match = _CRI_LINE.match(raw)  # containerd / CRI-O: "<time> <stdout|stderr> <F|P> <message>"
    if not match:
        return {}
    stamp, stream, _partial, message = match.groups()
    return {"message": message, "timestamp": _short_time(stamp), "stream": stream, "service": _container_service(path)}


def _audit_line(raw: str) -> dict[str, Any]:
    match = _AUDIT_STAMP.search(raw)  # auditd: "type=... msg=audit(<epoch>.<ms>:<serial>): ..."
    return {"message": raw, "service": "auditd", "timestamp": float(match.group(1))} if match else {}


def _parse_file_log(raw: str, path: str, inode: int, offset: int, redact: bool = True) -> dict[str, Any]:
    data: dict[str, Any] = {}
    now = time.time()
    syslog_match = re.match(r"^(?:<(\d+)>)?([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2})?)\s+\S+\s+(?:[a-z0-9]+\.(emerg|alert|crit|err|warn|notice|info|debug)\s+)?([A-Za-z0-9_.-]+)(?:\[(\d+)\])?:\s*(.*)$", raw)
    try:
        candidate = json.loads(raw)
        if isinstance(candidate, dict):
            data = candidate
    except json.JSONDecodeError:
        pass
    data = _unwrap_docker_json(data, path) if data else (_cri_line(raw, path) or _audit_line(raw))
    if syslog_match and not data:
        priority_value, timestamp_text, busybox_level, service_text, pid_text, message_text = syslog_match.groups()
        data = {"message": message_text, "service": service_text, "pid": pid_text}
        if busybox_level:  # busybox syslog: "host facility.level program: message"
            data["severity"] = {"emerg": "emergency", "crit": "critical"}.get(busybox_level, busybox_level)
        if priority_value is not None:
            data["priority"] = int(priority_value) % 8
        try:
            data["timestamp"] = _syslog_time(timestamp_text, now)
        except ValueError:
            pass
    message = str(data.get("message") or data.get("msg") or raw.strip())
    raw_level = data.get("severity")
    if raw_level is None:
        raw_level = data.get("level")
    if raw_level is None:
        raw_level = data.get("priority", "info")
    level = str(raw_level).lower()
    if level.isdigit():
        number = int(level)
        level = ({0: "emergency", 1: "alert", 2: "critical", 3: "error", 4: "warning", 5: "notice", 6: "info", 7: "debug"}.get(number)
                 or _NUMERIC_LEVELS.get(number // 10 * 10, "info"))
    if level == "info" and not data.get("priority"):
        severity_match = re.search(r"\b(emerg(?:ency)?|alert|crit(?:ical)?|err(?:or)?|warn(?:ing)?|notice|debug)\b", message, re.IGNORECASE)
        if severity_match:
            level = severity_match.group(1).lower()
    severity_aliases = {"warn": "warning", "err": "error", "fatal": "critical", "trace": "debug"}
    severity = severity_aliases.get(level, level)
    if severity not in {"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}:
        severity = "info"
    timestamp_raw = data.get("timestamp") or data.get("time") or data.get("@timestamp")
    event_at = now
    if isinstance(timestamp_raw, str):
        try:
            parsed = datetime.fromisoformat(timestamp_raw.replace("Z", "+00:00"))
            event_at = parsed.replace(tzinfo=timezone.utc).timestamp() if parsed.tzinfo is None else parsed.timestamp()
        except ValueError:
            pass
    elif isinstance(timestamp_raw, (int, float)) and not isinstance(timestamp_raw, bool):
        event_at = float(timestamp_raw) if math.isfinite(timestamp_raw) else now  # inf would never scale down
        while event_at > 100_000_000_000:  # milliseconds, microseconds or nanoseconds down to seconds
            event_at /= 1000
    # The server asks for lines newer than the newest it holds: one future stamp would hide everything after it.
    event_at = min(event_at, now)
    service = data.get("service") or data.get("logger") or Path(path).name
    pid = data.get("pid")
    if not pid:
        pid_match = re.search(r"\bpid=(\d+)\b", message, re.IGNORECASE) or re.search(r"\[(\d+)\]", message)
        if pid_match:
            pid = pid_match.group(1)
    fields = {key: value for key, value in data.items() if key not in {"message", "msg", "timestamp", "time", "@timestamp", "severity", "level", "priority", "service", "logger", "pid"}}
    event_hash = hashlib.sha256(f"{path}:{inode}:{offset}:{raw}".encode("utf-8", errors="replace")).hexdigest()
    return {
        "event_id": event_hash,
        "timestamp": datetime.fromtimestamp(event_at, timezone.utc).isoformat(),
        "timestamp_epoch": event_at,
        "source": Path(path).name,
        "severity": severity,
        "service": str(service)[:255],
        "pid": int(pid) if str(pid or "").isdigit() else None,
        "message": (_redact_text(message) if redact else message)[:16_384],
        "fields": _safe_fields(fields, redact),
        "parser": "json-line" if data else "plain-line",
    }


_SEVERITY_PRIORITY = {"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4, "notice": 5, "info": 6, "debug": 7}


def _container_log_patterns() -> list[str]:
    return [f"{agent_config.HOST_ROOT}/var/lib/docker/containers/*/*-json.log"] if agent_config.CONTAINER_LOGS_ENABLED else []


def _log_roots() -> list[Path]:
    """The fixed leading folder of each allowlisted pattern, and of the classic syslog files."""
    patterns = [*agent_config.APP_LOG_GLOBS, *_container_log_patterns()]
    roots = [Path(os.path.realpath(Path(*itertools.takewhile(lambda part: not set("*?[") & set(part), Path(pattern).parts[:-1]))))
             for pattern in patterns]
    if agent_config.SYSLOG_FILE_NAMES:
        roots.append(Path(os.path.realpath(agent_config.HOST_LOG)))
    return roots


def _log_file_names(journal_active: bool) -> list[str]:
    """Files to read, each once under its real path (a link and its target are one log). The classic syslog
    files are left out while a journal is read: they hold the same lines."""
    names = {name for pattern in [*agent_config.APP_LOG_GLOBS, *_container_log_patterns()]
             for name in glob.glob(pattern, recursive=True)}
    if not journal_active:
        names.update(str(agent_config.HOST_LOG / name) for name in agent_config.SYSLOG_FILE_NAMES
                     if (agent_config.HOST_LOG / name).exists())
    return sorted({os.path.realpath(name) for name in names})


def _open_log(path: Path):
    """Open a log that really lies in an allowlisted folder. An account that can write under /var/log could
    otherwise swap its log for a symlink to /etc/shadow and have it shipped to the server."""
    if agent_config.WINDOWS:
        # The check below needs /proc/self/fd and O_NOFOLLOW. Without it, read no file: Windows logs are event logs.
        raise OSError("file logs are not read on Windows")
    fd = os.open(os.path.realpath(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = Path(os.readlink(f"/proc/self/fd/{fd}"))  # what was opened, whatever was swapped meanwhile
        if not stat.S_ISREG(os.fstat(fd).st_mode) or not any(opened.is_relative_to(root) for root in _log_roots()):
            raise OSError(f"{path} does not lead to a file in an allowlisted log folder")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


# The server refuses a reply over 32 MB, and by then the file offsets have moved past those lines: stop well before.
REPLY_BUDGET_BYTES = 16 * 1024 * 1024


def _read_file(path: Path, name: str, inode: int, offset: int, limit: int, redact: bool,
               events: list[dict[str, Any]], final: bool, room: int) -> tuple[int, bool, int]:
    """Append events from `path` from `offset` until `limit`; return the next offset and whether the end was reached.
    A last line with no newline yet is left for the next poll, unless the file is `final` (rotated away)."""
    with _open_log(path) as stream:
        stream.seek(offset)
        while len(events) < limit and room > 0:
            start = stream.tell()
            line = stream.readline(65_536)
            if not line or (not final and not line.endswith(b"\n") and len(line) < 65_536):
                return start, True, room
            try:
                raw = line.decode("utf-8", errors="replace").rstrip("\r\n")
                if raw:
                    event = _parse_file_log(raw, name, inode, start, redact)
                    if _SEVERITY_PRIORITY.get(event["severity"], 6) <= agent_config.LOG_MIN_PRIORITY:
                        events.append(event)
                        room -= len(json.dumps(event))
            except (ValueError, TypeError):
                continue
        return stream.tell(), not stream.read(1), room


def _rotated_copy(path: Path, inode: int) -> Path | None:
    """The file `path` was renamed to by log rotation (app.log.1, app.log-20261219), found by its inode."""
    for candidate in path.parent.glob(glob.escape(path.name) + "?*"):
        try:
            if candidate.stat().st_ino == inode:
                return candidate
        except OSError:
            continue
    return None


def _collect_application_logs(limit: int, redact: bool = True, room: int | None = None,
                              journal_active: bool = False) -> tuple[list[dict[str, Any]], bool]:
    """New lines of the allowlisted files, and whether lines remain beyond `limit`."""
    events: list[dict[str, Any]] = []
    more = False
    room = REPLY_BUDGET_BYTES if room is None else room
    with _LOG_STATE_LOCK:
        for name in _log_file_names(journal_active):
            if len(events) >= limit:
                more = True
                break
            try:
                path = Path(name)
                info = path.stat()
                # A file seen for the first time is read from its end, so a new collector does not replay old logs.
                state = _LOG_OFFSETS.get(name) or {"inode": info.st_ino, "offset": info.st_size}
                if state["inode"] != info.st_ino:
                    rotated = _rotated_copy(path, state["inode"])
                    if rotated is not None:
                        offset, done, room = _read_file(rotated, name, state["inode"], state["offset"], limit, redact, events, True, room)
                        if not done:
                            _LOG_OFFSETS[name] = {"inode": state["inode"], "offset": offset}
                            more = True
                            continue
                    state = {"inode": info.st_ino, "offset": 0}
                offset = state["offset"] if info.st_size >= state["offset"] else 0  # truncated in place (copytruncate)
                offset, done, room = _read_file(path, name, info.st_ino, offset, limit, redact, events, False, room)
                _LOG_OFFSETS[name] = {"inode": info.st_ino, "offset": offset}
                more = more or not done
            except OSError:
                continue
        try:
            agent_config.LOG_STATE.parent.mkdir(parents=True, exist_ok=True)
            temporary = agent_config.LOG_STATE.with_suffix(".tmp")
            temporary.write_text(json.dumps(_LOG_OFFSETS))
            temporary.replace(agent_config.LOG_STATE)
        except OSError:
            pass
    return events, more


def journal_dirs() -> list[Path]:
    """Persistent and volatile journals of the host (the second is the only one when the journal is not kept on disk)."""
    return [path for path in (agent_config.HOST_LOG / "journal", agent_config.HOST_ROOT / "run/log/journal") if path.is_dir()]


def _journal_event(record: dict[str, Any], redact: bool) -> dict[str, Any]:
    priority = int(record.get("PRIORITY", 6))
    timestamp_us = int(record.get("__REALTIME_TIMESTAMP", "0"))
    event_at = timestamp_us / 1_000_000 if timestamp_us else time.time()
    cursor = str(record.get("__CURSOR") or "")
    message = str(record.get("MESSAGE", ""))
    source = str(record.get("SYSLOG_IDENTIFIER") or record.get("_COMM") or "systemd")
    raw_pid = record.get("_PID") or record.get("SYSLOG_PID")
    if not raw_pid:
        # Extract pid=... or [pid] from message if present (e.g. kernel audit / syslog)
        pid_match = re.search(r"\bpid=(\d+)\b", message, re.IGNORECASE) or re.search(r"\[(\d+)\]", message)
        if pid_match:
            raw_pid = pid_match.group(1)
    pid_val = int(raw_pid) if str(raw_pid or "").isdigit() else None
    safe_fields = _safe_fields({key: value for key, value in record.items() if not key.startswith("_") and key not in {"MESSAGE", "__CURSOR", "__REALTIME_TIMESTAMP", "__MONOTONIC_TIMESTAMP"}}, redact)
    event_id = hashlib.sha256((cursor or f"{event_at}:{source}:{message}").encode()).hexdigest()
    return {"event_id": event_id, "timestamp": datetime.fromtimestamp(event_at, timezone.utc).isoformat(), "timestamp_epoch": event_at, "source": source, "severity": {0: "emergency", 1: "alert", 2: "critical", 3: "error", 4: "warning", 5: "notice", 6: "info", 7: "debug"}.get(priority, "unknown"), "service": record.get("_SYSTEMD_UNIT") or record.get("UNIT"), "pid": pid_val, "message": (_redact_text(message) if redact else message)[:16_384], "fields": safe_fields, "parser": "systemd-journal"}


def _read_journal(journalctl: str, files: list[str], since: float, limit: int) -> tuple[list[str], bool]:
    """Up to `limit` JSON lines, oldest first from `since`, and whether more remain.
    `--lines` would give the newest lines instead, and a backlog older than them would be skipped for good."""
    command = [journalctl, "--no-pager", "--output=json", "--since", f"@{max(0, since)}",
               f"--priority={agent_config.LOG_MIN_PRIORITY}", *(f"--file={name}" for name in files)]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    timer = threading.Timer(8, process.kill)
    timer.start()
    try:
        lines = list(itertools.islice(process.stdout, limit + 1))
        if len(lines) > limit:
            return lines[:limit], True
        if process.wait() and not timer.is_alive():
            raise subprocess.TimeoutExpired(command, 8)
        if process.returncode:
            raise OSError(process.stderr.read().strip()[:300] or f"journalctl exited with {process.returncode}")
        return lines, False
    finally:
        timer.cancel()
        process.kill()
        process.communicate()


# Journal files journalctl cannot open, as (name, inode, size). One of them fails the whole read.
_BAD_JOURNALS: set[tuple[str, int, int]] = set()


def _journal_key(name: str) -> tuple[str, int, int]:
    try:
        info = os.stat(name)
    except OSError:
        return name, 0, 0
    return name, info.st_ino, info.st_size


def _opens(journalctl: str, name: str) -> bool:
    try:
        return subprocess.run([journalctl, "--quiet", "--lines=1", f"--file={name}"], capture_output=True, timeout=8).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _read_journals(journalctl: str, files: list[str], since: float, limit: int) -> tuple[list[str], bool]:
    """_read_journal, leaving out a damaged or empty file (a power cut leaves them) instead of reading nothing."""
    files = [name for name in files if _journal_key(name) not in _BAD_JOURNALS]
    try:
        return _read_journal(journalctl, files, since, limit)
    except OSError:
        bad = {name for name in files if not _opens(journalctl, name)}
        if not bad or len(bad) == len(files):
            raise
        _BAD_JOURNALS.update(map(_journal_key, bad))
        return _read_journal(journalctl, [name for name in files if name not in bad], since, limit)


def collect_logs(since: float, limit: int, redact: bool = True) -> dict[str, Any]:
    """Journal lines oldest first from `since`, then new lines of the allowlisted files, `limit` in all.
    `has_more` says the next poll will find more."""
    if agent_config.WINDOWS:
        return windows_events.collect(since, limit, redact)
    limit = min(limit, agent_config.LOG_LIMIT_MAX)
    journalctl = shutil.which("journalctl")
    files = sorted(name for directory in journal_dirs() for pattern in ("*.journal", "*.journal~")
                   for name in glob.glob(str(directory / "**" / pattern), recursive=True))
    events: list[dict[str, Any]] = []
    status = "available" if journalctl and files else "unavailable"
    reason = None
    journal_more = False
    room = REPLY_BUDGET_BYTES
    if journalctl and files:
        try:
            lines, journal_more = _read_journals(journalctl, files, since, limit)
            for line in lines:
                if room <= 0:
                    journal_more = True
                    break
                try:
                    events.append(_journal_event(json.loads(line), redact))
                    room -= len(json.dumps(events[-1]))
                except (ValueError, TypeError, json.JSONDecodeError):
                    continue
        except (OSError, subprocess.TimeoutExpired) as exc:
            reason = str(exc)[:300]
            status = "permission_denied"
    # Files are read only once the journal has caught up: their newer lines would move the server's
    # "newest line" past journal lines it has not received yet.
    file_events, file_more = ([], False) if journal_more else _collect_application_logs(limit - len(events), redact=redact, room=room, journal_active=status == "available")
    events.extend(file_events)
    if file_events and status != "available":
        status = "available"
    events.sort(key=lambda event: event["timestamp_epoch"])
    next_since = max([since, *(event["timestamp_epoch"] for event in events)])
    payload = {"events": events, "next_since": next_since, "has_more": journal_more or file_more}
    if reason:
        payload["reason"] = reason
    return _status_data(payload, status)
