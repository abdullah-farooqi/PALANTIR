from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import time
import glob
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from common import _redact_text, _safe_fields, _status_data
import agent_config


_LOG_STATE_LOCK = threading.Lock()


try:
    _LOG_OFFSETS: dict[str, dict[str, int]] = json.loads(agent_config.LOG_STATE.read_text())
except (OSError, json.JSONDecodeError):
    _LOG_OFFSETS = {}


def _parse_file_log(raw: str, path: str, inode: int, offset: int, redact: bool = True) -> dict[str, Any]:
    data: dict[str, Any] = {}
    syslog_match = re.match(r"^(?:<(\d+)>)?([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+([A-Za-z0-9_.-]+)(?:\[(\d+)\])?:\s*(.*)$", raw)
    try:
        candidate = json.loads(raw)
        if isinstance(candidate, dict):
            data = candidate
    except json.JSONDecodeError:
        pass
    if syslog_match and not data:
        priority_value, timestamp_text, service_text, pid_text, message_text = syslog_match.groups()
        data = {"message": message_text, "service": service_text, "pid": pid_text}
        if priority_value is not None:
            data["priority"] = int(priority_value) % 8
        try:
            event_datetime = datetime.strptime(f"{datetime.now(timezone.utc).year} {timestamp_text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            data["timestamp"] = event_datetime.isoformat()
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
        level = {0: "emergency", 1: "alert", 2: "critical", 3: "error", 4: "warning", 5: "notice", 6: "info", 7: "debug"}.get(int(level), "info")
    if level == "info" and not data.get("priority"):
        severity_match = re.search(r"\b(emerg(?:ency)?|alert|crit(?:ical)?|err(?:or)?|warn(?:ing)?|notice|debug)\b", message, re.IGNORECASE)
        if severity_match:
            level = severity_match.group(1).lower()
    severity_aliases = {"warn": "warning", "err": "error", "fatal": "critical", "trace": "debug"}
    severity = severity_aliases.get(level, level)
    if severity not in {"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}:
        severity = "info"
    timestamp_raw = data.get("timestamp") or data.get("time") or data.get("@timestamp")
    event_at = time.time()
    if isinstance(timestamp_raw, str):
        try:
            parsed = datetime.fromisoformat(timestamp_raw.replace("Z", "+00:00"))
            event_at = parsed.replace(tzinfo=timezone.utc).timestamp() if parsed.tzinfo is None else parsed.timestamp()
        except ValueError:
            pass
    elif isinstance(timestamp_raw, (int, float)):
        event_at = float(timestamp_raw) / (1_000_000 if timestamp_raw > 10_000_000_000 else 1)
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


def _collect_application_logs(since: float, limit: int, redact: bool = True) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with _LOG_STATE_LOCK:
        for pattern in agent_config.APP_LOG_GLOBS:
            for name in sorted(glob.glob(pattern, recursive=True)):
                if len(events) >= limit:
                    return events
                try:
                    path = Path(name)
                    stat = path.stat()
                    state = _LOG_OFFSETS.get(name, {})
                    offset = state.get("offset", stat.st_size) if state.get("inode") == stat.st_ino else stat.st_size
                    if stat.st_size < offset:
                        offset = 0
                    with path.open("rb") as stream:
                        stream.seek(offset)
                        while len(events) < limit:
                            start = stream.tell()
                            line = stream.readline(65_536)
                            if not line:
                                break
                            try:
                                raw = line.decode("utf-8", errors="replace").rstrip("\r\n")
                                if not raw:
                                    continue
                                event = _parse_file_log(raw, name, stat.st_ino, start, redact)
                                severity_priority = {"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4, "notice": 5, "info": 6, "debug": 7}.get(event["severity"], 6)
                                if severity_priority <= agent_config.LOG_MIN_PRIORITY:
                                    events.append(event)
                            except (ValueError, TypeError):
                                continue
                        _LOG_OFFSETS[name] = {"inode": stat.st_ino, "offset": stream.tell()}
                except OSError:
                    continue
        try:
            agent_config.LOG_STATE.parent.mkdir(parents=True, exist_ok=True)
            temporary = agent_config.LOG_STATE.with_suffix(".tmp")
            temporary.write_text(json.dumps(_LOG_OFFSETS))
            temporary.replace(agent_config.LOG_STATE)
        except OSError:
            pass
    return events


def collect_logs(since: float, limit: int, redact: bool = True) -> dict[str, Any]:
    journalctl = shutil.which("journalctl")
    paths = []
    for path in (agent_config.HOST_LOG / "journal", Path("/host/run/log/journal")):
        if path.is_dir():
            paths.append(path)
    events: list[dict[str, Any]] = []
    journal_available = bool(journalctl and paths)
    status = "available" if journal_available else "unavailable"
    reason = None
    if journalctl and paths:
        successful_journals = 0
        for journal_path in paths:
            command = [journalctl, "--no-pager", "--output=json", "--since", f"@{max(0, since)}", "--lines", str(min(limit, agent_config.LOG_LIMIT_MAX)), "--directory", str(journal_path)]
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=8, check=False)
                if result.returncode:
                    reason = result.stderr.strip()[:300]
                    continue
                successful_journals += 1
                for line in result.stdout.splitlines():
                    try:
                        record = json.loads(line)
                        priority = int(record.get("PRIORITY", 6))
                        if priority > agent_config.LOG_MIN_PRIORITY:
                            continue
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
                        events.append({"event_id": event_id, "timestamp": datetime.fromtimestamp(event_at, timezone.utc).isoformat(), "timestamp_epoch": event_at, "source": source, "severity": {0: "emergency", 1: "alert", 2: "critical", 3: "error", 4: "warning", 5: "notice", 6: "info", 7: "debug"}.get(priority, "unknown"), "service": record.get("_SYSTEMD_UNIT") or record.get("UNIT"), "pid": pid_val, "message": (_redact_text(message) if redact else message)[:16_384], "fields": safe_fields, "parser": "systemd-journal"})
                    except (ValueError, TypeError, json.JSONDecodeError):
                        continue
            except (OSError, subprocess.TimeoutExpired) as exc:
                reason = str(exc)[:300]
        if successful_journals:
            status = "available"
        elif reason:
            status = "permission_denied"
    file_events = _collect_application_logs(since, max(0, min(limit, agent_config.LOG_LIMIT_MAX) - len(events)), redact=redact)
    events.extend(file_events)
    if file_events and not journal_available:
        status = "available"
    events.sort(key=lambda event: event["timestamp_epoch"])
    next_since = max([since, *(event["timestamp_epoch"] for event in events)])
    payload = {"events": events[:limit], "next_since": next_since}
    if reason:
        payload["reason"] = reason
    return _status_data(payload, status)
