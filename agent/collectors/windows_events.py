"""Windows event logs through wevtutil, in the same event shape as the Linux log collector.

Event text is written by whoever can make a program log something, so it is treated as hostile: fixed argument
lists, a time limit, at most MAX_PER_CHANNEL events per query, no DOCTYPE, a size cap before an event is parsed,
and the same redaction as every other log source. Only the live channels are read, never .evtx files.

Each message starts with "[Channel/EventID]", which the master's rules match whatever language Windows speaks.

A channel that could not be read completely (too many events, a small limit, a time-out) keeps its own position in
`_BEHIND`, so the caller's single "newest line" cursor cannot skip over what it still holds.
shortcut: that position is in memory; a restart in the middle of a backlog resumes from the master's cursor.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, NamedTuple

import agent_config
from collectors.windows import _system32
from common import _redact_text, _safe_fields, _status_data

MAX_PER_CHANNEL = 500
MAX_EVENT_CHARS = 256_000  # above this only the event's number and time are read
MAX_MESSAGE_CHARS = 16_384
MAX_FIELDS = 40
MAX_FIELD_CHARS = 1024
# The master refuses a streamed batch over 8 MiB unpacked, and the snapshots share it.
REPLY_BUDGET_BYTES = 4 * 1024 * 1024
COMMAND_TIMEOUT_SECONDS = 8
SYSMON = "Microsoft-Windows-Sysmon/Operational"

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_SECURITY = "EventID=1102 or EventID=4625 or EventID=4720 or EventID=4732 or EventID=4698"  # logons would flood
_ALWAYS = {"System": "EventID=104 or EventID=7045"}
# Event level -> the syslog priority it is worth, so LOG_MIN_PRIORITY means what it means on Linux. 0 is "always".
_LEVEL_PRIORITY = {1: 2, 2: 3, 3: 4, 4: 6, 0: 6, 5: 7}
_LEVELS = {1: "critical", 2: "error", 3: "warning", 5: "debug"}
_ALARMING = {("System", 104), ("Security", 1102), ("Security", 4625)}
_NOTABLE = {("System", 7045), ("Security", 4720), ("Security", 4732), ("Security", 4698)}
# Characters XML 1.0 does not allow; an event that carries one would otherwise be unreadable.
_NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_DENIED = "not readable by this account"

_BEHIND: dict[str, float] = {}
_SAID = {"problems": ""}
_LOCK = threading.Lock()


class _Reading(NamedTuple):
    events: list[dict[str, Any]]
    full: bool  # there may be more after the last one
    problem: str | None
    denied: bool


def reset() -> None:
    with _LOCK:
        _BEHIND.clear()
        _SAID["problems"] = ""


def _wevtutil(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run([_system32("wevtutil.exe"), *arguments], capture_output=True, timeout=COMMAND_TIMEOUT_SECONDS,
                          check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def channels() -> list[str]:
    """Security first. Sysmon only if someone installed it; it is never switched on from here."""
    found = ["Security", "System", "Application"]
    try:
        if _wevtutil("gl", SYSMON).returncode == 0:
            found.append(SYSMON)
    except (OSError, subprocess.SubprocessError):
        pass
    return found


def _selection(channel: str) -> str:
    """Which events of a channel are wanted; "" is all of them (the default for System and Application, as the
    journal on Linux sends everything, and always for Sysmon, which records only what it was configured to)."""
    if channel == "Security":
        return _SECURITY
    wanted = [level for level, priority in _LEVEL_PRIORITY.items() if priority <= agent_config.LOG_MIN_PRIORITY]
    if channel == SYSMON or len(wanted) == len(_LEVEL_PRIORITY):
        return ""
    levels = [f"Level={level}" for level in sorted(wanted or [1])]  # an empty list would ask for everything
    return " or ".join([*levels, *([_ALWAYS[channel]] if channel in _ALWAYS else [])])


def _query(channel: str, since: float) -> str:
    moment = datetime.fromtimestamp(int(since * 1000) / 1000, timezone.utc).isoformat(timespec="milliseconds")
    time_filter = f"TimeCreated[@SystemTime>='{moment.replace('+00:00', 'Z')}']"
    selection = _selection(channel)
    wanted = f"({selection}) and " if selection else ""
    return f"*[System[{wanted}{time_filter}]]"


def _epoch(system_time: str) -> float:
    # Windows writes seven decimals; fromisoformat takes six before Python 3.11.
    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d*", r"\1", system_time).replace("Z", "+00:00")).timestamp()


def _number(text: str | None) -> int | None:
    return int(text) if text and text.strip().isdigit() else None


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _event(channel: str, number: int, record: int | None, at: float, level: int | None, provider: str, pid: int | None,
           computer: str, text: str, data: dict[str, str], redact: bool) -> dict[str, Any]:
    name = "Sysmon" if channel == SYSMON else channel
    severity = _LEVELS.get(level or 0) or ("warning" if (channel, number) in _ALARMING
                                           else "notice" if (channel, number) in _NOTABLE else "info")
    message = f"[{name}/{number}] {text}"
    if redact:
        message = _redact_text(message)
    # An event cannot replace the three fields every event has by naming its own data the same.
    fields = {**data, "channel": channel, "event_code": number, "record_id": record}
    identity = f"{computer}:{channel}:{record}:{at}:{number}"  # the time as written, so a repeat is recognised
    at = min(at, time.time())  # a clock set ahead must not hide every later line behind it
    return {"event_id": hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest(),
            "timestamp": datetime.fromtimestamp(at, timezone.utc).isoformat(), "timestamp_epoch": at, "source": name,
            "severity": severity, "service": provider[:255] or None, "pid": pid, "message": message[:MAX_MESSAGE_CHARS],
            "fields": _safe_fields(fields, redact), "parser": "windows-eventlog"}


def _oversized(channel: str, chunk: str, redact: bool) -> dict[str, Any] | None:
    """Only the three things needed to say it happened, taken from the start of the text without parsing it."""
    head = chunk[:4000]
    number = re.search(r"<EventID[^>]*>(\d{1,6})</EventID>", head)
    at = re.search(r"<TimeCreated SystemTime='([0-9T:.Z-]{10,40})'", head)
    record = re.search(r"<EventRecordID>(\d{1,20})</EventRecordID>", chunk)
    if not number or not at:
        return None
    return _event(channel, int(number.group(1)), int(record.group(1)) if record else None, _epoch(at.group(1)), None, "",
                  None, "", "event too large, details not read", {}, redact)


def _parse(channel: str, chunk: str, redact: bool) -> dict[str, Any] | None:
    if len(chunk) > MAX_EVENT_CHARS:
        return _oversized(channel, chunk, redact)
    root = ET.fromstring(_NOT_XML.sub("", chunk))
    system = root.find(f"{_NS}System")
    number = _number(system.findtext(f"{_NS}EventID"))
    created = system.find(f"{_NS}TimeCreated").get("SystemTime", "")
    if number is None:
        return None
    provider = system.find(f"{_NS}Provider")
    execution = system.find(f"{_NS}Execution")
    data: dict[str, str] = {}
    for holder in (root.find(f"{_NS}EventData"), root.find(f"{_NS}UserData")):
        for index, item in enumerate(holder.iter() if holder is not None else ()):
            if len(data) >= MAX_FIELDS:
                break
            value = (item.text or "").strip()
            if value:
                key = item.get("Name") or f"{item.tag.rsplit('}', 1)[-1]}_{index}"
                data[key[:128]] = value[:MAX_FIELD_CHARS]
    rendered = root.findtext(f"{_NS}RenderingInfo/{_NS}Message")
    text = _one_line(rendered) if rendered else " ".join(f"{key}={_one_line(value)}" for key, value in data.items())
    return _event(channel, number, _number(system.findtext(f"{_NS}EventRecordID")), _epoch(created),
                  _number(system.findtext(f"{_NS}Level")), provider.get("Name", "") if provider is not None else "",
                  _number(execution.get("ProcessID")) if execution is not None else None,
                  system.findtext(f"{_NS}Computer") or "", text, data, redact)


def _read(channel: str, since: float, count: int, redact: bool) -> _Reading:
    try:
        done = _wevtutil("qe", channel, f"/q:{_query(channel, since)}", "/f:RenderedXml", f"/c:{count}", "/rd:false",
                         "/uni:true", "/e:Events")
    except subprocess.TimeoutExpired:
        return _Reading([], False, f"did not answer within {COMMAND_TIMEOUT_SECONDS} s", False)
    except (OSError, subprocess.SubprocessError) as exc:
        return _Reading([], False, f"wevtutil could not run ({type(exc).__name__})", False)
    if done.returncode:
        denied = done.returncode == 5
        return _Reading([], False, _DENIED if denied else f"wevtutil failed with exit code {done.returncode}", denied)
    text = done.stdout.decode("utf-16", errors="replace")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:  # wevtutil never writes one, and event text is always escaped
        return _Reading([], False, "answer refused: it declares a document type", False)
    chunks = [chunk for chunk in text.split("</Event>")[:-1]]
    events = []
    for chunk in chunks[:count]:
        start = chunk.find("<Event ")
        if start < 0:
            continue
        try:
            found = _parse(channel, chunk[start:] + "</Event>", redact)
        except (ET.ParseError, ValueError, TypeError, AttributeError, RecursionError, OverflowError):
            continue  # one unreadable event must not cost the others
        if found:
            events.append(found)
    return _Reading(events, len(chunks) >= count, None, False)


def _fitting(events: list[dict[str, Any]]) -> int:
    """How many of the events fit in one reply; never none, or the same one would be asked for forever."""
    size = 0
    for index, event in enumerate(events):
        size += len(json.dumps(event))
        if size > REPLY_BUDGET_BYTES and index:
            return index
    return len(events)


def _say(problems: str) -> None:
    """The reply's reason reaches nobody on a streaming host, so a change goes to the service log."""
    if problems != _SAID["problems"]:
        print(f"[palantir-collector] event logs: {problems or 'all readable'}", flush=True)
        _SAID["problems"] = problems


def collect(since: float, limit: int, redact: bool = True) -> dict[str, Any]:
    """Events from `since` on, oldest first, at most `limit`. `has_more` says the next call will find more."""
    limit = max(1, min(limit, agent_config.LOG_LIMIT_MAX))
    events: list[dict[str, Any]] = []
    problems: list[str] = []
    readable = denied = 0
    more = False
    with _LOCK:
        wanted = channels()
        for channel in wanted:
            start = min(since, _BEHIND.get(channel, since))
            count = min(MAX_PER_CHANNEL, limit)
            reading = _read(channel, start, count, redact)
            if reading.problem:
                problems.append(f"{'Sysmon' if channel == SYSMON else channel}: {reading.problem}")
                denied += reading.denied
                if not reading.denied:
                    _BEHIND[channel] = start  # ask from here again, however far the others have moved on
                continue
            readable += 1
            _BEHIND.pop(channel, None)
            if reading.full and reading.events:
                last = max(event["timestamp_epoch"] for event in reading.events)
                _BEHIND[channel] = last if last > start else start + 0.001  # never ask for the same page forever
                more = True
            events.extend(reading.events)
        events.sort(key=lambda event: event["timestamp_epoch"])
        keep = _fitting(events[:limit])
        for event in events[keep:]:  # left for the next call: that channel starts again from there
            channel = SYSMON if event["source"] == "Sysmon" else event["source"]
            _BEHIND[channel] = min(event["timestamp_epoch"], _BEHIND.get(channel, event["timestamp_epoch"]))
            more = True
        events = events[:keep]
        _say("; ".join(problems))
    payload = {"events": events, "next_since": max([since, *(event["timestamp_epoch"] for event in events)]),
               "has_more": more}
    if problems:
        payload["reason"] = "; ".join(problems)[:300]
    status = "available" if readable else "permission_denied" if denied else "unavailable"
    return _status_data(payload, status)


def capability() -> dict[str, Any]:
    """Which channels this account can read, for the capability list."""
    sources, problems, denied = [], [], False
    for channel in channels():
        reading = _read(channel, time.time(), 1, True)
        name = "Sysmon" if channel == SYSMON else channel
        if reading.problem:
            problems.append(f"{name}: {reading.problem}")
            denied = denied or reading.denied
        else:
            sources.append(name)
    status = "available" if sources else "permission_denied" if denied else "unavailable"
    return {"status": status, "sources": sources, "reason": "; ".join(problems)[:300] or None}
