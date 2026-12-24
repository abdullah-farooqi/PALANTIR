"""Push this host's telemetry to the master, instead of waiting to be polled.

Off unless PALANTIR_STREAM=1 (see app.py). The host's key is never sent: every request is signed with it.
There is no disk buffer: each tick sends the latest reading of every category. Log lines the host has already handed over
(the file readers move their offsets on at read time) are kept in memory until the master has stored them, so a network
outage does not lose them. A restart during an outage does lose the file lines that were waiting; journal lines are read
again from the master's cursor.

shortcut: waiting log lines are capped at MAX_UNSENT_LOG_EVENTS (oldest dropped, said once in the log); keep them on disk
if outages longer than that must not lose lines.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import math
import random
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

import httpx

PROTOCOL = 1
HELLO_PATH = "/api/v1/stream/hello"
BATCH_PATH = "/api/v1/stream/batch"
DEFAULT_INTERVAL_SECONDS = 60.0
LOG_LIMIT = 5000
MIN_LOG_LIMIT = 50
MAX_UNSENT_LOG_EVENTS = 20000
MAX_UNSENT_LOG_BYTES = 32 * 1024 * 1024
MAX_BATCH_LOG_BYTES = 4 * 1024 * 1024  # the master refuses a batch over 8 MiB unpacked, snapshots included
MIN_INTERVAL_SECONDS = 1.0
MAX_INTERVAL_SECONDS = 3600.0
BASE_BACKOFF_SECONDS = 5.0
MAX_BACKOFF_SECONDS = 300.0
MAX_BACKOFF_EXPONENT = 10  # 5 s * 2**10 is already past the cap; a bigger exponent only risks overflow
INACTIVE_WAIT_SECONDS = 60.0  # waiting for an admin to approve the host: a person acts, so ask again soon
LONG_WAIT_SECONDS = 300.0  # for refusals that waiting is the only cure for: a wrong key, an old master
REQUEST_TIMEOUT_SECONDS = 20.0
FOLLOW_UP_SECONDS = 1.0  # more log lines are waiting: do not sit out a whole interval

# Refusals that retrying sooner cannot fix. Everything else is treated as a transient fault and backs off.
LONG_WAIT_CODES = {"unauthorized", "stale_timestamp", "wrong_mode", "unsupported_version", "bad_request"}


def sign(key: str, machine: str, method: str, path: str, timestamp: int, nonce: str, body: bytes) -> str:
    # Must match backend/services/stream.py: sign(). The body is what travels (compressed).
    message = f"{machine}\n{method}\n{path}\n{timestamp}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _retry_after(response: httpx.Response) -> float:
    """The master's Retry-After, bounded: a huge or odd value must not stop the sender."""
    try:
        value = float(response.headers.get("retry-after", ""))
    except ValueError:
        return 0.0
    return min(max(value, 0.0), MAX_BACKOFF_SECONDS) if value == value else 0.0


def _number(value: object, low: float, high: float, default: float) -> float:
    """What the master sent, as a number in range. Its answers are not signed, so they are not trusted."""
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return default
    return min(max(number, low), high) if math.isfinite(number) and number > 0 else default


def _size(event: dict[str, Any]) -> int:
    return len(json.dumps(event))


def _safe(log: Callable[[str], None]) -> Callable[[str], None]:
    """A line the service log cannot take must not stop the sender."""
    def say(message: str) -> None:
        try:
            log(message)
        except Exception:
            pass
    return say


class Streamer:
    def __init__(self, *, master_url: str, key: str, machine_id: Callable[[], str], collectors: dict[str, Callable[[], dict[str, Any]]],
                 read_logs: Callable[[float, int], dict[str, Any]], client: httpx.Client | None = None, ca_file: str = "", version: str = "",
                 now: Callable[[], float] = time.time, rand: Callable[[float, float], float] = random.uniform,
                 log: Callable[[str], None] = print, capabilities: Callable[[], dict[str, Any]] | None = None) -> None:
        self.master_url, self.key, self.machine_id = master_url.rstrip("/"), key, machine_id
        self.collectors, self.read_logs = collectors, read_logs
        self.client = client or httpx.Client(timeout=REQUEST_TIMEOUT_SECONDS, verify=ca_file or True)
        self.now, self.rand, self.log, self.version = now, rand, _safe(log), version
        self.capabilities = capabilities
        self._snapshots_at: float | None = None
        self._logs_status: dict[str, Any] | None = None
        self.interval = DEFAULT_INTERVAL_SECONDS
        self.logs_since: float | None = None  # None until the master has said where to resume
        self.log_limit = LOG_LIMIT
        self.failures = 0
        self._unsent: list[dict[str, Any]] = []  # log lines read from the host but not yet stored by the master
        self._more_logs = False  # the host still has lines it did not hand over this time
        self._follow_up = False  # the next tick only carries waiting log lines
        self._dropped_noted = False
        self._dropped_categories: list[str] = []
        self._last_problem: object = object()  # nothing logged yet, so the first outcome is always shown
        self._last_logs_problem: str | None = None

    def _post(self, path: str, payload: dict[str, Any]) -> httpx.Response:
        # A process name that is not valid text is sent with "?" in it; the database would refuse the whole category.
        body = gzip.compress(json.dumps(payload, ensure_ascii=False).encode("utf-8", "replace"))
        stamp, nonce = int(self.now()), uuid.uuid4().hex
        machine = self.machine_id()
        headers = {
            "Content-Type": "application/json", "Content-Encoding": "gzip", "X-Palantir-Machine": machine,
            "X-Palantir-Timestamp": str(stamp), "X-Palantir-Nonce": nonce,
            "X-Palantir-Signature": sign(self.key, machine, "POST", path, stamp, nonce, body),
        }
        return self.client.post(self.master_url + path, content=body, headers=headers)

    def _snapshots(self) -> list[dict[str, Any]]:
        sent_at = self.now()
        snapshots = []
        for category, collect in self.collectors.items():
            try:
                payload = dict(collect())
            except Exception as exc:  # one failing source must not cost the others, as in a poll
                self._dropped_categories.append(f"{category} ({type(exc).__name__})")
                continue
            payload.setdefault("collected_at", payload.get("observed_at") or _iso(sent_at))
            payload["served_at"] = _iso(sent_at)
            snapshots.append({"category": category, "payload": payload})
        return snapshots

    def _read_new_logs(self) -> list[dict[str, Any]]:
        """New lines from the host. A host that cannot read its logs still sends its telemetry."""
        try:
            reply = self.read_logs(self.logs_since, self.log_limit)
            data = reply.get("data")
        except Exception as exc:
            self._more_logs = False
            self._logs_status = {"status": "unavailable", "reason": type(exc).__name__}
            self._note_logs(f"logs not read: {type(exc).__name__}: {str(exc)[:120]}")
            return []
        self._last_logs_problem = None
        data = data if isinstance(data, dict) else {}
        self._logs_status = {"status": reply.get("status"), "reason": data.get("reason")}
        cursor = data.get("next_since")
        if isinstance(cursor, (int, float)) and cursor > self.logs_since:
            self.logs_since = float(cursor)  # what was read is either sent now or kept in self._unsent
        self._more_logs = bool(data.get("has_more"))
        events = data.get("events")
        return [e for e in events if isinstance(e, dict)] if isinstance(events, list) else []

    def _merge_unsent(self, new: list[dict[str, Any]]) -> list[dict[str, Any]]:
        seen, merged = set(), []
        for event in [*self._unsent, *new]:
            key = event.get("event_id")
            if key in seen:
                continue
            seen.add(key)
            merged.append(event)
        overflow = len(merged) - MAX_UNSENT_LOG_EVENTS
        if overflow > 0:
            merged = merged[overflow:]
            if not self._dropped_noted:  # once per outage, not every tick
                self.log(f"[palantir-collector] stream: dropped the oldest {overflow} waiting log lines; the master has been out of reach too long")
                self._dropped_noted = True
        size = 0
        for index in range(len(merged) - 1, -1, -1):  # the newest are kept
            size += _size(merged[index])
            if size > MAX_UNSENT_LOG_BYTES:
                if not self._dropped_noted:
                    self.log(f"[palantir-collector] stream: dropped the oldest {index + 1} waiting log lines; they were too large to keep")
                    self._dropped_noted = True
                return merged[index + 1:]
        return merged

    def _batch_of(self, pending: list[dict[str, Any]]) -> list[dict[str, Any]]:
        size = 0
        for index, event in enumerate(pending[:self.log_limit]):
            size += _size(event)
            if size > MAX_BATCH_LOG_BYTES and index:
                return pending[:index]
        return pending[:self.log_limit]

    def _note(self, problem: str | None) -> None:
        """Log a change of state, never the same state every minute."""
        if problem != self._last_problem:
            self.log(f"[palantir-collector] stream: {problem or 'delivered'}")
            self._last_problem = problem

    def _note_logs(self, problem: str) -> None:
        if problem != self._last_logs_problem:
            self.log(f"[palantir-collector] stream: {problem}")
            self._last_logs_problem = problem

    def _failed(self, problem: str, floor: float = 0.0) -> float:
        self.failures += 1
        self._note(problem)
        ceiling = min(MAX_BACKOFF_SECONDS, BASE_BACKOFF_SECONDS * 2 ** min(self.failures, MAX_BACKOFF_EXPONENT))
        return max(floor, self.rand(ceiling * 0.5, ceiling))

    def _refused(self, response: httpx.Response) -> float:
        try:
            body = response.json()
        except ValueError:
            body = None
        body = body if isinstance(body, dict) else {}
        code = str(body.get("error") or "")
        detail = str(body.get("detail") or "")[:200]
        problem = f"master answered HTTP {response.status_code}" + (f" {code}" if code else "") + (f": {detail}" if detail else "")
        if response.status_code == 413:  # by status: a proxy in front of the master answers 413 without our JSON
            self.log_limit = max(MIN_LOG_LIMIT, self.log_limit // 2)
        if code in {"unsupported_version", "bad_request"} or response.status_code == 404:
            self.logs_since = None  # say hello again when the master is back
        if code == "inactive":
            self.failures += 1
            self._note(problem)
            return self.rand(INACTIVE_WAIT_SECONDS, INACTIVE_WAIT_SECONDS * 1.1)
        if code in LONG_WAIT_CODES or response.status_code in {401, 403, 404}:
            self.failures += 1
            self._note(problem)
            return self.rand(LONG_WAIT_SECONDS, LONG_WAIT_SECONDS * 1.1)
        return self._failed(problem, floor=_retry_after(response))

    def _hello(self) -> httpx.Response:
        response = self._post(HELLO_PATH, {"protocol": PROTOCOL})
        if response.status_code == 200:
            body = response.json()
            self.interval = _number(body.get("interval_seconds"), MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS, DEFAULT_INTERVAL_SECONDS)
            self.logs_since = _number(body.get("logs_since"), 0.0, self.now(), self.now() - 70)
        return response

    @staticmethod
    def _stored_nothing(response: httpx.Response, sent: int) -> str | None:
        """A 200 can still say the master could not keep some categories; the host must not call that delivered."""
        try:
            body = response.json()
        except ValueError:
            return None
        failed = body.get("failed") if isinstance(body, dict) else None
        return f"master could not store {failed} of {sent} categories" if isinstance(failed, int) and failed > 0 else None

    def tick(self) -> float:
        """One hello (when needed) and one batch. Returns how many seconds to wait before the next."""
        pending = self._unsent
        self._dropped_categories = []
        try:
            if self.logs_since is None:
                response = self._hello()
                if response.status_code != 200:
                    return self._refused(response)
            pending = self._merge_unsent(self._read_new_logs())
            send = self._batch_of(pending)
            # Follow-ups carry only log lines, but a backlog that never ends must not stop the telemetry.
            due = not self._follow_up or self._snapshots_at is None or abs(self.now() - self._snapshots_at) >= self.interval
            snapshots = self._snapshots() if due else []
            batch = {"protocol": PROTOCOL, "collector_version": self.version, "snapshots": snapshots, "logs": send}
            if self._logs_status:
                batch["logs_status"] = self._logs_status
            if due and self.capabilities:
                try:
                    batch["capabilities"] = self.capabilities()
                except Exception as exc:  # worth less than the telemetry around it
                    self._dropped_categories.append(f"capabilities ({type(exc).__name__})")
            response = self._post(BATCH_PATH, batch)
        except Exception as exc:  # no network, DNS failure, master asleep: try again later
            self._unsent = pending
            return self._failed(f"{type(exc).__name__} reaching {self.master_url}")
        self._unsent = pending
        if response.status_code != 200:
            return self._refused(response)
        self._unsent = pending[len(send):]
        self._dropped_noted = False
        if due:
            self._snapshots_at = self.now()
        self.log_limit = min(LOG_LIMIT, self.log_limit * 2)  # after a 413 it was halved; try larger again
        try:
            answer = response.json()
        except ValueError:
            answer = None
        if isinstance(answer, dict):  # a master that sends it applies a changed interval without a restart
            self.interval = _number(answer.get("interval_seconds"), MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS, self.interval)
        self._follow_up = bool(self._unsent) or self._more_logs
        refused = self._stored_nothing(response, len(snapshots))
        if refused:
            self._note(refused)
        else:
            self.failures = 0
            skipped = ", ".join(self._dropped_categories)
            self._note(f"delivered; not collected on this host: {skipped}" if skipped else None)
        return FOLLOW_UP_SECONDS if self._follow_up else self.interval


def run(stop: threading.Event, **options: Any) -> None:
    """Never ends on an error: the service would go on looking healthy while nothing was sent."""
    log, streamer, last = _safe(options.get("log", print)), None, None
    while not stop.is_set():
        try:
            if streamer is None:
                streamer = Streamer(**options)
                if stop.wait(streamer.rand(0, streamer.interval)):  # hosts that start together do not all arrive together
                    break
                continue
            delay = streamer.tick()
        except Exception as exc:
            problem = f"{type(exc).__name__}: {str(exc)[:160]}"
            if problem != last:
                log(f"[palantir-collector] stream: {problem}; trying again in {int(LONG_WAIT_SECONDS)} s")
                last = problem
            delay = LONG_WAIT_SECONDS
        stop.wait(delay)


def start(**options: Any) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=run, args=(stop,), kwargs=options, name="palantir-stream", daemon=True).start()
    return stop
