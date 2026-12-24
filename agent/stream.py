"""Push this host's telemetry to the master, instead of waiting to be polled.

Off unless PALANTIR_STREAM=1 (see app.py). The host's key is never sent: every request is signed with it.
There is no disk buffer: each tick sends the latest reading of every category, and log lines are re-sent from a cursor
that moves only after the master has stored them, so an outage costs gauge history but never log lines.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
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
BASE_BACKOFF_SECONDS = 5.0
MAX_BACKOFF_SECONDS = 300.0
INACTIVE_WAIT_SECONDS = 60.0  # waiting for an admin to approve the host: a person acts, so ask again soon
LONG_WAIT_SECONDS = 300.0  # for refusals that waiting is the only cure for: a wrong key, a deactivated host, an old master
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


class Streamer:
    def __init__(self, *, master_url: str, key: str, machine_id: Callable[[], str], collectors: dict[str, Callable[[], dict[str, Any]]],
                 read_logs: Callable[[float, int], dict[str, Any]], client: httpx.Client | None = None, ca_file: str = "", version: str = "",
                 now: Callable[[], float] = time.time, rand: Callable[[float, float], float] = random.uniform,
                 log: Callable[[str], None] = print) -> None:
        self.master_url, self.key, self.machine_id = master_url.rstrip("/"), key, machine_id
        self.collectors, self.read_logs = collectors, read_logs
        self.client = client or httpx.Client(timeout=REQUEST_TIMEOUT_SECONDS, verify=ca_file or True)
        self.now, self.rand, self.log, self.version = now, rand, log, version
        self.interval = DEFAULT_INTERVAL_SECONDS
        self.logs_since: float | None = None  # None until the master has said where to resume
        self.log_limit = LOG_LIMIT
        self.failures = 0
        self._last_problem: object = object()  # nothing logged yet, so the first outcome is always shown

    def _post(self, path: str, payload: dict[str, Any]) -> httpx.Response:
        body = gzip.compress(json.dumps(payload).encode())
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
                self._note(f"{category} not collected: {type(exc).__name__}")
                continue
            payload.setdefault("collected_at", payload.get("observed_at") or _iso(sent_at))
            payload["served_at"] = _iso(sent_at)
            snapshots.append({"category": category, "payload": payload})
        return snapshots

    def _note(self, problem: str | None) -> None:
        """Log a change of state, never the same state every minute."""
        if problem != self._last_problem:
            self.log(f"[palantir-collector] stream: {problem or 'delivered'}")
            self._last_problem = problem

    def _failed(self, problem: str, floor: float = 0.0) -> float:
        self.failures += 1
        self._note(problem)
        ceiling = min(MAX_BACKOFF_SECONDS, BASE_BACKOFF_SECONDS * 2 ** self.failures)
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
        if code == "too_large":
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
        retry_after = response.headers.get("retry-after", "")
        return self._failed(problem, floor=float(retry_after) if retry_after.replace(".", "", 1).isdigit() else 0.0)

    def _hello(self) -> httpx.Response:
        response = self._post(HELLO_PATH, {"protocol": PROTOCOL})
        if response.status_code == 200:
            body = response.json()
            self.interval = max(1.0, float(body.get("interval_seconds") or DEFAULT_INTERVAL_SECONDS))
            self.logs_since = float(body.get("logs_since") or self.now() - 70)
        return response

    def tick(self) -> float:
        """One hello (when needed) and one batch. Returns how many seconds to wait before the next."""
        try:
            if self.logs_since is None:
                response = self._hello()
                if response.status_code != 200:
                    return self._refused(response)
            logs = self.read_logs(self.logs_since, self.log_limit)
            data = logs.get("data") if isinstance(logs.get("data"), dict) else {}
            batch = {"protocol": PROTOCOL, "collector_version": self.version, "snapshots": self._snapshots(), "logs": data.get("events", [])}
            response = self._post(BATCH_PATH, batch)
        except Exception as exc:  # no network, DNS failure, master asleep: try again later
            return self._failed(f"{type(exc).__name__} reaching {self.master_url}")
        if response.status_code != 200:
            return self._refused(response)
        self.failures = 0
        self._note(None)
        cursor = data.get("next_since")
        if isinstance(cursor, (int, float)) and cursor > self.logs_since:
            self.logs_since = float(cursor)  # only now: the master has stored every line up to it
        return FOLLOW_UP_SECONDS if data.get("has_more") else self.interval


def run(stop: threading.Event, **options: Any) -> None:
    streamer = Streamer(**options)
    stop.wait(streamer.rand(0, streamer.interval))  # hosts that start together do not all arrive together
    while not stop.is_set():
        stop.wait(streamer.tick())


def start(**options: Any) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=run, args=(stop,), kwargs=options, name="palantir-stream", daemon=True).start()
    return stop
