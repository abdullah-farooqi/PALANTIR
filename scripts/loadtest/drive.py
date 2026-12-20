"""Seeds the fake fleet, then watches it being polled and reports. Run by run.sh inside the backend image.

drive.py seed fast=150,slow=30,...      one monitored_nodes row per fake host
drive.py measure <seconds> <operators>  operators poll the fleet API as the dashboard does, then the report
"""
import json
import os
import sys
import threading
import time
from datetime import timedelta

import httpx
from sqlalchemy import create_engine, text

DB = create_engine(os.environ["SYNC_DATABASE_URL"], isolation_level="AUTOCOMMIT")
API = "http://backend:8000"
REFRESH_SECONDS = 10  # the dashboard's default refresh interval
STALE_SECONDS = 180  # NODE_REACHABLE_SECONDS and METRIC_STALE_SECONDS defaults
WARMUP_SECONDS = 60  # left out of rows per minute: the first poll backfills history


def rows(sql: str, **params) -> list:
    with DB.connect() as connection:
        result = connection.execute(text(sql), params)
        return result.fetchall() if result.returns_rows else []


def scalar(sql: str):
    return rows(sql)[0][0]


def percentile(values: list, share: float):
    return round(sorted(values)[min(len(values) - 1, int(share * len(values)))], 3) if values else None


def seed(spec: str) -> None:
    for part in spec.split(","):
        kind, count = part.split("=")
        dead = kind == "dead"
        for number in range(int(count)):
            node_id = rows(
                "INSERT INTO monitored_nodes (hostname, collector_url, last_seen_at) "
                "VALUES (:name, :url, NOW() - CAST(:age AS interval)) RETURNING id",
                name=f"lt-{kind}-{number:03d}", url=f"http://fake:20000/h/{kind}/{number}",
                age="1 hour" if dead else "0 seconds",
            )[0][0]
            if not dead:  # a fleet that has been answering, however the poller decides which hosts those are
                rows("INSERT INTO node_category_collection_status (node_id, category, source, status, last_success_at) "
                     "VALUES (:id, 'system', 'palantir-agent', 'available', NOW())", id=node_id)


class Operator(threading.Thread):
    """One open dashboard tab: fleet summary and hosts every REFRESH_SECONDS."""

    def __init__(self, number: int, operators: int, end: float):
        super().__init__(daemon=True)
        self.offset, self.end = number * REFRESH_SECONDS / operators, end
        self.latency = {"summary": [], "hosts": []}
        self.size = {"summary": 0, "hosts": 0}
        self.errors: list[str] = []
        self.not_reachable: list[set] = []  # per refresh: answering hosts the page shows as stale or unreachable
        self.old_readings: list[set] = []  # per refresh: answering hosts whose readings are over STALE_SECONDS old

    def run(self):
        headers = {"Authorization": f"Bearer {os.environ['PALANTIR_API_ADMIN_TOKEN']}"}
        with httpx.Client(base_url=API, headers=headers, timeout=60) as client:
            due = time.time() + self.offset
            while due < self.end:
                time.sleep(max(0, due - time.time()))
                for name in ("summary", "hosts"):
                    started = time.perf_counter()
                    try:
                        response = client.get(f"/api/v1/fleet/{name}")
                        response.raise_for_status()
                    except httpx.HTTPError as exc:
                        self.errors.append(f"{name}: {type(exc).__name__} {exc}"[:200])
                        continue
                    self.latency[name].append((time.perf_counter() - started) * 1000)
                    self.size[name] = len(response.content)
                    if name == "hosts":
                        answering = [item for item in response.json()["items"] if not item["hostname"].startswith("lt-dead")]
                        self.not_reachable.append({item["hostname"] for item in answering if item["reachability"] != "reachable"})
                        self.old_readings.append({item["hostname"] for item in answering
                                                  if (item["telemetry"]["age_seconds"] or 0) > STALE_SECONDS})
                due += REFRESH_SECONDS


class Polls:
    """Durations of the scheduled fleet polls, read from the task's own heartbeat row."""

    def __init__(self):
        self.seen: dict = {}
        self.running: dict[str, list] = {}
        self.seconds: dict[str, list] = {}
        self.overlapping = 0

    def sample(self):
        for name, started, completed in rows(
            "SELECT name, last_started_at, last_completed_at FROM service_heartbeats WHERE name LIKE 'metrics_collection%'"
        ):
            before = self.seen.get(name, (None, None))
            running = self.running.setdefault(name, [])
            if started != before[0]:
                if running and completed == before[1]:
                    self.overlapping += 1  # a new poll began while the last had not finished
                running.append(started)
            if completed != before[1] and completed and running:
                self.seconds.setdefault(name, []).append(round(max(timedelta(), completed - running.pop(0)).total_seconds(), 1))
            self.seen[name] = (started, completed)


def counts() -> tuple:
    return time.time(), scalar("SELECT count(*) FROM metric_snapshots"), scalar("SELECT count(*) FROM log_events")


def report(duration: int, operators: list, polls: Polls, first: tuple, last: tuple) -> dict:
    fake = httpx.get("http://fake:20000/stats", timeout=30).json()
    hosts = scalar("SELECT count(*) FROM monitored_nodes")
    answering = {key: host for key, host in fake.items() if not key.startswith("dead")}
    expected = scalar("SELECT count(*) FROM monitored_nodes WHERE hostname NOT LIKE 'lt-dead%'")
    # Gap between one host's polls, the still-open gap at the end of the run included.
    gaps = [max(b - a for a, b in zip(host["starts"], host["starts"][1:] + [host["now"]])) for host in answering.values() if host["starts"]]
    started = sum(len(host["starts"]) for host in answering.values())
    finished = sum(host["finished"] for host in answering.values())
    minutes = (last[0] - first[0]) / 60

    investigations = "FROM agent_investigations i JOIN alert_events e ON e.id = i.trigger_id WHERE i.trigger_type = 'alert'"
    captured = ("FROM investigation_evidence v JOIN alert_events e ON e.id = v.alert_event_id "
                "WHERE v.evidence_type = 'pcap_collection' AND v.capture_snapshot_id IS NOT NULL")
    delays = [row[0] for row in rows(f"SELECT EXTRACT(EPOCH FROM v.captured_at - e.received_at)::float {captured}")]
    asked = {key.split("-")[0] + "-%03d" % int(key.split("-")[1]): host["snapshots"] for key, host in fake.items() if host["snapshots"]}
    per_host = dict(rows(f"SELECT n.hostname, count(*) {investigations.replace('WHERE', 'JOIN monitored_nodes n ON n.id = i.node_id WHERE')} GROUP BY 1"))

    latency = {name: [value for operator in operators for value in operator.latency[name]] for name in ("summary", "hosts")}
    errors = [error for operator in operators for error in operator.errors]
    not_reachable = [shown for operator in operators for shown in operator.not_reachable]
    old = [shown for operator in operators for shown in operator.old_readings]
    return {
        "run": {"hosts": hosts, "duration_s": duration, "operators": len(operators)},
        "poll": {
            "fast_list_seconds": polls.seconds.get("metrics_collection", []),
            "offline_list_seconds": polls.seconds.get("metrics_collection_offline_hosts", []),
            "still_running_at_end": sum(1 for running in polls.running.values() if running),
            "started_while_previous_running": polls.overlapping,
            "same_host_polled_twice_at_once": sum(host["overlaps"] for host in answering.values()),  # a dead host never finishes a request
            "answering_hosts_never_polled": expected - len(gaps),
            "host_poll_gap_s_median": percentile(gaps, 0.5),
            "host_poll_gap_s_max": percentile(gaps, 1.0),
            "polls_that_reached_last_category": f"{finished}/{started}",
        },
        "rows_per_minute": {
            "metric_snapshots": round((last[1] - first[1]) / minutes),
            "log_events": round((last[2] - first[2]) / minutes),
        },
        "alerts": {
            "raised": scalar("SELECT count(*) FROM alert_events WHERE status <> 'CLEAR'"),
            "duplicate": scalar("SELECT count(*) FROM (SELECT status, lag(status) OVER (PARTITION BY node_id, alert_name, chart "
                                "ORDER BY received_at, id) AS previous FROM alert_events) t WHERE status = previous"),
            "investigations": scalar(f"SELECT count(*) {investigations}"),
            # Within the 15 minute cooldown one host, alert and level needs one investigation.
            "duplicate_investigations": scalar(f"SELECT count(*) - count(DISTINCT (e.node_id, e.alert_name, e.chart, e.status)) {investigations}"),
            "investigations_with_capture_answer": scalar(f"SELECT count(DISTINCT v.investigation_id) {captured}"),
            "capture_requests_to_hosts": sum(asked.values()),
            "extra_capture_requests": sum(max(0, count - per_host.get(f"lt-{key}", 0)) for key, count in asked.items()),
            "seconds_from_alert_to_capture_median": percentile(delays, 0.5),
            "seconds_from_alert_to_capture_max": percentile(delays, 1.0),
        },
        "wrongly_stale": {
            "hosts_shown_not_reachable_max_at_once": max((len(shown) for shown in not_reachable), default=None),
            "hosts_shown_not_reachable_ever": len(set().union(*not_reachable)),
            "hosts_with_readings_over_180s_max_at_once": max((len(shown) for shown in old), default=None),
            "hosts_with_readings_over_180s_ever": len(set().union(*old)),
        },
        "api_ms": {
            name: {"requests": len(values), "p50": percentile(values, 0.5), "p95": percentile(values, 0.95),
                   "max": percentile(values, 1.0), "response_kb": round(operators[0].size[name] / 1000)}
            for name, values in latency.items()
        },
        "api_errors": {"count": len(errors), "first": errors[:3]},
    }


def measure(duration: int, operator_count: int) -> None:
    for _ in range(60):
        try:
            httpx.get(f"{API}/healthz", timeout=2).raise_for_status()
            break
        except httpx.HTTPError:
            time.sleep(1)
    start, awake = time.time(), time.monotonic()
    end = start + duration
    operators = [Operator(number, operator_count, end) for number in range(operator_count)]
    for operator in operators:
        operator.start()
    polls, first, next_note = Polls(), None, start + 60
    while time.time() < end:
        polls.sample()
        if first is None and time.time() >= start + min(WARMUP_SECONDS, duration / 2):
            first = counts()
        if time.time() >= next_note:
            print(f"  {int(time.time() - start)}s of {duration}s", file=sys.stderr, flush=True)
            next_note += 60
        time.sleep(1)
    last = counts()
    for operator in operators:
        operator.join(timeout=90)
    slept = (time.time() - start) - (time.monotonic() - awake)  # the monotonic clock stops during suspend
    if slept > 5:
        sys.exit(f"invalid run: the machine was suspended for about {slept:.0f} s, run it again")
    result = report(duration, operators, polls, first, last)
    for section, values in result.items():
        print(f"[{section}]")
        for key, value in values.items():
            print(f"  {key}: {value}")
    print("JSON " + json.dumps(result))
    if not result["rows_per_minute"]["metric_snapshots"] or not result["api_ms"]["hosts"]["requests"]:
        sys.exit("load test did not work: no metric rows written or no successful API request")


if __name__ == "__main__":
    if sys.argv[1] == "seed":
        seed(sys.argv[2])
    else:
        measure(int(sys.argv[2]), int(sys.argv[3]))
