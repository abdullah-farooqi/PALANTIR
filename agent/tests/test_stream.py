"""The streaming sender: signed gzip batches, a log cursor that moves only on success, and named refusals acted on."""

import gzip
import hashlib
import hmac
import json

import httpx

import stream

KEY = "k" * 40
MACHINE = "abc123def456"


def _expected_signature(request: httpx.Request, path: str) -> str:
    h = request.headers
    message = f"{MACHINE}\nPOST\n{path}\n{h['x-palantir-timestamp']}\n{h['x-palantir-nonce']}\n{hashlib.sha256(request.content).hexdigest()}"
    return hmac.new(KEY.encode(), message.encode(), hashlib.sha256).hexdigest()


class Master:
    """A stand-in for the master: records what it was sent and answers with whatever the test queued."""

    def __init__(self, *answers):
        self.requests, self.answers = [], list(answers)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path.endswith("/hello"):
            return httpx.Response(200, json={"protocol": 1, "interval_seconds": 30, "max_batch_bytes": 2_000_000, "logs_since": 1000.0})
        answer = self.answers.pop(0) if self.answers else httpx.Response(200, json={"stored": 1})
        if isinstance(answer, Exception):
            raise answer
        return answer

    def batches(self):
        return [json.loads(gzip.decompress(r.content)) for r in self.requests if r.url.path.endswith("/batch")]


def _logs(since, limit):
    events = [{"event_id": f"e{n}", "timestamp": "2026-12-24T10:00:00+00:00", "timestamp_epoch": 2000.0 + n, "message": "x"} for n in range(2)]
    return {"status": "available", "data": {"events": [e for e in events if e["timestamp_epoch"] > since][:limit], "next_since": 2001.0, "has_more": False}}


def _streamer(master, **overrides):
    options = dict(
        master_url="https://master.example", key=KEY, machine_id=lambda: MACHINE,
        collectors={"system": lambda: {"status": "available", "data": {"cpu_pct": 5}}, "network": lambda: {"status": "available", "data": {}}},
        read_logs=_logs, client=httpx.Client(transport=httpx.MockTransport(master)), now=lambda: 1_700_000_000.0,
        rand=lambda low, high: low, log=lambda _line: None, version="9.9.9",
    )
    return stream.Streamer(**{**options, **overrides})


def test_a_tick_says_hello_once_then_sends_a_signed_gzip_batch_of_every_category():
    master = Master()
    streamer = _streamer(master)

    delay = streamer.tick()

    paths = [r.url.path for r in master.requests]
    assert paths == ["/api/v1/stream/hello", "/api/v1/stream/batch"] and delay == 30  # the interval the master asked for
    batch_request = master.requests[1]
    assert batch_request.headers["content-encoding"] == "gzip"
    assert batch_request.headers["x-palantir-signature"] == _expected_signature(batch_request, "/api/v1/stream/batch")
    assert KEY not in batch_request.content.decode("latin-1")
    sent = master.batches()[0]
    assert sent["protocol"] == 1 and [s["category"] for s in sent["snapshots"]] == ["system", "network"]
    assert sent["collector_version"] == "9.9.9"
    streamer.tick()
    assert [r.url.path for r in master.requests].count("/api/v1/stream/hello") == 1


def test_every_request_carries_a_fresh_nonce():
    master = Master()
    streamer = _streamer(master)

    streamer.tick()
    streamer.tick()

    nonces = [r.headers["x-palantir-nonce"] for r in master.requests]
    assert len(set(nonces)) == len(nonces)


def test_logs_resume_from_the_masters_cursor_and_move_on_only_after_a_good_answer():
    master = Master(httpx.Response(503, json={"error": "busy_try_later", "detail": "later"}, headers={"Retry-After": "10"}))
    streamer = _streamer(master)

    streamer.tick()  # the master refuses this batch
    streamer.tick()  # the same lines go again
    streamer.tick()  # these were stored, so nothing is left to send

    first, second, third = master.batches()
    assert [e["event_id"] for e in first["logs"]] == [e["event_id"] for e in second["logs"]] == ["e0", "e1"]
    assert third["logs"] == []


def test_one_category_that_fails_does_not_stop_the_others():
    def broken():
        raise RuntimeError("sensor gone")

    master = Master()
    streamer = _streamer(master, collectors={"system": broken, "network": lambda: {"status": "available", "data": {}}})

    streamer.tick()

    assert [s["category"] for s in master.batches()[0]["snapshots"]] == ["network"]


def test_a_refused_key_waits_long_instead_of_hammering_the_master():
    master = Master(httpx.Response(401, json={"error": "unauthorized", "detail": "no"}))
    lines = []

    delay = _streamer(master, log=lines.append).tick()

    assert delay >= 300 and any("unauthorized" in line for line in lines)


def test_a_busy_master_sets_the_wait_and_a_lost_network_backs_off_then_recovers():
    master = Master(httpx.Response(503, json={"error": "busy_try_later", "detail": "x"}, headers={"Retry-After": "40"}),
                    httpx.ConnectError("down"), httpx.ConnectError("down"), httpx.ConnectError("down"))
    streamer = _streamer(master)

    waits = [streamer.tick() for _ in range(4)]
    recovered = streamer.tick()

    assert waits[0] >= 40
    assert waits[1] < waits[2] < waits[3] <= stream.MAX_BACKOFF_SECONDS  # grows while the master is unreachable
    assert recovered == 30  # one good answer and it is back to the normal interval


def test_a_batch_that_was_too_big_is_sent_smaller_next_time():
    master = Master(httpx.Response(413, json={"error": "too_large", "detail": "x"}))
    streamer = _streamer(master)

    streamer.tick()

    assert streamer.log_limit < stream.LOG_LIMIT


def test_a_master_that_has_not_heard_of_streaming_is_logged_and_waited_out():
    lines = []
    master = lambda request: httpx.Response(404, json={"detail": "Not Found"})  # noqa: E731 an older master

    delay = _streamer(master, log=lines.append).tick()

    assert delay >= 300 and any("404" in line for line in lines)


def test_the_same_problem_is_logged_once_not_every_minute():
    master = Master(*[httpx.ConnectError("down") for _ in range(5)])
    lines = []
    streamer = _streamer(master, log=lines.append)

    for _ in range(5):
        streamer.tick()

    assert len([line for line in lines if "reaching" in line]) == 1


def test_a_host_waiting_for_approval_asks_again_within_a_minute_or_so():
    master = Master(httpx.Response(403, json={"error": "inactive", "detail": "waiting for an admin"}))

    delay = _streamer(master).tick()

    assert stream.INACTIVE_WAIT_SECONDS <= delay <= 2 * stream.INACTIVE_WAIT_SECONDS


# What the review round found.
def _logs_once():
    """Like the host's file readers: a line is handed over once, and its offset has moved on whether or not it got through."""
    handed = []

    def read(since, limit):
        if handed:
            return {"status": "available", "data": {"events": [], "next_since": since, "has_more": False}}
        handed.append(1)
        events = [{"event_id": f"f{n}", "timestamp": "2026-12-24T10:00:00+00:00", "timestamp_epoch": 2000.0 + n, "message": "x"} for n in range(2)]
        return {"status": "available", "data": {"events": events, "next_since": 2001.0, "has_more": False}}

    return read


def test_log_lines_already_read_are_sent_again_until_the_master_has_them():
    master = Master(httpx.Response(503, json={"error": "busy_try_later", "detail": "x"}), httpx.ConnectError("down"))
    streamer = _streamer(master, read_logs=_logs_once())

    streamer.tick()
    streamer.tick()
    streamer.tick()  # this one gets through
    streamer.tick()  # and now there is nothing left to send

    batches = master.batches()
    assert [[e["event_id"] for e in b["logs"]] for b in batches[:3]] == [["f0", "f1"]] * 3
    assert batches[3]["logs"] == []


def test_lines_waiting_to_be_sent_are_capped_so_a_long_outage_cannot_fill_memory(monkeypatch):
    monkeypatch.setattr(stream, "MAX_UNSENT_LOG_EVENTS", 10)
    events = [{"event_id": f"e{n}", "timestamp": "2026-12-24T10:00:00+00:00", "timestamp_epoch": 2000.0 + n, "message": "x"} for n in range(25)]
    master = Master(*[httpx.ConnectError("down") for _ in range(3)])
    lines = []
    streamer = _streamer(master, log=lines.append, read_logs=lambda since, limit: {"data": {"events": events[:limit], "next_since": 2024.0, "has_more": False}})

    for _ in range(3):
        streamer.tick()

    assert len(streamer._unsent) <= 10 and any("dropped" in line for line in lines)


def test_a_200_that_stored_nothing_is_not_called_delivered():
    master = Master(httpx.Response(200, json={"stored": 0, "failed": 2}))
    lines = []

    delay = _streamer(master, log=lines.append).tick()

    assert any("could not store" in line for line in lines) and not any("delivered" in line for line in lines)
    assert delay < 300


def test_a_failure_counter_that_has_grown_for_days_cannot_kill_the_sender():
    master = Master(httpx.ConnectError("down"))
    streamer = _streamer(master)
    streamer.failures = 5000  # days of waiting for approval or a wrong key

    delay = streamer.tick()

    assert delay <= stream.MAX_BACKOFF_SECONDS


def test_a_huge_or_odd_retry_after_cannot_kill_the_sender():
    for value in ("99999999999999999999", "nan", "-5", "soon"):  # far too large, not a number, negative, text
        master = Master(httpx.Response(503, json={"error": "busy_try_later", "detail": "x"}, headers={"Retry-After": value}))

        delay = _streamer(master).tick()

        assert 0 < delay <= stream.MAX_BACKOFF_SECONDS


def test_a_413_from_a_proxy_with_no_json_still_sends_less_next_time():
    master = Master(httpx.Response(413, text="<html>Request Entity Too Large</html>"))
    streamer = _streamer(master)

    streamer.tick()

    assert streamer.log_limit < stream.LOG_LIMIT


def test_logs_that_cannot_be_read_do_not_stop_the_telemetry():
    def broken(_since, _limit):
        raise OSError("journal unreadable")

    master = Master()
    lines = []

    _streamer(master, read_logs=broken, log=lines.append).tick()

    assert [s["category"] for s in master.batches()[0]["snapshots"]] == ["system", "network"]
    assert any("logs not read" in line for line in lines) and not any("reaching" in line for line in lines)


def test_a_follow_up_for_waiting_log_lines_does_not_resend_every_snapshot():
    calls = []

    def read(since, limit):
        calls.append(1)
        more = len(calls) == 1
        events = [{"event_id": f"p{len(calls)}", "timestamp": "2026-12-24T10:00:00+00:00", "timestamp_epoch": 2000.0 + len(calls), "message": "x"}]
        return {"data": {"events": events, "next_since": 2000.0 + len(calls), "has_more": more}}

    master = Master()
    streamer = _streamer(master, read_logs=read)

    first_delay = streamer.tick()
    streamer.tick()

    first, second = master.batches()
    assert first_delay == stream.FOLLOW_UP_SECONDS and len(first["snapshots"]) == 2 and second["snapshots"] == []
