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
