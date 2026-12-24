"""Collector streaming: a signed hello and batches, ingest that survives retries, and the refusals a host must act on."""

import gzip
import json
import time
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from sqlalchemy import func, select

from core.config import settings
from core.database import get_sync_session
from models.category_status import CategoryCollectionStatus
from models.log_event import LogEvent
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from services.stream import sign
from tests.test_pcap_forensics import _client

KEY = "stream-key-for-tests-0123456789abcdef0123"
HELLO = "/api/v1/stream/hello"
BATCH = "/api/v1/stream/batch"


@pytest.fixture
def host():
    """A host that streams: its own key, and a stream:// address so the poller leaves it alone."""
    machine = uuid4().hex
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"stream-{machine[:8]}", machine_id=machine, collector_url=f"stream://{machine}",
                             active=True, agent_token=KEY)
        session.add(node)
        session.commit()
        node_id = node.id
    yield node_id, machine
    with get_sync_session() as session:
        session.get(MonitoredNode, node_id).active = False  # never leave a fake host behind
        session.commit()


def _stamp(offset=0.0):
    return datetime.fromtimestamp(time.time() + offset, timezone.utc).isoformat()


def _snapshot(category="system", stamp=None, cpu=12.5):
    stamp = stamp or _stamp()
    return {"category": category, "payload": {
        "schema_version": 1, "status": "available", "collected_at": stamp, "served_at": stamp,
        "data": {"cpu_pct": cpu, "memory": {"used_bytes": 2 * 1024**3, "total_bytes": 8 * 1024**3}},
    }}


def _log(event_id, message="sshd: accepted"):
    return {"event_id": event_id, "timestamp": _stamp(-1), "message": message, "service": "sshd", "severity": "info", "source": "file"}


async def _post(path, machine, body, *, key=KEY, ts=None, nonce=None, gz=False, signature=None, raw=None):
    wire = raw if raw is not None else json.dumps(body).encode()
    if gz:
        wire = gzip.compress(wire)
    ts = int(time.time()) if ts is None else ts
    nonce = nonce or uuid4().hex
    headers = {
        "X-Palantir-Machine": machine, "X-Palantir-Timestamp": str(ts), "X-Palantir-Nonce": nonce,
        "X-Palantir-Signature": signature or sign(key, machine, "POST", path, ts, nonce, wire),
        "Content-Type": "application/json",
    }
    if gz:
        headers["Content-Encoding"] = "gzip"
    async with _client() as client:  # no bearer token: the signature is the only credential
        return await client.post(path, content=wire, headers=headers)


def _count(model, node_id, *where):
    with get_sync_session() as session:
        return session.execute(select(func.count()).select_from(model).where(model.node_id == node_id, *where)).scalar()


@pytest.mark.asyncio
async def test_hello_tells_a_signed_host_the_version_the_interval_and_where_to_resume(host):
    _node_id, machine = host

    response = await _post(HELLO, machine, {"protocol": 1, "collector_version": "9.9"})

    body = response.json()
    assert response.status_code == 200
    assert body["protocol"] == 1 and body["interval_seconds"] >= 1 and body["max_batch_bytes"] > 0
    assert body["logs_since"] > 0  # a host with no stored logs resumes a little way back, not from the beginning of time


@pytest.mark.asyncio
async def test_a_batch_stores_each_category_and_marks_the_host_reachable(host):
    node_id, machine = host

    response = await _post(BATCH, machine, {"protocol": 1, "snapshots": [_snapshot("system"), _snapshot("network")]})

    assert response.status_code == 200 and response.json()["stored"] == 2
    assert _count(MetricSnapshot, node_id) == 2
    with get_sync_session() as session:
        assert session.get(MonitoredNode, node_id).last_seen_at is not None
        succeeded = session.execute(select(func.count()).select_from(CategoryCollectionStatus).where(
            CategoryCollectionStatus.node_id == node_id, CategoryCollectionStatus.last_success_at.is_not(None))).scalar()
    assert succeeded == 2  # the reachability the UI shows is built from this, so a streaming host needs no poll


@pytest.mark.asyncio
async def test_a_batch_sent_twice_is_stored_once(host):
    node_id, machine = host
    batch = {"protocol": 1, "snapshots": [_snapshot("system", stamp=_stamp())]}

    first = await _post(BATCH, machine, batch)
    again = await _post(BATCH, machine, batch)  # a lost answer makes the host send it again, under a new nonce

    assert first.json()["stored"] == 1 and again.status_code == 200 and again.json()["stored"] == 0
    assert _count(MetricSnapshot, node_id) == 1


@pytest.mark.asyncio
async def test_logs_are_stored_once_and_hello_resumes_after_them(host):
    node_id, machine = host
    events = [_log("evt-1"), _log("evt-2", "sshd: failed password")]

    await _post(BATCH, machine, {"protocol": 1, "logs": events})
    await _post(BATCH, machine, {"protocol": 1, "logs": events})
    hello = await _post(HELLO, machine, {"protocol": 1})

    assert _count(LogEvent, node_id) == 2
    assert abs(hello.json()["logs_since"] - (time.time() - 1)) < 30  # just behind the newest stored line


@pytest.mark.asyncio
async def test_a_gzip_body_is_accepted(host):
    _node_id, machine = host

    response = await _post(BATCH, machine, {"protocol": 1, "snapshots": [_snapshot("system")]}, gz=True)

    assert response.status_code == 200 and response.json()["stored"] == 1


@pytest.mark.asyncio
async def test_a_wrong_key_or_unknown_host_gets_the_same_plain_refusal(host):
    _node_id, machine = host
    wrong = await _post(HELLO, machine, {"protocol": 1}, key="not-the-hosts-key-0123456789abcdef012345")
    unknown = await _post(HELLO, uuid4().hex, {"protocol": 1})

    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"error": "unauthorized", "detail": wrong.json()["detail"]}  # does not say which


@pytest.mark.asyncio
async def test_a_host_on_the_shared_key_cannot_stream(monkeypatch):
    shared = "the-shared-key-0123456789abcdef0123456"
    monkeypatch.setattr(settings, "AGENT_AUTH_TOKEN", shared)  # a correct signature made with it must still not be enough
    machine = uuid4().hex
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"shared-{machine[:8]}", machine_id=machine, collector_url=f"stream://{machine}",
                             active=False, agent_token=None)
        session.add(node)
        session.commit()

    response = await _post(HELLO, machine, {"protocol": 1}, key=shared)

    assert response.status_code == 401 and response.json()["error"] == "unauthorized"


@pytest.mark.asyncio
async def test_an_old_or_future_timestamp_is_refused_after_the_signature_checks_out(host):
    _node_id, machine = host

    old = await _post(HELLO, machine, {"protocol": 1}, ts=int(time.time()) - 3600)
    future = await _post(HELLO, machine, {"protocol": 1}, ts=int(time.time()) + 3600)

    assert old.status_code == future.status_code == 401
    assert old.json()["error"] == future.json()["error"] == "stale_timestamp"


@pytest.mark.asyncio
async def test_the_same_signed_request_cannot_be_replayed(host):
    _node_id, machine = host
    ts, nonce = int(time.time()), uuid4().hex

    first = await _post(HELLO, machine, {"protocol": 1}, ts=ts, nonce=nonce)
    replay = await _post(HELLO, machine, {"protocol": 1}, ts=ts, nonce=nonce)

    assert first.status_code == 200 and replay.status_code == 409 and replay.json()["error"] == "replayed"


@pytest.mark.asyncio
async def test_a_deactivated_host_is_told_so(host):
    node_id, machine = host
    with get_sync_session() as session:
        session.get(MonitoredNode, node_id).active = False
        session.commit()

    response = await _post(BATCH, machine, {"protocol": 1, "snapshots": [_snapshot("system")]})

    assert response.status_code == 403 and response.json()["error"] == "inactive"
    assert _count(MetricSnapshot, node_id) == 0


@pytest.mark.asyncio
async def test_a_body_that_is_too_big_is_refused_even_when_it_is_small_on_the_wire(host):
    _node_id, machine = host
    bomb = {"protocol": 1, "logs": [_log("x", "a" * 20_000_000)]}  # compresses to almost nothing, inflates past the limit

    response = await _post(BATCH, machine, bomb, gz=True)

    assert response.status_code == 413 and response.json()["error"] == "too_large"


@pytest.mark.asyncio
async def test_bad_content_is_refused_by_name_and_stores_nothing(host):
    node_id, machine = host
    cases = {
        "unknown category": {"protocol": 1, "snapshots": [{"category": "nonsense", "payload": {}}]},
        "payload not an object": {"protocol": 1, "snapshots": [{"category": "system", "payload": "x"}]},
        "logs not a list": {"protocol": 1, "logs": "x"},
        "future protocol": {"protocol": 99},
    }
    for name, body in cases.items():
        response = await _post(BATCH, machine, body)
        assert response.status_code == 400, name
        assert response.json()["error"] in {"bad_request", "unsupported_version"}, name
    not_json = await _post(BATCH, machine, None, raw=b"{not json")
    assert not_json.status_code == 400 and _count(MetricSnapshot, node_id) == 0


# Enrolment of a streaming host: the master cannot call it, so it takes the host's own key and the machine id in the address.
from tests.test_host_keys import OWN_KEY, OTHER_KEY, _client as _role_client, _name, _register, fleet  # noqa: E402,F401


@pytest.mark.asyncio
async def test_a_streaming_host_enrols_with_its_own_key_and_waits_for_approval(fleet):
    machine = uuid4().hex
    enrolled = await _register("enroll", _name(fleet), f"stream://{machine}", OWN_KEY)

    assert enrolled.status_code == 201 and enrolled.json()["pending_approval"] is True
    node_id = enrolled.json()["id"]
    refused = await _post(BATCH, machine, {"protocol": 1, "snapshots": [_snapshot("system")]}, key=OWN_KEY)
    assert refused.status_code == 403 and refused.json()["error"] == "inactive"  # approval is still pending

    async with _role_client("admin") as client:
        assert (await client.post(f"/api/v1/nodes/{node_id}/approve")).status_code == 200
    stored = await _post(BATCH, machine, {"protocol": 1, "snapshots": [_snapshot("system")]}, key=OWN_KEY)
    assert stored.status_code == 200 and stored.json()["stored"] == 1


@pytest.mark.asyncio
async def test_a_streaming_host_cannot_enrol_without_a_key_of_its_own(fleet):
    for role in ("enroll", "admin"):
        response = await _register(role, _name(fleet), f"stream://{uuid4().hex}")
        assert response.status_code in {400, 409}, role


@pytest.mark.asyncio
async def test_the_enroll_token_cannot_take_over_a_host_that_holds_another_key(fleet):
    machine = uuid4().hex
    name = _name(fleet)
    await _register("enroll", name, f"stream://{machine}", OWN_KEY)

    takeover = await _register("enroll", _name(fleet), f"stream://{machine}", OTHER_KEY)

    assert takeover.status_code == 409


@pytest.mark.asyncio
async def test_a_streaming_address_must_be_a_plain_machine_id(fleet):
    for bad in ("stream://", "stream://a b", "stream://x/../y", "stream://" + "a" * 200):
        assert (await _register("admin", _name(fleet), bad, OWN_KEY)).status_code in {400, 422}, bad


# A host that connects out cannot be called, so nothing on the master may try.
def test_the_poller_leaves_a_streaming_host_alone(host):
    from workers import metrics_tasks

    node_id, _machine = host
    with get_sync_session() as session:
        fast, slow = metrics_tasks._poll_lists(session, datetime.now(timezone.utc))

    assert node_id not in {item[0] for item in fast + slow}


@pytest.mark.asyncio
async def test_calling_a_streaming_host_fails_with_a_plain_reason_and_makes_no_request():
    import respx
    from integrations.agent.client import AgentCollectorClient, CollectorRequestError

    with respx.mock(assert_all_called=False) as router:
        with pytest.raises(CollectorRequestError, match="connects out"):
            await AgentCollectorClient("stream://abc123", token="k" * 40).get_metrics("system")
        assert not router.calls



# What the review round found: a failed category must be counted, recorded and never break the request or the host's state.
def _fail_persist(monkeypatch, only=None):
    from services.metrics import MetricsService

    original = MetricsService._persist_category

    async def flaky(self, node_id, session, category, payload, attempted_at, report=None):
        if only is None or category == only:
            raise RuntimeError("no partition for today")
        return await original(self, node_id, session, category, payload, attempted_at, report)

    monkeypatch.setattr(MetricsService, "_persist_category", flaky)


def _last_seen(node_id):
    with get_sync_session() as session:
        return session.get(MonitoredNode, node_id).last_seen_at


@pytest.mark.asyncio
async def test_a_category_that_cannot_be_stored_is_counted_and_recorded_without_losing_the_rest(host, monkeypatch):
    node_id, machine = host
    _fail_persist(monkeypatch, only="network")

    response = await _post(BATCH, machine, {"protocol": 1, "snapshots": [_snapshot("system"), _snapshot("network"), _snapshot("storage")]})

    assert response.status_code == 200 and response.json()["stored"] == 2 and response.json()["failed"] == 1
    assert _count(MetricSnapshot, node_id) == 2
    with get_sync_session() as session:
        status = session.execute(select(CategoryCollectionStatus.status).where(
            CategoryCollectionStatus.node_id == node_id, CategoryCollectionStatus.category == "network")).scalar()
    assert status == "collection_error"  # the operator can see why a category went quiet


@pytest.mark.asyncio
async def test_a_batch_where_nothing_could_be_stored_is_refused_and_does_not_look_reachable(host, monkeypatch):
    node_id, machine = host
    before = _last_seen(node_id)
    _fail_persist(monkeypatch)

    response = await _post(BATCH, machine, {"protocol": 1, "snapshots": [_snapshot("system"), _snapshot("network")]})

    assert response.status_code == 503 and response.json()["error"] == "storage_failed"
    assert _last_seen(node_id) == before


@pytest.mark.asyncio
async def test_a_failing_log_rule_keeps_the_logs_and_the_response_sane(host, monkeypatch):
    from sqlalchemy import text
    from services.metrics import MetricsService

    node_id, machine = host
    before = _last_seen(node_id)

    async def broken_rule(self, node_id, session, fresh):
        await session.execute(text("SELECT * FROM a_table_that_does_not_exist"))  # a database error poisons the transaction

    monkeypatch.setattr(MetricsService, "_log_alerts", broken_rule)

    response = await _post(BATCH, machine, {"protocol": 1, "logs": [_log("rule-1")]})

    assert response.status_code == 200 and response.json()["logs_stored"] == 1
    assert _count(LogEvent, node_id) == 1 and _last_seen(node_id) != before


@pytest.mark.asyncio
async def test_log_lines_the_master_cannot_read_are_counted_not_silently_dropped(host, caplog):
    node_id, machine = host
    events = [_log("good"), {"event_id": 1, "message": "no timestamp"}, {"event_id": "b", "timestamp": "garbage", "message": "x"}]

    with caplog.at_level("WARNING"):
        response = await _post(BATCH, machine, {"protocol": 1, "logs": events})

    assert response.json()["logs_stored"] == 1 and response.json()["logs_rejected"] == 2
    assert _count(LogEvent, node_id) == 1 and "ejected" in caplog.text


@pytest.mark.asyncio
async def test_a_clock_the_master_cannot_compare_does_not_break_the_batch(host):
    node_id, machine = host
    snapshot = _snapshot("system")
    snapshot["payload"]["collected_at"] = "2026-12-24T10:00:00"  # no zone, while served_at has one

    response = await _post(BATCH, machine, {"protocol": 1, "snapshots": [snapshot]})

    assert response.status_code == 200 and response.json()["stored"] == 1 and _count(MetricSnapshot, node_id) == 1


@pytest.mark.asyncio
async def test_a_nul_character_in_a_log_line_or_snapshot_cannot_block_the_host(host):
    node_id, machine = host
    snapshot = _snapshot("system")
    snapshot["payload"]["data"]["note"] = "has a nul \u0000 inside"
    body = json.dumps({"protocol": 1, "snapshots": [snapshot], "logs": [_log("nul-1", "bad \u0000 line")]})
    assert "\\u0000" in body  # it travels as a JSON escape, which is valid JSON

    response = await _post(BATCH, machine, None, raw=body.encode())

    assert response.status_code == 200 and response.json()["stored"] == 1 and response.json()["logs_stored"] == 1


def test_a_streaming_label_never_counts_as_a_collector_address():
    from services.pcap_views import collector_endpoints

    # A host that enrolled itself picks this text, so it must not make traffic to 203.0.113.9 look like the master's own.
    assert collector_endpoints(["stream://203.0.113.9", "http://10.1.2.3:20000"]) == [("10.1.2.3", 20000)]


# The attack round: one odd value must cost that value, never the batch or the host.
@pytest.mark.asyncio
async def test_not_a_number_in_a_snapshot_is_stored_as_missing_not_a_500(host):
    node_id, machine = host
    snapshot = _snapshot("system")
    snapshot["payload"]["data"]["cpu_pct"] = float("nan")
    raw = json.dumps({"protocol": 1, "snapshots": [snapshot]}).encode()  # json.dumps writes NaN, as a Python collector would

    response = await _post(BATCH, machine, None, raw=raw)

    assert response.status_code == 200 and response.json()["stored"] == 1 and _count(MetricSnapshot, node_id) == 1


@pytest.mark.asyncio
async def test_log_lines_the_database_cannot_hold_are_dropped_one_by_one_and_the_rest_are_kept(host):
    node_id, machine = host
    events = [_log("fine-1"), _log("x" * 100, "event id longer than the column"), _log("surrogate", "lone \ud800 surrogate"),
              {**_log("big-pid"), "pid": "9" * 30}, _log("fine-2")]

    response = await _post(BATCH, machine, {"protocol": 1, "logs": events})

    body = response.json()
    assert response.status_code == 200 and body["logs_stored"] >= 3  # both good lines and the line with the huge pid
    assert _count(LogEvent, node_id) == body["logs_stored"]
    assert body["logs_stored"] + body["logs_rejected"] == 5  # nothing vanishes unaccounted


@pytest.mark.asyncio
async def test_a_malformed_streaming_address_says_so_and_a_name_is_stored_lowercase(fleet):
    refused = await _register("admin", _name(fleet), "stream://a/b", OWN_KEY)
    assert refused.status_code == 422 and "machine ID" in refused.text

    machine = uuid4().hex.upper()
    enrolled = await _register("admin", _name(fleet), f"stream://{machine}", OWN_KEY)
    assert enrolled.status_code == 201 and enrolled.json()["collector_url"] == f"stream://{machine.lower()}"
