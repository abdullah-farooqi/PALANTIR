"""A refused heartbeat must say why, and the hosts' real fallback ids must pass the schema. No database needed."""

import time
from types import SimpleNamespace

import pytest

from api.v1.nodes import HeartbeatRequest
from core.config import settings
from core.security import validate_collector_url
from services.heartbeat import HeartbeatRejected, apply_heartbeat, expected_signature
from services.nodes import _enroll_refusal

OWN_KEY, OTHER_KEY = "A" * 40, "B" * 40
MACHINE, URL = "9a65a591af93abcdef0123456789abcd", "http://10.8.0.5:20000"


class _Result:
    def __init__(self, value):
        self.value = value

    def scalar_one_or_none(self):
        return self.value


class _Session:
    """First query is the key lookup, the second the node lookup."""

    def __init__(self):
        self.queries = 0
        self.node = SimpleNamespace(id=3, active=True, heartbeat_ts=None, collector_url=URL, last_seen_at=None)

    async def execute(self, _statement):
        self.queries += 1
        return _Result(OWN_KEY if self.queries == 1 else self.node)

    async def commit(self):
        pass


async def _send(offset=0, key=OWN_KEY):
    now = time.time()
    stamp = int(now) + offset
    return await apply_heartbeat(_Session(), machine_id=MACHINE, collector_url=URL, timestamp=stamp,
                                 signature=expected_signature(key, MACHINE, URL, stamp), now=now)


@pytest.mark.asyncio
@pytest.mark.parametrize("offset,words", [(-412, "412 s behind the master"), (45, "45 s ahead of the master")])
async def test_clock_rejection_states_size_and_direction(offset, words):
    with pytest.raises(HeartbeatRejected) as caught:
        await _send(offset)
    assert caught.value.status_code == 401 and words in caught.value.detail and "host clock" in caught.value.detail


@pytest.mark.asyncio
async def test_clock_inside_the_window_is_still_accepted():
    assert (await _send(-240))["status"] == "unchanged"


@pytest.mark.asyncio
async def test_signature_rejection_tells_the_operator_what_to_do(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_AUTH_TOKEN", "S" * 40)
    with pytest.raises(HeartbeatRejected) as caught:
        await _send(key=OTHER_KEY)
    assert caught.value.status_code == 401
    assert "different key" in caught.value.detail and "admin" in caught.value.detail


@pytest.mark.parametrize("machine_id", ["host-my_pc", "host-pc.local", "host-a", "mac-0800279a1b2c", MACHINE])
def test_every_id_the_collector_can_report_passes_the_heartbeat_schema(machine_id):
    HeartbeatRequest(machine_id=machine_id, collector_url=URL, timestamp=1, signature="0" * 64)


def test_a_machine_id_with_a_line_break_is_still_refused():
    with pytest.raises(ValueError):
        HeartbeatRequest(machine_id="abc\nhttp://evil", collector_url=URL, timestamp=1, signature="0" * 64)


@pytest.mark.parametrize("url", ["http://0.0.0.0:5432", "http://0.0.0.0:8000", "http://0.0.0.0"])
def test_the_unspecified_address_is_not_a_collector(url):
    with pytest.raises(ValueError):
        validate_collector_url(url)


def _row(active=True, key=None, url=URL, pending=False):
    return SimpleNamespace(active=active, agent_token=key, collector_url=url, pending_approval=pending)


@pytest.mark.parametrize("row,asked_url,asked_key,words", [
    (_row(active=False), URL, OWN_KEY, "deactivated"),
    (_row(key=OWN_KEY), URL, OTHER_KEY, "different key"),
    (_row(key=OWN_KEY), URL, None, "different key"),
    (_row(key=None), "http://10.9.9.9:20000", None, "another address"),
])
def test_an_enrollment_refusal_names_its_reason_and_the_way_out(row, asked_url, asked_key, words):
    reason = _enroll_refusal(row, asked_url, asked_key)
    assert words in reason and "admin" in reason


@pytest.mark.parametrize("row,asked_url,asked_key", [
    (_row(key=OWN_KEY), URL, OWN_KEY), (_row(key=None), URL, None),
    (_row(active=False, key=OWN_KEY, pending=True), URL, OWN_KEY),  # waiting for approval, not deactivated
])
def test_the_hosts_own_record_is_not_refused(row, asked_url, asked_key):
    assert _enroll_refusal(row, asked_url, asked_key) is None
