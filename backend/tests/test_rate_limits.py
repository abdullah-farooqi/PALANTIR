"""Endpoints that open before a caller is known get their own, tighter limits."""
import httpx
import pytest

from core import request_guards
from core.config import settings
from main import app

READ = "read-token-" + "r" * 40
ENROLL = "enroll-token-" + "e" * 40


@pytest.fixture(autouse=True)
def tokens(monkeypatch):
    monkeypatch.setattr(settings, "PALANTIR_API_READ_TOKEN", READ)
    monkeypatch.setattr(settings, "PALANTIR_API_ENROLL_TOKEN", ENROLL)
    monkeypatch.setattr(settings, "API_RATE_LIMIT_PER_MINUTE", 0)  # only the named limits are under test
    request_guards.bucket_limiter.hits.clear()


async def _post(path, who, **kwargs):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1)), base_url="http://test") as client:
        return await client.post(path, headers={"X-Forwarded-For": who, **kwargs.pop("headers", {})}, **kwargs)


@pytest.mark.asyncio
async def test_heartbeats_are_limited_per_caller(monkeypatch):
    monkeypatch.setattr(settings, "HEARTBEAT_RATE_LIMIT_PER_MINUTE", 3)
    codes = [(await _post("/api/v1/nodes/heartbeat", "198.51.100.1", json={})).status_code for _ in range(4)]
    assert codes[:3] != [429] * 3 and codes[3] == 429
    assert (await _post("/api/v1/nodes/heartbeat", "198.51.100.2", json={})).status_code != 429  # someone else is unaffected


@pytest.mark.asyncio
async def test_enrolling_is_limited_per_caller(monkeypatch):
    monkeypatch.setattr(settings, "ENROLL_RATE_LIMIT_PER_MINUTE", 2)
    auth = {"Authorization": f"Bearer {ENROLL}"}
    codes = [(await _post("/api/v1/nodes", "198.51.100.3", json={}, headers=auth)).status_code for _ in range(3)]
    assert codes[2] == 429 and 429 not in codes[:2]


@pytest.mark.asyncio
async def test_a_caller_who_keeps_failing_to_log_in_is_slowed_down_then_can_try_again(monkeypatch):
    monkeypatch.setattr(settings, "FAILED_AUTH_LIMIT_PER_MINUTE", 3)
    bad = {"Authorization": "Bearer " + "x" * 40}
    codes = []
    for _ in range(5):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1)), base_url="http://test") as client:
            codes.append((await client.get("/api/v1/nodes", headers={"X-Forwarded-For": "198.51.100.4", **bad})).status_code)
    assert codes == [401, 401, 401, 429, 429]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1)), base_url="http://test") as client:
        good = await client.get("/api/v1/nodes", headers={"X-Forwarded-For": "198.51.100.5", "Authorization": f"Bearer {READ}"})
    assert good.status_code == 200  # another caller, and the right token, still work


@pytest.mark.asyncio
async def test_zero_turns_a_limit_off(monkeypatch):
    monkeypatch.setattr(settings, "HEARTBEAT_RATE_LIMIT_PER_MINUTE", 0)
    codes = {(await _post("/api/v1/nodes/heartbeat", "198.51.100.6", json={})).status_code for _ in range(40)}
    assert 429 not in codes
