"""Who did what: changes, refusals and evidence downloads are recorded with the person the proxy named."""

import logging
import random
from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy import select, text

from core import audit
from core.config import settings
from core.database import AsyncSessionLocal, get_sync_session
from main import app
from models.audit_log import AuditLog

TOKENS = {
    "read": "read-token-" + "r" * 40,
    "admin": "admin-token-" + "a" * 40,
    "enroll": "enroll-token-" + "e" * 40,
}


@pytest.fixture(autouse=True)
def real_tokens(monkeypatch):
    monkeypatch.setattr(settings, "PALANTIR_API_READ_TOKEN", TOKENS["read"])
    monkeypatch.setattr(settings, "PALANTIR_API_ADMIN_TOKEN", TOKENS["admin"])
    monkeypatch.setattr(settings, "PALANTIR_API_ENROLL_TOKEN", TOKENS["enroll"])
    monkeypatch.setattr(settings, "API_RATE_LIMIT_PER_MINUTE", 0)
    audit.denied_limiter.hits.clear()


def _id() -> int:
    return random.randint(10**8, 10**9)  # a unique target per test: audit rows cannot be deleted afterwards


async def _call(method, path, role=None, *, actor=None, peer="127.0.0.1", **kwargs):
    headers = {"Authorization": f"Bearer {TOKENS[role]}"} if role else {}
    if actor:
        headers["X-Palantir-Actor"] = actor
    transport = httpx.ASGITransport(app=app, client=(peer, 5000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.request(method, path, headers=headers, **kwargs)


async def _rows(target):
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(AuditLog).where(AuditLog.target.like(f"%{target}%")).order_by(AuditLog.id))
        return result.scalars().all()


@pytest.mark.asyncio
async def test_a_change_is_recorded_with_who_made_it_and_what_it_touched():
    n = _id()
    response = await _call("DELETE", f"/api/v1/settings/thresholds/{n}", "admin", actor="alice")
    [row] = await _rows(f"threshold_id={n}")
    assert (row.method, row.role, row.actor, row.status) == ("DELETE", "admin", "alice", response.status_code)
    assert row.route.endswith("/settings/thresholds/{threshold_id}")
    assert row.client_ip == "127.0.0.1" and row.at <= datetime.now(timezone.utc)


@pytest.mark.asyncio
async def test_a_name_sent_from_outside_the_proxy_network_is_not_believed():
    n = _id()
    await _call("DELETE", f"/api/v1/settings/thresholds/{n}", "admin", actor="the-ceo", peer="203.0.113.9")
    [row] = await _rows(f"threshold_id={n}")
    assert row.actor is None and row.client_ip == "203.0.113.9"


@pytest.mark.asyncio
async def test_a_name_is_trimmed_to_one_short_line():
    n = _id()
    await _call("DELETE", f"/api/v1/settings/thresholds/{n}", "admin", actor="bob\r\nforged: yes " + "x" * 400)
    [row] = await _rows(f"threshold_id={n}")
    assert "\n" not in row.actor and "\r" not in row.actor and len(row.actor) <= 128


@pytest.mark.asyncio
async def test_a_refused_request_is_recorded_too():
    n = _id()
    no_token = await _call("GET", f"/api/v1/nodes/{n}")
    weak = await _call("DELETE", f"/api/v1/nodes/{n}", "read")
    rows = await _rows(f"node_id={n}")
    assert [(r.method, r.role, r.status) for r in rows] == [("GET", None, no_token.status_code), ("DELETE", "read", weak.status_code)]
    assert (no_token.status_code, weak.status_code) == (401, 403)


@pytest.mark.asyncio
async def test_an_evidence_download_is_recorded_but_an_ordinary_read_is_not():
    n = _id()
    await _call("GET", f"/api/v1/investigations/{n}/evidence/1/download", "read", actor="carol")
    await _call("GET", f"/api/v1/nodes/{n}", "read", actor="carol")
    rows = await _rows(f"investigation_id={n}")
    assert len(rows) == 1 and rows[0].actor == "carol" and rows[0].route.endswith("/download")
    assert await _rows(f"node_id={n}") == []


@pytest.mark.asyncio
async def test_no_token_and_no_request_body_reach_the_log():
    n = _id()
    await _call("POST", f"/api/v1/settings/thresholds", "admin", json={"metric": f"hunter2-{n}"})
    await _call("DELETE", f"/api/v1/settings/thresholds/{n}", "admin")
    async with AsyncSessionLocal() as session:
        everything = (await session.execute(text("SELECT row_to_json(a)::text FROM audit_log a ORDER BY id DESC LIMIT 50"))).scalars().all()
    blob = " ".join(everything)
    assert "hunter2" not in blob and TOKENS["admin"] not in blob and TOKENS["read"] not in blob


@pytest.mark.asyncio
async def test_a_failing_audit_write_does_not_break_the_request(monkeypatch, caplog):
    async def broken(_entry):
        raise RuntimeError("disk full")

    monkeypatch.setattr(audit, "_insert", broken)
    with caplog.at_level(logging.ERROR):
        response = await _call("DELETE", f"/api/v1/settings/thresholds/{_id()}", "admin")
    assert response.status_code in (204, 404)
    assert "audit" in caplog.text.lower() and "disk full" in caplog.text


@pytest.mark.asyncio
async def test_a_flood_of_refusals_from_one_address_is_not_all_stored():
    n = _id()
    for _ in range(audit.DENIED_ROWS_PER_MINUTE + 15):
        await _call("GET", f"/api/v1/nodes/{n}")
    assert len(await _rows(f"node_id={n}")) == audit.DENIED_ROWS_PER_MINUTE


def test_rows_cannot_be_edited_or_removed_while_recent():
    with get_sync_session() as session:
        session.add(AuditLog(method="GET", route="/immutable-check", status=200, target=f"immutable={_id()}"))
        session.commit()
    for statement in ("UPDATE audit_log SET status = 500 WHERE route = '/immutable-check'",
                      "DELETE FROM audit_log WHERE route = '/immutable-check'"):
        with get_sync_session() as session:
            with pytest.raises(Exception, match="append-only"):
                session.execute(text(statement))
                session.commit()
