"""Case fields and notes on an investigation: who has it, where it stands, what the analyst concluded."""
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from core.config import settings
from core.database import get_sync_session
from main import app
from models.investigation import AgentInvestigation, InvestigationComment
from models.node import MonitoredNode

MISSING = 2**30


def _investigation() -> int:
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"case-{uuid4().hex[:8]}", collector_url="http://127.0.0.1:20000", active=False)
        session.add(node)
        session.flush()
        inv = AgentInvestigation(node_id=node.id, trigger_type="manual", status="complete")
        session.add(inv)
        session.commit()
        return inv.id


def _as(monkeypatch, role: str) -> AsyncClient:
    token = f"{role}-token-".ljust(40, "x")  # distinct per role, or the server refuses them all
    monkeypatch.setattr(settings, f"PALANTIR_API_{role.upper()}_TOKEN", token)
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"Authorization": f"Bearer {token}"})


async def _listed(client: AsyncClient, inv_id: int) -> dict:
    return next(i for i in (await client.get("/api/v1/investigations/search", params={"limit": 500})).json()["items"] if i["id"] == inv_id)


@pytest.mark.asyncio
async def test_a_new_investigation_is_new_and_an_analyst_can_work_the_case(monkeypatch):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        fresh = await _listed(client, inv_id)
        assert (fresh["case_status"], fresh["assignee"], fresh["tags"]) == ("new", None, [])

        changed = await client.patch(f"/api/v1/investigations/{inv_id}/case",
                                     json={"case_status": "in_progress", "assignee": "  Ali ", "tags": ["phishing", "vm-1", "phishing"]})
        assert changed.status_code == 200
        assert changed.json() == {"case_status": "in_progress", "assignee": "Ali", "tags": ["phishing", "vm-1"]}
        mine = await _listed(client, inv_id)
        assert (mine["case_status"], mine["assignee"], mine["tags"]) == ("in_progress", "Ali", ["phishing", "vm-1"])

        # A field left out stays as it was; null clears the assignee.
        cleared = await client.patch(f"/api/v1/investigations/{inv_id}/case", json={"assignee": None})
        assert cleared.json() == {"case_status": "in_progress", "assignee": None, "tags": ["phishing", "vm-1"]}


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    {"case_status": "done"},
    {"assignee": "a" * 65},
    {"tags": [f"t{n}" for n in range(11)]},
    {"tags": ["x" * 33]},
    {"tags": ["<script>"]},
    {"tags": "phishing"},
])
async def test_a_case_update_that_does_not_fit_is_refused(monkeypatch, body):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        assert (await client.patch(f"/api/v1/investigations/{inv_id}/case", json=body)).status_code == 422
        assert (await _listed(client, inv_id))["case_status"] == "new"


@pytest.mark.asyncio
async def test_read_access_sees_the_case_and_notes_but_cannot_change_them(monkeypatch):
    inv_id = _investigation()
    async with _as(monkeypatch, "read") as client:
        assert (await client.patch(f"/api/v1/investigations/{inv_id}/case", json={"case_status": "closed"})).status_code == 403
        assert (await client.post(f"/api/v1/investigations/{inv_id}/comments", json={"body": "hello"})).status_code == 403
        assert (await client.get(f"/api/v1/investigations/{inv_id}/comments")).json() == []


@pytest.mark.asyncio
async def test_notes_keep_their_order_and_name_who_wrote_them(monkeypatch):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        first = await client.post(f"/api/v1/investigations/{inv_id}/comments", json={"body": "  Isolated the host.  "})
        second = await client.post(f"/api/v1/investigations/{inv_id}/comments", json={"body": "Reimaged it."})
        assert first.status_code == second.status_code == 201
        notes = (await client.get(f"/api/v1/investigations/{inv_id}/comments")).json()
    assert [n["body"] for n in notes] == ["Isolated the host.", "Reimaged it."]
    assert notes[0]["author"] == "analyst"  # no proxy in front, so the role stands in for a name
    assert notes[0]["created_at"] and notes[0]["id"] < notes[1]["id"]


@pytest.mark.asyncio
@pytest.mark.parametrize("body", ["", "   ", "x" * 4001])
async def test_an_empty_or_huge_note_is_refused(monkeypatch, body):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        assert (await client.post(f"/api/v1/investigations/{inv_id}/comments", json={"body": body})).status_code == 422


@pytest.mark.asyncio
async def test_an_investigation_that_does_not_exist_has_no_case(monkeypatch):
    async with _as(monkeypatch, "analyst") as client:
        assert (await client.patch(f"/api/v1/investigations/{MISSING}/case", json={"case_status": "closed"})).status_code == 404
        assert (await client.get(f"/api/v1/investigations/{MISSING}/comments")).status_code == 404
        assert (await client.post(f"/api/v1/investigations/{MISSING}/comments", json={"body": "x"})).status_code == 404


@pytest.mark.asyncio
async def test_deleting_an_investigation_takes_its_notes_with_it(monkeypatch):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        await client.post(f"/api/v1/investigations/{inv_id}/comments", json={"body": "note"})
    with get_sync_session() as session:
        session.delete(session.get(AgentInvestigation, inv_id))
        session.commit()
        assert session.execute(select(func.count()).select_from(InvestigationComment)
                               .where(InvestigationComment.investigation_id == inv_id)).scalar() == 0


@pytest.mark.asyncio
async def test_the_export_carries_the_case_and_the_notes_and_survives_hostile_note_text(monkeypatch):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        await client.patch(f"/api/v1/investigations/{inv_id}/case", json={"case_status": "closed", "assignee": "Ali", "tags": ["vm-1"]})
        await client.post(f"/api/v1/investigations/{inv_id}/comments", json={"body": "</para><b>Reimaged\x07 <font color=red>"})
        bundle = (await client.get(f"/api/v1/investigations/{inv_id}/export", params={"format": "json"})).json()
        pdf = await client.get(f"/api/v1/investigations/{inv_id}/export", params={"format": "pdf"})
    assert (bundle["investigation"]["case_status"], bundle["investigation"]["assignee"], bundle["investigation"]["tags"]) == ("closed", "Ali", ["vm-1"])
    assert [n["author"] for n in bundle["notes"]] == ["analyst"] and "Reimaged" in bundle["notes"][0]["body"]
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")


@pytest.mark.asyncio
async def test_an_investigation_names_its_own_host_in_the_list_and_in_search(monkeypatch):
    inv_id = _investigation()
    async with _as(monkeypatch, "read") as client:
        listed = await _listed(client, inv_id)
        found = next(i for i in (await client.get("/api/v1/investigations/search", params={"q": f"#{inv_id}"})).json()["items"] if i["id"] == inv_id)
    for row in (listed, found):
        assert row["node_hostname"].startswith("case-")
        assert row["node_ip"] == "127.0.0.1"
