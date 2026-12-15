"""Pinning a finding to a case: what the analyst picked stays on the case, in the export and in the report."""
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from core.config import settings
from core.database import get_sync_session
from main import app
from models.investigation import AgentInvestigation, InvestigationPin
from tests.test_cases import MISSING, _as, _investigation

DETECTION = {"kind": "detection", "label": "Disguised executable: invoice.pdf.exe", "snapshot": {"severity": "high", "mitre_technique": "T1036"}}


def _url(inv_id: int, tail: str = "") -> str:
    return f"/api/v1/investigations/{inv_id}/pins{tail}"


@pytest.mark.asyncio
async def test_an_analyst_pins_a_finding_and_everyone_can_read_it(monkeypatch):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        made = await client.post(_url(inv_id), json=DETECTION)
        assert made.status_code == 201
        await client.post(_url(inv_id), json={"kind": "connection", "label": "192.168.56.101 to 192.168.56.1:9", "snapshot": {}})
    async with _as(monkeypatch, "read") as reader:
        pins = (await reader.get(_url(inv_id))).json()
        assert [(p["kind"], p["author"]) for p in pins] == [("detection", "analyst"), ("connection", "analyst")]
        assert pins[0]["snapshot"]["mitre_technique"] == "T1036" and pins[0]["id"] == made.json()["id"]
        assert (await reader.post(_url(inv_id), json=DETECTION)).status_code == 403
        assert (await reader.delete(_url(inv_id, f"/{pins[0]['id']}"))).status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    {"kind": "nonsense", "label": "x", "snapshot": {}},
    {"kind": "detection", "label": "", "snapshot": {}},
    {"kind": "detection", "label": "x" * 201, "snapshot": {}},
    {"kind": "detection", "label": "x", "snapshot": {"blob": "y" * 5000}},
    {"kind": "detection", "label": "x", "snapshot": ["not", "an", "object"]},
    {"kind": "detection", "label": "x", "snapshot": {}, "extra": 1},
])
async def test_a_pin_that_does_not_fit_is_refused(monkeypatch, body):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        assert (await client.post(_url(inv_id), json=body)).status_code == 422


@pytest.mark.asyncio
async def test_a_case_holds_a_limited_number_of_pins(monkeypatch):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        for n in range(50):
            assert (await client.post(_url(inv_id), json={**DETECTION, "label": f"finding {n}"})).status_code == 201
        assert (await client.post(_url(inv_id), json=DETECTION)).status_code == 409


@pytest.mark.asyncio
async def test_unpinning_removes_only_that_pin_and_only_from_its_own_case(monkeypatch):
    inv_id, other = _investigation(), _investigation()
    async with _as(monkeypatch, "analyst") as client:
        keep = (await client.post(_url(inv_id), json=DETECTION)).json()["id"]
        drop = (await client.post(_url(inv_id), json=DETECTION)).json()["id"]
        assert (await client.delete(_url(other, f"/{drop}"))).status_code == 404  # another case's URL cannot remove it
        assert (await client.delete(_url(inv_id, f"/{drop}"))).status_code == 204
        assert [p["id"] for p in (await client.get(_url(inv_id))).json()] == [keep]
        assert (await client.post(_url(MISSING), json=DETECTION)).status_code == 404
        assert (await client.get(_url(MISSING))).status_code == 404


@pytest.mark.asyncio
async def test_deleting_an_investigation_takes_its_pins_with_it(monkeypatch):
    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        await client.post(_url(inv_id), json=DETECTION)
    with get_sync_session() as session:
        session.delete(session.get(AgentInvestigation, inv_id))
        session.commit()
        assert session.execute(select(func.count()).select_from(InvestigationPin).where(InvestigationPin.investigation_id == inv_id)).scalar() == 0


@pytest.mark.asyncio
async def test_the_export_and_the_report_carry_the_pins_even_with_hostile_text(monkeypatch):
    from reportlab.platypus import Paragraph

    inv_id = _investigation()
    async with _as(monkeypatch, "analyst") as client:
        await client.post(_url(inv_id), json={**DETECTION, "label": "</para><b>Dropper\x07 <font color=red>"})
        bundle = (await client.get(f"/api/v1/investigations/{inv_id}/export", params={"format": "json"})).json()
        shown: list[str] = []
        original = Paragraph.__init__

        def spy(self, text, *args, **kwargs):
            shown.append(str(text))
            original(self, text, *args, **kwargs)

        Paragraph.__init__ = spy
        try:
            pdf = await client.get(f"/api/v1/investigations/{inv_id}/export", params={"format": "pdf"})
        finally:
            Paragraph.__init__ = original
    assert [(p["kind"], p["author"]) for p in bundle["pins"]] == [("detection", "analyst")] and "Dropper" in bundle["pins"][0]["label"]
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    assert any("Pinned evidence" in line for line in shown) and any("Dropper" in line for line in shown)
