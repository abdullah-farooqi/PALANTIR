"""Uploading a capture taken elsewhere: it is checked, stored once under a name we choose, and analysed like any other."""
import gzip
import hashlib
from pathlib import Path
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from core.config import settings
from core.database import get_sync_session
from main import app
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode
from tests.test_pcap_pipeline import build_custom_udp_packet, make_custom_pcap

MISSING = 2**30


def _capture() -> bytes:
    return make_custom_pcap([build_custom_udp_packet("10.0.0.5", "10.0.0.9", 40000, 53, b"x" * 20)] * 3)


def _host() -> int:
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"upload-{uuid4().hex[:8]}", collector_url="http://127.0.0.1:20000", active=False)
        session.add(node)
        session.commit()
        return node.id


def _as(monkeypatch, role: str) -> AsyncClient:
    token = f"{role}-token-".ljust(40, "x")  # distinct per role, or the server refuses them all
    monkeypatch.setattr(settings, f"PALANTIR_API_{role.upper()}_TOKEN", token)
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"Authorization": f"Bearer {token}"})


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "PCAP_STORAGE_DIR", tmp_path)
    started: list[int] = []
    monkeypatch.setattr("api.v1.uploads.start_pcap_analysis", lambda evidence_id, **_: started.append(evidence_id) or {})
    return tmp_path, started


def _rows(node_id: int) -> list[InvestigationEvidence]:
    with get_sync_session() as session:
        return list(session.execute(select(InvestigationEvidence).where(InvestigationEvidence.node_id == node_id)).scalars())


def _files(root: Path) -> list[Path]:
    return [p for p in root.rglob("*") if p.is_file()]


@pytest.mark.asyncio
async def test_a_good_capture_is_stored_hashed_attributed_and_sent_to_analysis(store, monkeypatch):
    root, started = store
    node_id, data = _host(), _capture()
    async with _as(monkeypatch, "operator") as client:
        response = await client.post(f"/api/v1/nodes/{node_id}/evidence/upload", params={"filename": "../../etc/incident.pcap"}, content=data)
    assert response.status_code == 201
    [row] = _rows(node_id)
    assert (row.evidence_type, row.status, row.file_name, row.size_bytes) == ("pcap_upload", "complete", "incident.pcap", len(data))
    assert row.sha256 == hashlib.sha256(data).hexdigest() and row.uploaded_by == "operator"
    assert started == [row.id] and response.json()["file_id"] == row.id
    [stored] = _files(root)
    assert stored.read_bytes() == data and "incident" not in stored.name and root in stored.parents  # our name, inside the store
    async with _as(monkeypatch, "read") as client:
        listed = (await client.get(f"/api/v1/nodes/{node_id}/evidence")).json()["items"]
    assert [(i["evidence_type"], i["uploaded_by"]) for i in listed] == [("pcap_upload", "operator")]


@pytest.mark.asyncio
@pytest.mark.parametrize("name,body", [
    ("notes.pcap", b"this is not a capture at all"),
    ("empty.pcap", b""),
    ("bomb.pcap.gz", gzip.compress(b"\x00" * 10_000)),  # compressed uploads are refused, so nothing can expand on us
])
async def test_anything_but_a_plain_capture_is_refused_and_leaves_nothing_behind(store, monkeypatch, name, body):
    root, started = store
    node_id = _host()
    async with _as(monkeypatch, "operator") as client:
        response = await client.post(f"/api/v1/nodes/{node_id}/evidence/upload", params={"filename": name}, content=body)
    assert response.status_code in (400, 415)
    assert _rows(node_id) == [] and _files(root) == [] and started == []


@pytest.mark.asyncio
async def test_a_file_over_the_limit_is_cut_off_while_it_streams(store, monkeypatch):
    root, started = store
    monkeypatch.setattr(settings, "PCAP_MAX_UPLOAD_MB", 1)
    node_id = _host()
    big = _capture() + b"\x00" * (1024 * 1024 + 1)
    async with _as(monkeypatch, "operator") as client:
        response = await client.post(f"/api/v1/nodes/{node_id}/evidence/upload", params={"filename": "big.pcap"}, content=big)
    assert response.status_code == 413
    assert _rows(node_id) == [] and _files(root) == [] and started == []


@pytest.mark.asyncio
async def test_a_full_evidence_store_refuses_the_upload(store, monkeypatch):
    root, started = store
    node_id = _host()
    monkeypatch.setattr(settings, "PCAP_EVIDENCE_STORAGE_LIMIT_GB", 0)  # 0 GB: nothing fits
    async with _as(monkeypatch, "operator") as client:
        response = await client.post(f"/api/v1/nodes/{node_id}/evidence/upload", params={"filename": "a.pcap"}, content=_capture())
    assert response.status_code == 507
    assert _rows(node_id) == [] and _files(root) == [] and started == []


@pytest.mark.asyncio
async def test_only_an_operator_can_upload_and_the_host_must_exist(store, monkeypatch):
    node_id = _host()
    async with _as(monkeypatch, "analyst") as client:
        assert (await client.post(f"/api/v1/nodes/{node_id}/evidence/upload", params={"filename": "a.pcap"}, content=_capture())).status_code == 403
    async with _as(monkeypatch, "operator") as client:
        assert (await client.post(f"/api/v1/nodes/{MISSING}/evidence/upload", params={"filename": "a.pcap"}, content=_capture())).status_code == 404
        assert (await client.post(f"/api/v1/nodes/{node_id}/evidence/upload", content=_capture())).status_code == 422  # a file name is required


def test_the_report_says_who_uploaded_a_file_and_that_its_earlier_history_is_unknown():
    from services.pcap_report_pdf import build_investigation_pdf
    from reportlab.platypus import Paragraph

    shown: list[str] = []
    original = Paragraph.__init__
    def spy(self, text, *args, **kwargs):
        shown.append(str(text))
        original(self, text, *args, **kwargs)
    Paragraph.__init__ = spy
    try:
        build_investigation_pdf({"investigation": {"id": 1}, "evidence": [
            {"file_name": "incident.pcap", "uploaded_by": "Ali", "uploaded_at": "2026-12-15T10:00:00+00:00", "sha256": "a" * 64, "status": "complete"}]})
    finally:
        Paragraph.__init__ = original
    assert any("incident.pcap was uploaded by Ali at" in line and "nothing is known" in line for line in shown)
