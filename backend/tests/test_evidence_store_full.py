"""A full evidence store makes room by removing the oldest captures, so new alerts still get evidence."""

from datetime import datetime, timezone

import pytest
from httpx import ASGITransport, AsyncClient

from core.config import settings
from core.database import get_sync_session
from main import app
from models.investigation_evidence import InvestigationEvidence
from models.pcap_analysis import PcapArtifacts
from tests.test_pcap_forensics import _seed_run
from tests.test_pcap_pipeline import build_custom_udp_packet, make_custom_pcap
from workers import pcap_tasks

MB = 1024**2
LONG_AGO = datetime(2000, 1, 1, tzinfo=timezone.utc)


def _old_capture(tmp_path, monkeypatch, *, capture_mb: int, carved_mb: int) -> tuple[int, int, int]:
    """An old capture whose recorded size stands in for a big file, plus one carved file of its own."""
    ev_id, inv_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]))
    (tmp_path / "carved.bin").write_bytes(b"carved")
    with get_sync_session() as session:
        evidence = session.get(InvestigationEvidence, ev_id)
        evidence.uploaded_at, evidence.size_bytes = LONG_AGO, capture_mb * MB
        session.add(PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="http_file",
                                  storage_key="carved.bin", sha256="0" * 64, size_bytes=carved_mb * MB))
        session.commit()
        return ev_id, inv_id, evidence.node_id


def _gone(ev_id: int, tmp_path) -> bool:
    with get_sync_session() as session:
        evidence = session.get(InvestigationEvidence, ev_id)
        return evidence.status == "unavailable" and not any(tmp_path.glob("*.pcap")) \
            and not (tmp_path / "carved.bin").exists()


def test_a_transfer_into_a_full_store_removes_the_oldest_capture_and_goes_ahead(tmp_path, monkeypatch):
    class Client:
        def __init__(self, *args, **kwargs):
            pass

        async def get_pcap_files(self, snapshot_id=None):
            raise ValueError("past the quota check")

    monkeypatch.setattr(pcap_tasks, "AgentCollectorClient", Client)
    monkeypatch.setattr(settings, "PCAP_EVIDENCE_STORAGE_LIMIT_GB", 1)
    # 700 MB of capture fits beside 200 MB more; with its 250 MB of carved files it does not.
    old, inv_id, node_id = _old_capture(tmp_path, monkeypatch, capture_mb=700, carved_mb=250)
    with get_sync_session() as session:
        new = InvestigationEvidence(investigation_id=inv_id, node_id=node_id, status="queued",
                                    collector_file_id="capture_20261219T000000Z_0123456789ab.pcap",
                                    collector_size_bytes=200 * MB)
        session.add(new)
        session.commit()
        new_id = new.id

    with pytest.raises(ValueError, match="past the quota check"):
        pcap_tasks.transfer_pcap_artifact(new_id)

    assert _gone(old, tmp_path)
    with get_sync_session() as session:
        assert session.get(InvestigationEvidence, new_id).status == "queued"  # retrying, not refused


@pytest.mark.asyncio
async def test_an_upload_into_a_full_store_removes_the_oldest_capture_and_is_kept(tmp_path, monkeypatch):
    monkeypatch.setattr("api.v1.uploads.start_pcap_analysis", lambda evidence_id, **_: {})
    monkeypatch.setattr(settings, "PCAP_EVIDENCE_STORAGE_LIMIT_GB", 1)
    old, _inv, node_id = _old_capture(tmp_path, monkeypatch, capture_mb=1000, carved_mb=24)
    token = "operator-token-".ljust(40, "x")
    monkeypatch.setattr(settings, "PALANTIR_API_OPERATOR_TOKEN", token)
    capture = make_custom_pcap([build_custom_udp_packet("10.0.0.5", "10.0.0.9", 40000, 53, b"x" * 20)])
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test",
                           headers={"Authorization": f"Bearer {token}"}) as client:
        response = await client.post(f"/api/v1/nodes/{node_id}/evidence/upload", params={"filename": "a.pcap"},
                                     content=capture)
    assert response.status_code == 201
    assert _gone(old, tmp_path)


def test_a_host_claiming_a_huge_capture_is_refused_without_removing_anything(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "PCAP_EVIDENCE_STORAGE_LIMIT_GB", 1)
    old, inv_id, node_id = _old_capture(tmp_path, monkeypatch, capture_mb=700, carved_mb=1)
    with get_sync_session() as session:
        new = InvestigationEvidence(investigation_id=inv_id, node_id=node_id, status="queued",
                                    collector_file_id="capture_20261219T000000Z_0123456789ab.pcap",
                                    collector_size_bytes=1000 * MB)
        session.add(new)
        session.commit()
        new_id = new.id

    assert pcap_tasks.transfer_pcap_artifact(new_id)["status"] == "failed"

    assert not _gone(old, tmp_path)


def test_identical_carved_files_count_once_because_they_are_stored_once(tmp_path, monkeypatch):
    from workers.maintenance_tasks import _carved_bytes

    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]))
    with get_sync_session() as session:
        session.add_all([PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="http_file",
                                       storage_key=key, sha256="0" * 64, size_bytes=size)
                         for key, size in (("same.bin", 5 * MB), ("same.bin", 5 * MB), ("other.bin", MB))])
        session.commit()
        assert _carved_bytes(session)[ev_id] == 6 * MB
