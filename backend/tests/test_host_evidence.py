"""Network evidence by host: manual captures need no investigation, and every file says what it was taken for."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import select

from api.v1 import investigations as investigations_api
from core.database import get_sync_session
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.pcap_analysis import PcapAnalysisRuns
from tests.test_api import client, existing_node  # noqa: F401  (fixtures)


@pytest.fixture
def snapshots(monkeypatch):
    calls = []

    async def fake(_session, **kwargs):
        calls.append(kwargs)
        return 2

    monkeypatch.setattr(investigations_api, "request_pcap_evidence_for_investigation", fake)
    return calls


@pytest.mark.asyncio
async def test_a_capture_by_hand_needs_no_investigation_and_the_host_record_stays_hidden(client, existing_node, snapshots):  # noqa: F811
    first = await client.post(f"/api/v1/nodes/{existing_node.id}/evidence/capture", params={"history_minutes": 15})
    second = await client.post(f"/api/v1/nodes/{existing_node.id}/evidence/capture")
    assert first.status_code == 202 and first.json() == {"status": "queued", "node_id": existing_node.id, "queued_files": 2}
    assert second.status_code == 202
    assert snapshots[0]["window_seconds"] == 900 and snapshots[1]["window_seconds"] is None
    assert snapshots[0]["investigation_id"] == snapshots[1]["investigation_id"]  # one record per host, reused

    with get_sync_session() as session:
        records = session.execute(select(AgentInvestigation).where(
            AgentInvestigation.node_id == existing_node.id, AgentInvestigation.is_workspace.is_(True))).scalars().all()
    assert len(records) == 1 and records[0].status == "complete" and records[0].trigger_type == "manual"

    listed = (await client.get("/api/v1/investigations", params={"limit": 500})).json()
    assert all(item["id"] != records[0].id for item in listed)
    found = (await client.get("/api/v1/investigations/search", params={"node_id": existing_node.id, "limit": 500})).json()["items"]
    assert all(item["id"] != records[0].id for item in found)


@pytest.mark.asyncio
async def test_unknown_hosts_are_not_found_and_capturing_needs_admin(client, snapshots):  # noqa: F811
    assert (await client.post("/api/v1/nodes/987654/evidence/capture")).status_code == 404
    assert (await client.get("/api/v1/nodes/987654/evidence")).status_code == 404
    assert (await client.get("/api/v1/nodes/987654/analysis")).status_code == 404
    assert (await client.get("/api/v1/nodes/987654/timeline")).status_code == 404


@pytest.mark.asyncio
async def test_the_host_lists_every_capture_and_run_whoever_they_were_taken_for(client, existing_node, snapshots):  # noqa: F811
    await client.post(f"/api/v1/nodes/{existing_node.id}/evidence/capture")
    workspace_id = snapshots[0]["investigation_id"]
    inv_id = (await client.post("/api/v1/investigations", json={"node_id": existing_node.id, "trigger_type": "manual"})).json()["id"]
    now = datetime.now(timezone.utc)
    names = {}
    with get_sync_session() as session:
        for owner, label in ((workspace_id, "host"), (inv_id, "manual")):
            row = InvestigationEvidence(
                investigation_id=owner, node_id=existing_node.id, evidence_type="pcap_collection",
                collector_file_id=f"capture_{uuid4().hex[:8]}.pcap", file_name=f"{label}.pcap", status="complete", uploaded_at=now,
            )
            session.add(row)
            session.flush()
            names[label] = row.id
            session.add(PcapAnalysisRuns(run_id=uuid4().hex, evidence_id=row.id, investigation_id=owner, node_id=existing_node.id,
                                         status="complete", started_at=now - timedelta(minutes=1)))
        session.commit()

    evidence = {item["file_id"]: item for item in (await client.get(f"/api/v1/nodes/{existing_node.id}/evidence")).json()["items"]}
    assert evidence[names["host"]]["origin"] == "host" and evidence[names["host"]]["investigation_id"] == workspace_id
    assert evidence[names["manual"]]["origin"] == "manual" and evidence[names["manual"]]["investigation_id"] == inv_id

    runs = (await client.get(f"/api/v1/nodes/{existing_node.id}/analysis")).json()
    owners = {run["evidence_id"]: run["investigation_id"] for run in runs["items"]}
    assert owners[names["host"]] == workspace_id and owners[names["manual"]] == inv_id
    assert runs["total_runs"] == len(runs["items"])

    # The routes of one investigation still show only its own files.
    own = (await client.get(f"/api/v1/investigations/{inv_id}/evidence")).json()["items"]
    assert [item["file_id"] for item in own] == [names["manual"]]


@pytest.mark.asyncio
async def test_the_host_timeline_can_be_centred_on_a_capture_and_needs_no_investigation(client, existing_node):  # noqa: F811
    at = datetime.now(timezone.utc) - timedelta(minutes=10)
    reply = await client.get(f"/api/v1/nodes/{existing_node.id}/timeline", params={"at": at.isoformat()})
    assert reply.status_code == 200
    body = reply.json()
    assert body["node_id"] == existing_node.id and body["anchor_kind"] == "capture" and body["source"] == "live"
    assert (await client.get(f"/api/v1/nodes/{existing_node.id}/timeline", params={"at": "2026-12-04T10:00:00"})).status_code == 400
    assert (await client.get(f"/api/v1/nodes/{existing_node.id}/timeline", params={"investigation_id": 99999999})).status_code == 404
