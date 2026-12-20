"""A page of the HTTP view must not read every exchange's headers and body preview in the run."""

import pytest
from sqlalchemy import event

from core.database import AsyncSessionLocal, get_sync_session
from models.pcap_analysis import PcapArtifacts
from services import pcap_views
from tests.test_pcap_forensics import _seed_run
from tests.test_pcap_pipeline import make_custom_pcap

HEAVY = {"user-agent": "x" * 4000}


@pytest.mark.asyncio
async def test_a_page_reads_headers_only_for_the_exchanges_it_shows(tmp_path, monkeypatch):
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    with get_sync_session() as session:
        for index in range(30):
            common = {"transaction_index": index, "seen_at": f"2026-12-19T00:00:{index:02d}", "headers": HEAVY}
            session.add(PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="http_request",
                                      source_uri=f"http://a.test/{index}", metadata_json={**common, "method": "GET"}))
            session.add(PcapArtifacts(run_id=run_id, evidence_id=ev_id, artifact_type="http_response",
                                      metadata_json={**common, "status_code": 404 if index % 2 else 200, "reason": "x",
                                                     "body_preview": "y" * 4000}))
        session.commit()

    loaded = []
    listener = lambda target, context: loaded.append(target.id)  # noqa: E731
    event.listen(PcapArtifacts, "load", listener)
    try:
        async with AsyncSessionLocal() as session:
            page = await pcap_views.http_exchanges(session, run_id, q="", view="errors", include_internal=True,
                                                   limit=5, offset=0)
    finally:
        event.remove(PcapArtifacts, "load", listener)

    assert (page["total"], page["counts"]["all"], page["counts"]["errors"]) == (15, 30, 15)
    assert [e["url"] for e in page["items"]] == [f"http://a.test/{i}" for i in (1, 3, 5, 7, 9)]
    assert all(e["request"]["headers"] == HEAVY and e["status"] == 404 for e in page["items"])
    assert len(loaded) == 0  # no whole artifact row, with its JSON, is read
