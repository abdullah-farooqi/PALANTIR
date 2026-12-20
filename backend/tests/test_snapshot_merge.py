"""One snapshot, one analysis: the files of a snapshot are merged before they are analysed."""

import gzip
import hashlib
import io
import struct
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import zstandard
from sqlalchemy import select

from core.config import settings
from core.database import get_sync_session
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode
from tests.test_api import client, existing_node  # noqa: F401  (fixtures)
from workers.pcap import snapshot as snapshots
from workers.pcap.merge import MergeError, merge_captures
from workers.pcap.snapshot import merge_snapshot, merge_trim_reports

SNAPSHOT = "a" * 32
T0 = 1_700_000_000


def pcap(records, *, snaplen=262144, magic=b"\xd4\xc3\xb2\xa1", linktype=276):
    """records: (seconds, microseconds, bytes)."""
    out = magic + struct.pack("<HHiIII", 2, 4, 0, 0, snaplen, linktype)
    for sec, usec, data in records:
        out += struct.pack("<IIII", sec, usec, len(data), len(data)) + data
    return out


def zst(payload: bytes) -> bytes:
    return zstandard.ZstdCompressor().compress(payload)


def read_back(path):
    with path.open("rb") as raw, zstandard.ZstdDecompressor().stream_reader(raw, read_across_frames=True) as stream:
        data = stream.read()
    header, body, records = data[:24], data[24:], []
    while body:
        sec, usec, incl, _orig = struct.unpack("<IIII", body[:16])
        records.append((sec, usec, body[16:16 + incl]))
        body = body[16 + incl:]
    return header, records


def test_merge_orders_by_time_and_drops_the_boundary_duplicates(tmp_path):
    a = tmp_path / "a.pcap.zst"
    b = tmp_path / "b.pcap.zst"
    c = tmp_path / "c.pcap.zst"
    # b starts 1.5 s before a ends (the segment overlap): its first two packets repeat a's last two.
    a.write_bytes(zst(pcap([(T0, 10, b"p1"), (T0 + 1, 0, b"p2"), (T0 + 5, 0, b"dup1"), (T0 + 5, 500, b"dup2")], snaplen=100)))
    b.write_bytes(zst(pcap([(T0 + 5, 0, b"dup1"), (T0 + 5, 500, b"dup2"), (T0 + 6, 0, b"p3")], snaplen=200)))
    c.write_bytes(zst(pcap([(T0 + 7, 0, b"p4")])))
    out = tmp_path / "merged.pcap.zst"

    stats = merge_captures([c, a, b], out)  # given out of order: the result still follows the clock

    header, records = read_back(out)
    assert [r[2] for r in records] == [b"p1", b"p2", b"dup1", b"dup2", b"p3", b"p4"]
    assert (stats.packets_in, stats.packets_out, stats.duplicates) == (8, 6, 2)
    assert struct.unpack("<I", header[16:20])[0] == 262144  # the largest snaplen of the parts
    assert stats.first_ns == T0 * 10**9 + 10_000 and stats.last_ns == (T0 + 7) * 10**9


def test_different_packets_at_the_same_instant_are_both_kept(tmp_path):
    a, b = tmp_path / "a.pcap.zst", tmp_path / "b.pcap.zst"
    a.write_bytes(zst(pcap([(T0, 1, b"same-time-one")])))
    b.write_bytes(zst(pcap([(T0, 1, b"same-time-two")])))
    out = tmp_path / "m.pcap.zst"
    assert merge_captures([a, b], out).duplicates == 0
    assert len(read_back(out)[1]) == 2


def test_plain_gzip_and_zstd_inputs_can_be_mixed(tmp_path):
    plain, gz, zs = tmp_path / "a.pcap", tmp_path / "b.pcap.gz", tmp_path / "c.pcap.zst"
    plain.write_bytes(pcap([(T0, 0, b"1")]))
    gz.write_bytes(gzip.compress(pcap([(T0 + 1, 0, b"2")])))
    zs.write_bytes(zst(pcap([(T0 + 2, 0, b"3")])))
    out = tmp_path / "m.pcap.zst"
    merge_captures([plain, gz, zs], out)
    assert [r[2] for r in read_back(out)[1]] == [b"1", b"2", b"3"]


def test_a_capture_cut_off_mid_packet_keeps_what_was_whole(tmp_path):
    whole = pcap([(T0, 0, b"first"), (T0 + 1, 0, b"second")])
    cut = tmp_path / "cut.pcap.zst"
    cut.write_bytes(zst(whole[:-3]))  # tcpdump killed while writing the last packet
    other = tmp_path / "other.pcap.zst"
    other.write_bytes(zst(pcap([(T0 + 2, 0, b"third")])))
    out = tmp_path / "m.pcap.zst"
    merge_captures([cut, other], out)
    assert [r[2] for r in read_back(out)[1]] == [b"first", b"third"]


@pytest.mark.parametrize("second", [
    pcap([(T0, 0, b"x")], linktype=1),                       # another link type
    pcap([(T0, 0, b"x")], magic=b"\x4d\x3c\xb2\xa1"),         # nanosecond timestamps
    b"this is not a capture at all, just some text bytes",
])
def test_files_that_do_not_fit_together_are_refused(tmp_path, second):
    a, b = tmp_path / "a.pcap.zst", tmp_path / "b.pcap.zst"
    a.write_bytes(zst(pcap([(T0, 0, b"x")])))
    b.write_bytes(zst(second))
    with pytest.raises(MergeError):
        merge_captures([a, b], tmp_path / "m.pcap.zst")


def test_trim_reports_add_up_and_stay_absent_when_nothing_was_trimmed():
    assert merge_trim_reports([]) is None
    connection = {"proto": "tcp", "client_ip": "10.0.0.1", "client_port": 1, "server_ip": "10.0.0.2", "server_port": 443,
                  "first_seen": 1, "last_seen": 2, "client_bytes": 5, "server_bytes": 6, "dropped_packets": 1, "dropped_bytes": 9}
    merged = merge_trim_reports([
        {"packets_seen": 10, "packets_kept": 4, "bytes_seen": 100, "bytes_kept": 40, "copies_removed": 1,
         "encrypted_limit_bytes": 16384, "plain_limit_bytes": 1048576, "connections_cut": 1, "connections": [connection]},
        {"packets_seen": 5, "packets_kept": 5, "bytes_seen": 50, "bytes_kept": 50, "copies_removed": 0,
         "encrypted_limit_bytes": 16384, "plain_limit_bytes": 1048576, "connections_cut": 0, "connections": []},
    ])
    assert (merged["packets_seen"], merged["packets_kept"], merged["connections_cut"], merged["copies_removed"]) == (15, 9, 1, 1)
    assert merged["connections"] == [connection]


# ── which files get merged, when, and what happens when something goes wrong ──

@pytest.fixture
def analyses(monkeypatch):
    """Record the analyses that would start instead of queueing them."""
    started = []
    monkeypatch.setattr("workers.pcap.pipeline.start_pcap_analysis", lambda evidence_id, *a, **k: started.append(evidence_id) or {"run_id": "r"})
    return started


def seed_snapshot(tmp_path, monkeypatch, parts, snapshot_id=None):
    """parts: dicts with status, payload (pcap bytes) and optional trim. Returns (investigation_id, snapshot_id, [evidence ids])."""
    monkeypatch.setattr(settings, "PCAP_STORAGE_DIR", tmp_path)
    snapshot_id = snapshot_id or uuid4().hex
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"snap-{uuid4().hex[:8]}", collector_url="http://127.0.0.1:20000", active=False)
        session.add(node)
        session.flush()
        investigation = AgentInvestigation(node_id=node.id, trigger_type="manual", status="complete")
        session.add(investigation)
        session.flush()
        ids = []
        for index, part in enumerate(parts):
            name = f"part-{index}-{uuid4().hex[:6]}.pcap.zst"
            if part.get("payload") is not None:
                (tmp_path / name).write_bytes(zst(part["payload"]))
            start = datetime(2026, 12, 4, 6, index * 5, tzinfo=timezone.utc)
            row = InvestigationEvidence(
                investigation_id=investigation.id, node_id=node.id, evidence_type="pcap_collection",
                capture_snapshot_id=snapshot_id, capture_snapshot_created_at=start + timedelta(minutes=20),
                capture_trigger_type="manual", collector_file_id=f"capture_{index}_{uuid4().hex[:8]}.pcap",
                file_name=name, storage_key=name if part.get("payload") is not None else None,
                status=part.get("status", "complete"), capture_interface="any", snaplen=262144,
                capture_started_at=start, capture_finished_at=start + timedelta(minutes=5),
                uploaded_at=datetime.now(timezone.utc) - timedelta(minutes=1), capture_trim=part.get("trim"),
            )
            session.add(row)
            session.flush()
            ids.append(row.id)
        session.commit()
        return investigation.id, snapshot_id, ids


def three_parts():
    return [
        {"payload": pcap([(T0, 0, b"a1"), (T0 + 4, 0, b"edge")])},
        {"payload": pcap([(T0 + 4, 0, b"edge"), (T0 + 6, 0, b"b1")])},
        {"payload": pcap([(T0 + 9, 0, b"c1")])},
    ]


def evidence_rows(investigation_id):
    with get_sync_session() as session:
        return session.execute(select(InvestigationEvidence).where(
            InvestigationEvidence.investigation_id == investigation_id).order_by(InvestigationEvidence.id)).scalars().all()


def test_every_file_arrived_so_they_are_merged_and_analysed_once(tmp_path, monkeypatch, analyses):
    inv, snap, ids = seed_snapshot(tmp_path, monkeypatch, three_parts())

    result = merge_snapshot(inv, snap)

    assert result["status"] == "merged" and result["duplicates"] == 1 and result["packets"] == 4
    merged = [r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"]
    assert len(merged) == 1
    row = merged[0]
    assert analyses == [row.id]  # the combined file only; the parts are not analysed on their own
    assert (row.status, row.compression, row.hash_status, row.collector_file_id) == ("complete", "zstd", "complete", None)
    assert row.capture_snapshot_id == snap and row.packet_count == 4
    assert row.capture_started_at == datetime(2026, 12, 4, 6, 0, tzinfo=timezone.utc)
    assert row.capture_finished_at == datetime(2026, 12, 4, 6, 15, tzinfo=timezone.utc)
    assert row.duration_seconds == 15 * 60
    stored = tmp_path / row.storage_key
    assert row.sha256 == hashlib.sha256(stored.read_bytes()).hexdigest() and row.size_bytes == stored.stat().st_size
    assert [r[2] for r in read_back(stored)[1]] == [b"a1", b"edge", b"b1", b"c1"]
    # The parts are still there to download.
    assert sorted(r.id for r in evidence_rows(inv) if r.evidence_type == "pcap_collection") == sorted(ids)


def test_calling_again_changes_nothing(tmp_path, monkeypatch, analyses):
    inv, snap, _ = seed_snapshot(tmp_path, monkeypatch, three_parts())
    merge_snapshot(inv, snap)
    assert merge_snapshot(inv, snap)["status"] == "already_merged"
    assert len([r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"]) == 1 and len(analyses) == 1


def test_it_waits_for_a_file_that_is_still_on_its_way(tmp_path, monkeypatch, analyses):
    parts = three_parts()
    parts[2] = {"status": "uploading"}
    inv, snap, _ = seed_snapshot(tmp_path, monkeypatch, parts)
    assert merge_snapshot(inv, snap)["status"] == "waiting"
    assert analyses == [] and not [r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"]


def test_a_file_that_finally_failed_is_left_out_and_the_result_says_so(tmp_path, monkeypatch, analyses):
    parts = three_parts()
    parts[1] = {"status": "failed"}
    inv, snap, _ = seed_snapshot(tmp_path, monkeypatch, parts)
    result = merge_snapshot(inv, snap)
    assert result["status"] == "merged"
    row = [r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"][0]
    assert "1 of 3 files could not be fetched" in row.error_message


def test_one_usable_file_is_analysed_as_it_is(tmp_path, monkeypatch, analyses):
    inv, snap, ids = seed_snapshot(tmp_path, monkeypatch, [{"payload": pcap([(T0, 0, b"x")])}, {"status": "failed"}])
    assert merge_snapshot(inv, snap) == {"status": "single", "evidence_id": ids[0]}
    assert not [r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"]


def test_when_the_merge_fails_each_file_is_analysed_on_its_own_as_before(tmp_path, monkeypatch, analyses):
    parts = three_parts()
    parts[1] = {"payload": pcap([(T0 + 6, 0, b"b1")], linktype=1)}  # does not fit the others
    inv, snap, ids = seed_snapshot(tmp_path, monkeypatch, parts)
    result = merge_snapshot(inv, snap)
    assert result["status"] == "fallback"
    assert sorted(analyses) == sorted(ids)
    assert not [r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"]
    assert not list(tmp_path.glob("*.partial"))


def test_a_late_file_replaces_the_combined_capture(tmp_path, monkeypatch, analyses):
    parts = three_parts()
    parts[2] = {"status": "failed"}
    inv, snap, ids = seed_snapshot(tmp_path, monkeypatch, parts)
    merge_snapshot(inv, snap)
    first = [r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"][0]
    first_id, first_key = first.id, first.storage_key

    # The failed file is retried by hand and arrives.
    late = tmp_path / "late.pcap.zst"
    late.write_bytes(zst(pcap([(T0 + 9, 0, b"c1")])))
    with get_sync_session() as session:
        row = session.get(InvestigationEvidence, ids[2])
        row.status, row.storage_key, row.uploaded_at = "complete", "late.pcap.zst", datetime.now(timezone.utc)
        session.commit()
    assert merge_snapshot(inv, snap)["status"] == "merged"

    combined = [r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"]
    assert len(combined) == 1 and combined[0].id != first_id and combined[0].packet_count == 4
    assert combined[0].error_message is None
    assert [r[2] for r in read_back(tmp_path / combined[0].storage_key)[1]] == [b"a1", b"edge", b"b1", b"c1"]
    assert len(analyses) == 2
    assert first_key == combined[0].storage_key  # same name, rewritten in place


def test_trimmed_parts_leave_one_report_on_the_combined_capture(tmp_path, monkeypatch, analyses):
    trim = {"packets_seen": 9, "packets_kept": 3, "bytes_seen": 90, "bytes_kept": 30, "copies_removed": 0,
            "encrypted_limit_bytes": 16384, "plain_limit_bytes": 1048576, "connections_cut": 2, "connections": []}
    parts = three_parts()
    parts[0]["trim"] = trim
    inv, snap, _ = seed_snapshot(tmp_path, monkeypatch, parts)
    merge_snapshot(inv, snap)
    row = [r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"][0]
    assert row.capture_trim["connections_cut"] == 2 and row.capture_trim["packets_seen"] == 9


def test_recovery_finds_a_snapshot_that_was_never_merged(tmp_path, monkeypatch, analyses):
    from workers import reconcile

    inv, snap, _ = seed_snapshot(tmp_path, monkeypatch, three_parts())
    with get_sync_session() as session:  # the files arrived 20 minutes ago
        for row in session.execute(select(InvestigationEvidence).where(InvestigationEvidence.investigation_id == inv)).scalars():
            row.uploaded_at = datetime.now(timezone.utc) - timedelta(minutes=20)
        # Leftovers of earlier runs share this database and the function reports at most ten: age them out of its window.
        for row in session.execute(select(InvestigationEvidence).where(
                InvestigationEvidence.investigation_id != inv, InvestigationEvidence.capture_snapshot_id.is_not(None))).scalars():
            row.uploaded_at = datetime.now(timezone.utc) - timedelta(days=3)
        session.commit()
    assert (inv, snap) in reconcile.stuck_snapshots(datetime.now(timezone.utc))
    merge_snapshot(inv, snap)
    assert (inv, snap) not in reconcile.stuck_snapshots(datetime.now(timezone.utc))


# ── the API ──

@pytest.mark.asyncio
async def test_evidence_list_marks_the_combined_capture_and_its_parts(client, existing_node, tmp_path, monkeypatch, analyses):  # noqa: F811
    monkeypatch.setattr(settings, "PCAP_STORAGE_DIR", tmp_path)
    created = await client.post("/api/v1/investigations", json={"node_id": existing_node.id, "trigger_type": "manual"})
    investigation_id = created.json()["id"]
    snap = uuid4().hex
    with get_sync_session() as session:
        for index in range(2):
            name = f"api-{index}-{uuid4().hex[:6]}.pcap.zst"
            (tmp_path / name).write_bytes(zst(pcap([(T0 + index * 5, 0, b"p%d" % index)])))
            session.add(InvestigationEvidence(
                investigation_id=investigation_id, node_id=existing_node.id, evidence_type="pcap_collection",
                capture_snapshot_id=snap, collector_file_id=f"capture_api_{index}.pcap", file_name=name,
                storage_key=name, status="complete", uploaded_at=datetime.now(timezone.utc) - timedelta(minutes=1),
            ))
        session.commit()

    before = (await client.get(f"/api/v1/investigations/{investigation_id}/evidence")).json()["items"]
    assert all(not i["combined"] and not i["part_of_combined"] and i["snapshot_files"] == 2 for i in before)

    merge_snapshot(investigation_id, snap)
    after = (await client.get(f"/api/v1/investigations/{investigation_id}/evidence")).json()["items"]
    assert [i["combined"] for i in after].count(True) == 1
    assert [i["part_of_combined"] for i in after].count(True) == 2
    assert {i["snapshot_id"] for i in after} == {snap}
    assert all(i["snapshot_files"] == 2 for i in after)

    missing = await client.post(f"/api/v1/investigations/{investigation_id}/snapshots/{'b' * 32}/combine")
    assert missing.status_code == 404


@pytest.mark.asyncio
async def test_the_combined_capture_can_be_re_analysed(client, existing_node, tmp_path, monkeypatch, analyses):  # noqa: F811
    """Re-run analysis on a combined snapshot used to be refused because only single files were accepted."""
    monkeypatch.setattr(settings, "PCAP_STORAGE_DIR", tmp_path)
    created = await client.post("/api/v1/investigations", json={"node_id": existing_node.id, "trigger_type": "manual"})
    investigation_id = created.json()["id"]
    snap = uuid4().hex
    with get_sync_session() as session:
        for index in range(2):
            name = f"re-{index}-{uuid4().hex[:6]}.pcap.zst"
            (tmp_path / name).write_bytes(zst(pcap([(T0 + index * 5, 0, b"p%d" % index)])))
            session.add(InvestigationEvidence(
                investigation_id=investigation_id, node_id=existing_node.id, evidence_type="pcap_collection",
                capture_snapshot_id=snap, collector_file_id=f"capture_re_{index}.pcap", file_name=name,
                storage_key=name, status="complete", uploaded_at=datetime.now(timezone.utc) - timedelta(minutes=1),
            ))
        session.commit()
    merge_snapshot(investigation_id, snap)
    with get_sync_session() as session:
        combined_id = session.execute(select(InvestigationEvidence.id).where(
            InvestigationEvidence.investigation_id == investigation_id, InvestigationEvidence.evidence_type == "pcap_snapshot")).scalar_one()

    monkeypatch.setattr("api.v1.investigations.start_pcap_analysis", lambda *a, **k: {"run_id": "r1", "reused": False, "status": "pending"}, raising=False)
    response = await client.post(f"/api/v1/investigations/{investigation_id}/analysis/trigger?evidence_id={combined_id}&force=true")
    assert response.status_code != 409, response.text


def test_a_snapshot_too_big_to_analyse_as_one_is_analysed_file_by_file(tmp_path, monkeypatch, analyses):
    inv, snap, ids = seed_snapshot(tmp_path, monkeypatch, three_parts())
    monkeypatch.setattr(settings, "PCAP_MAX_UPLOAD_MB", 0)  # the combined capture is over what one analysis takes
    result = merge_snapshot(inv, snap)
    assert result["status"] == "fallback"
    assert sorted(analyses) == sorted(ids)
    assert not [r for r in evidence_rows(inv) if r.evidence_type == "pcap_snapshot"]
