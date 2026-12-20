"""One snapshot, one analysis.

A snapshot reaches the master as several files. Once every one has arrived (or finally failed) they are
merged into a single combined capture, stored as one more evidence item of type "pcap_snapshot", and
only that is analysed. The original files stay downloadable but are not analysed on their own.
"""

from __future__ import annotations

import hashlib
import logging
import os
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select, text

from core.config import settings
from core.database import get_sync_session
from models.investigation_evidence import InvestigationEvidence
from workers.pcap.merge import MergeError, merge_captures

logger = logging.getLogger(__name__)

SNAPSHOT_TYPE = "pcap_snapshot"
_LOCK_CLASS = 739104222
_TRIM_CONNECTION_CAP = 1000


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _storage_path(storage_key: str) -> Path:
    root = settings.PCAP_STORAGE_DIR.resolve()
    path = (root / storage_key).resolve()
    if root not in path.parents:
        raise MergeError("an evidence file is outside the storage directory")
    return path


def merge_trim_reports(reports: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The trim reports of the trimmed parts, as one. None when nothing was trimmed."""
    reports = [r for r in reports if r]
    if not reports:
        return None
    total = {
        key: sum(int(r.get(key) or 0) for r in reports)
        for key in ("packets_seen", "packets_kept", "bytes_seen", "bytes_kept", "copies_removed", "connections_cut")
    }
    total["encrypted_limit_bytes"] = max(int(r.get("encrypted_limit_bytes") or 0) for r in reports)
    total["plain_limit_bytes"] = max(int(r.get("plain_limit_bytes") or 0) for r in reports)
    total["connections"] = [c for r in reports for c in (r.get("connections") or [])][:_TRIM_CONNECTION_CAP]
    return total


def snapshot_parts(session, investigation_id: int, snapshot_id: str):
    rows = session.execute(
        select(InvestigationEvidence)
        .where(InvestigationEvidence.investigation_id == investigation_id,
               InvestigationEvidence.capture_snapshot_id == snapshot_id)
        .order_by(InvestigationEvidence.capture_started_at.asc().nullslast(), InvestigationEvidence.id.asc())
    ).scalars().all()
    parts = [r for r in rows if r.evidence_type != SNAPSHOT_TYPE]
    merged = next((r for r in rows if r.evidence_type == SNAPSHOT_TYPE), None)
    return parts, merged


def merge_snapshot(investigation_id: int, snapshot_id: str) -> dict[str, Any]:
    """Merge a snapshot's files and start the one analysis. Safe to call again and from several workers."""
    key = zlib.crc32(f"{investigation_id}:{snapshot_id}".encode())
    with get_sync_session() as lock:
        # One worker per snapshot; a second one just leaves, the first is already doing the work.
        if not lock.execute(text("SELECT pg_try_advisory_lock(:c, :k)"), {"c": _LOCK_CLASS, "k": key - 2**31}).scalar_one():
            return {"status": "busy"}
        try:
            return _merge_locked(investigation_id, snapshot_id)
        finally:
            lock.execute(text("SELECT pg_advisory_unlock(:c, :k)"), {"c": _LOCK_CLASS, "k": key - 2**31})


def _merge_locked(investigation_id: int, snapshot_id: str) -> dict[str, Any]:
    from workers.pcap.pipeline import start_pcap_analysis

    with get_sync_session() as session:
        parts, merged = snapshot_parts(session, investigation_id, snapshot_id)
        if any(p.status in ("queued", "uploading") for p in parts):
            return {"status": "waiting"}
        usable = [p for p in parts if p.status == "complete" and p.storage_key]
        if not usable:
            return {"status": "nothing_to_merge"}
        if len(usable) == 1:
            # One file is a normal analysis; a combined copy would only duplicate it.
            return {"status": "single", "evidence_id": usable[0].id}
        newest_part = max((p.uploaded_at for p in usable if p.uploaded_at), default=None)
        if (merged is not None and merged.status == "complete" and merged.uploaded_at
                and (newest_part is None or merged.uploaded_at >= newest_part)):
            return {"status": "already_merged", "evidence_id": merged.id}
        info = {
            "paths": [_storage_path(p.storage_key) for p in usable],
            "node_id": usable[0].node_id, "alert_event_id": usable[0].alert_event_id,
            "created_at": usable[0].capture_snapshot_created_at, "trigger": usable[0].capture_trigger_type,
            "interface": usable[0].capture_interface,
            "started": min((p.capture_started_at for p in usable if p.capture_started_at), default=None),
            "finished": max((p.capture_finished_at for p in usable if p.capture_finished_at), default=None),
            "trims": [dict(p.capture_trim) for p in usable if p.capture_trim],
            "missing": len(parts) - len(usable),
            "total": len(parts),
            "old_merged": merged.id if merged is not None else None,
            "old_key": merged.storage_key if merged is not None else None,
            "usable_ids": [p.id for p in usable],
            "dropped": sum(p.capture_dropped_packets or 0 for p in usable) if any(p.capture_dropped_packets is not None for p in usable) else None,
        }
        # Plain values only from here: the session is closed while the (long) merge runs.

    directory = settings.PCAP_STORAGE_DIR / str(info["node_id"]) / str(investigation_id)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    final = directory / f"evidence-snapshot-{snapshot_id}.pcap.zst"
    partial = final.with_suffix(".partial")
    try:
        # One analysis is sized for one capture up to the upload limit. A bigger merge would hit its budgets or be
        # killed at the time limit, and then no file of the snapshot would ever be analysed.
        if sum(path.stat().st_size for path in info["paths"]) > settings.PCAP_MAX_UPLOAD_MB * 1024 * 1024:
            raise MergeError("the files together are over the upload limit, too big for one analysis")
        stats = merge_captures(info["paths"], partial)
        os.replace(partial, final)
    except Exception as exc:
        partial.unlink(missing_ok=True)
        logger.warning("Could not merge snapshot %s of investigation %s: %s", snapshot_id, investigation_id, exc)
        # Never lose the evidence: fall back to analysing each file on its own, as before.
        for evidence_id in info["usable_ids"]:
            try:
                start_pcap_analysis(evidence_id)
            except Exception:
                logger.exception("Could not enqueue PCAP analysis for evidence %s", evidence_id)
        return {"status": "fallback", "reason": str(exc)[:200]}

    started, finished = info["started"], info["finished"]
    note = (f"{info['missing']} of {info['total']} files could not be fetched and are not part of this result."
            if info["missing"] else None)
    with get_sync_session() as session:
        if info["old_merged"] is not None:
            old = session.get(InvestigationEvidence, info["old_merged"])
            if old is not None:
                session.delete(old)  # its analysis runs go with it (cascade)
                session.flush()
            if info["old_key"]:
                try:
                    old_path = _storage_path(info["old_key"])
                    if old_path != final:
                        old_path.unlink(missing_ok=True)
                except MergeError:
                    pass
        now = datetime.now(timezone.utc)
        row = InvestigationEvidence(
            investigation_id=investigation_id, node_id=info["node_id"], alert_event_id=info["alert_event_id"],
            evidence_type=SNAPSHOT_TYPE, capture_snapshot_id=snapshot_id,
            capture_snapshot_created_at=info["created_at"], capture_trigger_type=info["trigger"],
            collector_file_id=None, file_name=f"snapshot-{snapshot_id[:12]}.pcap.zst",
            storage_key=final.relative_to(settings.PCAP_STORAGE_DIR).as_posix(),
            size_bytes=final.stat().st_size, original_size_bytes=stats.raw_bytes,
            capture_interface=info["interface"], snaplen=max(1, min(stats.snaplen, 262144)), packet_count=stats.packets_out,
            capture_started_at=started, capture_finished_at=finished,
            duration_seconds=int((finished - started).total_seconds()) if started and finished else None,
            captured_at=now, uploaded_at=now, sha256=_digest(final), hash_status="complete", compression="zstd",
            status="complete", error_message=note, capture_trim=merge_trim_reports(info["trims"]), capture_dropped_packets=info["dropped"],
        )
        session.add(row)
        session.commit()
        merged_id = row.id
    logger.info("Merged %s files of snapshot %s into evidence %s (%s packets, %s duplicates dropped)",
                len(info["usable_ids"]), snapshot_id, merged_id, stats.packets_out, stats.duplicates)
    start_pcap_analysis(merged_id)
    return {"status": "merged", "evidence_id": merged_id, "packets": stats.packets_out, "duplicates": stats.duplicates}
