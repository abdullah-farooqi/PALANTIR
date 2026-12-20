"""Retryable collector-to-master PCAP transfer jobs."""

import asyncio
import hashlib
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import and_, func, or_, select, text

from core.config import settings
from core.database import get_sync_session
from core.storage import validate_pcap_magic
from integrations.agent.client import AgentCollectorClient
from integrations.agent.pcap_contract import PcapFileManifest, validate_pcap_file
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode
from workers.celery_app import celery_app

logger = logging.getLogger(__name__)
# shortcut: a download slower than this looks dead and may start twice; raise it for very slow links.
_UPLOAD_LEASE = timedelta(minutes=5)
_PCAP_STORAGE_LOCK = 739104221
# Waits between transfer attempts: about 42 minutes, while the host keeps the files pinned for 6 hours.
_TRANSFER_RETRY_SECONDS = (30, 120, 600, 1800)


class TransferRejected(RuntimeError):
    """The file arrived but is wrong. Asking again will not fix it, so it is not retried."""


async def _get_source_manifest(
    client: AgentCollectorClient,
    file_id: str,
    snapshot_id: str | None,
) -> PcapFileManifest:
    payload = await client.get_pcap_files(snapshot_id)
    files = payload.get("files")
    if not isinstance(files, list):
        raise RuntimeError("Collector returned an invalid PCAP file manifest")
    matches = [item for item in files if isinstance(item, dict) and item.get("file_id") == file_id]
    if not matches and snapshot_id:
        payload = await client.get_pcap_files()
        files = payload.get("files")
        if not isinstance(files, list):
            raise RuntimeError("Collector returned an invalid PCAP file manifest")
        matches = [item for item in files if isinstance(item, dict) and item.get("file_id") == file_id]
    if len(matches) != 1:
        raise RuntimeError("Collector no longer lists the requested PCAP artifact")
    try:
        return validate_pcap_file(matches[0], legacy=payload.get("schema_version") == 1)
    except Exception as exc:
        raise RuntimeError("Collector returned invalid PCAP artifact metadata") from exc


def _verify_transfer(manifest_item: PcapFileManifest, content_type: str, size_bytes: int, path: Path) -> tuple[str, str, str]:
    """Check transferred content against the current collector manifest."""
    if manifest_item.status != "ready":
        raise RuntimeError("PCAP artifact is still being compressed by the collector")
    if manifest_item.hash_status != "complete" or not manifest_item.sha256:
        raise RuntimeError("Collector has not produced a complete PCAP SHA-256 digest")
    content_types = {
        "application/zstd": ("zstd", ".pcap.zst"),
        "application/gzip": ("gzip", ".pcap.gz"),
        "application/vnd.tcpdump.pcap": ("none", ".pcap"),
    }
    actual_format = content_types.get(content_type)
    if actual_format is None:
        raise TransferRejected(f"Collector returned an unsupported PCAP content type: {content_type}")
    compression, suffix = actual_format
    if compression != manifest_item.compression:
        raise TransferRejected("Collector content type does not match the PCAP manifest compression")
    if size_bytes != manifest_item.size_bytes:
        raise TransferRejected("PCAP transfer size does not match the collector manifest")
    digest = _sha256(path)
    if digest != manifest_item.sha256:
        raise TransferRejected("PCAP transfer SHA-256 does not match the collector manifest")
    try:
        validate_pcap_magic(path, compression)
    except ValueError as exc:
        raise TransferRejected(str(exc)) from exc
    return compression, suffix, digest


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _analyse_or_merge(evidence_id: int, investigation_id: int, snapshot_id: str | None) -> None:
    """A lone file is analysed as it is. Files of one snapshot are merged once the last has settled."""
    try:
        if snapshot_id:
            with get_sync_session() as session:
                files = session.execute(
                    select(func.count(InvestigationEvidence.id)).where(
                        InvestigationEvidence.investigation_id == investigation_id,
                        InvestigationEvidence.capture_snapshot_id == snapshot_id,
                        InvestigationEvidence.evidence_type != "pcap_snapshot",
                    )
                ).scalar_one()
            if files > 1:
                merge_snapshot_task.delay(investigation_id, snapshot_id)
                return
        from workers.pcap_pipeline import start_pcap_analysis
        start_pcap_analysis(evidence_id)
    except Exception:
        logger.exception("Could not enqueue PCAP analysis for evidence %s", evidence_id)


def _analyse_or_merge_others(investigation_id: int, snapshot_id: str | None) -> None:
    """A file that finally failed settles its snapshot: the files that did arrive are analysed now."""
    if snapshot_id:
        try:
            merge_snapshot_task.delay(investigation_id, snapshot_id)
        except Exception:
            logger.exception("Could not enqueue the merge for snapshot %s", snapshot_id)


def _mark_failed(evidence_id: int, message: str, *, retrying: bool) -> None:
    with get_sync_session() as session:
        row = session.execute(
            select(InvestigationEvidence).where(InvestigationEvidence.id == evidence_id)
        ).scalar_one_or_none()
        if row is None:
            return
        row.status = "queued" if retrying else "failed"
        row.upload_started_at = None
        row.error_message = message[:1000]
        session.commit()


def _release_snapshot_if_done(snapshot_id: str | None, node_id: int) -> None:
    if not snapshot_id:
        return
    try:
        with get_sync_session() as session:
            pending = session.execute(
                select(func.count(InvestigationEvidence.id)).where(
                    InvestigationEvidence.capture_snapshot_id == snapshot_id,
                    # A failed transfer keeps the host's copy, so Retry still has something to fetch.
                    or_(
                        InvestigationEvidence.status.in_(("queued", "uploading")),
                        and_(InvestigationEvidence.status == "failed",
                             InvestigationEvidence.collector_file_id.is_not(None)),
                    ),
                )
            ).scalar_one()
            node = session.execute(
                select(MonitoredNode).where(MonitoredNode.id == node_id)
            ).scalar_one_or_none()
            collector_url = node.collector_url if node else None
            token = node.agent_token if node else None
    except Exception:
        logger.warning("Could not check remaining PCAP transfers for snapshot %s", snapshot_id, exc_info=True)
        return
    if pending or not collector_url:
        return
    try:
        asyncio.run(AgentCollectorClient(collector_url, token=token).release_pcap_snapshot(snapshot_id))
    except Exception:
        logger.warning("Could not release transferred PCAP snapshot %s", snapshot_id, exc_info=True)


@celery_app.task(
    bind=True,
    name="workers.pcap_tasks.transfer_pcap_artifact",
    max_retries=4,
    default_retry_delay=20,
    # A large capture over a slow link takes longer than other tasks; kept below the one-hour redelivery timeout.
    soft_time_limit=min(3 * settings.PCAP_TASK_SOFT_TIME_LIMIT, 3000),
    time_limit=min(3 * settings.PCAP_TASK_TIME_LIMIT, 3300),
)
def transfer_pcap_artifact(self, evidence_id: int):
    """Stream one collector artifact to durable master storage and record its hash."""
    from workers.maintenance_tasks import make_room, remove_files  # maintenance -> reconcile imports this module

    with get_sync_session() as session:
        row = session.execute(
            select(InvestigationEvidence)
            .where(InvestigationEvidence.id == evidence_id)
            .with_for_update()
        ).scalar_one_or_none()
        if row is None:
            return {"status": "missing", "evidence_id": evidence_id}
        if row.status == "complete":
            return {"status": "complete", "evidence_id": evidence_id}
        now = datetime.now(timezone.utc)
        if (
            row.status == "uploading"
            and row.upload_started_at is not None
            and row.upload_started_at > now - _UPLOAD_LEASE
        ):
            return {"status": "already_uploading", "evidence_id": evidence_id}
        node = session.execute(
            select(MonitoredNode).where(MonitoredNode.id == row.node_id)
        ).scalar_one_or_none()
        if node is None or not node.collector_url or not row.collector_file_id:
            row.status = "failed"
            row.error_message = "Collector or source file reference is unavailable."
            session.commit()
            return {"status": "failed", "evidence_id": evidence_id}
        node_id = row.node_id
        investigation_id = row.investigation_id
        collector_url = node.collector_url
        token = node.agent_token
        file_id = row.collector_file_id
        snapshot_id = row.capture_snapshot_id
        # Reserve estimated bytes under a transaction advisory lock so concurrent
        # workers cannot all pass the same storage quota check.
        session.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _PCAP_STORAGE_LOCK})
        reserve_bytes = row.size_bytes or row.collector_size_bytes or settings.PCAP_MAX_UPLOAD_MB * 1024 * 1024
        if reserve_bytes > settings.PCAP_MAX_UPLOAD_MB * 1024 * 1024:  # the size is the host's claim: check it first
            row.status = "failed"
            row.error_message = "PCAP transfer was rejected: the file exceeds the configured upload limit."
            row.upload_started_at = None
            session.commit()
            _analyse_or_merge_others(investigation_id, snapshot_id)
            return {"status": "failed", "evidence_id": evidence_id, "reason": "upload_limit"}
        evicted_files = make_room(session, reserve_bytes, keep_id=row.id)
        if evicted_files is None:
            row.status = "failed"
            row.error_message = "PCAP transfer was rejected: captures still arriving fill the configured evidence storage limit."
            row.upload_started_at = None
            session.commit()
            _analyse_or_merge_others(investigation_id, snapshot_id)
            return {"status": "failed", "evidence_id": evidence_id, "reason": "storage_limit"}
        row.status = "uploading"
        row.upload_started_at = now
        row.error_message = None
        session.commit()
    remove_files(evicted_files)

    directory = settings.PCAP_STORAGE_DIR / str(node_id) / str(investigation_id)
    partial = directory / f"evidence-{evidence_id}.partial"
    destination: Path | None = None
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        client = AgentCollectorClient(collector_url, token=token)
        manifest_item = asyncio.run(_get_source_manifest(client, file_id, snapshot_id))
        if manifest_item.size_bytes > settings.PCAP_MAX_UPLOAD_MB * 1024 * 1024:
            raise RuntimeError("PCAP file exceeds the configured upload limit")
        transfer = asyncio.run(
            client.download_pcap_file(
                file_id,
                partial,
                max_bytes=settings.PCAP_MAX_UPLOAD_MB * 1024 * 1024,
                timeout=settings.PCAP_TRANSFER_TIMEOUT_SECONDS,
            )
        )
        if transfer["size_bytes"] <= 0:
            raise RuntimeError("Collector returned an empty PCAP artifact")
        compression, suffix, digest = _verify_transfer(
            manifest_item,
            transfer["content_type"],
            transfer["size_bytes"],
            partial,
        )
        destination = directory / f"evidence-{evidence_id}{suffix}"
        os.replace(partial, destination)
        storage_key = destination.relative_to(settings.PCAP_STORAGE_DIR).as_posix()
        with get_sync_session() as session:
            row = session.execute(
                select(InvestigationEvidence).where(InvestigationEvidence.id == evidence_id)
            ).scalar_one_or_none()
            if row is None:
                destination.unlink(missing_ok=True)
                return {"status": "deleted", "evidence_id": evidence_id}
            row.storage_key = storage_key
            row.size_bytes = transfer["size_bytes"]
            row.sha256 = digest
            row.collector_size_bytes = manifest_item.size_bytes
            row.original_size_bytes = manifest_item.original_size_bytes
            row.capture_interface = manifest_item.interface
            row.snaplen = manifest_item.snaplen
            row.packet_count = manifest_item.packet_count
            row.capture_started_at = manifest_item.capture_started_at
            row.capture_finished_at = manifest_item.capture_finished_at
            row.duration_seconds = manifest_item.duration_seconds
            row.collector_sha256 = manifest_item.sha256
            row.hash_status = manifest_item.hash_status
            row.compression = compression
            row.file_name = manifest_item.filename or file_id + suffix
            row.status = "complete"
            row.uploaded_at = datetime.now(timezone.utc)
            row.upload_started_at = None
            row.error_message = None
            session.commit()
        _release_snapshot_if_done(snapshot_id, node_id)
        _analyse_or_merge(evidence_id, investigation_id, snapshot_id)
        return {"status": "complete", "evidence_id": evidence_id, "size_bytes": transfer["size_bytes"]}
    except Exception as exc:
        partial.unlink(missing_ok=True)
        if destination is not None:
            destination.unlink(missing_ok=True)
        retrying = not isinstance(exc, TransferRejected) and self.request.retries < self.max_retries
        _mark_failed(evidence_id, str(exc), retrying=retrying)
        if not retrying:
            _analyse_or_merge_others(investigation_id, snapshot_id)
        logger.warning(
            "PCAP transfer %s failed (attempt %s/%s): %s",
            evidence_id,
            self.request.retries + 1,
            self.max_retries + 1,
            exc,
        )
        if retrying:
            raise self.retry(exc=exc, countdown=_TRANSFER_RETRY_SECONDS[self.request.retries])
        raise


@celery_app.task(name="workers.pcap_tasks.merge_snapshot_task", time_limit=1800)
def merge_snapshot_task(investigation_id: int, snapshot_id: str):
    """Merge one snapshot's files into a single capture and start its one analysis."""
    from workers.pcap.pipeline import start_pcap_analysis
    from workers.pcap.snapshot import merge_snapshot

    result = merge_snapshot(investigation_id, snapshot_id)
    if result.get("status") == "single":
        start_pcap_analysis(result["evidence_id"])  # reuses a finished or running analysis of this file
    return result


@celery_app.task(name="workers.pcap_tasks.capture_alert_snapshot")
def capture_alert_snapshot(**job):
    """A retried or follow-up snapshot for an alert or anomaly."""
    from services.investigations import capture_trigger_evidence

    with get_sync_session() as session:
        if session.get(AgentInvestigation, job["investigation_id"]) is None:
            return {"status": "deleted"}
        node = session.get(MonitoredNode, job["node_id"])
        if node is None or not node.active:
            return {"status": "host_unavailable"}
        queued = asyncio.run(capture_trigger_evidence(session, **job))
    return {"status": "done", "queued_files": queued}
