"""Recover work interrupted by a reboot, sleep, Docker crash or OOM kill.

Runs when a worker starts and every five minutes. Every rule is safe to repeat:
transfer and investigation tasks ignore rows that are already being handled.
"""

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, text

from core.config import settings
from core.database import get_sync_session
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.pcap_analysis import PcapAnalysisRuns
from services.timeline import AFTER_MINUTES, build_timeline
from workers.celery_app import celery_app
from workers.hash_reputation import check_file_hashes
from workers.investigation_tasks import run_investigation
from workers.pcap_tasks import _UPLOAD_LEASE, merge_snapshot_task, transfer_pcap_artifact

logger = logging.getLogger(__name__)

# Work that has not moved for this long, with no live task for it, was lost.
STUCK_AFTER = timedelta(minutes=15)
# A queued transfer with an empty queue and no live task lost its message; the host copy is safe, so do not wait long.
TRANSFER_STUCK_AFTER = timedelta(minutes=3)
MAX_TRANSFER_RECOVERIES = 3
_QUEUES = ("default", "pcap_transfer", "pcap_snapshot", "pcap_analysis")
_RECONCILE_LOCK = 739104223


def backoff_seconds(attempt: int) -> int:
    """60 s, 120 s, 240 s ... for the 1st, 2nd, 3rd recovery."""
    return 60 * 2 ** (attempt - 1)


def active_task_text() -> str:
    """Arguments of every task a live worker is executing, holding or waiting to retry.

    After a laptop wakes, timestamps look stale although the task resumed. Anything
    a worker still reports as active must be left alone.
    """
    try:
        inspector = celery_app.control.inspect(timeout=1.0)
        tasks = [task for replies in (inspector.active(), inspector.reserved()) for items in (replies or {}).values()
                 for task in items]
        # Delayed retries are in no queue list; without this they look lost and run twice.
        tasks += [item["request"] for items in (inspector.scheduled() or {}).values() for item in items]
    except Exception:
        logger.warning("Could not ask workers for active tasks", exc_info=True)
        return ""
    return " ".join(f"{task.get('name')}|{task.get('args')}|{task.get('kwargs')}|" for task in tasks)


def queues_are_empty() -> bool:
    """True when Redis holds no waiting message, so a "queued" row has nothing coming for it."""
    try:
        from redis import Redis

        client = Redis.from_url(settings.REDIS_URL, socket_timeout=2)
        try:
            return all(client.llen(name) == 0 for name in _QUEUES)
        finally:
            client.close()
    except Exception:
        return False  # unknown: waiting is safer than duplicating a backlog


def _is_transferring(active: str, evidence_id: int) -> bool:
    return f"transfer_pcap_artifact|[{evidence_id}]|" in active or f"transfer_pcap_artifact|({evidence_id},)|" in active


def reconcile_transfers(session, now: datetime, active: str, queue_idle: bool, only: set[int] | None = None) -> list[tuple[int, int]]:
    """Mark lost transfers for retry. Returns (evidence_id, countdown_seconds) to enqueue."""
    statement = select(InvestigationEvidence).where(InvestigationEvidence.status.in_(("queued", "uploading")))
    if only is not None:
        statement = statement.where(InvestigationEvidence.id.in_(only))
    retry: list[tuple[int, int]] = []
    for row in session.execute(statement.with_for_update(skip_locked=True)).scalars():
        if _is_transferring(active, row.id):
            continue
        if row.status == "uploading":
            if row.upload_started_at and row.upload_started_at > now - _UPLOAD_LEASE:
                continue
        elif not queue_idle or row.captured_at > now - TRANSFER_STUCK_AFTER:
            continue
        if row.recovery_attempts >= MAX_TRANSFER_RECOVERIES:
            row.status = "failed"
            row.upload_started_at = None
            row.error_message = (
                f"The transfer was interrupted {row.recovery_attempts + 1} times. Use Retry once the host is reachable."
            )
            continue
        row.recovery_attempts += 1
        row.status = "queued"
        row.upload_started_at = None
        row.error_message = "The transfer was interrupted and has been queued again."
        retry.append((row.id, backoff_seconds(row.recovery_attempts)))
    return retry


def reconcile_investigations(session, now: datetime, active: str, queue_idle: bool, only: set[int] | None = None) -> list[tuple[int, str]]:
    """Fail investigations that died mid-run and return queued ones that lost their message."""
    cutoff = now - STUCK_AFTER
    statement = select(AgentInvestigation).where(AgentInvestigation.status.in_(("queued", "running")))
    if only is not None:
        statement = statement.where(AgentInvestigation.id.in_(only))
    requeue: list[tuple[int, str]] = []
    for row in session.execute(statement.with_for_update(skip_locked=True)).scalars():
        if f"run_investigation|[{row.id}]|" in active or f"run_investigation|({row.id},)|" in active:
            continue
        if row.status == "running" and (row.started_at is None or row.started_at < cutoff):
            row.status = "failed"
            row.completed_at = now
            row.error_code = "interrupted"
            row.error_message = "The worker stopped before this investigation finished. Start it again."
            row.summary = row.error_message
        elif row.status == "queued" and queue_idle and row.queued_at and row.queued_at < cutoff:
            requeue.append((row.id, row.job_id))
    return requeue


def stuck_snapshots(now: datetime) -> list[tuple[int, str]]:
    """Snapshots whose files all arrived, but that never got a merge or an analysis (a worker died, or a
    file failed for good). Older snapshots, and ones already analysed file by file, are left alone."""
    from workers.pcap.snapshot import snapshot_parts

    with get_sync_session() as session:
        candidates = session.execute(
            select(InvestigationEvidence.investigation_id, InvestigationEvidence.capture_snapshot_id).where(
                InvestigationEvidence.status == "complete",
                InvestigationEvidence.evidence_type != "pcap_snapshot",
                InvestigationEvidence.capture_snapshot_id.is_not(None),
                InvestigationEvidence.uploaded_at < now - STUCK_AFTER,
                InvestigationEvidence.uploaded_at > now - timedelta(days=2),
            ).group_by(InvestigationEvidence.investigation_id, InvestigationEvidence.capture_snapshot_id).limit(100)
        ).all()
        stuck: list[tuple[int, str]] = []
        for investigation_id, snapshot_id in candidates:
            parts, merged = snapshot_parts(session, investigation_id, snapshot_id)
            if (merged is not None and merged.status == "complete") or any(p.status in ("queued", "uploading") for p in parts):
                continue
            analysed = session.execute(
                select(PcapAnalysisRuns.id).where(PcapAnalysisRuns.evidence_id.in_([p.id for p in parts])).limit(1)
            ).first()
            if analysed is None:
                stuck.append((investigation_id, snapshot_id))
            if len(stuck) >= 10:
                break
        return stuck


def stalled_file_checks(now: datetime) -> list[str]:
    """Pending hash lookups that have not moved, so their next round was probably lost."""
    checks = PcapAnalysisRuns.engine_versions["file_checks"]
    with get_sync_session() as session:
        return list(session.execute(
            select(PcapAnalysisRuns.run_id).where(
                PcapAnalysisRuns.status == "complete",
                checks["state"].astext == "pending",
                checks["updated_at"].astext < (now - STUCK_AFTER).isoformat(),
            ).limit(20)
        ).scalars())


def save_due_timelines(now: datetime, only: set[int] | None = None) -> int:
    """Keep each alert's timeline once its window has closed; host samples are deleted after a day."""
    statement = select(AgentInvestigation).where(
        AgentInvestigation.timeline.is_(None),
        AgentInvestigation.is_workspace.is_(False),
        AgentInvestigation.queued_at < now - timedelta(minutes=AFTER_MINUTES + 1),
        AgentInvestigation.queued_at > now - timedelta(hours=settings.METRICS_RETENTION_HOURS),
    )
    if only is not None:
        statement = statement.where(AgentInvestigation.id.in_(only))
    saved = 0
    with get_sync_session() as session:
        for row in session.execute(statement.order_by(AgentInvestigation.queued_at.desc()).limit(25)).scalars().all():
            try:
                row.timeline = asyncio.run(build_timeline(session, row, now=now))
                session.commit()
                saved += 1
            except Exception:
                session.rollback()
                logger.warning("Could not save the timeline of investigation %s", row.id, exc_info=True)
    return saved


@celery_app.task(name="workers.reconcile.reconcile_interrupted_work")
def reconcile_interrupted_work():
    now = datetime.now(timezone.utc)
    active = active_task_text()
    queue_idle = queues_are_empty()
    with get_sync_session() as session:
        if not session.execute(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": _RECONCILE_LOCK}).scalar():
            return {"skipped": "another reconcile is running"}
        transfers = reconcile_transfers(session, now, active, queue_idle)
        investigations = reconcile_investigations(session, now, active, queue_idle)
        session.commit()
    for evidence_id, countdown in transfers:
        transfer_pcap_artifact.apply_async(args=[evidence_id], countdown=countdown)
    for investigation_id, job_id in investigations:
        run_investigation.apply_async(args=[investigation_id], task_id=job_id)
    snapshots = stuck_snapshots(now) if queue_idle else []
    for investigation_id, snapshot_id in snapshots:
        merge_snapshot_task.delay(investigation_id, snapshot_id)
    if transfers or investigations or snapshots:
        logger.warning("Recovered %d transfer(s), %d investigation(s) and %d snapshot(s)", len(transfers), len(investigations), len(snapshots))
    for run_id in stalled_file_checks(now):
        check_file_hashes.delay(run_id)
    save_due_timelines(now)
    return {"transfers": len(transfers), "investigations": len(investigations)}
