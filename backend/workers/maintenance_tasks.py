import logging
from datetime import datetime, timezone, timedelta
from pathlib import Path
from sqlalchemy import delete, func, select, text
from workers.celery_app import celery_app
from core.database import get_sync_session
from models.metric import MetricSnapshot
from models.audit_log import AuditLog
from models.log_event import LogEvent
from models.investigation_evidence import InvestigationEvidence
from models.pcap_analysis import PcapAnalysisRuns, PcapArtifacts
from core.config import settings
from services import geoip
from services.detection_rules import refresh_rules
from services.threat_feeds import FEED_DIR_NAME, refresh_feeds
from workers.pcap_pipeline import rollback_run, start_pcap_analysis
from workers.reconcile import active_task_text, backoff_seconds

logger = logging.getLogger(__name__)

STALE_RUN_AFTER = timedelta(minutes=30)
_PARTITION_LOCK = 739104222


def _next_month(month: datetime) -> datetime:
    return (month + timedelta(days=32)).replace(day=1)


def ensure_metric_partitions(session, now: datetime, months_ahead: int = 2) -> list[str]:
    """Create monthly metric_snapshots partitions, moving any rows already in DEFAULT."""
    month_start = lambda value: value.astimezone(timezone.utc).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    oldest = session.execute(text("SELECT min(collected_at) FROM metric_snapshots_default")).scalar()
    month = month_start(min(oldest, now) if oldest else now)
    last = month_start(now)
    for _ in range(months_ahead):
        last = _next_month(last)
    session.rollback()

    created: list[str] = []
    while month <= last:
        end = _next_month(month)
        name = f"metric_snapshots_y{month.year}m{month.month:02d}"
        # One transaction per month keeps the exclusive lock short. Every value
        # interpolated below comes from a datetime computed here.
        session.execute(text("SET LOCAL lock_timeout = '10s'"))
        session.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _PARTITION_LOCK})
        if session.execute(text("SELECT to_regclass(:name)"), {"name": f"public.{name}"}).scalar() is None:
            session.execute(text("LOCK TABLE metric_snapshots IN ACCESS EXCLUSIVE MODE"))
            session.execute(text(f"CREATE TABLE {name} (LIKE metric_snapshots INCLUDING DEFAULTS INCLUDING CONSTRAINTS)"))
            session.execute(text(
                f"WITH moved AS (DELETE FROM metric_snapshots_default WHERE collected_at >= '{month.isoformat()}' "
                f"AND collected_at < '{end.isoformat()}' RETURNING *) INSERT INTO {name} SELECT * FROM moved"
            ))
            session.execute(text(
                f"ALTER TABLE metric_snapshots ATTACH PARTITION {name} "
                f"FOR VALUES FROM ('{month.isoformat()}') TO ('{end.isoformat()}')"
            ))
            created.append(name)
        session.commit()
        month = end
    return created


@celery_app.task(name="workers.maintenance_tasks.refresh_threat_feeds")
def refresh_threat_feeds():
    return {**refresh_feeds(), "detection_rules": refresh_rules(), "geoip": geoip.refresh()}


@celery_app.task(name="workers.maintenance_tasks.create_metric_partitions")
def create_metric_partitions():
    with get_sync_session() as session:
        created = ensure_metric_partitions(session, datetime.now(timezone.utc))
    if created:
        logger.info("Created metric partitions: %s", ", ".join(created))
    return created


def _last_sign_of_life(run: PcapAnalysisRuns) -> datetime:
    beat = (run.step_progress or {}).get("heartbeat_at")
    try:
        return max(run.started_at, datetime.fromisoformat(beat)) if beat else run.started_at
    except (TypeError, ValueError):
        return run.started_at


def _is_waiting_for_worker(run: PcapAnalysisRuns) -> bool:
    """True between chain steps: nothing is executing, so no heartbeat is expected."""
    return run.status == "pending" or run.current_step in (run.step_durations or {})


def _pipeline_is_active(session, cutoff: datetime) -> bool:
    """True when workers made analysis progress recently, so a queued run is just waiting its turn."""
    runs = session.execute(
        select(PcapAnalysisRuns).where(
            (PcapAnalysisRuns.status == "running") | (PcapAnalysisRuns.completed_at >= cutoff)
        )
    ).scalars()
    return any(
        (run.completed_at is not None and run.completed_at >= cutoff)
        or (not _is_waiting_for_worker(run) and _last_sign_of_life(run) >= cutoff)
        for run in runs
    )


MAX_AUTOMATIC_RERUNS = 2


def _rerun_after_crash(evidence_id: int) -> None:
    """Try again with growing delays. A capture that keeps killing workers is left rolled back."""
    with get_sync_session() as session:
        evidence = session.get(InvestigationEvidence, evidence_id)
        if evidence is None or evidence.status != "complete" or not evidence.storage_key \
                or not (settings.PCAP_STORAGE_DIR / evidence.storage_key).is_file():
            return  # nothing left to analyse
        if session.execute(
            select(PcapAnalysisRuns.id).where(
                PcapAnalysisRuns.evidence_id == evidence_id, PcapAnalysisRuns.status == "complete"
            ).limit(1)
        ).first():
            return  # a later run already produced results
        crashes = session.execute(
            select(func.count(PcapAnalysisRuns.id)).where(
                PcapAnalysisRuns.evidence_id == evidence_id, PcapAnalysisRuns.exit_code == "STALE_RUN"
            )
        ).scalar_one()
    if crashes > MAX_AUTOMATIC_RERUNS:
        logger.warning("Evidence %s was interrupted %d times; not re-running automatically", evidence_id, crashes)
        return
    try:
        start_pcap_analysis(evidence_id, force=True, countdown=backoff_seconds(crashes))
    except Exception:
        logger.exception("Could not re-run analysis for evidence %s", evidence_id)


@celery_app.task(name="workers.maintenance_tasks.reap_stale_analysis_runs")
def reap_stale_analysis_runs():
    """Roll back runs whose worker died without ever reaching the chain error handler."""
    cutoff = datetime.now(timezone.utc) - STALE_RUN_AFTER
    with get_sync_session() as session:
        runs = session.execute(
            select(PcapAnalysisRuns).where(
                PcapAnalysisRuns.status.in_(("pending", "running")),
                PcapAnalysisRuns.started_at < cutoff,
            )
        ).scalars().all()
        stale_runs = [run for run in runs if _last_sign_of_life(run) < cutoff]
        if stale_runs and _pipeline_is_active(session, cutoff):
            stale_runs = [run for run in stale_runs if not _is_waiting_for_worker(run)]
        active = active_task_text() if stale_runs else ""
        stale = [(run.run_id, run.evidence_id) for run in stale_runs if run.run_id not in active]
    reaped = []
    for run_id, evidence_id in stale:
        try:
            rollback_run(
                run_id,
                "No worker heartbeat for 30 minutes; the worker was likely stopped or killed.",
                "STALE_RUN",
            )
            reaped.append(run_id)
            _rerun_after_crash(evidence_id)
        except Exception:
            logger.exception("Could not reap stale analysis run %s", run_id)
    if reaped:
        logger.warning("Reaped %d stale PCAP analysis runs", len(reaped))
    return reaped


def _evidence_file(root: Path, storage_key: str | None) -> Path | None:
    if not storage_key:
        return None
    try:
        resolved_root = root.resolve()
        resolved_file = (resolved_root / storage_key).resolve()
        resolved_file.relative_to(resolved_root)
        return resolved_file
    except (OSError, ValueError):
        return None


def _prune_pcap_evidence(session, now: datetime) -> tuple[int, int]:
    """Remove expired/over-quota PCAP blobs and leave an explanatory evidence row."""
    root = settings.PCAP_STORAGE_DIR
    if not root.exists():
        return 0, 0
    rows = session.execute(
        select(InvestigationEvidence)
        .where(
            InvestigationEvidence.status == "complete",
            InvestigationEvidence.storage_key.is_not(None),
        )
        .order_by(InvestigationEvidence.uploaded_at.asc(), InvestigationEvidence.id.asc())
    ).scalars().all()
    cutoff = now - timedelta(days=settings.PCAP_EVIDENCE_RETENTION_DAYS)
    limit_bytes = settings.PCAP_EVIDENCE_STORAGE_LIMIT_GB * 1024**3
    sizes: dict[int, int] = {}
    total = 0
    for row in rows:
        path = _evidence_file(root, row.storage_key)
        size = path.stat().st_size if path and path.is_file() else 0
        sizes[row.id] = size
        total += size

    evicted: dict[int, str] = {}
    # A row that says "complete" for a file that is gone is a lie the screen and the API keep repeating. Only when some file is still
    # found: if none is, the volume is more likely unmounted or empty than every capture lost, and the history must not be rewritten for that.
    lost = [row for row in rows if not ((path := _evidence_file(root, row.storage_key)) and path.is_file())]
    if len(lost) < len(rows):
        for row in lost:
            evicted[row.id] = "The stored PCAP file is missing from storage, so this capture can no longer be analysed or downloaded."
        if lost:
            logger.warning("%d evidence row(s) point at stored files that are missing; marking them unavailable (ids %s)", len(lost), [r.id for r in lost[:10]])
    for row in rows:
        if row.id in evicted:
            continue
        if row.uploaded_at and row.uploaded_at < cutoff:
            evicted[row.id] = "PCAP evidence expired under the configured retention period."
            total -= sizes[row.id]
    for row in rows:
        if total <= limit_bytes:
            break
        if row.id in evicted:
            continue
        evicted[row.id] = "PCAP evidence was removed to stay within the configured storage limit."
        total -= sizes[row.id]

    # Rows change first and are committed before any file is deleted: a failure in between then leaves an
    # orphan file (swept below) instead of a "complete" row whose file is gone.
    to_unlink: list[Path] = []
    referenced: set[Path] = set()
    for row in rows:
        path = _evidence_file(root, row.storage_key)
        if row.id in evicted:
            if path:
                to_unlink.append(path)
            row.storage_key = None
            row.status = "unavailable"
            row.error_message = evicted[row.id]
        elif path:
            referenced.add(path)

    # Files carved from an evicted capture are evidence too and expire with it.
    if evicted:
        for artifact in session.execute(
            select(PcapArtifacts).where(
                PcapArtifacts.evidence_id.in_(evicted), PcapArtifacts.storage_key.is_not(None)
            )
        ).scalars():
            path = _evidence_file(root, artifact.storage_key)
            if path:
                to_unlink.append(path)
            artifact.storage_key = None
            artifact.extraction_error = evicted[artifact.evidence_id]
        session.flush()

    session.commit()
    removed = 0
    for path in to_unlink:
        try:
            path.unlink(missing_ok=True)
            removed += 1
        except OSError:
            logger.warning("Could not remove expired PCAP file %s; the orphan sweep will retry", path, exc_info=True)

    # Protect active forensic artifacts from orphan cleanup
    artifact_storage_keys = session.execute(
        select(PcapArtifacts.storage_key).where(PcapArtifacts.storage_key.is_not(None))
    ).scalars().all()
    for akey in artifact_storage_keys:
        apath = _evidence_file(root, akey)
        if apath:
            referenced.add(apath)

    # Recover disk space after interrupted transfers or evidence rows deleted by cascade.
    orphan_cutoff = now - timedelta(days=1)
    orphaned = 0
    # Snapshot ages first: deleting files refreshes a directory's mtime.
    old_directories = sorted(
        (p for p in root.rglob("*") if p.is_dir() and p.stat().st_mtime < orphan_cutoff.timestamp()),
        key=lambda p: len(p.parts),
        reverse=True,
    )
    for path in root.rglob("*"):
        if not path.is_file() or path in referenced or FEED_DIR_NAME in path.parts:
            continue
        try:
            if path.stat().st_mtime < orphan_cutoff.timestamp():
                path.unlink()
                orphaned += 1
        except OSError:
            logger.warning("Could not remove orphaned PCAP storage file %s", path, exc_info=True)
    for directory in old_directories:
        try:
            directory.rmdir()  # only succeeds when empty
        except OSError:
            pass
    return removed, orphaned


@celery_app.task(bind=True)
def prune_old_snapshots(self):
    """Prune metric snapshots, host logs and PCAP evidence. Each step has its own transaction, so one failing cannot undo the others."""
    now = datetime.now(timezone.utc)
    metric_cutoff = now - timedelta(hours=settings.METRICS_RETENTION_HOURS)
    log_cutoff = now - timedelta(days=settings.LOG_RETENTION_DAYS)

    def metrics(session):
        return session.execute(delete(MetricSnapshot).where(MetricSnapshot.collected_at < metric_cutoff)).rowcount

    def logs(session):
        return session.execute(delete(LogEvent).where(LogEvent.event_at < log_cutoff)).rowcount

    def audit_rows(session):
        return session.execute(delete(AuditLog).where(AuditLog.at < now - timedelta(days=settings.AUDIT_RETENTION_DAYS))).rowcount

    results, failed = {}, None
    for name, step in (("metric snapshots", metrics), ("log events", logs), ("audit log rows", audit_rows),
                       ("expired and orphaned PCAP files", lambda session: _prune_pcap_evidence(session, now))):
        try:
            with get_sync_session() as session:
                results[name] = step(session)
                session.commit()
        except Exception as exc:
            logger.exception("Pruning %s failed", name)
            failed = failed or exc
    logger.info("Pruned %s (metric cutoff %s, log cutoff %s).", results, metric_cutoff, log_cutoff)
    if failed:
        raise failed  # the task shows as failed in Celery instead of passing silently
