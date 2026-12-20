import logging
import re
from datetime import datetime, timezone, timedelta
from pathlib import Path
from sqlalchemy import delete, func, select, text
from workers.celery_app import celery_app
from core.database import get_sync_session
from models.alert import AlertEvent
from models.anomaly import AnomalyEvent
from models.investigation import AgentInvestigation, InvestigationComment, InvestigationPin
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


_DAILY = re.compile(r"metric_snapshots_d(\d{8})")
_MONTHLY = re.compile(r"metric_snapshots_y\d{4}m\d{2}")  # the layout before daily partitions


def _metric_cutoff(now: datetime) -> datetime:
    return now - timedelta(hours=settings.METRICS_RETENTION_HOURS)


def _day_start(value: datetime) -> datetime:
    return value.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)


def _metric_tables(session) -> dict[str, bool]:
    """Each metric table, attached or not, by name -> whether it is a partition right now."""
    return dict(session.execute(text(
        "SELECT c.relname, c.relispartition FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = current_schema() AND c.relkind = 'r' AND c.relname LIKE 'metric\\_snapshots\\_%'"
    )).all())


def _partition_lock(session) -> None:
    """One partition change at a time, and never wait long behind a reader for the table lock."""
    session.execute(text("SET LOCAL lock_timeout = '10s'"))
    session.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _PARTITION_LOCK})


def ensure_metric_partitions(session, now: datetime, days_ahead: int = 2) -> list[str]:
    """Daily partitions from the retention cutoff to days_ahead, filled from DEFAULT and from the old monthly ones.

    Every table name interpolated below is either built here from a datetime or matched by _DAILY/_MONTHLY.
    """
    cutoff = _metric_cutoff(now)
    monthly = [name for name in _metric_tables(session) if _MONTHLY.fullmatch(name)]
    columns = ", ".join(session.execute(text(
        "SELECT quote_ident(attname) FROM pg_attribute WHERE attrelid = 'metric_snapshots'::regclass "
        "AND attnum > 0 AND NOT attisdropped ORDER BY attnum"
    )).scalars())
    session.rollback()

    # 1. Detach each monthly partition under a short lock; its rows come back in step 3.
    for name in monthly:
        _partition_lock(session)
        if _metric_tables(session).get(name):
            session.execute(text("LOCK TABLE metric_snapshots IN ACCESS EXCLUSIVE MODE"))
            session.execute(text(f"ALTER TABLE metric_snapshots DETACH PARTITION {name}"))
        session.commit()

    # 2. One transaction per day keeps the exclusive lock short; only DEFAULT rows of that day move under it.
    created: list[str] = []
    day, last = _day_start(cutoff), _day_start(now) + timedelta(days=days_ahead)
    while day <= last:
        end = day + timedelta(days=1)
        name = f"metric_snapshots_d{day:%Y%m%d}"
        _partition_lock(session)
        if session.execute(text("SELECT to_regclass(:name)"), {"name": name}).scalar() is None:
            session.execute(text("LOCK TABLE metric_snapshots IN ACCESS EXCLUSIVE MODE"))
            session.execute(text(f"CREATE TABLE {name} (LIKE metric_snapshots INCLUDING DEFAULTS INCLUDING CONSTRAINTS)"))
            session.execute(text(
                f"WITH moved AS (DELETE FROM metric_snapshots_default WHERE collected_at >= '{day.isoformat()}' "
                f"AND collected_at < '{end.isoformat()}' RETURNING {columns}) INSERT INTO {name} ({columns}) SELECT {columns} FROM moved"
            ))
            session.execute(text(
                f"ALTER TABLE metric_snapshots ATTACH PARTITION {name} FOR VALUES FROM ('{day.isoformat()}') TO ('{end.isoformat()}')"
            ))
            created.append(name)
        session.commit()
        day = end

    # 3. Rows still inside retention go back through the parent into their daily partition. No table lock:
    #    polling keeps writing while a big month is copied.
    for name in monthly:
        _partition_lock(session)
        if session.execute(text("SELECT to_regclass(:name)"), {"name": name}).scalar() is not None:
            session.execute(text(
                f"INSERT INTO metric_snapshots ({columns}) SELECT {columns} FROM {name} WHERE collected_at >= :cutoff"
            ), {"cutoff": cutoff})
            session.execute(text(f"DROP TABLE {name}"))
        session.commit()
    return created


def drop_expired_metric_partitions(session, now: datetime) -> list[str]:
    """Drop each daily partition wholly older than the retention, instead of deleting millions of rows."""
    cutoff = _metric_cutoff(now)
    expired = sorted(
        name for name, attached in _metric_tables(session).items()
        if attached and (match := _DAILY.fullmatch(name))
        and datetime.strptime(match[1], "%Y%m%d").replace(tzinfo=timezone.utc) + timedelta(days=1) <= cutoff
    )
    session.rollback()
    for name in expired:
        _partition_lock(session)
        session.execute(text(f"DROP TABLE IF EXISTS {name}"))
        session.commit()
    # The safety net holds only rows no partition was ready for.
    session.execute(text("DELETE FROM metric_snapshots_default WHERE collected_at < :cutoff"), {"cutoff": cutoff})
    session.commit()
    return expired


@celery_app.task(name="workers.maintenance_tasks.refresh_threat_feeds")
def refresh_threat_feeds():
    return {**refresh_feeds(), "detection_rules": refresh_rules(), "geoip": geoip.refresh()}


# The first run after an upgrade copies whole months of samples, far past the default task time limit.
@celery_app.task(name="workers.maintenance_tasks.create_metric_partitions", soft_time_limit=3600, time_limit=3660)
def create_metric_partitions():
    """Hourly: the next days' partitions exist, and expired days leave by DROP."""
    now = datetime.now(timezone.utc)
    with get_sync_session() as session:
        # First, so a slow or failing copy below never stops old days leaving and the disk filling.
        dropped = drop_expired_metric_partitions(session, now)
        created = ensure_metric_partitions(session, now)
    if created or dropped:
        logger.info("Metric partitions created: %s; dropped: %s", ", ".join(created) or "none", ", ".join(dropped) or "none")
    return {"created": created, "dropped": dropped}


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
# Reaped without a heartbeat, or rolled back by the chain errback after the pool child died.
CRASH_EXIT_CODES = ("STALE_RUN", "137 (SIGKILL / OOM)")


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
                PcapAnalysisRuns.evidence_id == evidence_id, PcapAnalysisRuns.exit_code.in_(CRASH_EXIT_CODES)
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


def _carved_bytes(session) -> dict[int, int]:
    """Bytes of carved files still stored, per capture: they live in the same store and count against its limit."""
    stored = (  # identical files share one stored copy
        select(PcapArtifacts.evidence_id, func.max(PcapArtifacts.size_bytes).label("size_bytes"))
        .where(PcapArtifacts.storage_key.is_not(None)).group_by(PcapArtifacts.evidence_id, PcapArtifacts.storage_key)
    ).subquery()
    return dict(session.execute(
        select(stored.c.evidence_id, func.sum(stored.c.size_bytes)).group_by(stored.c.evidence_id)
    ).all())


def _mark_evicted(session, rows: list[InvestigationEvidence], reasons: dict[int, str]) -> list[Path]:
    """Mark captures and their carved files gone. Returns the files to delete once this is committed."""
    root = settings.PCAP_STORAGE_DIR
    to_unlink: list[Path] = []
    for row in rows:
        if path := _evidence_file(root, row.storage_key):
            to_unlink.append(path)
        row.storage_key, row.status, row.error_message = None, "unavailable", reasons[row.id]
    if reasons:
        # Files carved from an evicted capture are evidence too and go with it.
        for artifact in session.execute(
            select(PcapArtifacts).where(PcapArtifacts.evidence_id.in_(reasons), PcapArtifacts.storage_key.is_not(None))
        ).scalars():
            if path := _evidence_file(root, artifact.storage_key):
                to_unlink.append(path)
            artifact.storage_key, artifact.extraction_error = None, reasons[artifact.evidence_id]
        session.flush()
    return to_unlink


def remove_files(paths: list[Path]) -> int:
    removed = 0
    for path in paths:
        try:
            path.unlink(missing_ok=True)
            removed += 1
        except OSError:
            logger.warning("Could not remove expired PCAP file %s; the orphan sweep will retry", path, exc_info=True)
    return removed


# A full store is emptied to this share of its limit, so the next captures do not each evict one more.
_EVICT_DOWN_TO = 0.9


def make_room(session, reserve_bytes: int, keep_id: int | None = None) -> list[Path] | None:
    """Fit a new capture under the storage limit, removing the oldest stored captures if needed.

    Call under the storage advisory lock. Returns the files to delete after the caller commits,
    or None when even removing every stored capture would not make room (nothing is changed then).
    """
    limit = settings.PCAP_EVIDENCE_STORAGE_LIMIT_GB * 1024**3
    used = session.execute(
        # A transfer in flight has no size yet; its manifest size is what it will take.
        select(func.coalesce(func.sum(
            func.coalesce(InvestigationEvidence.size_bytes, InvestigationEvidence.collector_size_bytes, 0)
        ), 0)).where(InvestigationEvidence.status.in_(("complete", "uploading")), InvestigationEvidence.id != keep_id)
    ).scalar_one()
    carved = _carved_bytes(session)
    used += sum(carved.values())
    if used + reserve_bytes <= limit:
        return []
    oldest = session.execute(
        select(InvestigationEvidence)
        .where(InvestigationEvidence.status == "complete", InvestigationEvidence.storage_key.is_not(None))
        .order_by(InvestigationEvidence.uploaded_at.asc().nullsfirst(), InvestigationEvidence.id.asc())
    ).scalars()
    evict: list[InvestigationEvidence] = []
    for row in oldest:
        if used + reserve_bytes <= limit * _EVICT_DOWN_TO:
            break
        evict.append(row)
        used -= (row.size_bytes or 0) + carved.get(row.id, 0)
    if used + reserve_bytes > limit:
        return None
    logger.warning("Evidence store full: removing %d oldest capture(s) to keep a new one (ids %s)",
                   len(evict), [row.id for row in evict[:10]])
    reason = "PCAP evidence was removed to make room for newer captures within the configured storage limit."
    return _mark_evicted(session, evict, {row.id: reason for row in evict})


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
    carved = _carved_bytes(session)
    sizes: dict[int, int] = {}
    total = 0
    for row in rows:
        path = _evidence_file(root, row.storage_key)
        size = (path.stat().st_size if path and path.is_file() else 0) + carved.get(row.id, 0)
        sizes[row.id] = size
        total += size

    evicted: dict[int, str] = {}
    # A row that says "complete" for a file that is gone is a lie the screen and the API keep repeating. Only when some file is still
    # found: if none is, the volume is more likely unmounted or empty than every capture lost, and the history must not be rewritten for that.
    lost = [row for row in rows if not ((path := _evidence_file(root, row.storage_key)) and path.is_file())]
    if len(lost) < len(rows):
        for row in lost:
            evicted[row.id] = "The stored PCAP file is missing from storage, so this capture can no longer be analysed or downloaded."
            total -= sizes[row.id]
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
    referenced = {path for row in rows if row.id not in evicted and (path := _evidence_file(root, row.storage_key))}
    to_unlink = _mark_evicted(session, [row for row in rows if row.id in evicted], evicted)
    session.commit()
    removed = remove_files(to_unlink)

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


# shortcut: a fixed half year for alert and anomaly history and finished investigations; make it a setting if asked.
EVENT_RETENTION_DAYS = 180


def _prune_alert_history(session, cutoff: datetime) -> int:
    """Old alert transitions, except each series' latest row: that row is the alert's current state, firing or not."""
    latest = select(
        AlertEvent.id,
        func.row_number().over(
            partition_by=(AlertEvent.node_id, AlertEvent.alert_name, AlertEvent.chart),
            order_by=(AlertEvent.received_at.desc(), AlertEvent.id.desc()),
        ).label("rank"),
    ).subquery()
    current = select(latest.c.id).where(latest.c.rank == 1)
    return session.execute(
        delete(AlertEvent).where(AlertEvent.received_at < cutoff, AlertEvent.id.not_in(current))
    ).rowcount


def _prune_investigations(session, cutoff: datetime) -> int:
    """Finished investigations nobody has touched: no case status, owner, tag, note or pin. A host's workspace holds its
    uploads and is never removed."""
    finished_at = func.coalesce(AgentInvestigation.completed_at, AgentInvestigation.started_at, AgentInvestigation.queued_at)
    return session.execute(delete(AgentInvestigation).where(
        AgentInvestigation.status.in_(("complete", "failed", "cancelled")),
        AgentInvestigation.is_workspace.is_(False),
        AgentInvestigation.case_status == "new",
        AgentInvestigation.assignee.is_(None),
        func.jsonb_array_length(AgentInvestigation.tags) == 0,
        ~select(InvestigationComment.id).where(InvestigationComment.investigation_id == AgentInvestigation.id).exists(),
        ~select(InvestigationPin.id).where(InvestigationPin.investigation_id == AgentInvestigation.id).exists(),
        finished_at < cutoff,
    )).rowcount


@celery_app.task(bind=True)
def prune_old_snapshots(self):
    """Prune host logs, audit rows, PCAP evidence, analysis rows and old events. Metric rows leave by partition DROP
    (create_metric_partitions). Each step has its own transaction, so one failing cannot undo the others."""
    now = datetime.now(timezone.utc)
    log_cutoff = now - timedelta(days=settings.LOG_RETENTION_DAYS)
    event_cutoff = now - timedelta(days=EVENT_RETENTION_DAYS)

    def logs(session):
        return session.execute(delete(LogEvent).where(LogEvent.event_at < log_cutoff)).rowcount

    def audit_rows(session):
        return session.execute(delete(AuditLog).where(AuditLog.at < now - timedelta(days=settings.AUDIT_RETENTION_DAYS))).rowcount

    def expired_analysis(session):
        # Results describe a file that is gone; the evidence row stays and says why.
        gone = select(InvestigationEvidence.id).where(InvestigationEvidence.status == "unavailable")
        return session.execute(delete(PcapAnalysisRuns).where(PcapAnalysisRuns.evidence_id.in_(gone))).rowcount

    def anomalies(session):
        return session.execute(delete(AnomalyEvent).where(AnomalyEvent.detected_at < event_cutoff)).rowcount

    results, failed = {}, None
    for name, step in (("log events", logs), ("audit log rows", audit_rows),
                       ("expired and orphaned PCAP files", lambda session: _prune_pcap_evidence(session, now)),
                       ("analysis of expired captures", expired_analysis),
                       ("alert history", lambda session: _prune_alert_history(session, event_cutoff)),
                       ("anomaly events", anomalies),
                       ("finished investigations", lambda session: _prune_investigations(session, event_cutoff))):
        try:
            with get_sync_session() as session:
                results[name] = step(session)
                session.commit()
        except Exception as exc:
            logger.exception("Pruning %s failed", name)
            failed = failed or exc
    logger.info("Pruned %s (log cutoff %s, event cutoff %s).", results, log_cutoff, event_cutoff)
    if failed:
        raise failed  # the task shows as failed in Celery instead of passing silently
