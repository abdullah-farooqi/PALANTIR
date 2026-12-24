import logging
import math
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from core.config import settings
from integrations.agent.client import AgentCollectorClient
from integrations.agent.pcap_contract import validate_pcap_snapshot
from models.alert import AlertEvent
from models.anomaly import AnomalyEvent
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode

logger = logging.getLogger(__name__)

# Waits before retrying a failed alert snapshot: 44 minutes in total, inside the hour a host keeps.
SNAPSHOT_RETRY_SECONDS = (60, 180, 600, 1800)


async def _maybe_await(value):
    return await value if hasattr(value, "__await__") else value


async def _execute(session, statement):
    return await _maybe_await(session.execute(statement))


def _enqueue(investigation_id: int, job_id: str) -> None:
    # Import locally to avoid a Celery task/service import cycle.
    from workers.investigation_tasks import run_investigation

    run_investigation.apply_async(args=[investigation_id], task_id=job_id)


async def host_workspace(session, node_id: int) -> AgentInvestigation:
    """The internal record that owns captures taken by hand for a host, created on first use."""
    lookup = select(AgentInvestigation).where(AgentInvestigation.node_id == node_id, AgentInvestigation.is_workspace.is_(True))
    row = (await _execute(session, lookup)).scalar_one_or_none()
    if row is not None:
        return row
    now = datetime.now(timezone.utc)
    row = AgentInvestigation(
        node_id=node_id, queued_at=now, started_at=now, completed_at=now, trigger_type="manual", status="complete",
        progress=100, summary="Network evidence taken for this host by hand.", is_workspace=True,
    )
    session.add(row)
    try:
        await _maybe_await(session.commit())
    except IntegrityError:  # another request created it first
        await _maybe_await(session.rollback())
        row = (await _execute(session, lookup)).scalar_one()
    return row


async def enqueue_investigation_async(
    session,
    *,
    node_id: int,
    trigger_type: str,
    trigger_id: int | None,
) -> tuple[AgentInvestigation, bool]:
    now = datetime.now(timezone.utc)
    job_id = str(uuid4())
    investigation = AgentInvestigation(
        node_id=node_id,
        job_id=job_id,
        queued_at=now,
        trigger_type=trigger_type,
        trigger_id=trigger_id,
        status="queued",
        progress=0,
    )
    session.add(investigation)
    await _maybe_await(session.flush())
    await _maybe_await(session.commit())
    try:
        _enqueue(investigation.id, job_id)
    except Exception:
        await _maybe_await(session.rollback())
        stored = (await _execute(session,
            select(AgentInvestigation).where(AgentInvestigation.id == investigation.id)
        )).scalar_one_or_none()
        if stored is None:
            raise
        stored.status = "failed"
        stored.completed_at = datetime.now(timezone.utc)
        stored.error_code = "dispatch_failed"
        stored.error_message = "The investigation could not be submitted to the worker queue."
        stored.summary = stored.error_message
        await _maybe_await(session.commit())
        return stored, False

    linked = False
    if trigger_type == "alert" and trigger_id is not None:
        event = (await _execute(session, select(AlertEvent).where(
            AlertEvent.id == trigger_id, AlertEvent.node_id == node_id
        ))).scalar_one_or_none()
        if event is not None:
            event.investigation_id = investigation.id
            linked = True
    elif trigger_type == "anomaly" and trigger_id is not None:
        event = (await _execute(session, select(AnomalyEvent).where(
            AnomalyEvent.id == trigger_id, AnomalyEvent.node_id == node_id
        ))).scalar_one_or_none()
        if event is not None:
            event.investigation_id = investigation.id
            linked = True
    try:
        if linked:
            await _maybe_await(session.commit())
        await _maybe_await(session.refresh(investigation))
    except Exception:
        await _maybe_await(session.rollback())
        logger.exception("Investigation %s was queued but its event link could not be saved", investigation.id)
    return investigation, True


async def _enqueue_pcap_transfer(evidence_id: int) -> bool:
    try:
        from workers.pcap_tasks import transfer_pcap_artifact

        transfer_pcap_artifact.apply_async(
            args=[evidence_id],
            task_id=f"pcap-evidence-{evidence_id}",
        )
        return True
    except Exception:
        logger.exception("Could not enqueue PCAP evidence transfer %s", evidence_id)
        return False


async def _record_pcap_snapshot(
    session,
    *,
    node_id: int,
    investigation_id: int,
    trigger_type: str,
    snapshot: Any,
    client: AgentCollectorClient,
    alert_event_id: int | None = None,
) -> int:
    """Validate and persist a complete manifest before scheduling any file transfer."""
    raw_snapshot_id = snapshot.get("snapshot_id") if isinstance(snapshot, dict) else None
    valid_snapshot_id = (
        raw_snapshot_id
        if isinstance(raw_snapshot_id, str) and len(raw_snapshot_id) == 32
        and all(char in "0123456789abcdef" for char in raw_snapshot_id)
        else None
    )
    try:
        manifest = validate_pcap_snapshot(snapshot, trigger_type)
    except Exception:
        logger.warning("Collector returned an invalid PCAP snapshot manifest for investigation %s", investigation_id, exc_info=True)
        session.add(InvestigationEvidence(
            investigation_id=investigation_id,
            alert_event_id=alert_event_id,
            node_id=node_id,
            evidence_type="pcap_collection",
            capture_snapshot_id=valid_snapshot_id,
            capture_trigger_type=trigger_type,
            captured_at=datetime.now(timezone.utc),
            status="failed",
            error_message="Collector returned an invalid PCAP snapshot manifest.",
        ))
        await _maybe_await(session.commit())
        if valid_snapshot_id:
            try:
                await client.release_pcap_snapshot(valid_snapshot_id)
            except Exception:
                logger.warning("Could not release invalid PCAP snapshot %s", valid_snapshot_id, exc_info=True)
        return 0

    snapshot_id = manifest.snapshot_id
    if not manifest.files:
        session.add(InvestigationEvidence(
            investigation_id=investigation_id,
            alert_event_id=alert_event_id,
            node_id=node_id,
            evidence_type="pcap_collection",
            capture_snapshot_id=snapshot_id,
            capture_snapshot_created_at=manifest.created_at,
            capture_trigger_type=trigger_type,
            captured_at=datetime.now(timezone.utc),
            status="unavailable",
            error_message="The collector snapshot contained no finalized PCAP files.",
        ))
        await _maybe_await(session.commit())
        try:
            await client.release_pcap_snapshot(snapshot_id)
        except Exception:
            logger.warning("Could not release empty PCAP snapshot %s", snapshot_id, exc_info=True)
        return 0

    evidence_rows: list[InvestigationEvidence] = []
    for item in manifest.files:
        existing = (await _execute(session, select(InvestigationEvidence).where(
            InvestigationEvidence.investigation_id == investigation_id,
            InvestigationEvidence.collector_file_id == item.file_id,
        ))).scalar_one_or_none()
        if existing is not None:
            continue
        filename = item.filename or item.file_id + {
            "none": "", "gzip": ".gz", "zstd": ".zst",
        }[item.compression]
        evidence = InvestigationEvidence(
            investigation_id=investigation_id,
            alert_event_id=alert_event_id,
            node_id=node_id,
            evidence_type="pcap_collection",
            capture_snapshot_id=snapshot_id,
            capture_snapshot_created_at=manifest.created_at,
            capture_trigger_type=trigger_type,
            collector_file_id=item.file_id,
            file_name=filename[:512],
            collector_size_bytes=item.size_bytes,
            original_size_bytes=item.original_size_bytes,
            capture_interface=item.interface,
            snaplen=item.snaplen,
            packet_count=item.packet_count,
            capture_started_at=item.capture_started_at,
            capture_finished_at=item.capture_finished_at,
            duration_seconds=item.duration_seconds,
            captured_at=datetime.now(timezone.utc),
            compression=item.compression,
            capture_trim=item.trim.model_dump() if item.trim else None,
            capture_dropped_packets=item.dropped_packets,
            collector_sha256=item.sha256,
            hash_status=item.hash_status,
            status="queued",
        )
        session.add(evidence)
        evidence_rows.append(evidence)

    if not evidence_rows:
        try:
            await client.release_pcap_snapshot(snapshot_id)
        except Exception:
            logger.warning("Could not release duplicate PCAP snapshot %s", snapshot_id, exc_info=True)
        return 0

    await _maybe_await(session.flush())
    evidence_ids = [row.id for row in evidence_rows]
    await _maybe_await(session.commit())

    queued = 0
    for evidence_id in evidence_ids:
        if await _enqueue_pcap_transfer(evidence_id):
            queued += 1
            continue
        row = (await _execute(session, select(InvestigationEvidence).where(InvestigationEvidence.id == evidence_id))).scalar_one_or_none()
        if row is not None:
            row.status = "failed"
            row.error_message = "PCAP transfer could not be submitted to the worker queue."
    await _maybe_await(session.commit())  # failed rows keep the host's copy so Retry has something to fetch
    return queued


async def request_pcap_evidence_for_investigation(
    session,
    *,
    node_id: int,
    investigation_id: int,
    trigger_type: str = "manual",
    alert_event_id: int | None = None,
    window_seconds: int | None = None,
) -> int:
    """Take a collector snapshot, retain its validated manifest, and queue transfers."""
    queued, _error = await _snapshot_evidence(
        session, node_id=node_id, investigation_id=investigation_id, trigger_type=trigger_type,
        alert_event_id=alert_event_id, window_seconds=window_seconds,
    )
    return queued


async def _snapshot_evidence(
    session,
    *,
    node_id: int,
    investigation_id: int,
    trigger_type: str,
    alert_event_id: int | None,
    window_seconds: int | None,
) -> tuple[int, str | None]:
    """Return (files queued, error). An error means the collector could not be asked and may answer later."""
    node = (await _execute(session, select(MonitoredNode).where(MonitoredNode.id == node_id))).scalar_one_or_none()
    features = (node.capabilities or {}).get("features") if node is not None and isinstance(node.capabilities, dict) else None
    capture = next((f for f in features or [] if isinstance(f, dict) and f.get("name") == "packet_capture"), {})
    reason = None
    if node is None or not node.collector_url:
        reason = "The affected node has no active collector URL."
    elif node.collector_url.startswith("stream://"):
        reason = "This host connects out to the master, so the master cannot ask it for a capture. That needs the relay, which is not available yet."
    elif capture.get("status") == "unavailable":
        # Asking, and retrying for half an hour, cannot succeed until the host records again.
        problem = (capture.get("details") or {}).get("last_error") or capture.get("reason")
        reason = "Packet capture is not running on this host" + (f": {str(problem)[:200]}" if problem else ".")
    if reason:
        session.add(InvestigationEvidence(
            investigation_id=investigation_id,
            alert_event_id=alert_event_id,
            node_id=node_id,
            evidence_type="pcap_collection",
            capture_trigger_type=trigger_type,
            captured_at=datetime.now(timezone.utc),
            status="unavailable",
            error_message=reason,
        ))
        await _maybe_await(session.commit())
        return 0, None

    client = AgentCollectorClient(node.collector_url, timeout=min(settings.PCAP_TRANSFER_TIMEOUT_SECONDS, 30.0), token=node.agent_token)
    try:
        snapshot = await client.create_pcap_snapshot(trigger_type=trigger_type, window_seconds=window_seconds)
    except Exception as exc:
        logger.warning("Could not snapshot PCAP evidence for investigation %s: %s", investigation_id, exc)
        error = f"Collector snapshot failed: {str(exc)[:400]}"
        session.add(InvestigationEvidence(
            investigation_id=investigation_id,
            alert_event_id=alert_event_id,
            node_id=node_id,
            evidence_type="pcap_collection",
            capture_trigger_type=trigger_type,
            captured_at=datetime.now(timezone.utc),
            status="failed",
            error_message=error,
        ))
        await _maybe_await(session.commit())
        return 0, error
    return await _record_pcap_snapshot(
        session,
        node_id=node_id,
        investigation_id=investigation_id,
        trigger_type=trigger_type,
        snapshot=snapshot,
        client=client,
        alert_event_id=alert_event_id,
    ), None


def _schedule_alert_snapshot(job: dict[str, Any], countdown: int) -> bool:
    try:
        from workers.pcap_tasks import capture_alert_snapshot

        capture_alert_snapshot.apply_async(kwargs=job, countdown=countdown)
        return True
    except Exception:
        logger.exception("Could not schedule an alert snapshot for investigation %s", job["investigation_id"])
        return False


async def _history_start(session, node_id: int, now: float) -> float:
    """As far back as the host is set to keep; a host without its own setting uses the default."""
    kept = (await _execute(session, select(MonitoredNode.pcap_history_minutes).where(MonitoredNode.id == node_id))).scalar_one_or_none()
    return now - (kept or settings.PCAP_ALERT_HISTORY_MINUTES) * 60


async def queue_trigger_capture(
    session, *, node_id: int, investigation_id: int, trigger_type: str, alert_event_id: int | None = None,
) -> bool:
    """Hand an alert or anomaly capture to the snapshot worker: the host can take minutes to answer, longer than a poll."""
    job = {"node_id": node_id, "investigation_id": investigation_id, "trigger_type": trigger_type,
           "alert_event_id": alert_event_id, "since": await _history_start(session, node_id, time.time())}
    if _schedule_alert_snapshot(job, 0):
        return True
    session.add(InvestigationEvidence(
        investigation_id=investigation_id,
        alert_event_id=alert_event_id,
        node_id=node_id,
        evidence_type="pcap_collection",
        capture_trigger_type=trigger_type,
        captured_at=datetime.now(timezone.utc),
        status="failed",
        error_message="The capture could not be submitted to the worker queue.",
    ))
    await _maybe_await(session.commit())
    return False


async def capture_trigger_evidence(
    session,
    *,
    node_id: int,
    investigation_id: int,
    trigger_type: str,
    alert_event_id: int | None = None,
    since: float | None = None,
    followup: bool = False,
    attempt: int = 0,
) -> int:
    """Fetch a host's history for an alert or anomaly, then what happened just after it.

    ``since`` (Unix time) stays fixed across retries, so a late retry still starts at
    the same moment. The host can only supply what it has not yet deleted.
    """
    now = time.time()
    if since is None:
        since = await _history_start(session, node_id, now)
    # Drop the notes left by earlier failed attempts; this attempt records its own result.
    stale = (await _execute(session, select(InvestigationEvidence).where(
        InvestigationEvidence.investigation_id == investigation_id,
        InvestigationEvidence.capture_trigger_type == trigger_type,
        InvestigationEvidence.status == "failed",
        InvestigationEvidence.collector_file_id.is_(None),
    ))).scalars().all() if attempt else []
    for row in stale:
        await _maybe_await(session.delete(row))

    queued, error = await _snapshot_evidence(
        session, node_id=node_id, investigation_id=investigation_id, trigger_type=trigger_type,
        alert_event_id=alert_event_id, window_seconds=math.ceil(now - since),
    )
    job = {"node_id": node_id, "investigation_id": investigation_id, "trigger_type": trigger_type,
           "alert_event_id": alert_event_id}
    if error is not None:
        delay = SNAPSHOT_RETRY_SECONDS[attempt] if attempt < len(SNAPSHOT_RETRY_SECONDS) else None
        scheduled = delay is not None and _schedule_alert_snapshot(
            {**job, "since": since, "followup": followup, "attempt": attempt + 1}, delay)
        note = (f" Trying again in {delay // 60} min." if scheduled
                else f" Gave up after {attempt + 1} attempts.")
        row = (await _execute(session, select(InvestigationEvidence).where(
            InvestigationEvidence.investigation_id == investigation_id,
            InvestigationEvidence.error_message == error,
        ).order_by(InvestigationEvidence.id.desc()).limit(1))).scalar_one_or_none()
        if row is not None:
            row.error_message = error + note
            await _maybe_await(session.commit())
    elif queued and not followup and attempt == 0 and settings.PCAP_FOLLOWUP_SECONDS:
        # A late first success already includes the aftermath, so only a prompt one needs a second look.
        _schedule_alert_snapshot({**job, "since": now - 30, "followup": True, "attempt": 0},
                                 settings.PCAP_FOLLOWUP_SECONDS)
    return queued


async def repeated_alert(session, event: AlertEvent) -> AlertEvent | None:
    """The same alert raised at the same level on this host within the cooldown, if any.

    Clear events in between do not count: a value hovering at a threshold would otherwise
    start a new investigation and capture every time it crossed.
    """
    if settings.PCAP_ALERT_COOLDOWN_SECONDS <= 0 or event.received_at is None:
        return None
    return (await _execute(session, select(AlertEvent).where(
        AlertEvent.node_id == event.node_id,
        AlertEvent.alert_name == event.alert_name,
        AlertEvent.chart == event.chart,
        AlertEvent.status == event.status,
        AlertEvent.id != event.id,
        # One whose investigation never started (queue down) must not swallow the next episode.
        AlertEvent.investigation_id.is_not(None),
        AlertEvent.received_at <= event.received_at,
        AlertEvent.received_at > event.received_at - timedelta(seconds=settings.PCAP_ALERT_COOLDOWN_SECONDS),
    ).order_by(AlertEvent.received_at.desc(), AlertEvent.id.desc()).limit(1))).scalar_one_or_none()
