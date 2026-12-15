import asyncio
import subprocess
import hashlib
import ipaddress
import logging
import re
from datetime import datetime, timezone
from pathlib import Path as FilePath
from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import inspect as sa_inspect, String, and_, cast, false, func, not_, or_, select
from sqlalchemy.orm import selectinload
from sqlalchemy.ext.asyncio import AsyncSession
from core.database import get_session
from core.config import settings
from core.api_auth import require_admin, require_analyst, require_operator, require_read
from core.security import redact_sensitive_message
from core.cursors import decode_cursor, encode_cursor
from urllib.parse import urlparse
from models.alert import AlertEvent
from models.anomaly import AnomalyEvent
from models.investigation import AgentInvestigation, InvestigationComment, InvestigationPin
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode
from models.pcap_analysis import (
    PcapAnalysisRuns,
    PcapArtifacts,
    PcapCveMatches,
    PcapFlows,
    PcapIocs,
    PcapIocAllowlist,
    PcapSeverityScores,
    TcpSessions,
    PcapDetections,
)
from core.storage import compression_for_path, get_storage_backend, validate_pcap_magic
from workers.pcap import stream_view
from workers.pcap.capture import open_decompressed_pcap
from workers.pcap.detections import is_ioc_allowlisted
from workers.pcap_pipeline import start_pcap_analysis
from services.nodes import NodeService
from services.investigations import enqueue_investigation_async
from services.investigations import host_workspace, request_pcap_evidence_for_investigation
from services.investigations import _enqueue_pcap_transfer
from services.timeline import build_timeline, timeline_for
from services.pcap_report_pdf import build_investigation_pdf
from services import connection_names, geoip, pcap_views

router = APIRouter(prefix="/investigations", tags=["Investigations"])
logger = logging.getLogger(__name__)


class InvestigationCreateRequest(BaseModel):
    node_id: int = Field(..., ge=1, description="Monitored node ID")
    trigger_type: str = Field(default="manual", pattern=r"^(manual|alert|anomaly)$")
    trigger_id: Optional[int] = Field(default=None, ge=1)

    model_config = {"extra": "forbid"}

    @model_validator(mode="after")
    def validate_trigger_reference(self):
        if self.trigger_type == "manual" and self.trigger_id is not None:
            raise ValueError("Manual investigations cannot include trigger_id")
        if self.trigger_type in {"alert", "anomaly"} and self.trigger_id is None:
            raise ValueError("Alert and anomaly investigations require trigger_id")
        return self


class InvestigationResponse(BaseModel):
    id: int
    node_id: int
    node_hostname: Optional[str] = None
    node_ip: Optional[str] = None
    job_id: Optional[str] = None
    queued_at: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    trigger_type: str
    trigger_id: Optional[int] = None
    status: str
    progress: int = 0
    queue_delay_ms: Optional[int] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    summary: Optional[str] = None
    raw_output: Optional[Any] = None
    evidence_count: int = 0
    case_status: str = "new"
    assignee: Optional[str] = None
    tags: List[str] = []


class InvestigationEvidenceItem(BaseModel):
    file_id: int
    evidence_type: str
    collector_file_id: Optional[str] = None
    filename: Optional[str] = None
    size_bytes: Optional[int] = None
    collector_size_bytes: Optional[int] = None
    original_size_bytes: Optional[int] = None
    duration_seconds: Optional[int] = None
    capture_started_at: Optional[str] = None
    capture_finished_at: Optional[str] = None
    captured_at: Optional[str] = None
    snapshot_created_at: Optional[str] = None
    uploaded_at: Optional[str] = None
    capture_trigger_type: Optional[str] = None
    capture_interface: Optional[str] = None
    snaplen: Optional[int] = None
    packet_count: Optional[int] = None
    compression: Optional[str] = None
    sha256: Optional[str] = None
    collector_sha256: Optional[str] = None
    hash_status: Optional[str] = None
    status: str
    transfer_status: str
    download_available: bool
    retry_available: bool
    error_message: Optional[str] = None
    analysis_status: str = "not_started"
    analysis_run_id: Optional[str] = None
    analysis_current_step: Optional[str] = None
    analysis_error_message: Optional[str] = None
    # Present when older traffic was cut to fit the host's history (per-connection totals omitted here).
    trim: Optional[Dict[str, Any]] = None
    dropped_packets: Optional[int] = None
    # One snapshot reaches the master as several files. "combined" is the one merged capture that is analysed;
    # the others are its parts. snapshot_files counts the parts, so a lone file reads as 1.
    snapshot_id: Optional[str] = None
    # Which investigation the file was taken for. "host" means it was taken by hand, for the host alone.
    investigation_id: Optional[int] = None
    origin: Optional[str] = None
    combined: bool = False
    part_of_combined: bool = False
    snapshot_files: int = 1


class InvestigationEvidenceResponse(BaseModel):
    schema_version: int = 1
    investigation_id: int
    items: list[InvestigationEvidenceItem]


def _nullable_float(value: Any) -> float | None:
    return float(value) if value is not None else None


def _format_bytes(num: int | float | None) -> str:
    """Decimal units with the dashboard's precision, so one file reads the same size everywhere."""
    if num is None:
        return "—"
    n = float(num)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(n) < 1000.0:
            if unit == "B":
                return f"{round(n)} B"
            digits = 0 if abs(n) >= 100 else 1 if abs(n) >= 10 else 2
            return f"{n:.{digits}f} {unit}"
        n /= 1000.0
    return f"{n:.1f} PB"


def _safe_evidence_filename(value: str | None) -> str | None:
    if not value:
        return None
    name = value.replace("\\", "/").rsplit("/", 1)[-1]
    return name if name not in {"", ".", ".."} else None


def _safe_evidence_error(value: str | None) -> str | None:
    return redact_sensitive_message(value)


def _serialize(row: AgentInvestigation) -> dict[str, Any]:
    status_value = row.status
    summary = row.summary
    if status_value == "running" and not row.job_id:
        status_value = "failed"
    # Reading an unloaded relation would query inside async code, so only use it when the query loaded it.
    node = row.node if "node" in sa_inspect(row).dict else None
    hostname = node.hostname if node else None
    node_ip = None
    if node and node.collector_url:
        try:
            parsed = urlparse(node.collector_url)
            node_ip = parsed.hostname
        except Exception:
            node_ip = None
    return {
        "id": row.id,
        "node_id": row.node_id,
        "node_hostname": hostname,
        "node_ip": node_ip,
        "job_id": row.job_id,
        "queued_at": row.queued_at.isoformat() if row.queued_at else None,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "trigger_type": row.trigger_type,
        "trigger_id": row.trigger_id,
        "status": status_value,
        "progress": row.progress,
        "queue_delay_ms": row.queue_delay_ms,
        "error_code": row.error_code,
        "error_message": row.error_message,
        "summary": summary,
        "raw_output": row.raw_output,
        "case_status": row.case_status,
        "assignee": row.assignee,
        "tags": row.tags or [],
    }

async def _serialize_with_evidence_counts(
    session: AsyncSession, rows: list[AgentInvestigation]
) -> list[dict[str, Any]]:
    counts: dict[int, int] = {}
    if rows:
        counts = dict((await session.execute(
            select(InvestigationEvidence.investigation_id, func.count(InvestigationEvidence.id))
            .where(InvestigationEvidence.investigation_id.in_([row.id for row in rows]))
            .group_by(InvestigationEvidence.investigation_id)
        )).all())
    return [{**_serialize(row), "evidence_count": counts.get(row.id, 0)} for row in rows]


def _resolve_evidence_path(storage_key: str) -> tuple[FilePath, FilePath]:
    root = settings.PCAP_STORAGE_DIR.resolve()
    file_path = (root / storage_key).resolve()
    try:
        file_path.relative_to(root)
    except ValueError as exc:
        raise ValueError("Evidence storage reference is outside the configured storage directory") from exc
    return root, file_path


def _evidence_download_available(row: InvestigationEvidence) -> bool:
    if row.status != "complete" or not row.storage_key:
        return False
    try:
        _root, file_path = _resolve_evidence_path(row.storage_key)
    except ValueError:
        logger.warning("Evidence %s has an invalid storage key", row.id)
        return False
    return file_path.is_file()


@router.get("", response_model=List[InvestigationResponse])
async def list_investigations(
    limit: int = Query(default=50, ge=1, le=500, description="Max investigations to retrieve"),
    session: AsyncSession = Depends(get_session),
) -> List[Dict[str, Any]]:
    stmt = (
        select(AgentInvestigation)
        .options(selectinload(AgentInvestigation.node))
        .where(AgentInvestigation.is_workspace.is_(False))
        .order_by(func.coalesce(AgentInvestigation.started_at, AgentInvestigation.queued_at).desc(), AgentInvestigation.id.desc())
        .limit(limit)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return await _serialize_with_evidence_counts(session, rows)


@router.get("/search")
async def search_investigations(
    node_id: int | None = Query(default=None, ge=1),
    status_filter: str | None = Query(
        default=None,
        alias="status",
        pattern="^(queued|running|complete|failed|cancelled)$",
    ),
    trigger_type: str | None = Query(default=None, pattern="^(manual|alert|anomaly)$"),
    has_evidence: bool | None = None,
    q: str | None = Query(default=None, max_length=100, description="Investigation number or host name"),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    cursor: str | None = None,
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    if (since is not None and since.tzinfo is None) or (until is not None and until.tzinfo is None):
        raise HTTPException(status_code=400, detail="since and until must include a timezone")
    if since and until and since >= until:
        raise HTTPException(status_code=400, detail="since must be earlier than until")
    sort_time = func.coalesce(AgentInvestigation.started_at, AgentInvestigation.queued_at)
    try:
        position = decode_cursor(cursor, {"timestamp", "id"})
        cursor_time = datetime.fromisoformat(position["timestamp"].replace("Z", "+00:00")) if position else None
        cursor_id = int(position["id"]) if position else None
        if position and (cursor_time.tzinfo is None or cursor_id <= 0):
            raise ValueError("Cursor is invalid")
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc) or "Cursor is invalid") from exc

    statement = select(AgentInvestigation).options(selectinload(AgentInvestigation.node)).where(AgentInvestigation.is_workspace.is_(False))
    if node_id is not None:
        statement = statement.where(AgentInvestigation.node_id == node_id)
    if status_filter is not None:
        statement = statement.where(AgentInvestigation.status == status_filter)
    if trigger_type is not None:
        statement = statement.where(AgentInvestigation.trigger_type == trigger_type)
    needle = re.sub(r"^(inv\s*)?#\s*", "", (q or "").strip(), flags=re.IGNORECASE)
    if needle:
        if needle.isdigit() and int(needle) < 2**31:
            statement = statement.where(AgentInvestigation.id == int(needle))
        else:
            statement = statement.where(AgentInvestigation.node_id.in_(
                select(MonitoredNode.id).where(MonitoredNode.hostname.icontains(needle, autoescape=True))
            ))
    if has_evidence is not None:
        attached = select(InvestigationEvidence.id).where(
            InvestigationEvidence.investigation_id == AgentInvestigation.id
        ).exists()
        statement = statement.where(attached if has_evidence else ~attached)
    if since is not None:
        statement = statement.where(sort_time >= since.astimezone(timezone.utc))
    if until is not None:
        statement = statement.where(sort_time < until.astimezone(timezone.utc))
    if cursor_time is not None:
        statement = statement.where(or_(
            sort_time < cursor_time,
            and_(sort_time == cursor_time, AgentInvestigation.id < cursor_id),
        ))
    statement = statement.order_by(sort_time.desc(), AgentInvestigation.id.desc()).limit(limit + 1)
    rows = (await session.execute(statement)).scalars().all()
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = None
    if has_more and page:
        last = page[-1]
        next_cursor = encode_cursor({
            "timestamp": (last.started_at or last.queued_at).isoformat(),
            "id": last.id,
        })
    return {
        "schema_version": 1,
        "filters": {"node_id": node_id, "status": status_filter, "trigger_type": trigger_type,
                    "since": since.isoformat() if since else None,
                    "until": until.isoformat() if until else None},
        "items": await _serialize_with_evidence_counts(session, page),
        "has_more": has_more,
        "next_cursor": next_cursor,
    }


@router.get("/{investigation_id}/timeline")
async def get_investigation_timeline(
    investigation_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    """What happened on the host around the alert: processes, connections, captured traffic and logs."""
    investigation = (await session.execute(
        select(AgentInvestigation).where(AgentInvestigation.id == investigation_id)
    )).scalar_one_or_none()
    if investigation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    result = await timeline_for(session, investigation)
    for event in result["events"]:  # host command lines and log text can carry credentials
        event["detail"] = redact_sensitive_message(event["detail"]) or ""
    for change in result["process_changes"]:
        change["command"] = redact_sensitive_message(change["command"]) or ""
    return result


async def _evidence_items(session: AsyncSession, condition) -> list[dict[str, Any]]:
    """The capture files matching ``condition``, each with its latest analysis and what it was taken for."""
    rows = (await session.execute(
        select(InvestigationEvidence)
        .where(condition)
        .order_by(InvestigationEvidence.captured_at.desc(), InvestigationEvidence.id.desc())
    )).scalars().all()
    evidence_ids = [row.id for row in rows]
    latest_runs: dict[int, PcapAnalysisRuns] = {}
    if evidence_ids:
        run_rows = (await session.execute(
            select(PcapAnalysisRuns)
            .where(PcapAnalysisRuns.evidence_id.in_(evidence_ids))
            .order_by(PcapAnalysisRuns.started_at.desc(), PcapAnalysisRuns.id.desc())
        )).scalars().all()
        for run in run_rows:
            latest_runs.setdefault(run.evidence_id, run)

    parts_per_snapshot: dict[str, int] = {}
    combined_snapshots: set[str] = set()
    for row in rows:
        if not row.capture_snapshot_id:
            continue
        if row.evidence_type == "pcap_snapshot":
            combined_snapshots.add(row.capture_snapshot_id)
        else:
            parts_per_snapshot[row.capture_snapshot_id] = parts_per_snapshot.get(row.capture_snapshot_id, 0) + 1
    owners = {row.id: row for row in (await session.execute(
        select(AgentInvestigation.id, AgentInvestigation.trigger_type, AgentInvestigation.is_workspace)
        .where(AgentInvestigation.id.in_({row.investigation_id for row in rows}))
    )).all()} if rows else {}
    items: list[dict[str, Any]] = []
    for row in rows:
        analysis = latest_runs.get(row.id)
        owner = owners.get(row.investigation_id)
        items.append({
            "investigation_id": row.investigation_id,
            "origin": "host" if owner is None or owner.is_workspace else owner.trigger_type,
            "snapshot_id": row.capture_snapshot_id,
            "combined": row.evidence_type == "pcap_snapshot",
            "part_of_combined": row.evidence_type != "pcap_snapshot" and row.capture_snapshot_id in combined_snapshots,
            "snapshot_files": parts_per_snapshot.get(row.capture_snapshot_id, 1) if row.capture_snapshot_id else 1,
            "file_id": row.id,
            "evidence_type": row.evidence_type,
            "uploaded_by": row.uploaded_by,
            "collector_file_id": row.collector_file_id,
            "filename": _safe_evidence_filename(row.file_name),
            "size_bytes": row.size_bytes,
            "collector_size_bytes": row.collector_size_bytes,
            "original_size_bytes": row.original_size_bytes,
            "duration_seconds": row.duration_seconds,
            "capture_started_at": row.capture_started_at.isoformat() if row.capture_started_at else None,
            "capture_finished_at": row.capture_finished_at.isoformat() if row.capture_finished_at else None,
            "captured_at": row.captured_at.isoformat() if row.captured_at else None,
            "snapshot_created_at": row.capture_snapshot_created_at.isoformat() if row.capture_snapshot_created_at else None,
            "uploaded_at": row.uploaded_at.isoformat() if row.uploaded_at else None,
            "capture_trigger_type": row.capture_trigger_type,
            "capture_interface": row.capture_interface,
            "snaplen": row.snaplen,
            "packet_count": row.packet_count,
            "compression": row.compression,
            "sha256": row.sha256,
            "collector_sha256": row.collector_sha256,
            "hash_status": row.hash_status,
            "status": row.status,
            "transfer_status": row.status,
            "download_available": _evidence_download_available(row),
            "retry_available": row.status == "failed" and bool(row.collector_file_id),
            "error_message": _safe_evidence_error(row.error_message),
            "analysis_status": analysis.status if analysis else "not_started",
            "analysis_run_id": analysis.run_id if analysis else None,
            "analysis_current_step": analysis.current_step if analysis else None,
            "analysis_error_message": _safe_evidence_error(analysis.error_message) if analysis else None,
            "trim": {k: v for k, v in row.capture_trim.items() if k != "connections"} if row.capture_trim else None,
            "dropped_packets": row.capture_dropped_packets,
        })
    return items


@router.get("/{investigation_id}/evidence", response_model=InvestigationEvidenceResponse)
async def list_investigation_evidence(
    investigation_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    investigation = (await session.execute(
        select(AgentInvestigation.id).where(AgentInvestigation.id == investigation_id)
    )).scalar_one_or_none()
    if investigation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    items = await _evidence_items(session, InvestigationEvidence.investigation_id == investigation_id)
    return {"schema_version": 1, "investigation_id": investigation_id, "items": items}


@router.post("/{investigation_id}/snapshots/{snapshot_id}/combine", status_code=status.HTTP_202_ACCEPTED)
async def combine_snapshot(
    investigation_id: int = Path(..., ge=1),
    snapshot_id: str = Path(..., pattern=r"^[0-9a-f]{32}$"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
) -> dict[str, Any]:
    """Merge a snapshot's files into one capture and analyse it once (for snapshots taken before this existed)."""
    files = (await session.execute(
        select(func.count(InvestigationEvidence.id)).where(
            InvestigationEvidence.investigation_id == investigation_id,
            InvestigationEvidence.capture_snapshot_id == snapshot_id,
            InvestigationEvidence.evidence_type != "pcap_snapshot",
        )
    )).scalar_one()
    if not files:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Snapshot not found in this investigation")
    from workers.pcap_tasks import merge_snapshot_task

    merge_snapshot_task.delay(investigation_id, snapshot_id)
    return {"status": "queued", "snapshot_id": snapshot_id, "files": files}


@router.post("/{investigation_id}/evidence/capture", status_code=status.HTTP_202_ACCEPTED)
async def capture_investigation_evidence(
    investigation_id: int = Path(..., ge=1),
    history_minutes: Optional[int] = Query(None, ge=1, le=10080, description="Default: all the history the host kept"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
) -> dict[str, Any]:
    investigation = (await session.execute(
        select(AgentInvestigation).where(AgentInvestigation.id == investigation_id)
    )).scalar_one_or_none()
    if investigation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    queued_files = await request_pcap_evidence_for_investigation(
        session,
        node_id=investigation.node_id,
        investigation_id=investigation.id,
        trigger_type="manual",
        window_seconds=history_minutes * 60 if history_minutes else None,
    )
    return {
        "status": "queued" if queued_files else "unavailable",
        "investigation_id": investigation_id,
        "queued_files": queued_files,
    }


@router.post("/{investigation_id}/evidence/{file_id}/retry", status_code=status.HTTP_202_ACCEPTED)
async def retry_investigation_evidence_transfer(
    investigation_id: int = Path(..., ge=1),
    file_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
) -> dict[str, Any]:
    row = (await session.execute(
        select(InvestigationEvidence).where(
            InvestigationEvidence.id == file_id,
            InvestigationEvidence.investigation_id == investigation_id,
        ).with_for_update()
    )).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence file not found")
    if row.status != "failed" or not row.collector_file_id:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="This evidence transfer cannot be retried")
    row.status = "queued"
    row.error_message = None
    row.upload_started_at = None
    await session.commit()
    if not await _enqueue_pcap_transfer(row.id):
        row.status = "failed"
        row.error_message = "PCAP transfer could not be submitted to the worker queue."
        await session.commit()
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=row.error_message)
    return {"status": "queued", "investigation_id": investigation_id, "file_id": file_id}


@router.get("/{investigation_id}/evidence/{file_id}/download")
async def download_pcap_evidence(
    investigation_id: int = Path(..., ge=1),
    file_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_analyst),
) -> FileResponse:
    row = (await session.execute(
        select(InvestigationEvidence).where(
            InvestigationEvidence.id == file_id,
            InvestigationEvidence.investigation_id == investigation_id,
        )
    )).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence file not found")
    if row.status != "complete" or not row.storage_key:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Evidence file is not ready for download")

    try:
        _root, file_path = _resolve_evidence_path(row.storage_key)
    except ValueError as exc:
        logger.error("Evidence %s has an invalid storage key", row.id)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Evidence storage reference is invalid") from exc
    if not file_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Stored evidence file is missing")
    download_name = _safe_evidence_filename(row.file_name) or file_path.name
    media_type = "application/zstd" if file_path.suffix == ".zst" else (
        "application/gzip" if file_path.suffix == ".gz" else "application/vnd.tcpdump.pcap"
    )
    return FileResponse(
        file_path,
        media_type=media_type,
        filename=download_name,
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


async def _add_yara_rules(session: AsyncSession, run_id: str, items: list[dict[str, Any]]) -> None:
    """Name the YARA rules that matched each listed file, so the Artifacts tab can say so."""
    digests = {item["sha256"] for item in items if item["sha256"]}
    found: dict[str, list[str]] = {}
    if digests:
        sha = PcapDetections.details["sha256"].astext
        for digest, rule in (await session.execute(select(sha, PcapDetections.signature_id).where(
                PcapDetections.run_id == run_id, PcapDetections.category == "yara_match", sha.in_(digests)))).all():
            found.setdefault(digest, []).append(rule)
    for item in items:
        item["yara_rules"] = found.get(item["sha256"], [])


def _serialize_artifact(row: PcapArtifacts) -> dict[str, Any]:
    metadata = row.metadata_json if isinstance(row.metadata_json, dict) else {}
    return {
        "id": row.id, "artifact_type": row.artifact_type,
        "session_id": row.session_id, "flow_id": row.flow_id,
        "filename": row.filename,
        "content_type": row.content_type,
        "detected_type": row.detected_type,
        "content_length": row.content_length,
        "size_bytes": row.size_bytes, "sha256": row.sha256, "md5": row.md5,
        "is_complete": row.is_complete, "extraction_error": row.extraction_error,
        "source_uri": row.source_uri or metadata.get("uri"),
        "source_protocol": row.source_protocol,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "has_file": bool(row.storage_key), "max_size_exceeded": row.max_size_exceeded,
        "metadata": row.metadata_json,
        "captured_at": row.captured_at.isoformat() if row.captured_at else None,
    }


async def _analysis_aggregates(session: AsyncSession, run_id: str) -> Any:
    """All per-run counts and sums in one round trip."""
    collectors = await pcap_views.known_collectors(session)

    def scalar(model: Any, expression: Any, *where: Any) -> Any:
        return select(expression).where(model.run_id == run_id, *where).scalar_subquery()

    def count(model: Any, *where: Any) -> Any:
        return scalar(model, func.count(model.id), *where)

    artifact_is_tls = PcapArtifacts.artifact_type.like("tls%")
    # Matches the default view of the HTTP tab, which hides PALANTIR's own sessions.
    not_local = or_(
        PcapArtifacts.session_id.is_(None),
        PcapArtifacts.session_id.not_in(pcap_views.internal_session_ids(run_id, collectors)),
    )
    return (await session.execute(select(
        count(PcapFlows).label("flows"),
        count(PcapFlows, PcapFlows.protocol == "tcp").label("flow_tcp"),
        count(PcapFlows, PcapFlows.protocol == "udp").label("flow_udp"),
        count(PcapFlows, PcapFlows.protocol.in_(("icmp", "icmpv6"))).label("flow_icmp"),
        count(TcpSessions).label("sessions"),
        count(TcpSessions, TcpSessions.state == "closed").label("sessions_closed"),
        count(TcpSessions, TcpSessions.state == "reset").label("sessions_reset"),
        scalar(TcpSessions, func.avg(TcpSessions.duration_seconds)).label("avg_life"),
        count(PcapArtifacts).label("artifacts"),
        count(PcapArtifacts, PcapArtifacts.artifact_type.like("http%")).label("artifacts_http"),
        count(PcapArtifacts, artifact_is_tls).label("artifacts_tls"),
        scalar(PcapArtifacts, func.coalesce(func.sum(PcapArtifacts.size_bytes), 0)).label("artifact_bytes"),
        count(PcapIocs).label("iocs"),
        count(PcapIocs, PcapIocs.is_allowlisted.is_(False), PcapIocs.threat_intel_match.has_key("providers")).label("iocs_threats"),
        count(PcapIocs, PcapIocs.is_allowlisted.is_(True)).label("iocs_allowlisted"),
        count(PcapCveMatches).label("cve_matches"),
        count(PcapArtifacts, PcapArtifacts.artifact_type == "http_request", not_local).label("http_requests"),
        count(PcapArtifacts, PcapArtifacts.artifact_type == "http_request",
              not_(not_local)).label("local_http_requests"),
        count(PcapArtifacts, PcapArtifacts.artifact_type == "http_file",
              PcapArtifacts.storage_key.is_not(None), not_local).label("files_recovered"),
        count(PcapFlows, pcap_views.unanswered_tcp(),
              not_(pcap_views.internal_traffic(PcapFlows, collectors))).label("unanswered_connections"),
        count(PcapFlows, pcap_views.internal_traffic(PcapFlows, collectors)).label("internal_flows"),
        count(PcapArtifacts, PcapArtifacts.artifact_type == "http_request").label("all_http_requests"),
        count(PcapArtifacts, PcapArtifacts.artifact_type.in_(("http_response", "http_file")),
              ~pcap_views.is_upload_record()).label("all_http_responses"),
        count(PcapArtifacts, PcapArtifacts.artifact_type.like("dns%")).label("artifacts_dns"),
        count(PcapArtifacts, PcapArtifacts.artifact_type == "cleartext_login").label("cleartext_logins"),
        count(PcapArtifacts, PcapArtifacts.artifact_type == "ssh_hassh").label("ssh_handshakes"),
        count(PcapArtifacts, PcapArtifacts.artifact_type.in_(("arp_binding", "dhcp_server"))).label("local_network_records"),
        count(PcapArtifacts, PcapArtifacts.artifact_type.in_(("ntlm_auth", "smb_session", "kerberos_activity"))).label("windows_auth_records"),
        count(TcpSessions, TcpSessions.state == "established").label("sessions_established"),
        count(TcpSessions, TcpSessions.state.in_(("open", "half_open"))).label("sessions_open"),
        count(TcpSessions, TcpSessions.state == "incomplete").label("sessions_incomplete"),
    ))).one()


async def _run_items(session: AsyncSession, condition) -> list[dict[str, Any]]:
    """The analysis runs matching ``condition``, newest first, with their counts and score."""
    runs = (await session.execute(
        select(PcapAnalysisRuns)
        .where(condition)
        .order_by(PcapAnalysisRuns.started_at.desc(), PcapAnalysisRuns.id.desc())
    )).scalars().all()

    run_ids = [r.run_id for r in runs]
    scores = {row.run_id: row for row in (await session.execute(
        select(PcapSeverityScores).where(PcapSeverityScores.run_id.in_(run_ids))
    )).scalars()} if run_ids else {}

    async def counts(model: Any) -> dict[str, int]:
        return dict((await session.execute(
            select(model.run_id, func.count(model.id)).where(model.run_id.in_(run_ids)).group_by(model.run_id)
        )).all()) if run_ids else {}

    flow_counts, session_counts, artifact_counts, ioc_counts, cve_counts = [
        await counts(model) for model in (PcapFlows, TcpSessions, PcapArtifacts, PcapIocs, PcapCveMatches)
    ]

    items = []
    for r in runs:
        score_row = scores.get(r.run_id)
        flow_count = flow_counts.get(r.run_id, 0)
        session_count = session_counts.get(r.run_id, 0)
        artifact_count = artifact_counts.get(r.run_id, 0)
        ioc_count = ioc_counts.get(r.run_id, 0)
        cve_count = cve_counts.get(r.run_id, 0)

        items.append({
            "investigation_id": r.investigation_id,
            "run_id": r.run_id,
            "evidence_id": r.evidence_id,
            "status": r.status,
            "current_step": r.current_step,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "completed_at": r.completed_at.isoformat() if r.completed_at else None,
            "error_step": r.error_step,
            "error_message": _safe_evidence_error(r.error_message),
            "rollback_started_at": r.rollback_started_at.isoformat() if r.rollback_started_at else None,
            "rollback_completed_at": r.rollback_completed_at.isoformat() if r.rollback_completed_at else None,
            "flow_count": flow_count,
            "session_count": session_count,
            "artifact_count": artifact_count,
            "ioc_count": ioc_count,
            "cve_match_count": cve_count,
            "severity_score": {
                "overall_score": _nullable_float(score_row.overall_score),
                "overall_severity": score_row.overall_severity,
                "cvss_base_max": _nullable_float(score_row.cvss_base_max),
                "ioc_risk_score": _nullable_float(score_row.ioc_risk_score),
                "anomaly_score": _nullable_float(score_row.anomaly_score),
            } if score_row else None,
        })

    return items


@router.get("/{investigation_id}/analysis")
async def list_investigation_analysis_runs(
    investigation_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    inv = (await session.execute(
        select(AgentInvestigation.id).where(AgentInvestigation.id == investigation_id)
    )).scalar_one_or_none()
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    items = await _run_items(session, PcapAnalysisRuns.investigation_id == investigation_id)
    return {"schema_version": 1, "investigation_id": investigation_id, "total_runs": len(items), "items": items}


@router.get("/{investigation_id}/analysis/{run_id}")
async def get_investigation_analysis_detail(
    investigation_id: int = Path(..., ge=1),
    run_id: str = Path(..., min_length=1),
    include_records: bool = Query(default=True),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    run = (await session.execute(
        select(PcapAnalysisRuns).where(
            PcapAnalysisRuns.run_id == run_id,
            PcapAnalysisRuns.investigation_id == investigation_id,
        )
    )).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")

    score_row = (await session.execute(
        select(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id)
    )).scalar_one_or_none()

    totals = await _analysis_aggregates(session, run_id)
    counts = {name: getattr(totals, name) for name in ("flows", "sessions", "artifacts", "iocs", "cve_matches")}
    avg_life = f"{round(float(totals.avg_life), 1)}s" if totals.avg_life is not None else None

    evidence = (await session.execute(
        select(InvestigationEvidence).where(InvestigationEvidence.id == run.evidence_id)
    )).scalar_one_or_none()

    top_cve_rows = (await session.execute(
        select(PcapCveMatches.cve_id, PcapCveMatches.cvss_score)
        .where(PcapCveMatches.run_id == run_id)
        .order_by(PcapCveMatches.cvss_score.desc().nullslast(), PcapCveMatches.id.desc())
        .limit(3)
    )).all()
    top_cves = [
        f"{cve_id} ({float(cvss):.1f})" if cvss is not None else cve_id
        for cve_id, cvss in top_cve_rows
    ]

    flows = tcp_sessions = artifacts = iocs = cves = []
    if include_records:
        async def newest(model: Any) -> list[Any]:
            return (await session.execute(
                select(model).where(model.run_id == run_id).order_by(model.id.desc()).limit(100)
            )).scalars().all()

        flows = await newest(PcapFlows)
        tcp_sessions = await newest(TcpSessions)
        artifacts = await newest(PcapArtifacts)
        iocs = await newest(PcapIocs)
        cves = await newest(PcapCveMatches)

    duration_seconds = None
    if run.completed_at and run.started_at:
        duration_seconds = round((run.completed_at - run.started_at).total_seconds(), 1)

    evidence_sha = (evidence.sha256 or evidence.collector_sha256) if evidence else None
    engines = getattr(run, "engine_versions", None) or {}
    if not isinstance(engines, dict):
        engines = {}

    rollback_info = None
    if run.status in ("rolled_back", "failed"):
        rb_duration = None
        if run.rollback_started_at and run.rollback_completed_at:
            rb_duration = round((run.rollback_completed_at - run.rollback_started_at).total_seconds(), 1)
        rollback_info = {
            "rollback_id": getattr(run, "rollback_id", None),
            "exit_code": getattr(run, "exit_code", None),
            "error_step": run.error_step,
            "error_message": _safe_evidence_error(run.error_message),
            "rolled_back_at": run.rollback_completed_at.isoformat() if run.rollback_completed_at else None,
            "rollback_duration_seconds": rb_duration,
            "purged_scratch_files": getattr(run, "purged_scratch_files", None),
        }

    severity = None
    if score_row is not None:
        overall = _nullable_float(score_row.overall_score)
        severity = {
            "overall_score": overall,
            "overall_severity": score_row.overall_severity,
            "hero_score": int(round(overall * 10)) if overall is not None else None,
            "cvss_base_max": _nullable_float(score_row.cvss_base_max),
            "ioc_risk_score": _nullable_float(score_row.ioc_risk_score),
            "anomaly_score": _nullable_float(score_row.anomaly_score),
            "factors": score_row.factors or {},
            "composite_breakdown": getattr(score_row, "composite_weights", None) or {},
            "top_risk_factors": getattr(score_row, "top_risk_factors", None) or [],
            "calculated_at": score_row.calculated_at.isoformat() if score_row.calculated_at else None,
        }

    return {
        "schema_version": 2,
        "run_id": run.run_id,
        "evidence_id": run.evidence_id,
        "investigation_id": run.investigation_id,
        "status": run.status,
        "current_step": run.current_step,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        "duration_seconds": duration_seconds,
        "error_message": _safe_evidence_error(run.error_message),
        "counts": counts,
        "scope": {
            "filename": evidence.file_name if evidence else None,
            "size_bytes": evidence.size_bytes if evidence else None,
            "size_formatted": _format_bytes(evidence.size_bytes) if (evidence and evidence.size_bytes is not None) else None,
            "capture_duration_seconds": evidence.duration_seconds if evidence else None,
            "md5": None,
            "sha256": evidence_sha,
            "snaplen": getattr(run, "snaplen", None) or (evidence.snaplen if evidence else None),
            "is_truncated": bool(getattr(run, "is_truncated", False)),
        },
        "engines": engines,
        "intel_sources": engines.get("intel_sources") or [],
        "metrics_summary": {
            "flows": {
                "total": counts["flows"],
                "tcp": totals.flow_tcp,
                "udp": totals.flow_udp,
                "icmp": totals.flow_icmp,
            },
            "sessions": {
                "total": counts["sessions"],
                "closed": totals.sessions_closed,
                "reset": totals.sessions_reset,
                "established": totals.sessions_established,
                "unanswered": totals.sessions_open,
                "incomplete": totals.sessions_incomplete,
                "avg_life": avg_life,
            },
            "artifacts": {
                "total": counts["artifacts"],
                "http": totals.artifacts_http,
                "http_requests": totals.all_http_requests,
                "http_responses": totals.all_http_responses,
                "tls_records": totals.artifacts_tls,
                "dns": totals.artifacts_dns,
                "cleartext_logins": totals.cleartext_logins,
                "ssh_handshakes": totals.ssh_handshakes,
                "local_network_records": totals.local_network_records,
                "windows_auth_records": totals.windows_auth_records,
                "other": max(0, counts["artifacts"] - totals.artifacts_http - totals.artifacts_tls),
                "total_bytes_formatted": _format_bytes(int(totals.artifact_bytes or 0)),
            },
            "iocs": {
                "total": counts["iocs"],
                "threats": totals.iocs_threats,
                "allowlisted": totals.iocs_allowlisted,
            },
            "cve_matches": {
                "total": counts["cve_matches"],
                "top_cves": top_cves,
            },
        },
        "step_durations": getattr(run, "step_durations", None) or {},
        "step_progress": getattr(run, "step_progress", None),
        "result_limits": run.result_limits,
        "capture_summary": run.capture_summary,
        "highlights": {
            name: getattr(totals, name)
            for name in (
                "http_requests", "local_http_requests", "files_recovered", "unanswered_connections", "internal_flows"
            )
        },
        "queue_info": {"status": "pending"} if run.status == "pending" else None,
        "rollback_info": rollback_info,
        "severity": severity,
        "flows": [
            {
                "id": f.id,
                "src_ip": str(f.src_ip),
                "dst_ip": str(f.dst_ip),
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "packet_count": f.packet_count,
                "byte_count": f.byte_count,
                "total_packet_count": f.packet_count + f.reverse_packet_count,
                "total_byte_count": f.byte_count + f.reverse_byte_count,
                "reverse_packet_count": f.reverse_packet_count,
                "reverse_byte_count": f.reverse_byte_count,
                "bidirectional": f.bidirectional,
                "first_seen": f.first_seen.isoformat() if f.first_seen else None,
                "last_seen": f.last_seen.isoformat() if f.last_seen else None,
                "duration_seconds": f.duration_seconds,
                "flags": f.flags,
            }
            for f in flows
        ],
        "sessions": [
            {
                "id": s.id,
                "src_ip": str(s.src_ip),
                "dst_ip": str(s.dst_ip),
                "src_port": s.src_port,
                "dst_port": s.dst_port,
                "state": s.state,
                "client_isn": s.client_isn,
                "server_isn": s.server_isn,
                "total_bytes": s.total_bytes,
                "reassembled_bytes": s.reassembled_bytes,
                "missing_bytes": s.missing_bytes,
                "retransmit_bytes": s.retransmit_bytes,
                "ooo_bytes": s.ooo_bytes,
                "overlap_bytes": s.overlap_bytes,
                "reassembly_quality": s.reassembly_quality,
                "close_reason": s.close_reason, "handshake_complete": s.handshake_complete,
                "is_midstream": s.is_midstream,
                "confidence": s.confidence,
                "payload_truncated": s.payload_truncated,
                "snaplen": s.snaplen,
                "first_seen": s.first_seen.isoformat() if s.first_seen else None,
                "last_seen": s.last_seen.isoformat() if s.last_seen else None,
                "duration_seconds": s.duration_seconds,
            }
            for s in tcp_sessions
        ],
        "artifacts": [_serialize_artifact(a) for a in artifacts],
        "iocs": [
            {
                "id": i.id,
                "ioc_type": i.ioc_type,
                "ioc_value": i.ioc_value,
                "is_allowlisted": i.is_allowlisted,
                "threat_intel_match": i.threat_intel_match,
                "context": i.context,
                "created_at": i.created_at.isoformat() if i.created_at else None,
            }
            for i in iocs
        ],
        "cve_matches": [
            {
                "id": c.id,
                "cve_id": c.cve_id,
                "cvss_score": float(c.cvss_score) if c.cvss_score is not None else None,
                "severity": c.severity,
                "match_type": c.match_type,
                "confidence": c.confidence,
                "description": c.description,
                "matched_data": c.matched_data,
                "created_at": c.created_at.isoformat() if c.created_at else None,
            }
            for c in cves
        ],
    }


async def _require_run(session: AsyncSession, investigation_id: int, run_id: str) -> None:
    found = (await session.execute(
        select(PcapAnalysisRuns.run_id).where(
            PcapAnalysisRuns.run_id == run_id, PcapAnalysisRuns.investigation_id == investigation_id,
        )
    )).scalar_one_or_none()
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")


@router.get("/{investigation_id}/analysis/{run_id}/http")
async def get_analysis_http_exchanges(
    investigation_id: int = Path(..., ge=1),
    run_id: str = Path(..., min_length=1),
    q: str = Query(default="", max_length=256),
    view: str = Query(default="all", pattern="^(all|files|errors|unanswered|signatures)$"),
    include_internal: bool = False,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    await _require_run(session, investigation_id, run_id)
    return await pcap_views.http_exchanges(
        session, run_id, q=q.strip(), view=view, include_internal=include_internal, limit=limit, offset=offset,
    )


@router.get("/{investigation_id}/analysis/{run_id}/connections")
async def get_analysis_connections(
    investigation_id: int = Path(..., ge=1),
    run_id: str = Path(..., min_length=1),
    q: str = Query(default="", max_length=256),
    include_internal: bool = False,
    problems_only: bool = False,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    await _require_run(session, investigation_id, run_id)
    page = await pcap_views.connections(
        session, run_id, q=q.strip(), include_internal=include_internal, problems_only=problems_only,
        limit=limit, offset=offset,
    )
    return {**page, "items": geoip.annotate(await connection_names.add_names(session, run_id, page["items"]))}


@router.get("/{investigation_id}/analysis/{run_id}/collections/{collection}")
async def get_investigation_analysis_collection(
    investigation_id: int = Path(..., ge=1),
    run_id: str = Path(..., min_length=1),
    collection: str = Path(..., pattern="^(flows|sessions|artifacts|iocs|cve_matches|detections)$"),
    q: Optional[str] = Query(default=None, max_length=256),
    protocol: Optional[str] = Query(default=None, pattern="^(tcp|udp|icmp|icmpv6)$"),
    state: Optional[str] = Query(default=None, pattern="^(open|established|closed|reset|half_open|incomplete)$"),
    confidence: Optional[str] = Query(default=None, pattern="^(low|medium|high)$"),
    artifact_type: Optional[str] = Query(default=None, max_length=400, pattern=r"^[a-z0-9_]{1,32}(,[a-z0-9_]{1,32}){0,15}$"),
    ioc_type: Optional[str] = Query(default=None, max_length=32),
    is_allowlisted: Optional[bool] = None,
    threat_match: Optional[bool] = Query(default=None, description="iocs only: true keeps indicators a threat list matched and that are not allowlisted"),
    severity: Optional[str] = Query(default=None, pattern="^(none|info|low|medium|high|critical)$"),
    limit: int = Query(default=50, ge=1, le=100),
    cursor: Optional[str] = None,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    """Filter and cursor-page records from one persisted PCAP analysis collection."""
    run = (await session.execute(
        select(PcapAnalysisRuns.run_id).where(
            PcapAnalysisRuns.run_id == run_id,
            PcapAnalysisRuns.investigation_id == investigation_id,
        )
    )).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")

    model_by_collection = {
        "flows": PcapFlows,
        "sessions": TcpSessions,
        "artifacts": PcapArtifacts,
        "iocs": PcapIocs,
        "cve_matches": PcapCveMatches,
        "detections": PcapDetections,
    }
    model = model_by_collection[collection]
    unsupported = {
        "flows": any(value is not None for value in (state, confidence, artifact_type, ioc_type, is_allowlisted, severity, threat_match)),
        "sessions": any(value is not None for value in (protocol, artifact_type, ioc_type, is_allowlisted, severity, threat_match)),
        "artifacts": any(value is not None for value in (protocol, state, confidence, ioc_type, is_allowlisted, severity, threat_match)),
        "iocs": any(value is not None for value in (protocol, state, confidence, artifact_type, severity)),
        "cve_matches": any(value is not None for value in (protocol, state, artifact_type, ioc_type, is_allowlisted, threat_match)),
        "detections": any(value is not None for value in (protocol, state, artifact_type, ioc_type, is_allowlisted, threat_match)),
    }
    if unsupported[collection]:
        raise HTTPException(status_code=400, detail=f"A filter is not supported for {collection}")

    filters = [model.run_id == run_id]
    if collection == "flows" and protocol:
        filters.append(PcapFlows.protocol == protocol)
    elif collection == "sessions":
        if state:
            filters.append(TcpSessions.state == state)
        if confidence:
            filters.append(TcpSessions.confidence == confidence)
    elif collection == "artifacts" and artifact_type:
        types = artifact_type.split(",")
        filters.append(PcapArtifacts.artifact_type == types[0] if len(types) == 1 else PcapArtifacts.artifact_type.in_(types))
    elif collection == "iocs":
        if ioc_type:
            filters.append(PcapIocs.ioc_type == ioc_type)
        if is_allowlisted is not None:
            filters.append(PcapIocs.is_allowlisted.is_(is_allowlisted))
        if threat_match:
            filters.extend([PcapIocs.is_allowlisted.is_(False), PcapIocs.threat_intel_match.has_key("providers")])
    elif collection == "cve_matches":
        if severity:
            filters.append(PcapCveMatches.severity == severity)
        if confidence:
            filters.append(PcapCveMatches.confidence == confidence)
    elif collection == "detections":
        if severity:
            filters.append(PcapDetections.severity == severity)
        if confidence:
            filters.append(PcapDetections.confidence == confidence)

    needle = q.strip() if q else ""
    if needle:
        search_columns = {
            "flows": (
                PcapFlows.src_ip, PcapFlows.dst_ip, PcapFlows.protocol,
                PcapFlows.flow_key, PcapFlows.community_id, cast(PcapFlows.src_port, String), cast(PcapFlows.dst_port, String),
            ),
            "sessions": (
                TcpSessions.src_ip, TcpSessions.dst_ip, TcpSessions.state,
                TcpSessions.confidence, cast(TcpSessions.src_port, String), cast(TcpSessions.dst_port, String),
            ),
            "artifacts": (
                PcapArtifacts.artifact_type, PcapArtifacts.content_type, PcapArtifacts.sha256,
                PcapArtifacts.filename, PcapArtifacts.source_uri, PcapArtifacts.detected_type,
            ),
            "iocs": (PcapIocs.ioc_type, PcapIocs.ioc_value),
            "cve_matches": (
                PcapCveMatches.cve_id, PcapCveMatches.severity,
                PcapCveMatches.match_type, PcapCveMatches.confidence, PcapCveMatches.description,
            ),
            "detections": (
                PcapDetections.signature, PcapDetections.category,
                PcapDetections.severity, PcapDetections.description,
            ),
        }[collection]
        filters.append(or_(*(column.cast(String).icontains(needle, autoescape=True) for column in search_columns)))

    try:
        position = decode_cursor(cursor, {"id"})
        cursor_id = int(position["id"]) if position else None
        if position and cursor_id <= 0:
            raise ValueError("Cursor is invalid")
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc) or "Cursor is invalid") from exc
    if cursor_id is not None:
        filters.append(model.id < cursor_id)

    total_count = (await session.execute(
        select(func.count(model.id)).where(*(filters[:-1] if cursor_id is not None else filters))
    )).scalar_one()
    rows = (await session.execute(
        select(model).where(*filters).order_by(model.id.desc()).limit(limit + 1)
    )).scalars().all()
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = encode_cursor({"id": page[-1].id}) if has_more and page else None

    if collection == "flows":
        items = [{
            "id": row.id, "flow_key": row.flow_key, "community_id": row.community_id,
            "src_ip": str(row.src_ip), "dst_ip": str(row.dst_ip),
            "src_port": row.src_port, "dst_port": row.dst_port,
            "protocol": row.protocol, "packet_count": row.packet_count,
            "byte_count": row.byte_count, "first_seen": row.first_seen.isoformat(),
            "total_packet_count": row.packet_count + row.reverse_packet_count,
            "total_byte_count": row.byte_count + row.reverse_byte_count,
            "last_seen": row.last_seen.isoformat(), "duration_seconds": row.duration_seconds,
            "bidirectional": row.bidirectional, "reverse_packet_count": row.reverse_packet_count,
            "reverse_byte_count": row.reverse_byte_count, "flags": row.flags,
        } for row in page]
    elif collection == "sessions":
        items = [{
            "id": row.id, "src_ip": str(row.src_ip), "dst_ip": str(row.dst_ip),
            "src_port": row.src_port, "dst_port": row.dst_port, "state": row.state,
            "client_isn": row.client_isn, "server_isn": row.server_isn,
            "total_bytes": row.total_bytes, "reassembled_bytes": row.reassembled_bytes,
            "missing_bytes": row.missing_bytes, "retransmit_bytes": row.retransmit_bytes,
            "ooo_bytes": row.ooo_bytes, "overlap_bytes": row.overlap_bytes,
            "reassembly_quality": row.reassembly_quality, "confidence": row.confidence,
            "close_reason": row.close_reason, "handshake_complete": row.handshake_complete,
            "is_midstream": row.is_midstream,
            "payload_truncated": row.payload_truncated, "snaplen": row.snaplen,
            "first_seen": row.first_seen.isoformat(), "last_seen": row.last_seen.isoformat(),
            "duration_seconds": row.duration_seconds,
        } for row in page]
    elif collection == "artifacts":
        items = [_serialize_artifact(row) for row in page]
        await _add_yara_rules(session, run_id, items)
    elif collection == "iocs":
        items = [{
            "id": row.id, "ioc_type": row.ioc_type, "ioc_value": row.ioc_value,
            "is_allowlisted": row.is_allowlisted, "threat_intel_match": row.threat_intel_match,
            "context": row.context, "created_at": row.created_at.isoformat(),
        } for row in page]
    elif collection == "detections":
        items = [{
            "id": row.id, "source": row.source, "detection_type": row.detection_type,
            "category": row.category, "signature_id": row.signature_id, "signature": row.signature,
            "severity": row.severity, "score": float(row.score) if row.score is not None else None,
            "confidence": row.confidence, "mitre_technique": row.mitre_technique,
            "src_ip": str(row.src_ip) if row.src_ip else None,
            "dst_ip": str(row.dst_ip) if row.dst_ip else None,
            "src_port": row.src_port, "dst_port": row.dst_port,
            "description": row.description, "details": row.details,
            "detected_at": row.detected_at.isoformat() if row.detected_at else None,
            "created_at": row.created_at.isoformat(),
        } for row in page]
    else:
        items = [{
            "id": row.id, "cve_id": row.cve_id,
            "flow_id": row.flow_id, "artifact_id": row.artifact_id,
            "cvss_score": float(row.cvss_score) if row.cvss_score is not None else None,
            "severity": row.severity, "match_type": row.match_type,
            "confidence": row.confidence, "description": row.description,
            "matched_data": row.matched_data, "created_at": row.created_at.isoformat(),
        } for row in page]

    return {
        "schema_version": 1,
        "investigation_id": investigation_id,
        "run_id": run_id,
        "collection": collection,
        "filters": {
            "q": needle or None, "protocol": protocol, "state": state,
            "confidence": confidence, "artifact_type": artifact_type,
            "ioc_type": ioc_type, "is_allowlisted": is_allowlisted, "severity": severity,
        },
        "items": items,
        "total_count": total_count,
        "has_more": has_more,
        "next_cursor": next_cursor,
    }


@router.post("/{investigation_id}/analysis/trigger", status_code=status.HTTP_202_ACCEPTED)
async def trigger_pcap_analysis_endpoint(
    investigation_id: int = Path(..., ge=1),
    evidence_id: Optional[int] = Query(None, ge=1),
    force: bool = Query(default=False),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
) -> dict[str, Any]:
    inv = (await session.execute(
        select(AgentInvestigation.id).where(AgentInvestigation.id == investigation_id)
    )).scalar_one_or_none()
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

    if evidence_id:
        ev = (await session.execute(
            select(InvestigationEvidence).where(
                InvestigationEvidence.id == evidence_id,
                InvestigationEvidence.investigation_id == investigation_id,
            )
        )).scalar_one_or_none()
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")
    else:
        ev = (await session.execute(
            select(InvestigationEvidence)
            .where(
                InvestigationEvidence.investigation_id == investigation_id,
                InvestigationEvidence.status == "complete",
            )
            .order_by(InvestigationEvidence.captured_at.desc(), InvestigationEvidence.id.desc())
            .limit(1)
        )).scalar_one_or_none()
        if ev is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No complete PCAP evidence available for this investigation",
            )

    if (
        ev.status != "complete"
        or ev.evidence_type not in ("pcap_collection", "pcap_snapshot", "pcap_upload")
        or not _evidence_download_available(ev)
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="PCAP evidence must be available in storage before analysis can start",
        )

    _root, evidence_file = _resolve_evidence_path(ev.storage_key)
    try:
        validate_pcap_magic(evidence_file, compression_for_path(evidence_file))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    try:  # sync DB work and Celery dispatch: keep them off the event loop
        result = await asyncio.to_thread(start_pcap_analysis, ev.id, force=force)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    return {
        "status": result.get("status") or "pending",
        "run_id": result["run_id"],
        "evidence_id": ev.id,
        "investigation_id": investigation_id,
        "reused": bool(result.get("reused")),
    }


@router.get("/{investigation_id}/analysis/{run_id}/sessions/{session_id}/stream")
async def get_session_stream(
    investigation_id: int = Path(..., ge=1),
    run_id: str = Path(..., min_length=1),
    session_id: int = Path(..., ge=1),
    max_bytes: int = Query(default=stream_view.DEFAULT_MAX_BYTES, ge=1, le=stream_view.DEFAULT_MAX_BYTES * 4),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_analyst),
) -> JSONResponse:
    """What each side of one TCP session sent, read from the stored capture. Text for reading, never rendered."""
    row = (await session.execute(
        select(TcpSessions, InvestigationEvidence.storage_key)
        .join(PcapAnalysisRuns, PcapAnalysisRuns.run_id == TcpSessions.run_id)
        .join(InvestigationEvidence, InvestigationEvidence.id == TcpSessions.evidence_id)
        .where(TcpSessions.id == session_id, TcpSessions.run_id == run_id, PcapAnalysisRuns.investigation_id == investigation_id)
    )).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found in this analysis")
    tcp, storage_key = row
    path = (settings.PCAP_STORAGE_DIR / storage_key).resolve() if storage_key else None
    if path is None or not path.is_relative_to(settings.PCAP_STORAGE_DIR.resolve()) or not path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="The stored capture is no longer on the master, so the stream cannot be read again")

    def read() -> dict[str, Any]:
        with open_decompressed_pcap(path) as plain:
            return stream_view.follow(plain, (str(tcp.src_ip), tcp.src_port), (str(tcp.dst_ip), tcp.dst_port), max_bytes=max_bytes)

    try:
        view = await asyncio.to_thread(read)
    except (RuntimeError, subprocess.SubprocessError, OSError) as exc:
        logger.warning("Could not read stream of session %s: %s", session_id, exc)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="The stream could not be read from the capture")
    return JSONResponse({"session_id": session_id, "client": f"{tcp.src_ip}:{tcp.src_port}", "server": f"{tcp.dst_ip}:{tcp.dst_port}", **view},
                        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@router.get("/{investigation_id}/analysis/{run_id}/artifacts/{artifact_id}/download")
async def download_pcap_artifact(
    investigation_id: int = Path(..., ge=1),
    run_id: str = Path(..., min_length=1),
    artifact_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_analyst),
) -> FileResponse:
    art = (await session.execute(
        select(PcapArtifacts)
        .join(PcapAnalysisRuns, PcapAnalysisRuns.run_id == PcapArtifacts.run_id)
        .where(
            PcapArtifacts.id == artifact_id,
            PcapArtifacts.run_id == run_id,
            PcapAnalysisRuns.investigation_id == investigation_id,
        )
    )).scalar_one_or_none()
    if art is None or not art.storage_key:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact file not found")

    if getattr(art, "expires_at", None) and art.expires_at < datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Artifact no longer available. Cache expired from sandbox worker (TTL 24h)",
        )

    storage = get_storage_backend()
    file_path = (storage.root / art.storage_key).resolve()
    try:
        file_path.relative_to(storage.root)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid artifact storage path")

    if not file_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact file missing from disk")

    return FileResponse(
        file_path,
        media_type="application/octet-stream",
        filename=_safe_evidence_filename(art.filename) or file_path.name,
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


@router.post(
    "",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=InvestigationResponse,
    responses={503: {"description": "Investigation job could not be queued"}},
)
async def trigger_investigation(
    req: InvestigationCreateRequest,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
) -> Dict[str, Any]:
    node = await NodeService.get_node(req.node_id, session)
    if not node:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Node {req.node_id} not found",
        )

    if req.trigger_type == "alert":
        trigger = (await session.execute(select(AlertEvent).where(
            AlertEvent.id == req.trigger_id, AlertEvent.node_id == req.node_id
        ))).scalar_one_or_none()
    elif req.trigger_type == "anomaly":
        trigger = (await session.execute(select(AnomalyEvent).where(
            AnomalyEvent.id == req.trigger_id, AnomalyEvent.node_id == req.node_id
        ))).scalar_one_or_none()
    else:
        trigger = None
    if req.trigger_type in {"alert", "anomaly"} and trigger is None:
        raise HTTPException(status_code=404, detail="Trigger event not found for this node")

    investigation, dispatched = await enqueue_investigation_async(
        session,
        node_id=req.node_id,
        trigger_type=req.trigger_type,
        trigger_id=req.trigger_id,
    )
    if not dispatched:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"message": "Investigation dispatch failed", "investigation_id": investigation.id},
        )
    return _serialize(investigation)


@router.delete("/{investigation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_investigation(
    investigation_id: int = Path(..., ge=1, description="Investigation ID to delete"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
) -> None:
    stmt = select(AgentInvestigation).where(AgentInvestigation.id == investigation_id)
    row = (await session.execute(stmt)).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    storage_keys = (await session.execute(
        select(InvestigationEvidence.storage_key).where(
            InvestigationEvidence.investigation_id == investigation_id,
            InvestigationEvidence.storage_key.is_not(None),
        )
    )).scalars().all()
    await session.delete(row)
    await session.commit()
    for storage_key in storage_keys:
        try:
            _root, file_path = _resolve_evidence_path(storage_key)
            file_path.unlink(missing_ok=True)
            try:
                file_path.parent.rmdir()
            except OSError:
                pass
        except (OSError, ValueError):
            logger.warning("Could not remove stored evidence %s for deleted investigation %s", storage_key, investigation_id, exc_info=True)


class AllowlistCreateRequest(BaseModel):
    pattern: str = Field(..., min_length=1, max_length=256)
    ioc_type: str = Field(..., pattern="^(ipv4|ipv6|cidr|domain|port|sha256)$")
    description: Optional[str] = Field(default=None, max_length=256)


@router.get("/allowlist")
async def list_ioc_allowlist(
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> List[Dict[str, Any]]:
    rows = (await session.execute(select(PcapIocAllowlist).order_by(PcapIocAllowlist.id.desc()))).scalars().all()
    return [
        {
            "id": r.id,
            "ioc_type": r.ioc_type,
            "pattern": r.pattern,
            "description": r.description,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.post("/allowlist", status_code=status.HTTP_201_CREATED)
async def add_ioc_allowlist(
    req: AllowlistCreateRequest,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
) -> Dict[str, Any]:
    ioc_type, pattern = req.ioc_type, req.pattern.strip()
    try:
        if ioc_type in ("cidr", "ipv4", "ipv6"):  # a network is stored under the address family detection compares against
            network = ipaddress.ip_network(pattern, strict=False)
            if ioc_type != "cidr" and f"ipv{network.version}" != ioc_type:
                raise ValueError("address family does not match the type")
            ioc_type, pattern = f"ipv{network.version}", str(network) if "/" in pattern else str(network.network_address)
        elif ioc_type == "sha256":
            if not re.fullmatch(r"[0-9a-fA-F]{64}", pattern):
                raise ValueError("a SHA-256 is 64 hexadecimal characters")
            pattern = pattern.lower()
        elif ioc_type == "port" and not (pattern.isdigit() and 0 < int(pattern) < 65536):
            raise ValueError("a port is a number from 1 to 65535")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"Invalid {req.ioc_type} entry: {exc}") from exc
    existing = (await session.execute(
        select(PcapIocAllowlist).where(
            PcapIocAllowlist.ioc_type == ioc_type,
            PcapIocAllowlist.pattern == pattern,
        )
    )).scalar_one_or_none()
    if existing:
        return {
            "id": existing.id,
            "ioc_type": existing.ioc_type,
            "pattern": existing.pattern,
            "description": existing.description,
            "created_at": existing.created_at.isoformat() if existing.created_at else None,
        }

    row = PcapIocAllowlist(
        ioc_type=ioc_type,
        pattern=pattern,
        description=req.description,
        created_at=datetime.now(timezone.utc),
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return {
        "id": row.id,
        "ioc_type": row.ioc_type,
        "pattern": row.pattern,
        "description": row.description,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.delete("/allowlist/{allowlist_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_ioc_allowlist(
    allowlist_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
) -> None:
    row = (await session.execute(
        select(PcapIocAllowlist).where(PcapIocAllowlist.id == allowlist_id)
    )).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="Allowlist entry not found")
    await session.delete(row)
    await session.commit()


# Declared after /allowlist, which this pattern would otherwise capture.
@router.get("/{investigation_id}", response_model=InvestigationResponse)
async def get_investigation(
    investigation_id: int = Path(..., ge=1, description="Investigation ID"),
    session: AsyncSession = Depends(get_session),
) -> Dict[str, Any]:
    stmt = select(AgentInvestigation).options(selectinload(AgentInvestigation.node)).where(AgentInvestigation.id == investigation_id)
    inv = (await session.execute(stmt)).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

    return _serialize(inv)


def _stix_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _defang(val: str) -> str:
    s = str(val).strip()
    s = s.replace(".", "[.]").replace("http://", "hxxp://").replace("https://", "hxxps://")
    return s


def _ipv6_or_none(text: str):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    return address if address.version == 6 else None


@router.get("/forensics/pivot")
async def get_forensic_pivot_data(
    query: str = Query(..., min_length=1, max_length=512),
    ioc_type: Optional[str] = Query(default=None, max_length=64),
    run_id: Optional[str] = Query(default=None, max_length=64),
    investigation_id: Optional[int] = Query(default=None, ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> Dict[str, Any]:
    raw_query = query.strip()
    clean_query = raw_query.replace("[.]", ".").replace("hxxp://", "http://").replace("hxxps://", "https://")

    # Detect entity type if not provided
    inferred_type = ioc_type or "Unknown"
    is_ip = False
    is_private_ip = False
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", clean_query):
        is_ip = True
        parts = [int(p) for p in clean_query.split(".")]
        if parts[0] == 10 or (parts[0] == 172 and 16 <= parts[1] <= 31) or (parts[0] == 192 and parts[1] == 168) or parts[0] == 127:
            is_private_ip = True
            inferred_type = "IPv4 (Local)"
        else:
            inferred_type = "IPv4 (External)"
    elif ":" in clean_query and _ipv6_or_none(clean_query):
        # Before the "Socket" guess below: 2001:db8::7 also ends in ":<digits>".
        is_ip = True
        is_private_ip = _ipv6_or_none(clean_query).is_private
        inferred_type = "IPv6 (Local)" if is_private_ip else "IPv6 (External)"
    elif re.match(r"^[0-9a-fA-F]{64}$", clean_query):
        inferred_type = "SHA-256"
    elif clean_query.upper().startswith("CVE-"):
        inferred_type = "CVE"
    elif ":" in clean_query and clean_query.split(":")[-1].isdigit():
        inferred_type = "Socket"
    elif "." in clean_query and not clean_query.replace(".", "").isdigit():
        inferred_type = "FQDN"

    # Query Correlated Flows
    # Compare INET columns directly so their indexes are used; other text cannot match them.
    try:
        address = str(ipaddress.ip_address(clean_query))
    except ValueError:
        address = None
    flow_filter = or_(PcapFlows.src_ip == address, PcapFlows.dst_ip == address) if address else false()
    if clean_query.isdigit() and int(clean_query) <= 65535:
        flow_filter = or_(flow_filter, PcapFlows.src_port == int(clean_query), PcapFlows.dst_port == int(clean_query))

    flow_stmt = select(PcapFlows).where(flow_filter).order_by(PcapFlows.first_seen.desc()).limit(20)
    if run_id:
        flow_stmt = flow_stmt.where(PcapFlows.run_id == run_id)
    matched_flows = (await session.execute(flow_stmt)).scalars().all()

    # Query Correlated Sessions
    sess_stmt = select(TcpSessions).where(
        or_(TcpSessions.src_ip == address, TcpSessions.dst_ip == address) if address else false()
    ).order_by(TcpSessions.id.desc()).limit(15)
    if run_id:
        sess_stmt = sess_stmt.where(TcpSessions.run_id == run_id)
    matched_sessions = (await session.execute(sess_stmt)).scalars().all()

    # The indicator itself, never a longer one that contains it ("8.8.8.8" is not "18.8.8.80").
    in_scope = None
    if run_id:
        in_scope = PcapAnalysisRuns.run_id == run_id
    elif investigation_id:
        in_scope = PcapAnalysisRuns.investigation_id == investigation_id
    spellings = {clean_query, clean_query.lower(), address} - {None}
    ioc_stmt = select(PcapIocs).where(PcapIocs.ioc_value.in_(spellings)).limit(20)
    cve_stmt = select(PcapCveMatches).where(
        func.upper(PcapCveMatches.cve_id) == clean_query.upper() if inferred_type == "CVE" else false()
    ).limit(10)
    if in_scope is not None:
        run_ids = select(PcapAnalysisRuns.run_id).where(in_scope)
        ioc_stmt, cve_stmt = ioc_stmt.where(PcapIocs.run_id.in_(run_ids)), cve_stmt.where(PcapCveMatches.run_id.in_(run_ids))
    matched_iocs = (await session.execute(ioc_stmt)).scalars().all()
    matched_cves = (await session.execute(cve_stmt)).scalars().all()

    # The same allowlist rules the analysis applied. A private address keeps its own label below.
    allow_reason = None
    kind = {"IPv4 (External)": "ipv4", "IPv6 (External)": "ipv6", "FQDN": "domain", "SHA-256": "sha256"}.get(inferred_type)
    if kind:
        rules = [(r.ioc_type, r.pattern, r.description or "") for r in (await session.execute(select(PcapIocAllowlist))).scalars()]
        allow_reason = is_ioc_allowlisted(kind, clean_query.lower(), rules)[1]

    # Hosts whose captures contain the matched flows
    nodes = []
    if matched_flows:
        nodes = (await session.execute(
            select(MonitoredNode.id, MonitoredNode.hostname)
            .join(PcapAnalysisRuns, PcapAnalysisRuns.node_id == MonitoredNode.id)
            .where(PcapAnalysisRuns.run_id.in_({f.run_id for f in matched_flows}))
            .distinct()
        )).all()

    intel_hit = next(
        (i for i in matched_iocs if not i.is_allowlisted and (i.threat_intel_match or {}).get("providers")), None
    )

    # Threat level comes only from stored evidence: CVE matches or threat-intel hits.
    if inferred_type == "CVE" and matched_cves:
        classification = f"CVE signature match · {matched_cves[0].cve_id}"
        threat_level = "CRITICAL" if any(c.severity in ("critical", "high") for c in matched_cves) else "WARNING"
    elif intel_hit:
        classification = intel_hit.threat_intel_match.get("description") or f"Threat intel hit ({intel_hit.ioc_type})"
        threat_level = "WARNING"
    elif allow_reason:
        classification = f"Allowlisted: {allow_reason}"
        threat_level = "NEUTRAL"
    elif is_ip:
        classification = "Private network address" if is_private_ip else "Public IP"
        threat_level = "NEUTRAL" if is_private_ip else "INFO"
    else:
        classification = f"Network Entity · {inferred_type}"
        threat_level = "INFO"

    formatted_flows = []
    for f in matched_flows:
        src = f"{f.src_ip}:{f.src_port if f.src_port is not None else '—'}"
        dst = f"{f.dst_ip}:{f.dst_port if f.dst_port is not None else '—'}"
        packets = f.packet_count + f.reverse_packet_count
        size = f.byte_count + f.reverse_byte_count
        formatted_flows.append({
            "id": f.id,
            "timestamp": f.first_seen.strftime("%H:%M:%S.%f")[:-3],
            "endpoints": f"{src} → {dst}",
            "src": src,
            "dst": dst,
            "volume": f"{round(size / 1024, 1)} KB ({packets} pkts)",
            "protocol": f.protocol,
        })

    return {
        "query": clean_query,
        "defanged": _defang(clean_query),
        "type": inferred_type,
        "classification": classification,
        "threat_level": threat_level,
        "first_seen": min(f.first_seen for f in matched_flows).isoformat() if matched_flows else None,
        "last_seen": max(f.last_seen for f in matched_flows).isoformat() if matched_flows else None,
        "hits": len(matched_flows),
        "is_allowlisted": bool(allow_reason),
        "flows": formatted_flows,
        "sessions": [
            {
                "session_id": s.id,
                "state": s.state,
                "confidence": s.confidence,
                "reassembled_bytes": s.reassembled_bytes,
                "quality": s.reassembly_quality,
            }
            for s in matched_sessions
        ],
        "iocs": [
            {
                "type": i.ioc_type,
                "indicator": _defang(i.ioc_value),
                "is_allowlisted": i.is_allowlisted,
            }
            for i in matched_iocs
        ],
        "cves": [
            {
                "cve_id": c.cve_id,
                "severity": c.severity,
                "cvss_score": float(c.cvss_score) if c.cvss_score is not None else None,
                "description": c.description,
            }
            for c in matched_cves
        ],
        "nodes": [{"id": node_id, "hostname": hostname} for node_id, hostname in nodes],
    }


@router.get("/{investigation_id}/export")
async def export_investigation_report(
    investigation_id: int = Path(..., ge=1),
    format_type: str = Query(default="json", alias="format", pattern="^(json|stix|pdf)$"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_analyst),
):
    inv = (await session.execute(
        select(AgentInvestigation).options(selectinload(AgentInvestigation.node)).where(AgentInvestigation.id == investigation_id)
    )).scalar_one_or_none()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    evidence = (await session.execute(
        select(InvestigationEvidence).where(InvestigationEvidence.investigation_id == investigation_id)
    )).scalars().all()

    runs = (await session.execute(
        select(PcapAnalysisRuns)
        .where(PcapAnalysisRuns.investigation_id == investigation_id, PcapAnalysisRuns.status == "complete")
        .order_by(PcapAnalysisRuns.started_at.desc(), PcapAnalysisRuns.id.desc())
    )).scalars().all()
    latest_runs: dict[int, PcapAnalysisRuns] = {}
    for run in runs:
        latest_runs.setdefault(run.evidence_id, run)  # a rerun replaces the file's earlier results

    run_ids = [r.run_id for r in latest_runs.values()]
    flows_count = (await session.execute(
        select(func.count(PcapFlows.id)).where(PcapFlows.run_id.in_(run_ids))
    )).scalar_one() if run_ids else 0
    iocs = (await session.execute(select(PcapIocs).where(PcapIocs.run_id.in_(run_ids)))).scalars().all() if run_ids else []
    cves = (await session.execute(select(PcapCveMatches).where(PcapCveMatches.run_id.in_(run_ids)))).scalars().all() if run_ids else []
    artifacts = (await session.execute(select(PcapArtifacts).where(PcapArtifacts.run_id.in_(run_ids), PcapArtifacts.sha256.is_not(None)))).scalars().all() if run_ids else []
    score_row = None
    if run_ids:
        score_row = (await session.execute(
            select(PcapSeverityScores)
            .where(PcapSeverityScores.run_id.in_(run_ids))
            .order_by(PcapSeverityScores.overall_score.desc(), PcapSeverityScores.id.desc())  # the worst capture file
            .limit(1)
        )).scalar_one_or_none()

    detections = (await session.execute(
        select(PcapDetections).where(PcapDetections.run_id.in_(run_ids)).order_by(PcapDetections.score.desc().nulls_last(), PcapDetections.id)
    )).scalars().all() if run_ids else []
    scored_run = next((r for r in latest_runs.values() if score_row and r.run_id == score_row.run_id), None)

    now_iso = datetime.now(timezone.utc).isoformat()

    if format_type == "stix":
        stix_objects = [
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": "identity--palantir-soc",
                "name": "PALANTIR Autonomous Security Operations Center",
                "identity_class": "system",
            },
            {
                "type": "report",
                "spec_version": "2.1",
                "id": f"report--palantir-inv-{inv.id}",
                "name": f"Forensic Investigation #{inv.id} on {inv.node.hostname if inv.node else 'unknown'}",
                "published": now_iso,
                "description": inv.summary or f"Automated PCAP telemetry investigation triggered via {inv.trigger_type}",
                "object_refs": ["identity--palantir-soc"],
            },
        ]
        for ioc in iocs:
            stix_objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{ioc.id}",
                "pattern": f"[{ioc.ioc_type}:value = '{_stix_literal(ioc.ioc_value)}']",
                "pattern_type": "stix",
                "valid_from": now_iso,
            })
        for cve in cves:
            stix_objects.append({
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": f"vulnerability--{cve.id}",
                "name": cve.cve_id,
                "description": cve.description,
            })
        return {
            "type": "bundle",
            "id": f"bundle--palantir-inv-{inv.id}",
            "objects": stix_objects,
        }

    notes = (await session.execute(
        select(InvestigationComment).where(InvestigationComment.investigation_id == investigation_id).order_by(InvestigationComment.id)
    )).scalars().all()
    pins = (await session.execute(
        select(InvestigationPin).where(InvestigationPin.investigation_id == investigation_id).order_by(InvestigationPin.id)
    )).scalars().all()

    bundle = {
        "report_type": "palantir_investigation_bundle",
        "exported_at": now_iso,
        "investigation": {
            "id": inv.id,
            "job_id": inv.job_id,
            "node": {"id": inv.node.id, "hostname": inv.node.hostname} if inv.node else None,
            "status": inv.status,
            "trigger_type": inv.trigger_type,
            "started_at": inv.started_at.isoformat() if inv.started_at else None,
            "completed_at": inv.completed_at.isoformat() if inv.completed_at else None,
            "summary": inv.summary,
            "case_status": inv.case_status,
            "assignee": inv.assignee,
            "tags": inv.tags or [],
        },
        "notes": [
            {"author": n.author, "body": n.body, "created_at": n.created_at.isoformat()}
            for n in notes
        ],
        "pins": [
            {"kind": x.kind, "label": x.label, "snapshot": x.snapshot, "author": x.author, "created_at": x.created_at.isoformat()}
            for x in pins
        ],
        "evidence_count": len(evidence),
        "flows_count": flows_count,
        "iocs_count": len(iocs),
        "cves_count": len(cves),
        "severity": {
            "overall_score": _nullable_float(score_row.overall_score) if score_row else None,
            "overall_severity": score_row.overall_severity if score_row else None,
            "evidence_id": score_row.evidence_id if score_row else None,
            "top_risk_factors": getattr(score_row, "top_risk_factors", None) or [] if score_row else [],
        } if score_row else None,
        "iocs": [{"type": i.ioc_type, "value": i.ioc_value, "allowlisted": i.is_allowlisted,
                  "threat_intel_match": i.threat_intel_match} for i in iocs],
        "cve_matches": [
            {"cve_id": c.cve_id, "cvss": float(c.cvss_score) if c.cvss_score is not None else None, "severity": c.severity,
             "location": (c.matched_data or {}).get("location")}
            for c in cves
        ],
        "evidence": [
            {"id": e.id, "file_name": e.file_name, "size_bytes": e.size_bytes, "sha256": e.sha256,
             "collector_sha256": e.collector_sha256, "hash_status": e.hash_status, "packet_count": e.packet_count,
             "capture_started_at": e.capture_started_at.isoformat() if e.capture_started_at else None,
             "capture_finished_at": e.capture_finished_at.isoformat() if e.capture_finished_at else None,
             "uploaded_at": e.uploaded_at.isoformat() if e.uploaded_at else None, "capture_interface": e.capture_interface,
             "snaplen": e.snaplen, "dropped_packets": e.capture_dropped_packets, "status": e.status, "uploaded_by": e.uploaded_by}
            for e in evidence
        ],
        "detections": [
            {"severity": d.severity, "category": d.category, "description": d.description, "confidence": d.confidence,
             "mitre_technique": d.mitre_technique}
            for d in detections
        ],
        "analysis": {
            "engine": (scored_run.engine_versions or {}).get("display_string") if scored_run else None,
            "completed_at": scored_run.completed_at.isoformat() if scored_run and scored_run.completed_at else None,
            "intel_sources": [s["name"] for s in (scored_run.engine_versions or {}).get("intel_sources") or [] if not s.get("unavailable")] if scored_run else [],
            "limits": [f"Analysis limit reached: {name.replace('_', ' ')} ({value})"
                       for name, value in (scored_run.result_limits or {}).items() if value] if scored_run else [],
        },
        "artifacts": [
            {"type": a.artifact_type, "sha256": a.sha256, "size_bytes": a.size_bytes}
            for a in artifacts
        ],
    }

    if format_type == "pdf":
        pdf_bytes = await asyncio.to_thread(build_investigation_pdf, bundle)  # CPU work: keep the event loop free
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="investigation-{inv.id}.pdf"',
                "X-Content-SHA256": hashlib.sha256(pdf_bytes).hexdigest(),  # lets the receiver verify the file
                "Cache-Control": "no-store",
            },
        )

    return bundle


# ── Network evidence by host ────────────────────────────────────────────────
# Captures and analyses describe a host. These routes list them for a host whoever they were taken for (a person, an
# alert or an anomaly); every file and run says which investigation it belongs to, and the routes above keep working on it.

host_router = APIRouter(prefix="/nodes", tags=["Host network evidence"])


async def _host_or_404(session: AsyncSession, node_id: int) -> MonitoredNode:
    node = (await session.execute(select(MonitoredNode).where(MonitoredNode.id == node_id))).scalar_one_or_none()
    if node is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    return node


@host_router.get("/{node_id}/evidence")
async def list_host_evidence(
    node_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    await _host_or_404(session, node_id)
    return {"schema_version": 1, "node_id": node_id, "upload_limit_mb": settings.PCAP_MAX_UPLOAD_MB,
            "items": await _evidence_items(session, InvestigationEvidence.node_id == node_id)}


@host_router.get("/{node_id}/analysis")
async def list_host_analysis_runs(
    node_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    await _host_or_404(session, node_id)
    items = await _run_items(session, PcapAnalysisRuns.evidence_id.in_(
        select(InvestigationEvidence.id).where(InvestigationEvidence.node_id == node_id)))
    return {"schema_version": 1, "node_id": node_id, "total_runs": len(items), "items": items}


@host_router.post("/{node_id}/evidence/capture", status_code=status.HTTP_202_ACCEPTED)
async def capture_host_evidence(
    node_id: int = Path(..., ge=1),
    history_minutes: Optional[int] = Query(None, ge=1, le=10080, description="Default: all the history the host kept"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
) -> dict[str, Any]:
    """Take a snapshot of the host's recent packets. No investigation is needed."""
    await _host_or_404(session, node_id)
    workspace = await host_workspace(session, node_id)
    queued_files = await request_pcap_evidence_for_investigation(
        session, node_id=node_id, investigation_id=workspace.id, trigger_type="manual",
        window_seconds=history_minutes * 60 if history_minutes else None,
    )
    return {"status": "queued" if queued_files else "unavailable", "node_id": node_id, "queued_files": queued_files}


@host_router.get("/{node_id}/timeline")
async def get_host_timeline(
    node_id: int = Path(..., ge=1),
    at: Optional[datetime] = Query(None, description="Centre the window on this moment (for example the end of a capture); default is now"),
    investigation_id: Optional[int] = Query(None, ge=1, description="Use this investigation's trigger as the centre"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> dict[str, Any]:
    """What the host was doing around a moment: processes, connections, captured traffic and logs."""
    await _host_or_404(session, node_id)
    if at is not None and at.tzinfo is None:
        raise HTTPException(status_code=400, detail="at must include a timezone")
    if investigation_id is not None:
        investigation = (await session.execute(select(AgentInvestigation).where(
            AgentInvestigation.id == investigation_id, AgentInvestigation.node_id == node_id))).scalar_one_or_none()
        if investigation is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found for this host")
    else:
        investigation = (await session.execute(select(AgentInvestigation).where(
            AgentInvestigation.node_id == node_id, AgentInvestigation.is_workspace.is_(True)))).scalar_one_or_none()
        if investigation is None:  # nothing taken by hand yet: a record that is never stored
            investigation = AgentInvestigation(id=0, node_id=node_id, trigger_type="manual", queued_at=datetime.now(timezone.utc))
    if at is not None or investigation.is_workspace or investigation.id == 0:
        result = await build_timeline(session, investigation, anchor_at=at or datetime.now(timezone.utc))
        result["source"] = "live"
        if at is None:
            result["anchor_kind"] = "now"
    else:
        result = await timeline_for(session, investigation)
    for event in result["events"]:  # host command lines and log text can carry credentials
        event["detail"] = redact_sensitive_message(event["detail"]) or ""
    for change in result["process_changes"]:
        change["command"] = redact_sensitive_message(change["command"]) or ""
    return result
