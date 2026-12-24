import logging
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from pydantic import BaseModel, Field, computed_field, field_validator
from sqlalchemy import String, and_, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from core.database import get_session
from services.heartbeat import HeartbeatRejected, apply_heartbeat
from core.api_auth import require_admin, require_node_enrollment, require_operator, require_read
from core.security import redact_sensitive_message, validate_collector_url
from integrations.agent.pcap_contract import validate_pcap_file_list
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode
from models.pcap_analysis import PcapAnalysisRuns, PcapSeverityScores
from models.category_status import CategoryCollectionStatus
from integrations.agent.client import AgentCollectorClient
from services.node_diagnostics import diagnostics_view
from services.nodes import STREAM_ADDRESS, CollectorUnavailable, EnrollmentDenied, NodeService
from services.collection_status import summarize_category_statuses
from core.config import settings
from core.cursors import decode_cursor, encode_cursor

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/nodes", tags=["Nodes"])


class NodeRegisterRequest(BaseModel):
    hostname: str = Field(
        ...,
        min_length=1,
        max_length=253,
        pattern=r"^[a-zA-Z0-9_\.\-]+$",
        description="Node hostname",
    )
    collector_url: str = Field(
        ...,
        min_length=7,
        max_length=2048,
        description="Base URL of the PALANTIR Linux host collector",
    )
    agent_token: Optional[str] = Field(
        default=None,
        min_length=32,
        max_length=256,
        pattern=r"^[A-Za-z0-9._-]+$",
        description="This host's own collector key; leave out for a host that uses the shared AGENT_AUTH_TOKEN",
    )
    os_type: str = Field(
        default="linux",
        min_length=1,
        max_length=64,
        description="Operating system type or distro name",
    )

    model_config = {"extra": "ignore"}

    @field_validator("collector_url")
    @classmethod
    def validate_collector_url(cls, v: str) -> str:
        if v.strip().startswith("stream://"):  # a host that connects out has no address to check
            match = STREAM_ADDRESS.match(v.strip())
            if not match:
                raise ValueError("Invalid collector_url: a streaming address is stream:// followed by the host's machine ID (letters, digits, '.', '_' or '-', up to 128)")
            return f"stream://{match.group(1).lower()}"
        try:
            return validate_collector_url(v)
        except ValueError as err:
            raise ValueError(f"Invalid collector_url: {err}")

    @field_validator("os_type", mode="before")
    @classmethod
    def normalize_os_type(cls, value: str) -> str:
        return value.strip().lower() if isinstance(value, str) else value


class NodeResponse(BaseModel):
    id: int
    machine_id: Optional[str] = None
    hostname: str
    collector_url: Optional[str] = None
    capabilities: Optional[dict] = None
    pcap_history_minutes: Optional[int] = None
    pcap_max_size_mb: Optional[int] = None
    os_type: str
    active: bool
    pending_approval: bool = False
    uses_shared_key: bool = False
    context_count: Optional[int] = None
    alert_count: Optional[int] = None
    last_seen_at: datetime
    last_collection_at: Optional[datetime] = None
    collector_version: Optional[str] = None
    # The collector's clock minus the master's at the last poll, and the round trip that bounds its accuracy.
    clock_offset_seconds: Optional[float] = None
    clock_offset_error_ms: Optional[int] = None

    active_alerts_count: int = 0

    @computed_field
    @property
    def reachability(self) -> str:
        seen_at = self.last_seen_at
        if seen_at.tzinfo is None:
            seen_at = seen_at.replace(tzinfo=timezone.utc)
        age_seconds = max(0.0, (datetime.now(timezone.utc) - seen_at).total_seconds())
        if age_seconds <= settings.NODE_REACHABLE_SECONDS:
            return "reachable"
        if age_seconds <= settings.NODE_STALE_SECONDS:
            return "stale"
        return "unreachable"

    model_config = {"from_attributes": True}


class NodeSearchResponse(BaseModel):
    schema_version: int
    filters: dict
    items: List[NodeResponse]
    has_more: bool
    next_cursor: Optional[str] = None


INACTIVE_HOST = "This host is deactivated, so PALANTIR no longer contacts its collector. Stored captures stay available."


@router.get("", response_model=List[NodeResponse])
async def list_monitored_nodes(
    active_only: bool = True,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    nodes = await NodeService.list_nodes(session, active_only=active_only)
    return nodes


@router.get("/evidence-summary")
async def hosts_evidence_summary(
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> list[dict]:
    """Per host: how many snapshots it has, when the last was taken, and the worst risk of any analysis. Hosts with no evidence have no row."""
    captures = (await session.execute(
        select(
            InvestigationEvidence.node_id,
            func.count(func.distinct(func.coalesce(InvestigationEvidence.capture_snapshot_id, func.cast(InvestigationEvidence.id, String)))),
            func.max(InvestigationEvidence.captured_at),
        ).where(InvestigationEvidence.status.in_(("complete", "unavailable")), InvestigationEvidence.node_id.is_not(None)).group_by(InvestigationEvidence.node_id)
    )).all()
    worst = {
        node_id: (score, severity) for node_id, score, severity in (await session.execute(
            select(PcapAnalysisRuns.node_id, PcapSeverityScores.overall_score, PcapSeverityScores.overall_severity)
            .join(PcapAnalysisRuns, PcapAnalysisRuns.run_id == PcapSeverityScores.run_id)
            .where(PcapAnalysisRuns.status == "complete")
            # One row per host, picked in SQL: loading every score ever stored grew with the evidence.
            .distinct(PcapAnalysisRuns.node_id)
            .order_by(PcapAnalysisRuns.node_id, PcapSeverityScores.overall_score.desc())
        )).all()
    }
    return [
        {
            "node_id": node_id, "snapshots": snapshots, "last_captured_at": last.isoformat() if last else None,
            "worst_score": round(float(worst[node_id][0]) * 10) if node_id in worst else None,
            "worst_severity": worst[node_id][1] if node_id in worst else None,
        }
        for node_id, snapshots, last in captures
    ]


@router.get("/search", response_model=NodeSearchResponse)
async def search_monitored_nodes(
    q: Optional[str] = Query(default=None, max_length=253),
    active: Optional[bool] = None,
    os_type: Optional[str] = Query(default=None, max_length=32),
    reachability: Optional[str] = Query(default=None, pattern="^(reachable|stale|unreachable)$"),
    capability_key: Optional[str] = Query(default=None, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$"),
    capability_value: Optional[str] = Query(default=None, max_length=256),
    category: Optional[str] = Query(default=None, max_length=32),
    category_status: Optional[str] = Query(
        default=None,
        pattern="^(available|not_configured|unsupported|stale|collection_error|unknown)$",
    ),
    source: Optional[str] = Query(default=None, pattern="^(palantir-agent)$"),
    limit: int = Query(default=100, ge=1, le=500),
    cursor: Optional[str] = None,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    if bool(capability_key) != bool(capability_value):
        raise HTTPException(status_code=400, detail="capability_key and capability_value must be provided together")
    if category_status and not category:
        raise HTTPException(status_code=400, detail="category is required with category_status")
    if category_status and not source:
        raise HTTPException(status_code=400, detail="source is required with category_status")
    valid_categories = {"system", "storage", "network", "services", "processes", "connections", "containers", "vms"}
    if category and category not in valid_categories:
        raise HTTPException(status_code=400, detail="Unknown collection category")
    if os_type and not all(ch.isalnum() or ch in "_-" for ch in os_type):
        raise HTTPException(status_code=400, detail="Invalid os_type")

    try:
        position = decode_cursor(cursor, {"hostname", "id"})
        cursor_id = int(position["id"]) if position else None
        cursor_hostname = position["hostname"] if position else None
        if position and (not isinstance(cursor_hostname, str) or cursor_id <= 0):
            raise ValueError("Cursor is invalid")
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc) or "Cursor is invalid") from exc

    now = datetime.now(timezone.utc)
    statement = select(MonitoredNode)
    if q:
        statement = statement.where(MonitoredNode.hostname.icontains(q, autoescape=True))
    if active is not None:
        statement = statement.where(MonitoredNode.active == active)
    if os_type:
        statement = statement.where(MonitoredNode.os_type == os_type.lower())
    if capability_key:
        statement = statement.where(
            MonitoredNode.capabilities.is_not(None),
            MonitoredNode.capabilities[capability_key].as_string() == capability_value,
        )
    if reachability == "reachable":
        statement = statement.where(MonitoredNode.last_seen_at >= now - timedelta(seconds=settings.NODE_REACHABLE_SECONDS))
    elif reachability == "stale":
        statement = statement.where(
            MonitoredNode.last_seen_at < now - timedelta(seconds=settings.NODE_REACHABLE_SECONDS),
            MonitoredNode.last_seen_at >= now - timedelta(seconds=settings.NODE_STALE_SECONDS),
        )
    elif reachability == "unreachable":
        statement = statement.where(MonitoredNode.last_seen_at < now - timedelta(seconds=settings.NODE_STALE_SECONDS))

    if category_status:
        status_conditions = []
        cutoff = now - timedelta(seconds=settings.METRIC_STALE_SECONDS)
        if category_status == "stale":
            status_conditions.append(and_(
                CategoryCollectionStatus.last_success_at.is_not(None),
                CategoryCollectionStatus.last_success_at < cutoff,
            ))
        elif category_status == "available":
            status_conditions.append(and_(
                CategoryCollectionStatus.last_success_at >= cutoff,
                CategoryCollectionStatus.status != "collection_error",
            ))
        elif category_status == "collection_error":
            status_conditions.append(and_(
                CategoryCollectionStatus.status == "collection_error",
                or_(CategoryCollectionStatus.last_success_at.is_(None), CategoryCollectionStatus.last_success_at >= cutoff),
            ))
        elif category_status == "unknown":
            has_unknown = exists(select(1).where(
                CategoryCollectionStatus.node_id == MonitoredNode.id,
                CategoryCollectionStatus.category == category,
                CategoryCollectionStatus.source == source,
                CategoryCollectionStatus.status == "unknown",
            ))
            source_expected = and_(
                source == "palantir-agent", MonitoredNode.collector_url.is_not(None)
            ) if source == "palantir-agent" else False
            missing_status = exists(select(1).where(
                CategoryCollectionStatus.node_id == MonitoredNode.id,
                CategoryCollectionStatus.category == category,
                CategoryCollectionStatus.source == source,
            ))
            statement = statement.where(or_(
                has_unknown,
                and_(source_expected, ~missing_status),
            ))
            status_conditions = []
        else:
            status_conditions.append(CategoryCollectionStatus.status == category_status)
        if status_conditions:
            matching_nodes = select(CategoryCollectionStatus.node_id).where(
                CategoryCollectionStatus.category == category,
                CategoryCollectionStatus.source == source,
                or_(*status_conditions),
            )
            statement = statement.where(MonitoredNode.id.in_(matching_nodes))

    if cursor_id is not None:
        statement = statement.where(or_(
            MonitoredNode.hostname > cursor_hostname,
            and_(MonitoredNode.hostname == cursor_hostname, MonitoredNode.id > cursor_id),
        ))
    statement = statement.order_by(MonitoredNode.hostname.asc(), MonitoredNode.id.asc()).limit(limit + 1)
    rows = (await session.execute(statement)).scalars().all()
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = encode_cursor({"hostname": page[-1].hostname, "id": page[-1].id}) if has_more and page else None
    return {
        "schema_version": 1,
        "filters": {"q": q, "active": active, "os_type": os_type, "reachability": reachability,
                    "capability_key": capability_key, "capability_value": capability_value,
                    "category": category, "category_status": category_status, "source": source},
        "items": [NodeResponse.model_validate(node) for node in page],
        "has_more": has_more,
        "next_cursor": next_cursor,
    }


@router.post("", response_model=NodeResponse, status_code=status.HTTP_201_CREATED)
async def register_monitored_node(
    req: NodeRegisterRequest,
    session: AsyncSession = Depends(get_session),
    api_role: str = Depends(require_node_enrollment),
):
    try:
        node = await NodeService.register_node(
            hostname=req.hostname,
            os_type=req.os_type,
            session=session,
            collector_url=req.collector_url,
            agent_token=req.agent_token,
            enroll_only=api_role == "enroll",
        )
        return node
    except EnrollmentDenied as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e))
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except CollectorUnavailable as e:
        logger.warning(f"Host collector unreachable during registration of {req.hostname}: {e}")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Host collector unreachable or returned an invalid response: {e}",
        )
    except Exception as e:
        logger.exception(f"Unexpected failure registering node {req.hostname}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to register node due to an internal error",
        )


class HeartbeatRequest(BaseModel):
    # "." and "_" and short names: the collector falls back to host-<hostname> when it has no machine-id file
    machine_id: str = Field(..., min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    collector_url: str = Field(..., min_length=8, max_length=512)
    timestamp: int = Field(..., ge=0)
    signature: str = Field(..., min_length=64, max_length=64, pattern=r"^[0-9a-f]+$")

    model_config = {"extra": "forbid"}


# No bearer dependency: collectors do not hold API tokens. The HMAC signature,
# made with the shared agent token, is the authentication.
@router.post("/heartbeat")
async def receive_collector_heartbeat(
    report: HeartbeatRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    try:
        return await apply_heartbeat(session, **report.model_dump())
    except HeartbeatRejected as exc:
        # Who sent it, so an unenrolled or misconfigured host can be found (the call is unauthenticated: %r keeps hostile text on one line).
        logger.warning("Rejected collector heartbeat from machine %.12s at %r: %s", report.machine_id, report.collector_url, exc.detail)
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/{node_id}", response_model=NodeResponse)
async def get_monitored_node(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    return node


@router.get("/{node_id}/capabilities")
async def get_node_capabilities(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    return {
        "node_id": node.id,
        "hostname": node.hostname,
        "collector_url": node.collector_url,
        "capabilities": node.capabilities or {},
    }


@router.get("/{node_id}/collection-status")
async def get_node_collection_status(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    result = await session.execute(
        select(CategoryCollectionStatus).where(CategoryCollectionStatus.node_id == node_id)
    )
    categories = summarize_category_statuses(
        has_collector=bool(node.collector_url),
        rows=list(result.scalars().all()),
    )
    return {
        "schema_version": 1,
        "node_id": node.id,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "stale_after_seconds": settings.METRIC_STALE_SECONDS,
        "categories": categories,
    }


@router.delete("/{node_id}", status_code=status.HTTP_204_NO_CONTENT)
async def deactivate_monitored_node(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
):
    success = await NodeService.deactivate_node(node_id, session)
    if not success:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")


@router.post("/{node_id}/approve", response_model=NodeResponse)
async def approve_monitored_node(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
):
    """Start polling a host that enrolled itself with the install token."""
    try:
        node = await NodeService.approve_node(node_id, session)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    if node is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    return node


@router.post("/{node_id}/processes/{pid}/kill")
async def kill_node_process(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    pid: int = Path(..., ge=2, description="Target process ID to terminate"),
    signal_type: str = Query(default="SIGTERM", pattern="^(SIGTERM|SIGKILL|15|9)$"),
    tree: bool = Query(default=False, description="Also terminate every descendant process"),
    expected_start_time: float = Query(..., ge=0, description="Start time (Unix seconds) of the process shown to the operator"),
    expected_process_name: Optional[str] = Query(default=None, max_length=256),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    """The collector signals only a process that still has this start time (and name): process numbers are reused."""
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    collector = AgentCollectorClient(node.collector_url, token=node.agent_token)
    try:
        res = await collector.kill_process(pid, signal_type=signal_type, tree=tree, expected_process_name=expected_process_name,
                                           expected_start_time=expected_start_time)
        return res
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Failed to terminate process: {exc}")


@router.get("/{node_id}/diagnostics")
async def get_node_diagnostics(
    node_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    """What the host's collector can and cannot read right now (why a number is missing), without host paths or secrets."""
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    try:
        return diagnostics_view(await AgentCollectorClient(node.collector_url, token=node.agent_token).get_diagnostics())
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY,
                            detail=redact_sensitive_message(f"Failed to read host diagnostics: {exc}")) from exc


@router.get("/{node_id}/capture/status")
async def get_node_capture_status(
    node_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    try:
        result = await AgentCollectorClient(node.collector_url, token=node.agent_token).get_pcap_status()
        if isinstance(result, dict) and result.get("last_error") is not None:
            result["last_error"] = redact_sensitive_message(str(result["last_error"]))
        return result
    except Exception as exc:
        detail = redact_sensitive_message(f"Failed to read capture status: {exc}")
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=detail) from exc


@router.get("/{node_id}/capture/files")
async def get_node_capture_files(
    node_id: int = Path(..., ge=1),
    snapshot_id: str | None = Query(default=None, pattern=r"^[0-9a-f]{32}$"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    try:
        payload = await AgentCollectorClient(node.collector_url, token=node.agent_token).get_pcap_files(snapshot_id)
        validated_files = [item.model_dump(mode="json") for item in validate_pcap_file_list(payload)]
        return {"schema_version": payload.get("schema_version", 1), "files": validated_files}
    except Exception as exc:
        detail = "Collector returned an invalid PCAP file manifest" if isinstance(exc, ValueError) else (
            redact_sensitive_message(f"Failed to list capture files: {exc}")
        )
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=detail) from exc


@router.post("/{node_id}/capture/start")
async def start_node_capture(
    node_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    try:
        return await AgentCollectorClient(node.collector_url, token=node.agent_token).start_pcap_capture()
    except Exception as exc:
        detail = redact_sensitive_message(f"Failed to start packet capture: {exc}")
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=detail) from exc


class CaptureHistoryRequest(BaseModel):
    history_minutes: int = Field(..., ge=5, le=1440)
    max_size_mb: int = Field(..., ge=50, le=1_048_576)


@router.put("/{node_id}/capture/settings")
async def set_node_capture_settings(
    req: CaptureHistoryRequest,
    node_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
):
    """How much packet history this host keeps. The host checks it against its own disk before accepting."""
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    applied, error = True, None
    try:
        await AgentCollectorClient(node.collector_url, token=node.agent_token).set_pcap_history(req.history_minutes * 60, req.max_size_mb)
    except Exception as exc:
        message = redact_sensitive_message(str(exc))
        if "HTTP 422" in message:  # the host refused these values (for example, more than its disk allows)
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=message) from exc
        applied, error = False, message
    node.pcap_history_minutes = req.history_minutes
    node.pcap_max_size_mb = req.max_size_mb
    await session.commit()
    return {"history_minutes": req.history_minutes, "max_size_mb": req.max_size_mb, "applied": applied, "error": error}


class CaptureFilterRequest(BaseModel):
    filter: str = Field(default="", max_length=512)


@router.put("/{node_id}/capture/filter")
async def set_node_capture_filter(
    req: CaptureFilterRequest,
    node_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
):
    """Keep only the traffic that matches this BPF filter on the host (blank keeps everything). The host checks it and remembers it."""
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    try:
        return await AgentCollectorClient(node.collector_url, token=node.agent_token).set_pcap_filter(req.filter)
    except Exception as exc:
        message = redact_sensitive_message(str(exc))
        if "HTTP 422" in message:  # the host compiled it and said no
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=message) from exc
        if "HTTP 404" in message or "HTTP 405" in message:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="This host's collector is too old to change the capture filter. Update the collector on the host, then try again.") from exc
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"The filter was not set: {message}") from exc


@router.post("/{node_id}/capture/stop")
async def stop_node_capture(
    node_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    try:
        return await AgentCollectorClient(node.collector_url, token=node.agent_token).stop_pcap_capture()
    except Exception as exc:
        detail = redact_sensitive_message(f"Failed to stop packet capture: {exc}")
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=detail) from exc


@router.post("/{node_id}/containers/{container_id}/stop")
async def stop_node_container(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    container_id: str = Path(..., min_length=1, max_length=128, description="Container ID or name"),
    timeout_seconds: int = Query(default=10, ge=0, le=60),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    collector = AgentCollectorClient(node.collector_url, token=node.agent_token)
    try:
        res = await collector.stop_container(container_id, timeout_seconds=timeout_seconds)
        return res
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Failed to stop container: {exc}")


@router.post("/{node_id}/vms/{vm_id}/stop")
async def stop_node_vm(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    vm_id: str = Path(..., min_length=1, max_length=128, description="VM ID or name"),
    force: bool = Query(default=False),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    collector = AgentCollectorClient(node.collector_url, token=node.agent_token)
    try:
        res = await collector.stop_vm(vm_id, force=force)
        return res
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Failed to stop VM: {exc}")


@router.post("/{node_id}/containers/{container_id}/start")
async def start_node_container(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    container_id: str = Path(..., min_length=1, max_length=128, description="Container ID or name"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    collector = AgentCollectorClient(node.collector_url, token=node.agent_token)
    try:
        res = await collector.start_container(container_id)
        return res
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Failed to start container: {exc}")


@router.post("/{node_id}/containers/{container_id}/restart")
async def restart_node_container(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    container_id: str = Path(..., min_length=1, max_length=128, description="Container ID or name"),
    timeout_seconds: int = Query(default=10, ge=0, le=60),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    collector = AgentCollectorClient(node.collector_url, token=node.agent_token)
    try:
        res = await collector.restart_container(container_id, timeout_seconds=timeout_seconds)
        return res
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Failed to restart container: {exc}")


@router.get("/{node_id}/containers/{container_id}/logs")
async def get_node_container_logs(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    container_id: str = Path(..., min_length=1, max_length=128, description="Container ID or name"),
    tail: int = Query(default=200, ge=1, le=5000),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    collector = AgentCollectorClient(node.collector_url, token=node.agent_token)
    try:
        res = await collector.get_container_logs(container_id, tail=tail)
        return res
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Failed to fetch container logs: {exc}")


@router.post("/{node_id}/vms/{vm_id}/start")
async def start_node_vm(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    vm_id: str = Path(..., min_length=1, max_length=128, description="VM ID or name"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    collector = AgentCollectorClient(node.collector_url, token=node.agent_token)
    try:
        res = await collector.start_vm(vm_id)
        return res
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Failed to start VM: {exc}")


@router.post("/{node_id}/vms/{vm_id}/restart")
async def restart_node_vm(
    node_id: int = Path(..., ge=1, description="Monitored node ID"),
    vm_id: str = Path(..., min_length=1, max_length=128, description="VM ID or name"),
    force: bool = Query(default=False),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
):
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Node not found")
    if not node.collector_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Node does not have an active collector")
    if not node.active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INACTIVE_HOST)
    collector = AgentCollectorClient(node.collector_url, token=node.agent_token)
    try:
        res = await collector.restart_vm(vm_id, force=force)
        return res
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Failed to restart VM: {exc}")


