from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import settings
from core.api_auth import require_admin
from core.database import get_session
from models.alert import AlertEvent
from models.anomaly import AnomalyEvent
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from models.service_heartbeat import ServiceHeartbeat
from workers.metrics_tasks import collect_all_nodes

router = APIRouter(prefix="/fleet", tags=["Fleet"])


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


# Seconds between scheduled runs of tasks slower than the default stale threshold
# (see beat_schedule in workers/celery_app.py).
_SLOW_TASK_INTERVALS = {"anomaly_evaluation": 300}


def _worker_status(row: ServiceHeartbeat | None, now: datetime) -> dict:
    if row is None:
        return {"status": "unknown", "last_started_at": None, "last_completed_at": None, "error_code": None}
    if row.status == "running":
        started = _utc(row.last_started_at) if row.last_started_at else now
        status = "running" if (now - started).total_seconds() <= settings.WORKER_HEARTBEAT_STALE_SECONDS else "stale"
    elif row.last_completed_at is None:
        status = "unknown"
    elif (now - _utc(row.last_completed_at)).total_seconds() > max(
        # A task is only stale once it has missed a run.
        settings.WORKER_HEARTBEAT_STALE_SECONDS, 2 * _SLOW_TASK_INTERVALS.get(row.name, 0)
    ):
        status = "stale"
    else:
        status = "healthy" if row.status == "completed" else row.status
    return {
        "status": status,
        "last_started_at": row.last_started_at.isoformat() if row.last_started_at else None,
        "last_completed_at": row.last_completed_at.isoformat() if row.last_completed_at else None,
        "last_success_at": row.last_success_at.isoformat() if row.last_success_at else None,
        "last_duration_ms": row.last_duration_ms,
        "run_count": row.run_count,
        "failure_count": row.failure_count,
        "failure_rate": round(row.failure_count / row.run_count, 4) if row.run_count else None,
        "error_code": row.error_code,
    }


@router.get("/summary")
async def get_fleet_summary(session: AsyncSession = Depends(get_session)):
    now = datetime.now(timezone.utc)
    nodes = (await session.execute(select(MonitoredNode))).scalars().all()
    enabled = [node for node in nodes if node.active]
    reachability = {"reachable": 0, "stale": 0, "unreachable": 0}
    for node in enabled:
        age = max(0, (now - _utc(node.last_seen_at)).total_seconds())
        state = (
            "reachable" if age <= settings.NODE_REACHABLE_SECONDS
            else "stale" if age <= settings.NODE_STALE_SECONDS
            else "unreachable"
        )
        reachability[state] += 1

    latest_metric = await session.execute(select(func.max(MetricSnapshot.collected_at)))
    latest_alerts = (
        select(
            AlertEvent.id.label("event_id"),
            func.row_number().over(
                partition_by=(AlertEvent.node_id, AlertEvent.alert_name, AlertEvent.chart),
                order_by=(AlertEvent.received_at.desc(), AlertEvent.id.desc()),
            ).label("rank"),
        )
        .subquery()
    )
    active_alert_count = await session.execute(
        select(func.count())
        .select_from(AlertEvent)
        .join(latest_alerts, AlertEvent.id == latest_alerts.c.event_id)
        .where(latest_alerts.c.rank == 1, AlertEvent.status.in_(("WARNING", "CRITICAL")))
    )
    latest_metric_at = latest_metric.scalar_one_or_none()
    recent_since = now - timedelta(hours=24)
    anomaly_count = await session.execute(
        select(func.count()).select_from(AnomalyEvent).where(AnomalyEvent.detected_at >= recent_since)
    )
    recent_anomalies = await session.execute(
        select(AnomalyEvent, MonitoredNode.hostname)
        .join(MonitoredNode, MonitoredNode.id == AnomalyEvent.node_id)
        .where(AnomalyEvent.detected_at >= recent_since)
        .order_by(AnomalyEvent.detected_at.desc(), AnomalyEvent.id.desc())
        .limit(5)
    )
    heartbeats = (await session.execute(select(ServiceHeartbeat))).scalars().all()
    heartbeat_by_name = {row.name: row for row in heartbeats}

    return {
        "schema_version": 1,
        "generated_at": now.isoformat(),
        "nodes": {
            "total": len(nodes),
            "enabled": len(enabled),
            "disabled": len(nodes) - len(enabled),
            **reachability,
        },
        "latest_metric_at": latest_metric_at.isoformat() if latest_metric_at else None,
        "active_alerts": {"count": active_alert_count.scalar_one()},
        "recent_anomalies": {
            "window_since": recent_since.isoformat(),
            "count": anomaly_count.scalar_one(),
            "latest": [
                {
                    "id": event.id,
                    "node_id": event.node_id,
                    "hostname": hostname,
                    "detected_at": event.detected_at.isoformat(),
                    "max_score": event.max_score,
                    "contexts": event.contexts,
                }
                for event, hostname in recent_anomalies.all()
            ],
        },
        "health": {
            "api": {"status": "healthy"},
            "database": {"status": "healthy"},
            "workers": {
                name: _worker_status(heartbeat_by_name.get(name), now)
                for name in ("metrics_collection", "anomaly_evaluation", "celery_beat_dispatch")
            },
            "worker_semantics": "A task heartbeat confirms pipeline execution and reports node-level failures, not per-category or per-node collection success.",
        },
    }


@router.get("/telemetry")
async def get_fleet_telemetry(
    limit: int = Query(default=10, ge=1, le=50),
    session: AsyncSession = Depends(get_session),
):
    """Return each active host's newest full system snapshot, ranked by CPU."""
    now = datetime.now(timezone.utc)
    latest_per_node = (
        select(
            MetricSnapshot.id.label("snapshot_id"),
            MetricSnapshot.node_id.label("node_id"),
            MetricSnapshot.collected_at.label("collected_at"),
            func.row_number().over(
                partition_by=MetricSnapshot.node_id,
                order_by=(MetricSnapshot.collected_at.desc(), MetricSnapshot.id.desc()),
            ).label("snapshot_rank"),
        )
        .where(
            MetricSnapshot.category == "system",
            MetricSnapshot.data["sample"].as_string().is_(None),
        )
        .subquery()
    )
    statement = (
        select(MonitoredNode, MetricSnapshot)
        .join(latest_per_node, latest_per_node.c.node_id == MonitoredNode.id)
        .join(
            MetricSnapshot,
            and_(
                MetricSnapshot.id == latest_per_node.c.snapshot_id,
                MetricSnapshot.collected_at == latest_per_node.c.collected_at,
            ),
        )
        .where(MonitoredNode.active.is_(True), latest_per_node.c.snapshot_rank == 1)
        .where(MetricSnapshot.cpu_pct.is_not(None))
        .order_by(MetricSnapshot.cpu_pct.desc().nulls_last(), MonitoredNode.hostname.asc())
        .limit(limit)
    )
    rows = (await session.execute(statement)).all()
    return {
        "schema_version": 1,
        "generated_at": now.isoformat(),
        "items": [
            {
                "node_id": node.id,
                "hostname": node.hostname,
                "os_type": node.os_type,
                "collector_url": node.collector_url,
                "last_seen_at": _utc(node.last_seen_at).isoformat(),
                "collected_at": snapshot.collected_at.isoformat(),
                "cpu_pct": snapshot.cpu_pct,
                "ram_used_mb": snapshot.ram_used_mb,
                "ram_total_mb": snapshot.ram_total_mb,
                "ram_pct": (
                    snapshot.ram_used_mb / snapshot.ram_total_mb * 100
                    if snapshot.ram_used_mb is not None
                    and snapshot.ram_total_mb is not None
                    and snapshot.ram_total_mb > 0
                    else None
                ),
                "load_avg": snapshot.load_avg,
                "top_processes": snapshot.top_processes,
                "age_seconds": max(0, int((now - _utc(snapshot.collected_at)).total_seconds())),
            }
            for node, snapshot in rows
        ],
    }


@router.post("/refresh", status_code=status.HTTP_202_ACCEPTED)
async def trigger_fleet_refresh(_role: None = Depends(require_admin)):
    """Queue one immediate, bounded collection pass across active nodes.

    The scheduled once-per-minute collection remains authoritative. This only
    submits that existing worker task and never holds an API request open while
    contacting remote collectors.
    """
    try:
        result = collect_all_nodes.apply_async(expires=55)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Telemetry collection queue is unavailable",
        ) from exc

    return {
        "status": "queued",
        "task_id": getattr(result, "id", None),
        "expires_in_seconds": 55,
    }
