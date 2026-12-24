from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from core.config import settings
from core.api_auth import require_operator
from core.database import get_session
from core.filesystems import root_filesystem
from models.alert import AlertEvent
from models.anomaly import AnomalyEvent
from models.category_status import CategoryCollectionStatus
from models.metric import MetricSnapshot
from services.collection_status import summarize_category_statuses
from services.nodes import active_alerts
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

    # From the small status table: a host's poll time moves even when it fails, and max(collected_at) scans samples.
    last_reading = (await session.execute(
        select(func.max(CategoryCollectionStatus.last_success_at))
        .where(CategoryCollectionStatus.node_id.in_([node.id for node in nodes if node.active]))
    )).scalar()
    latest_metric_at = _utc(last_reading) if last_reading else None
    active_alert_count = await session.execute(select(func.count()).select_from(active_alerts().subquery()))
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
    nodes = (await session.execute(select(MonitoredNode).where(MonitoredNode.active.is_(True)))).scalars().all()
    snapshots = await _newest_full_snapshots(session, "system", [node.id for node in nodes], now) if nodes else {}
    rows = sorted(
        ((node, snapshots[node.id]) for node in nodes if node.id in snapshots and snapshots[node.id].cpu_pct is not None),
        key=lambda pair: (-pair[1].cpu_pct, pair[0].hostname),
    )[:limit]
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


def _reachability(node: MonitoredNode, now: datetime) -> str:
    age = max(0, (now - _utc(node.last_seen_at)).total_seconds())
    return "reachable" if age <= settings.NODE_REACHABLE_SECONDS else "stale" if age <= settings.NODE_STALE_SECONDS else "unreachable"


async def _newest_full_snapshots(session: AsyncSession, category: str, node_ids: list[int], now: datetime) -> dict[int, MetricSnapshot]:
    """Each host's newest regular snapshot of a category (per-second CPU rows excluded), inside the retention window.

    One index-ordered lookup per host (LATERAL ... LIMIT 1) instead of ranking every retained row: the ranking form
    scanned the whole partition, 1.3 s with 6 hosts."""
    newest = (
        select(MetricSnapshot)
        .where(
            MetricSnapshot.node_id == MonitoredNode.id,
            MetricSnapshot.category == category,
            MetricSnapshot.collected_at >= now - timedelta(hours=settings.METRICS_RETENTION_HOURS),
            MetricSnapshot.data["sample"].as_string().is_(None),
        )
        .order_by(MetricSnapshot.collected_at.desc(), MetricSnapshot.id.desc())
        .limit(1)
        .correlate(MonitoredNode)
        .lateral()
    )
    snapshot = aliased(MetricSnapshot, newest)
    rows = (await session.execute(
        select(snapshot).select_from(MonitoredNode).join(newest, true()).where(MonitoredNode.id.in_(node_ids))
    )).scalars().all()
    return {row.node_id: row for row in rows}


def _payload(snapshot: MetricSnapshot | None) -> dict:
    inner = (snapshot.data or {}).get("data") if snapshot is not None and isinstance(snapshot.data, dict) else None
    return inner if isinstance(inner, dict) else {}


_FACT_MAX_LENGTH = 100


def _short_text(value) -> str | None:
    return value[:_FACT_MAX_LENGTH] if isinstance(value, str) and value else None


def _host_facts(data: dict) -> dict:
    """What the collector says about where and on what the host runs, cut down for the browser: known keys, plain
    strings and booleans, short. The instance id, error text and anything unexpected stay out."""
    cloud = data.get("cloud") if isinstance(data.get("cloud"), dict) else {}
    provider = _short_text(cloud.get("provider"))
    metadata = cloud.get("metadata") if isinstance(cloud.get("metadata"), dict) else {}
    time_sync = data.get("time_sync") if isinstance(data.get("time_sync"), dict) else {}
    return {
        "cloud": None if provider is None else {
            "provider": provider, "instance_type": _short_text(metadata.get("instance_type")),
            "region": _short_text(metadata.get("region")), "zone": _short_text(metadata.get("zone")),
            "source": _short_text(cloud.get("metadata_source")),
        },
        "package_manager": _short_text(data.get("package_manager")),
        "reboot_required": data.get("reboot_required") if isinstance(data.get("reboot_required"), bool) else None,
        "time_synchronized": time_sync.get("synchronized") if isinstance(time_sync.get("synchronized"), bool) else None,
    }


def _percent(used, total) -> float | None:
    return round(used / total * 100, 1) if isinstance(used, (int, float)) and isinstance(total, (int, float)) and total > 0 else None


@router.get("/hosts")
async def get_fleet_hosts(session: AsyncSession = Depends(get_session)):
    """One row per active host: reachability, the newest readings, what the collector said about each category,
    the collector's clock offset and open alerts. A reading the collector did not report is null, never zero.
    `pending` lists the hosts that enrolled themselves and wait for an admin."""
    now = datetime.now(timezone.utc)
    pending = [
        {"node_id": node.id, "hostname": node.hostname, "collector_url": node.collector_url,
         "registered_at": _utc(node.registered_at).isoformat()}
        for node in (await session.execute(
            select(MonitoredNode).where(MonitoredNode.pending_approval.is_(True)).order_by(MonitoredNode.registered_at)
        )).scalars()
    ]
    nodes = (await session.execute(
        select(MonitoredNode).where(MonitoredNode.active.is_(True)).order_by(MonitoredNode.hostname)
    )).scalars().all()
    if not nodes:
        return {"schema_version": 1, "generated_at": now.isoformat(), "items": [], "pending": pending}
    ids = [node.id for node in nodes]
    system = await _newest_full_snapshots(session, "system", ids, now)
    storage = await _newest_full_snapshots(session, "storage", ids, now)
    network = await _newest_full_snapshots(session, "network", ids, now)

    status_rows: dict[int, list] = {node_id: [] for node_id in ids}
    for row in (await session.execute(select(CategoryCollectionStatus).where(CategoryCollectionStatus.node_id.in_(ids)))).scalars():
        status_rows[row.node_id].append(row)

    open_alerts = active_alerts(AlertEvent.node_id.in_(ids)).subquery()
    alert_counts: dict[int, dict[str, int]] = {}
    for node_id, level, count in (await session.execute(
        select(open_alerts.c.node_id, open_alerts.c.status, func.count()).group_by(open_alerts.c.node_id, open_alerts.c.status)
    )).all():
        alert_counts.setdefault(node_id, {})[level.lower()] = count

    items = []
    for node in nodes:
        snap, data = system.get(node.id), _payload(system.get(node.id))
        swap = data.get("swap") or {}
        load = data.get("load_average") if isinstance(data.get("load_average"), list) else []
        filesystems = [f for f in _payload(storage.get(node.id)).get("filesystems") or [] if isinstance(f, dict)]
        fs_used = [f.get("percent") for f in filesystems if isinstance(f.get("percent"), (int, float))]
        root = root_filesystem(filesystems)
        net = network.get(node.id)
        items.append({
            "node_id": node.id,
            "hostname": node.hostname,
            "os_type": node.os_type,
            "collector_url": node.collector_url,
            "os_release": data.get("os_release") if isinstance(data.get("os_release"), dict) else None,
            **_host_facts(data),
            "reachability": _reachability(node, now),
            "last_seen_at": _utc(node.last_seen_at).isoformat(),
            "last_collection_at": _utc(node.last_collection_at).isoformat() if node.last_collection_at else None,
            "collector_version": node.collector_version,
            "clock_offset_seconds": node.clock_offset_seconds,
            "clock_offset_error_ms": node.clock_offset_error_ms,
            "alerts": {"warning": alert_counts.get(node.id, {}).get("warning", 0), "critical": alert_counts.get(node.id, {}).get("critical", 0)},
            "telemetry": {
                "collected_at": snap.collected_at.isoformat() if snap else None,
                "age_seconds": max(0, int((now - _utc(snap.collected_at)).total_seconds())) if snap else None,
                "cpu_pct": snap.cpu_pct if snap else None,
                "cores": data.get("cpu_logical_count"),
                "ram_pct": _percent(snap.ram_used_mb, snap.ram_total_mb) if snap else None,
                "ram_total_mb": snap.ram_total_mb if snap else None,
                "swap_pct": swap.get("percent") if isinstance(swap.get("percent"), (int, float)) else None,
                "load": [value for value in load[:3] if isinstance(value, (int, float))],
                "uptime_seconds": data.get("uptime_seconds"),
                "disk_root_pct": root.get("percent") if root else None,
                "disk_root_used_bytes": root.get("used_bytes") if root else None,
                "disk_root_total_bytes": root.get("total_bytes") if root else None,
                "disk_max_pct": max(fs_used) if fs_used else None,
                "net_rx_bps": net.net_rx_bps if net else None,
                "net_tx_bps": net.net_tx_bps if net else None,
                "net_age_seconds": max(0, int((now - _utc(net.collected_at)).total_seconds())) if net else None,
            },
            "categories": [
                {key: item[key] for key in ("category", "status", "collector_state", "collector_reason", "last_success_at", "duration_ms", "data_age_seconds")}
                for item in summarize_category_statuses(bool(node.collector_url), status_rows[node.id], now)
            ],
        })
    return {"schema_version": 1, "generated_at": now.isoformat(), "items": items, "pending": pending}


@router.post("/refresh", status_code=status.HTTP_202_ACCEPTED)
async def trigger_fleet_refresh(_role: None = Depends(require_operator)):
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
