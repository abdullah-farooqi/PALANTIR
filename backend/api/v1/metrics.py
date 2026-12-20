from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy import Float, and_, cast, extract, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from core.config import settings
from core.cursors import decode_cursor, encode_cursor
from core.database import get_session
from models.metric import MetricSnapshot
from services.nodes import NodeService

router = APIRouter(prefix="/nodes/{node_id}/metrics", tags=["Metrics"])
# Every value a chart can ask for. Without `fields` a series carries only the original five, as before.
SERIES_FIELDS = (
    "cpu_pct", "ram_used_mb", "ram_total_mb", "load_avg", "swap_used_mb",
    "cpu_user_pct", "cpu_system_pct", "cpu_iowait_pct", "cpu_steal_pct", "ram_cached_mb",
    "net_rx_bps", "net_tx_bps", "disk_read_bps", "disk_write_bps", "disk_busy_pct",
)
DEFAULT_SERIES_FIELDS = SERIES_FIELDS[:5]


def requested_fields(fields: Optional[str]) -> tuple:
    """The series fields a request names (comma separated), or the original five. Unknown names are a 400."""
    if not fields:
        return DEFAULT_SERIES_FIELDS
    names = [name.strip() for name in fields.split(",") if name.strip()]
    unknown = [name for name in names if name not in SERIES_FIELDS]
    if unknown or not names:
        raise HTTPException(status_code=400, detail=f"Unknown series field: {', '.join(unknown) or fields}")
    return tuple(name for name in SERIES_FIELDS if name in names)
VALID_SOURCES = {"palantir-agent"}


def _is_full_snapshot():
    """True for regular snapshots; per-second CPU sample rows carry data->>'sample'."""
    return MetricSnapshot.data["sample"].as_string().is_(None)


@router.get("/{category}/series")
async def get_metric_series(
    node_id: int = Path(..., ge=1),
    category: str = Path(...),
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    source: Optional[str] = Query(default=None, pattern="^(palantir-agent)$"),
    limit: int = Query(default=250, ge=1, le=1000),
    cursor: Optional[str] = None,
    bucket_seconds: Optional[int] = Query(default=None, ge=10, le=86400),
    kind: str = Query(default="all", pattern="^(all|full|samples)$",
                      description="full = regular snapshots only, samples = per-second CPU rows only"),
    fields: Optional[str] = Query(default=None, max_length=300,
                                  description="Comma separated series fields; default is cpu, ram, load and swap"),
    session: AsyncSession = Depends(get_session),
) -> Dict[str, Any]:
    valid_categories = {"network", "system", "storage", "services", "processes", "connections", "containers", "vms"}
    if category not in valid_categories:
        raise HTTPException(status_code=400, detail="Unknown metric category")
    series_fields = requested_fields(fields)
    if source is not None and source not in VALID_SOURCES:
        raise HTTPException(status_code=400, detail="Unknown metric source")
    node = await NodeService.get_node(node_id, session)
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")

    now = datetime.now(timezone.utc)
    retention_hours = settings.METRICS_RETENTION_HOURS
    earliest = now - timedelta(hours=retention_hours)
    if (since is not None and since.tzinfo is None) or (until is not None and until.tzinfo is None):
        raise HTTPException(status_code=400, detail="since and until must include a timezone")
    since = since.astimezone(timezone.utc) if since else earliest
    until = until.astimezone(timezone.utc) if until else now
    if since >= until:
        raise HTTPException(status_code=400, detail="since must be earlier than until")
    if since < earliest:
        since = earliest
    if until - since > timedelta(hours=retention_hours):
        since = until - timedelta(hours=retention_hours)
    source_expr = func.coalesce(MetricSnapshot.data["source"].as_string(), "palantir-agent")
    filters = [
        MetricSnapshot.node_id == node_id,
        MetricSnapshot.category == category,
        MetricSnapshot.collected_at >= since,
        MetricSnapshot.collected_at < until,
    ]
    if source:
        filters.append(source_expr == source)
    if kind == "full":
        filters.append(_is_full_snapshot())
    elif kind == "samples":
        filters.append(MetricSnapshot.data["sample"].as_string().is_not(None))

    try:
        if bucket_seconds is None:
            position = decode_cursor(cursor, {"collected_at", "id"})
            if position:
                cursor_time = datetime.fromisoformat(position["collected_at"].replace("Z", "+00:00"))
                if cursor_time.tzinfo is None:
                    raise ValueError("Cursor timestamp must include a timezone")
                filters.append(or_(
                    MetricSnapshot.collected_at < cursor_time,
                    and_(MetricSnapshot.collected_at == cursor_time, MetricSnapshot.id < int(position["id"])),
                ))
            statement = (
                select(MetricSnapshot, source_expr.label("source_name"))
                .where(*filters)
                .order_by(MetricSnapshot.collected_at.desc(), MetricSnapshot.id.desc())
                .limit(limit + 1)
            )
            result_rows = (await session.execute(statement)).all()
            has_more = len(result_rows) > limit
            rows = result_rows[:limit]
            items = []
            for snapshot, source_name in rows:
                data = snapshot.data if isinstance(snapshot.data, dict) else {"value": snapshot.data}
                items.append({
                    "schema_version": 1,
                    "node_id": snapshot.node_id,
                    "category": snapshot.category,
                    "source": source_name,
                    "collected_at": snapshot.collected_at.isoformat(),
                    "collection_status": "available",
                    "data": data,
                    "metrics": {field: getattr(snapshot, field) for field in series_fields
                                if getattr(snapshot, field) is not None},
                })
            next_cursor = None
            if has_more and rows:
                snapshot, _ = rows[-1]
                next_cursor = encode_cursor({"collected_at": snapshot.collected_at.isoformat(), "id": snapshot.id})
            aggregation = None
        else:
            position = decode_cursor(cursor, {"bucket_at", "source"})
            bucket_expr = func.to_timestamp(cast(
                func.floor(extract("epoch", MetricSnapshot.collected_at) / bucket_seconds) * bucket_seconds,
                Float,
            ))
            if position:
                bucket_time = datetime.fromisoformat(position["bucket_at"].replace("Z", "+00:00"))
                if bucket_time.tzinfo is None or position["source"] not in VALID_SOURCES:
                    raise ValueError("Cursor is invalid")
                filters.append(or_(
                    bucket_expr < bucket_time,
                    and_(bucket_expr == bucket_time, source_expr > position["source"]),
                ))
            aggregates = [
                func.count(MetricSnapshot.id).label("sample_count"),
                *[
                    aggregate.label(f"{field}_{aggregate_name}")
                    for field in series_fields
                    for aggregate_name, aggregate in (
                        ("avg", func.avg(getattr(MetricSnapshot, field))),
                        ("min", func.min(getattr(MetricSnapshot, field))),
                        ("max", func.max(getattr(MetricSnapshot, field))),
                    )
                ],
            ]
            statement = (
                select(bucket_expr.label("bucket_at"), source_expr.label("source_name"), *aggregates)
                .where(*filters)
                .group_by(bucket_expr, source_expr)
                .order_by(bucket_expr.desc(), source_expr.asc())
                .limit(limit + 1)
            )
            result_rows = (await session.execute(statement)).mappings().all()
            has_more = len(result_rows) > limit
            rows = result_rows[:limit]
            items = []
            for row in rows:
                values = {}
                for field in series_fields:
                    field_values = {
                        key: row[f"{field}_{key}"]
                        for key in ("avg", "min", "max")
                        if row[f"{field}_{key}"] is not None
                    }
                    if field_values:
                        values[field] = field_values
                items.append({
                    "schema_version": 1,
                    "node_id": node_id,
                    "category": category,
                    "source": row["source_name"],
                    "bucket_at": row["bucket_at"].isoformat(),
                    "bucket_seconds": bucket_seconds,
                    "sample_count": row["sample_count"],
                    "metrics": values,
                })
            next_cursor = None
            if has_more and rows:
                last = rows[-1]
                next_cursor = encode_cursor({"bucket_at": last["bucket_at"].isoformat(), "source": last["source_name"]})
            aggregation = {"method": "time_bucket", "bucket_seconds": bucket_seconds,
                           "fields": list(series_fields), "grouped_by": ["source"]}
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc) or "Cursor is invalid") from exc

    return {
        "schema_version": 1,
        "node_id": node_id,
        "category": category,
        "source": source,
        "window": {"since": since.isoformat(), "until": until.isoformat(),
                   "retention_hours": retention_hours, "earliest_available_at": earliest.isoformat()},
        "aggregation": aggregation,
        "items": items,
        "paging": {"limit": limit, "has_more": has_more, "next_cursor": next_cursor},
    }
