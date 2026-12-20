from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import String, and_, cast, literal, or_, select, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from core.cursors import decode_cursor, encode_cursor
from core.database import get_session
from core.api_auth import require_operator, require_read
from models.alert import AlertEvent
from models.anomaly import AnomalyEvent
from models.node import MonitoredNode
from pydantic import BaseModel, Field
from typing import List, Dict

from uuid import NAMESPACE_URL, uuid5

from models.threshold import SystemAlertThreshold
from services.anomaly import CONTEXT_RULES
from services.metrics import METRICS
from workers.pcap_pipeline import CVE_SIGNATURES

router = APIRouter(prefix="/events", tags=["Fleet events"])


def _timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Cursor timestamps must include a timezone")
    return parsed.astimezone(timezone.utc)


@router.get("")
async def list_fleet_events(
    event_type: str = Query(default="all", pattern="^(all|alert|anomaly)$"),
    node_id: int | None = Query(default=None, ge=1),
    severity: str | None = Query(default=None, pattern="^(WARNING|CRITICAL|CLEAR)$"),
    min_score: float | None = Query(default=None, ge=0, le=1),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    cursor: str | None = None,
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    if (since is not None and since.tzinfo is None) or (until is not None and until.tzinfo is None):
        raise HTTPException(status_code=400, detail="since and until must include a timezone")
    if since and until and since >= until:
        raise HTTPException(status_code=400, detail="since must be earlier than until")
    try:
        position = decode_cursor(cursor, {"occurred_at", "event_type", "id"})
        cursor_time = _timestamp(position["occurred_at"]) if position else None
        cursor_type = position["event_type"] if position else None
        cursor_id = int(position["id"]) if position else None
        if position and cursor_type not in {"alert", "anomaly"}:
            raise ValueError("Cursor is invalid")
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc) or "Cursor is invalid") from exc

    alert_query = (
        select(
            literal("alert").label("event_type"),
            AlertEvent.id.label("id"),
            AlertEvent.node_id.label("node_id"),
            MonitoredNode.hostname.label("hostname"),
            AlertEvent.received_at.label("occurred_at"),
            cast(AlertEvent.status, String).label("severity"),
            literal(None).label("score"),
        )
        .join(MonitoredNode, MonitoredNode.id == AlertEvent.node_id)
    )
    anomaly_query = (
        select(
            literal("anomaly").label("event_type"),
            AnomalyEvent.id.label("id"),
            AnomalyEvent.node_id.label("node_id"),
            MonitoredNode.hostname.label("hostname"),
            AnomalyEvent.detected_at.label("occurred_at"),
            literal(None, type_=String).label("severity"),
            AnomalyEvent.max_score.label("score"),
        )
        .join(MonitoredNode, MonitoredNode.id == AnomalyEvent.node_id)
    )
    if node_id is not None:
        alert_query = alert_query.where(AlertEvent.node_id == node_id)
        anomaly_query = anomaly_query.where(AnomalyEvent.node_id == node_id)
    if since is not None:
        alert_query = alert_query.where(AlertEvent.received_at >= since)
        anomaly_query = anomaly_query.where(AnomalyEvent.detected_at >= since)
    if until is not None:
        alert_query = alert_query.where(AlertEvent.received_at < until)
        anomaly_query = anomaly_query.where(AnomalyEvent.detected_at < until)
    if severity is not None:
        alert_query = alert_query.where(AlertEvent.status == severity)
    if min_score is not None:
        anomaly_query = anomaly_query.where(AnomalyEvent.max_score >= min_score)
    queries = []
    if event_type in {"all", "alert"}:
        queries.append(alert_query)
    if event_type in {"all", "anomaly"}:
        queries.append(anomaly_query)
    combined = union_all(*queries).subquery()
    statement = select(combined)
    if cursor_time is not None:
        statement = statement.where(or_(
            combined.c.occurred_at < cursor_time,
            and_(combined.c.occurred_at == cursor_time, combined.c.event_type > cursor_type),
            and_(combined.c.occurred_at == cursor_time, combined.c.event_type == cursor_type, combined.c.id < cursor_id),
        ))
    statement = statement.order_by(
        combined.c.occurred_at.desc(), combined.c.event_type.asc(), combined.c.id.desc()
    ).limit(limit + 1)
    rows = (await session.execute(statement)).mappings().all()
    has_more = len(rows) > limit
    page = rows[:limit]
    alert_ids = [row["id"] for row in page if row["event_type"] == "alert"]
    anomaly_ids = [row["id"] for row in page if row["event_type"] == "anomaly"]
    alerts = {
        row.id: row for row in (await session.execute(select(AlertEvent).where(AlertEvent.id.in_(alert_ids)))).scalars().all()
    } if alert_ids else {}
    anomalies = {
        row.id: row for row in (await session.execute(select(AnomalyEvent).where(AnomalyEvent.id.in_(anomaly_ids)))).scalars().all()
    } if anomaly_ids else {}

    items = []
    for key in page:
        item = {
            "event_type": key["event_type"],
            "id": key["id"],
            "node_id": key["node_id"],
            "hostname": key["hostname"],
            "occurred_at": key["occurred_at"].isoformat(),
        }
        event = alerts.get(key["id"]) if key["event_type"] == "alert" else anomalies.get(key["id"])
        if key["event_type"] == "alert" and event:
            item.update({"severity": event.status, "alert_name": event.alert_name, "chart": event.chart,
                         "value": event.value, "units": event.units, "investigation_id": event.investigation_id,
                         "acknowledged_at": event.acknowledged_at.isoformat() if event.acknowledged_at else None})
        elif event:
            item.update({"max_score": event.max_score, "contexts": event.contexts,
                         "scores": event.scores, "investigation_id": event.investigation_id})
        items.append(item)
    next_cursor = None
    if has_more and page:
        last = page[-1]
        next_cursor = encode_cursor({
            "occurred_at": last["occurred_at"].isoformat(),
            "event_type": last["event_type"],
            "id": last["id"],
        })
    return {
        "schema_version": 1,
        "filters": {"event_type": event_type, "node_id": node_id, "severity": severity,
                    "min_score": min_score, "since": since.isoformat() if since else None,
                    "until": until.isoformat() if until else None},
        "items": items,
        "has_more": has_more,
        "next_cursor": next_cursor,
    }

async def _detection_rules(session: AsyncSession) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    # Every stored threshold on a known metric is checked on each collection (services/metrics.py).
    for row in (await session.execute(select(SystemAlertThreshold).order_by(SystemAlertThreshold.id))).scalars():
        metric = METRICS.get(row.metric_key)
        if metric is None:
            continue
        for severity, value in (("WARNING", row.warning_val), ("CRITICAL", row.critical_val)):
            rules.append({
                "id": f"threshold-{row.id}-{severity.lower()}", "name": f"{row.name} {severity.lower()}",
                "category": "network" if row.chart.startswith("net.") else "system",
                "chart": row.chart, "severity": severity,
                "condition": f">= {value:g}{'' if row.units == '%' else ' '}{row.units}",
                "description": "Checked on each collection. A change of level records one alert event; "
                               "a raised alert clears once the value is 10% below the level.",
            })
    for context, (_noise, minimum) in CONTEXT_RULES.items():
        rules.append({
            "id": f"anomaly-{context}", "name": f"Unusual {context.split('.')[1]} compared with recent history",
            "category": "anomaly", "chart": context, "severity": "ANOMALY", "condition": f"recent level >= {minimum:g} and far above baseline",
            "description": "Compares the last 5 minutes with the previous hours. Needs at least two such measures at once.",
        })
    for signature in CVE_SIGNATURES:
        rules.append({
            "id": f"capture-{signature['cve_id']}", "name": signature["cve_id"], "category": "capture",
            "chart": "analysed packet captures", "severity": str(signature.get("severity", "unknown")).upper(),
            "condition": "built-in pattern in captured traffic",
            "description": f"{signature['title']}. A match does not prove the host was compromised.",
        })
    return rules


@router.get("/rules")
async def get_detection_rules_matrix(
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> Dict[str, Any]:
    rules = await _detection_rules(session)
    return {"rules": rules, "total_count": len(rules)}


class AcknowledgeRequest(BaseModel):
    event_ids: List[int] = Field(..., min_length=1)


@router.post("/acknowledge")
async def acknowledge_events(
    req: AcknowledgeRequest,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    found = (await session.execute(
        select(AlertEvent).where(AlertEvent.id.in_(req.event_ids))
    )).scalars().all()
    for alert in found:
        if alert.acknowledged_at is None:  # keep the time it was first seen
            alert.acknowledged_at = now
    await session.commit()
    return {
        "acknowledged_count": len(found),
        "event_ids": sorted(alert.id for alert in found),
        "status": "acknowledged",
    }


_STIX_NAMESPACE = uuid5(NAMESPACE_URL, "https://palantir.local/stix")


def _stix_id(kind: str, key: str) -> str:
    return f"{kind}--{uuid5(_STIX_NAMESPACE, f'{kind}:{key}')}"


def _stix_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _stix_bundle(alerts: list, truncated: bool) -> dict[str, Any]:
    """STIX 2.1: each alert is an observed-data object pointing at a custom x-palantir-alert object."""
    now = _stix_time(datetime.now(timezone.utc))
    identity = {"type": "identity", "spec_version": "2.1", "id": _stix_id("identity", "palantir"),
                "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
                "name": "PALANTIR", "identity_class": "system"}
    objects: list[dict[str, Any]] = [identity]
    for alert, hostname in alerts:
        seen = _stix_time(alert.received_at)
        detail = {"type": "x-palantir-alert", "spec_version": "2.1", "id": _stix_id("x-palantir-alert", str(alert.id)),
                  "name": alert.alert_name, "chart": alert.chart, "status": alert.status, "hostname": hostname}
        objects += [detail, {
            "type": "observed-data", "spec_version": "2.1", "id": _stix_id("observed-data", str(alert.id)),
            "created_by_ref": identity["id"], "created": now, "modified": now,
            "first_observed": seen, "last_observed": seen, "number_observed": 1, "object_refs": [detail["id"]],
        }]
    return {"type": "bundle", "id": _stix_id("bundle", now), "objects": objects, "x_palantir_truncated": truncated}


@router.get("/export")
async def export_events_feed(
    format_type: str = Query(default="json", alias="format", pattern="^(json|stix)$"),
    node_id: int | None = Query(default=None, ge=1),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=1000, ge=1, le=10000),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> Dict[str, Any]:
    """The newest alerts matching the filters. `truncated` says more matched than `limit`."""
    if (since is not None and since.tzinfo is None) or (until is not None and until.tzinfo is None):
        raise HTTPException(status_code=400, detail="since and until must include a timezone")
    statement = select(AlertEvent, MonitoredNode.hostname).join(MonitoredNode, MonitoredNode.id == AlertEvent.node_id)
    if node_id is not None:
        statement = statement.where(AlertEvent.node_id == node_id)
    if since is not None:
        statement = statement.where(AlertEvent.received_at >= since)
    if until is not None:
        statement = statement.where(AlertEvent.received_at < until)
    rows = (await session.execute(statement.order_by(AlertEvent.received_at.desc(), AlertEvent.id.desc()).limit(limit + 1))).all()
    alerts, truncated = rows[:limit], len(rows) > limit

    now_iso = datetime.now(timezone.utc).isoformat()
    if format_type == "stix":
        return _stix_bundle(alerts, truncated)

    return {
        "feed_type": "palantir_alerts_feed",
        "exported_at": now_iso,
        "count": len(alerts),
        "truncated": truncated,
        "items": [
            {
                "id": a.id,
                "hostname": hname,
                "alert_name": a.alert_name,
                "chart": a.chart,
                "status": a.status,
                "received_at": a.received_at.isoformat(),
            }
            for a, hname in alerts
        ],
    }
