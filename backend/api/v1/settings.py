import re
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.api_auth import require_read, require_admin
from core.database import get_session
from models.alert import AlertEvent
from models.collection_settings import MAX_INTERVAL_SECONDS, MIN_INTERVAL_SECONDS, CollectionSettings
from models.threshold import SystemAlertThreshold
from services.metrics import METRICS

router = APIRouter(prefix="/settings", tags=["Settings"])


class ThresholdItem(BaseModel):
    id: str
    name: str
    chart: str
    metric_key: str
    units: str
    warning_val: float
    critical_val: float
    description: Optional[str] = None
    updated_at: Optional[str] = None
    # False for a stored threshold whose metric no collector reports; editing it would change nothing.
    evaluated: bool = False


class ThresholdUpdateRequest(BaseModel):
    warning_val: float = Field(..., ge=0.0, le=10_000_000.0)  # packets per second reach the millions
    critical_val: float = Field(..., ge=0.0, le=10_000_000.0)


class ThresholdCreateRequest(ThresholdUpdateRequest):
    name: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9 _.-]*$")
    metric_key: str
    description: Optional[str] = Field(default=None, max_length=500)


class MetricItem(BaseModel):
    key: str
    label: str
    units: str
    category: str


class CollectionSettingsItem(BaseModel):
    interval_seconds: int = Field(..., ge=MIN_INTERVAL_SECONDS, le=MAX_INTERVAL_SECONDS)


def _item(r: SystemAlertThreshold) -> ThresholdItem:
    return ThresholdItem(
        id=r.id,
        name=r.name,
        chart=r.chart,
        metric_key=r.metric_key,
        units=r.units,
        warning_val=r.warning_val,
        critical_val=r.critical_val,
        description=r.description,
        updated_at=r.updated_at.isoformat() if r.updated_at else None,
        evaluated=r.metric_key in METRICS,
    )


def _check_levels(payload: ThresholdUpdateRequest, units: str) -> None:
    if payload.warning_val > payload.critical_val:
        raise HTTPException(status_code=422, detail="The warning level cannot be above the critical level")
    if units == "%" and payload.critical_val > 100:
        raise HTTPException(status_code=422, detail="A percentage level cannot be above 100")


@router.get("/metrics", response_model=List[MetricItem])
async def list_threshold_metrics(_role: None = Depends(require_read)):
    """The values a threshold can watch."""
    return [MetricItem(key=k, label=m.label, units=m.units, category=m.category) for k, m in METRICS.items()]


@router.get("/collection", response_model=CollectionSettingsItem)
async def get_collection_settings(
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    row = await session.get(CollectionSettings, 1)
    return CollectionSettingsItem(interval_seconds=row.interval_seconds if row else 60)


@router.put("/collection", response_model=CollectionSettingsItem)
async def update_collection_settings(
    payload: CollectionSettingsItem,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),  # sets the load on every host and the database
):
    row = await session.get(CollectionSettings, 1)
    if row is None:
        row = CollectionSettings(id=1)
        session.add(row)
    row.interval_seconds = payload.interval_seconds
    row.updated_at = datetime.now(timezone.utc)
    await session.commit()
    return CollectionSettingsItem(interval_seconds=row.interval_seconds)


@router.get("/thresholds", response_model=List[ThresholdItem])
async def list_alert_thresholds(
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    stmt = select(SystemAlertThreshold).order_by(SystemAlertThreshold.id.asc())
    rows = (await session.execute(stmt)).scalars().all()
    return [_item(r) for r in rows]


@router.put("/thresholds/{threshold_id}", response_model=ThresholdItem)
async def update_alert_threshold(
    threshold_id: str,
    payload: ThresholdUpdateRequest,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),  # changes when alerts, investigations and captures happen
):
    stmt = select(SystemAlertThreshold).where(SystemAlertThreshold.id == threshold_id)
    threshold = (await session.execute(stmt)).scalar_one_or_none()
    if not threshold:
        raise HTTPException(status_code=404, detail="Alert threshold not found")
    _check_levels(payload, threshold.units)

    threshold.warning_val = payload.warning_val
    threshold.critical_val = payload.critical_val
    threshold.updated_at = datetime.now(timezone.utc)
    await session.commit()
    await session.refresh(threshold)
    return _item(threshold)


@router.post("/thresholds", response_model=ThresholdItem, status_code=201)
async def create_alert_threshold(
    payload: ThresholdCreateRequest,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
):
    metric = METRICS.get(payload.metric_key)
    if metric is None:
        raise HTTPException(status_code=422, detail="Unknown metric")
    _check_levels(payload, metric.units)
    name = payload.name.strip()
    threshold_id = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:64]
    # The name is the alert's identity in its events, so it must be unique as well as the id.
    taken = await session.execute(select(SystemAlertThreshold.id).where(
        (SystemAlertThreshold.id == threshold_id) | (SystemAlertThreshold.name == name)))
    if not threshold_id or taken.first():
        raise HTTPException(status_code=409, detail="A threshold with this name already exists")
    threshold = SystemAlertThreshold(
        id=threshold_id, name=name, chart=metric.chart, metric_key=payload.metric_key, units=metric.units,
        warning_val=payload.warning_val, critical_val=payload.critical_val,
        description=(payload.description or "").strip() or metric.label,
    )
    session.add(threshold)
    await session.commit()
    await session.refresh(threshold)
    return _item(threshold)


@router.delete("/thresholds/{threshold_id}", status_code=204)
async def delete_alert_threshold(
    threshold_id: str,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
):
    threshold = await session.get(SystemAlertThreshold, threshold_id)
    if not threshold:
        raise HTTPException(status_code=404, detail="Alert threshold not found")
    # Nothing evaluates this rule any more, so an alert it raised would otherwise stay active for ever.
    newest_ids = (
        select(func.max(AlertEvent.id))
        .where(AlertEvent.alert_name == threshold.name, AlertEvent.chart == threshold.chart)
        .group_by(AlertEvent.node_id)
    )
    latest = (await session.execute(select(AlertEvent).where(AlertEvent.id.in_(newest_ids)))).scalars().all()
    now = datetime.now(timezone.utc)
    for event in latest:
        if event.status in {"WARNING", "CRITICAL"}:
            session.add(AlertEvent(node_id=event.node_id, alert_name=event.alert_name, chart=event.chart,
                                   status="CLEAR", units=event.units, triggered_agent=False, received_at=now))
    await session.delete(threshold)
    await session.commit()
