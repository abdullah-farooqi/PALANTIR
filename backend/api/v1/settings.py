import asyncio
import logging
import re
import smtplib
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.api_auth import require_read, require_admin
from core.config import settings
from core.database import get_session
from models.alert import AlertNotification, AppSetting
from models.node import MonitoredNode
from models.threshold import SystemAlertThreshold
from services.alert_notifier import ADMIN_EMAILS_KEY, admin_recipients, is_configured, parse_addresses
from services.mailer import (
    SENDER_SETTING_KEY, SenderConfigError, SmtpConfig, describe_smtp_error, dump_config, load_config, send_email,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/settings", tags=["Settings"])


EMAIL_PATTERN = re.compile(r"[^@\s,;<>\"()\\]+@[^@\s,;<>\"()\\]+\.[^@\s,;<>\"()\\]+")
MAX_ADDRESSES = 5


class EmailList(BaseModel):
    emails: List[str] = Field(..., max_length=MAX_ADDRESSES)


def _validated_emails(payload: EmailList) -> List[str]:
    emails = parse_addresses(",".join(address.strip() for address in payload.emails))
    if any(len(a) > 254 or not EMAIL_PATTERN.fullmatch(a) for a in emails) or \
            any("," in a for a in payload.emails):
        raise HTTPException(status_code=422, detail="Enter valid email addresses")
    return emails


async def _admin_recipients(session: AsyncSession) -> List[str]:
    return admin_recipients(await session.get(AppSetting, ADMIN_EMAILS_KEY))


HOST_PATTERN = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


class SenderUpdate(BaseModel):
    # Every field has a default and the password is validated by hand, so errors never quote it.
    email: str = Field("", max_length=254)
    password: SecretStr = SecretStr("")
    host: str = Field("smtp.gmail.com", max_length=253)
    port: int = Field(587, ge=1, le=65535)
    login: str = Field("", max_length=254)  # only for providers whose login is not the sender address


async def _sender(session: AsyncSession) -> tuple[AppSetting | None, SmtpConfig | None, str | None]:
    """(saved row, usable config, why it is unusable)."""
    saved = await session.get(AppSetting, SENDER_SETTING_KEY)
    try:
        return saved, load_config(saved.value if saved else None), None
    except SenderConfigError as exc:
        return saved, None, str(exc)


@router.put("/notifications/sender")
async def set_alert_sender(
    payload: SenderUpdate,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
):
    email, host = payload.email.strip().lower(), payload.host.strip().lower()
    login = payload.login.strip() or email
    if not EMAIL_PATTERN.fullmatch(email):
        raise HTTPException(status_code=422, detail="Enter a valid sender email address")
    if not HOST_PATTERN.fullmatch(host):
        raise HTTPException(status_code=422, detail="Enter a valid mail server name")
    password = payload.password.get_secret_value().strip()
    if host == "smtp.gmail.com":
        password = "".join(password.split())  # Google shows App Passwords in groups of four
    if len(password) > 256:
        raise HTTPException(status_code=422, detail="That password is too long")

    saved, current, _error = await _sender(session)
    if not password:
        # A stored password is only reused for the same account on the same server, so it cannot be redirected.
        if not (saved and current and (current.host, current.port, current.user) == (host, payload.port, login)):
            raise HTTPException(status_code=422, detail="Enter the password for this account and server")
        password = current.password

    use_ssl = payload.port == 465
    config = SmtpConfig(host=host, port=payload.port, sender=email, user=login, password=password,
                        use_tls=not use_ssl, use_ssl=use_ssl)  # the password is never sent unencrypted
    try:
        value = dump_config(config)
    except SenderConfigError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    await session.merge(AppSetting(key=SENDER_SETTING_KEY, value=value))
    # Emails waiting after a failed login should try the new account now.
    await session.execute(update(AlertNotification).where(AlertNotification.sent_at.is_(None))
                          .values(next_attempt_at=None))
    await session.commit()
    return {"email": email, "host": host, "port": payload.port}


@router.put("/notifications/recipients")
async def set_alert_recipients(
    payload: EmailList,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
):
    emails = _validated_emails(payload)
    await session.merge(AppSetting(key=ADMIN_EMAILS_KEY, value=",".join(emails)))
    await session.commit()
    return {"emails": emails}


@router.put("/notifications/nodes/{node_id}")
async def set_node_alert_emails(
    node_id: int,
    payload: EmailList,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),  # decides who is sent host details
):
    emails = _validated_emails(payload)
    node = await session.get(MonitoredNode, node_id)
    if node is None or not node.active:
        raise HTTPException(status_code=404, detail="Node not found")
    node.alert_emails = ",".join(emails) or None
    await session.commit()
    return {"node_id": node_id, "emails": emails}


@router.get("/notifications")
async def get_notification_status(
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    nodes = (await session.execute(
        select(MonitoredNode).where(MonitoredNode.active == True).order_by(MonitoredNode.hostname)  # noqa: E712
    )).scalars().all()
    saved, config, sender_error = await _sender(session)
    return {
        "enabled": settings.ALERT_EMAIL_ENABLED,
        "configured": config is not None and is_configured(saved),
        "smtp_host": config.host if config else "",
        "smtp_port": config.port if config else None,
        "smtp_login": config.user if config else "",
        "from_address": config.sender if config else "",
        "sender_saved": saved is not None,  # False: the account comes from .env
        "sender_error": sender_error,
        "recipients": await _admin_recipients(session),
        "sustain_seconds": settings.ALERT_EMAIL_SUSTAIN_SECONDS,
        "resolve_seconds": settings.ALERT_EMAIL_RESOLVE_SECONDS,
        "reminder_hours": settings.ALERT_EMAIL_REMINDER_HOURS,
        "summary_seconds": settings.ALERT_EMAIL_SUMMARY_SECONDS,
        "owner_max_per_hour": settings.ALERT_EMAIL_OWNER_MAX_PER_HOUR,
        "nodes": [
            {"id": n.id, "hostname": n.hostname, "emails": parse_addresses(n.alert_emails)} for n in nodes
        ],
    }


@router.post("/notifications/test")
async def send_test_notification(
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),
):
    admins = await _admin_recipients(session)
    saved, config, sender_error = await _sender(session)
    if sender_error:
        raise HTTPException(status_code=400, detail=sender_error)
    if not (is_configured(saved) and admins):
        raise HTTPException(status_code=400, detail="Save a sender account and a recipient first")
    try:
        await asyncio.to_thread(
            send_email, admins, "[PALANTIR] Test email",
            "This is a test from PALANTIR. SMTP delivery works.\n", config,
        )
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        error = describe_smtp_error(exc)
        logger.warning("Test alert email failed: %s", error)
        return {"delivered": False, "error": error}
    return {"delivered": True, "error": None}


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
    # False for a stored threshold that no worker checks yet; editing it would change nothing.
    evaluated: bool = False


EVALUATED_THRESHOLDS = {"cpu", "ram"}


class ThresholdUpdateRequest(BaseModel):
    warning_val: float = Field(..., ge=0.0, le=1000.0)
    critical_val: float = Field(..., ge=0.0, le=1000.0)


@router.get("/thresholds", response_model=List[ThresholdItem])
async def list_alert_thresholds(
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
):
    stmt = select(SystemAlertThreshold).order_by(SystemAlertThreshold.id.asc())
    rows = (await session.execute(stmt)).scalars().all()
    return [
        ThresholdItem(
            id=r.id,
            name=r.name,
            chart=r.chart,
            metric_key=r.metric_key,
            units=r.units,
            warning_val=r.warning_val,
            critical_val=r.critical_val,
            description=r.description,
            updated_at=r.updated_at.isoformat() if r.updated_at else None,
            evaluated=r.id in EVALUATED_THRESHOLDS,
        )
        for r in rows
    ]


@router.put("/thresholds/{threshold_id}", response_model=ThresholdItem)
async def update_alert_threshold(
    threshold_id: str,
    payload: ThresholdUpdateRequest,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_admin),  # changes when alerts, investigations and captures happen
):
    if payload.warning_val > payload.critical_val:
        raise HTTPException(status_code=422, detail="The warning level cannot be above the critical level")
    stmt = select(SystemAlertThreshold).where(SystemAlertThreshold.id == threshold_id)
    threshold = (await session.execute(stmt)).scalar_one_or_none()
    if not threshold:
        raise HTTPException(status_code=404, detail="Alert threshold not found")

    threshold.warning_val = payload.warning_val
    threshold.critical_val = payload.critical_val
    threshold.updated_at = datetime.now(timezone.utc)
    await session.commit()
    await session.refresh(threshold)

    return ThresholdItem(
        id=threshold.id,
        name=threshold.name,
        chart=threshold.chart,
        metric_key=threshold.metric_key,
        units=threshold.units,
        warning_val=threshold.warning_val,
        critical_val=threshold.critical_val,
        description=threshold.description,
        updated_at=threshold.updated_at.isoformat() if threshold.updated_at else None,
        evaluated=threshold.id in EVALUATED_THRESHOLDS,
    )
