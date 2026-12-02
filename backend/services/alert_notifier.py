"""Smart email for CRITICAL alerts. Sending itself lives in services.mailer.

A once-a-minute task turns new AlertEvent rows into incidents. An incident is emailed only once it has
stayed critical, or keeps flipping. Node owners hear about their own hosts; fleet admins
(ALERT_EMAIL_TO) get grouped summaries. Unsent messages stay in alert_notifications until delivered.
"""

import logging
import smtplib
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select, update

from core.config import settings
from core.database import get_sync_session, sync_engine
from models.alert import AlertEvent, AlertIncident, AlertNotification, AppSetting
from models.node import MonitoredNode
from services.mailer import (
    SENDER_SETTING_KEY, SenderConfigError, describe_smtp_error, load_config, send_email,
)
from workers.celery_app import celery_app

logger = logging.getLogger(__name__)


ADVISORY_LOCK_ID = 7270015  # only one worker processes alert email at a time
AUTH_BACKOFF_SECONDS = 900  # repeated bad logins can get the account locked
MAX_LINES = 100


def parse_addresses(value: str | None) -> list[str]:
    return list(dict.fromkeys(a.strip().lower() for a in (value or "").split(",") if a.strip()))


ADMIN_EMAILS_KEY = "alert_email_to"


def admin_recipients(saved: AppSetting | None) -> list[str]:
    """Fleet admins: what was saved in the dashboard (even if empty), otherwise ALERT_EMAIL_TO."""
    return parse_addresses(saved.value if saved else settings.ALERT_EMAIL_TO)


def _admins(session) -> list[str]:
    return admin_recipients(session.get(AppSetting, ADMIN_EMAILS_KEY))


def is_configured(saved_sender: AppSetting | None) -> bool:
    # A saved but unreadable sender still counts, so pending emails are kept rather than discarded.
    return saved_sender is not None or bool(settings.SMTP_HOST and settings.ALERT_EMAIL_FROM)


# ── incidents ────────────────────────────────────────────────────────────────

def _seconds(start: datetime | None, end: datetime) -> float:
    return (end - start).total_seconds() if start else 0.0


def _sustained(incident: AlertIncident, at: datetime) -> bool:
    return (
        (incident.critical_since is not None
         and _seconds(incident.critical_since, at) >= settings.ALERT_EMAIL_SUSTAIN_SECONDS)
        or incident.spikes >= settings.ALERT_EMAIL_FLAP_COUNT
    )


def _quiet_long_enough(incident: AlertIncident, at: datetime) -> bool:
    return (incident.recovered_at is not None
            and _seconds(incident.recovered_at, at) >= settings.ALERT_EMAIL_RESOLVE_SECONDS)


def _owe(session, incident: AlertIncident, recipient: str, audience: str, kind: str, now: datetime) -> None:
    session.add(AlertNotification(
        incident_id=incident.id, recipient=recipient, audience=audience, kind=kind, created_at=now,
    ))
    session.flush()


def _notifications(session, incident: AlertIncident, kind: str) -> list[AlertNotification]:
    return session.execute(select(AlertNotification).where(
        AlertNotification.incident_id == incident.id, AlertNotification.kind == kind,
    )).scalars().all()


def _confirm(session, incident: AlertIncident, now: datetime) -> None:
    if incident.confirmed_at is not None:
        return
    incident.confirmed_at = now
    admins = _admins(session)
    node = session.get(MonitoredNode, incident.node_id)
    for address in admins:
        _owe(session, incident, address, "admin", "opened", now)
    for address in parse_addresses(node.alert_emails):
        if address not in admins:  # an admin who owns the host reads it in the summary
            _owe(session, incident, address, "owner", "opened", now)


def _resolve(session, incident: AlertIncident, now: datetime) -> None:
    incident.resolved_at = now
    session.flush()  # frees the one-open-incident slot before a new one is created
    if incident.confirmed_at is not None:
        for opened in _notifications(session, incident, "opened"):
            _owe(session, incident, opened.recipient, opened.audience, "resolved", now)


def _apply_event(session, event: AlertEvent, now: datetime) -> None:
    at = event.received_at  # our clock; event_at comes from the sender
    incident = session.execute(select(AlertIncident).where(
        AlertIncident.node_id == event.node_id, AlertIncident.alert_name == event.alert_name,
        AlertIncident.chart == event.chart, AlertIncident.resolved_at.is_(None),
    )).scalar_one_or_none()
    if incident is not None and _quiet_long_enough(incident, at):
        _resolve(session, incident, now)
        incident = None

    if event.status == "CRITICAL":
        if incident is None:
            incident = AlertIncident(
                node_id=event.node_id, alert_name=event.alert_name, chart=event.chart,
                first_event_id=event.id, opened_at=at, critical_since=at, spikes=1, critical_seconds=0,
            )
            session.add(incident)
        elif incident.critical_since is None:
            incident.critical_since, incident.recovered_at = at, None
            incident.spikes += 1
        incident.last_value, incident.units = event.value, event.units
        session.flush()
        if incident.spikes >= settings.ALERT_EMAIL_FLAP_COUNT:
            _confirm(session, incident, now)
    elif incident is not None and incident.critical_since is not None:
        if _sustained(incident, at):  # lasted long enough before we got to it
            _confirm(session, incident, now)
        incident.critical_seconds += int(_seconds(incident.critical_since, at))
        incident.critical_since, incident.recovered_at = None, at
        session.flush()


def _update_incidents(session, now: datetime) -> None:
    events = session.execute(
        select(AlertEvent).where(AlertEvent.email_processed_at.is_(None)).order_by(AlertEvent.id).limit(5000)
    ).scalars().all()
    for event in events:
        _apply_event(session, event, now)
        event.email_processed_at = now
    session.flush()

    reminder_age = timedelta(hours=settings.ALERT_EMAIL_REMINDER_HOURS)
    for incident in session.execute(
        select(AlertIncident).where(AlertIncident.resolved_at.is_(None))
    ).scalars().all():
        if not session.get(MonitoredNode, incident.node_id).active:
            session.execute(delete(AlertNotification).where(
                AlertNotification.incident_id == incident.id, AlertNotification.sent_at.is_(None)))
            incident.resolved_at = now
        elif _quiet_long_enough(incident, now):
            _resolve(session, incident, now)
        elif incident.confirmed_at is None:
            if _sustained(incident, now):
                _confirm(session, incident, now)
        elif settings.ALERT_EMAIL_REMINDER_HOURS:
            reminded = {n.recipient for n in _notifications(session, incident, "reminder")}
            for opened in _notifications(session, incident, "opened"):
                # Admins already see open problems in every summary.
                if (opened.audience == "owner" and opened.recipient not in reminded
                        and opened.sent_at is not None and opened.sent_at <= now - reminder_age):
                    _owe(session, incident, opened.recipient, "owner", "reminder", now)
    session.flush()


def _discard_all(session, now: datetime) -> None:
    """While email is off nothing accumulates, so turning it on does not replay old alerts."""
    session.execute(update(AlertEvent).where(AlertEvent.email_processed_at.is_(None))
                    .values(email_processed_at=now))
    session.execute(delete(AlertNotification).where(AlertNotification.sent_at.is_(None)))
    session.execute(update(AlertIncident).where(AlertIncident.resolved_at.is_(None)).values(resolved_at=now))


# ── messages ─────────────────────────────────────────────────────────────────

def _utc(value: datetime) -> str:
    return f"{value.astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC"


def _describe(session, incident: AlertIncident, audience: str, now: datetime) -> str:
    node = session.get(MonitoredNode, incident.node_id)
    if incident.resolved_at:
        state = f"resolved {_utc(incident.resolved_at)}"
    elif incident.critical_since:
        state = "CRITICAL now"
    else:
        state = "recovering, not yet stable"
    total = incident.critical_seconds
    if not incident.resolved_at:
        total += _seconds(incident.critical_since, now)
    times = "time" if incident.spikes == 1 else "times"
    lines = [
        f"- {node.hostname}: {incident.alert_name} ({incident.chart}) - {state}",
        f"  Started {_utc(incident.opened_at)}; became critical {incident.spikes} {times}, "
        f"about {round(total / 60)} min critical in total"
        + (" (unstable)" if incident.spikes >= settings.ALERT_EMAIL_FLAP_COUNT else ""),
    ]
    if incident.last_value is not None:
        lines.append(f"  Value when it last turned critical: {incident.last_value} {incident.units or ''}".rstrip())
    if not incident.resolved_at and node.last_seen_at and \
            _seconds(node.last_seen_at, now) > settings.NODE_STALE_SECONDS:
        lines.append(f"  No data from this host since {_utc(node.last_seen_at)}; this state may be out of date")
    if audience == "admin":  # owners may have no dashboard access
        event = session.get(AlertEvent, incident.first_event_id)
        if event is not None and event.investigation_id is not None:
            lines.append(f"  Investigation ID: {event.investigation_id}")
        if settings.PALANTIR_PUBLIC_URL:
            lines.append(f"  Node: {settings.PALANTIR_PUBLIC_URL.rstrip('/')}/?node={node.id}")
    return "\n".join(lines)


def _compose(session, rows: list[AlertNotification], audience: str, now: datetime) -> tuple[str, str]:
    """One email covering every pending update for one person, using each incident's current state."""
    kinds: dict[int, set[str]] = {}
    for row in rows:
        kinds.setdefault(row.incident_id, set()).add(row.kind)
    sections: dict[str, list[AlertIncident]] = {"New critical problems": [], "Still open": [], "Resolved": []}
    for incident_id, pending in kinds.items():
        incident = session.get(AlertIncident, incident_id)
        name = "Resolved" if incident.resolved_at else "New critical problems" if "opened" in pending else "Still open"
        sections[name].append(incident)
    if audience == "admin":
        sections["Still open"] += session.execute(select(AlertIncident).where(
            AlertIncident.resolved_at.is_(None), AlertIncident.confirmed_at.is_not(None),
            AlertIncident.id.not_in(list(kinds)),
        ).order_by(AlertIncident.opened_at)).scalars().all()

    parts = []
    for title, incidents in sections.items():
        if incidents:
            shown = [_describe(session, i, audience, now) for i in incidents[:MAX_LINES]]
            if len(incidents) > MAX_LINES:
                shown.append(f"...and {len(incidents) - MAX_LINES} more")
            parts.append(f"{title.upper()} ({len(incidents)})\n" + "\n".join(shown))

    counts = ", ".join(f"{k.lower()}: {len(v)}" for k, v in sections.items() if v)
    if audience == "owner" and len(kinds) == 1:
        incident = session.get(AlertIncident, next(iter(kinds)))
        node = session.get(MonitoredNode, incident.node_id)
        label = "resolved" if incident.resolved_at else "critical"
        subject = f"[PALANTIR] {node.hostname}: {incident.alert_name} {label}"
    else:
        subject = f"[PALANTIR] {'Fleet' if audience == 'admin' else 'Your hosts'}: {counts}"
    return subject, "\n\n".join(parts) + "\n"


# ── delivery ─────────────────────────────────────────────────────────────────

def _still_a_recipient(session, row: AlertNotification) -> bool:
    if row.audience == "admin":
        return row.recipient in _admins(session)
    incident = session.get(AlertIncident, row.incident_id)
    return row.recipient in parse_addresses(session.get(MonitoredNode, incident.node_id).alert_emails)


def _deliver(session, now: datetime) -> int:
    pending: dict[tuple[str, str], list[AlertNotification]] = {}
    for row in session.execute(
        select(AlertNotification).where(AlertNotification.sent_at.is_(None))
        .order_by(AlertNotification.created_at, AlertNotification.id)
    ).scalars().all():
        if _still_a_recipient(session, row):
            pending.setdefault((row.recipient, row.audience), []).append(row)
        else:
            session.delete(row)  # a removed address must not keep receiving host details
    session.commit()
    if not pending:
        return 0
    saved = session.get(AppSetting, SENDER_SETTING_KEY)
    try:
        config = load_config(saved.value if saved else None)
    except SenderConfigError as exc:
        logger.error("Alert emails are waiting: %s", exc)
        return 0

    sent = 0
    for (recipient, audience), rows in pending.items():
        if any(row.next_attempt_at and row.next_attempt_at > now for row in rows):
            continue
        if audience == "admin":
            # Collect for a full window; this also caps summaries at one per window.
            if _seconds(rows[0].created_at, now) < settings.ALERT_EMAIL_SUMMARY_SECONDS:
                continue
        else:
            recent = session.execute(select(func.count(func.distinct(AlertNotification.sent_at))).where(
                AlertNotification.recipient == recipient, AlertNotification.audience == "owner",
                AlertNotification.sent_at > now - timedelta(hours=1),
            )).scalar_one()
            if recent >= settings.ALERT_EMAIL_OWNER_MAX_PER_HOUR:
                continue  # stays pending and joins a later email
        subject, body = _compose(session, rows, audience, now)
        try:
            send_email([recipient], subject, body, config)
        except (smtplib.SMTPException, OSError, ValueError) as exc:
            logger.error("Alert email delivery failed: %s", describe_smtp_error(exc))
            auth_failed = isinstance(exc, smtplib.SMTPAuthenticationError)
            for row in rows:
                row.attempts += 1
                row.next_attempt_at = now + timedelta(seconds=min(60 * 2 ** min(row.attempts - 1, 6), 3600))
            if auth_failed:  # every recipient would fail the same way
                session.execute(update(AlertNotification).where(AlertNotification.sent_at.is_(None))
                                .values(next_attempt_at=now + timedelta(seconds=AUTH_BACKOFF_SECONDS)))
            session.commit()
            if isinstance(exc, (smtplib.SMTPRecipientsRefused, ValueError)):
                continue  # only this address is bad
            break  # server trouble: do not spend a timeout on every other recipient
        for row in rows:
            row.sent_at = now
        # shortcut: a crash between sending and this commit re-sends this one email.
        session.commit()
        sent += 1
    return sent


def run_alert_emails(session, now: datetime) -> int:
    """One processing pass. Returns the number of emails sent."""
    if not (settings.ALERT_EMAIL_ENABLED and is_configured(session.get(AppSetting, SENDER_SETTING_KEY))):
        _discard_all(session, now)
        session.commit()
        return 0
    _update_incidents(session, now)
    session.commit()
    return _deliver(session, now)


@celery_app.task(name="services.alert_notifier.process_alert_emails")
def process_alert_emails():
    with sync_engine.connect() as lock:
        if not lock.exec_driver_sql(f"SELECT pg_try_advisory_lock({ADVISORY_LOCK_ID})").scalar():
            return "busy"
        try:
            with get_sync_session() as session:
                return run_alert_emails(session, datetime.now(timezone.utc))
        finally:
            lock.exec_driver_sql(f"SELECT pg_advisory_unlock({ADVISORY_LOCK_ID})")
