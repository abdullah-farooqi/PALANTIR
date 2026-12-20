"""Tell someone: new alerts and server trouble go to one webhook (Slack, Mattermost and Teams accept {"text"})."""
import logging
import shutil
from datetime import datetime, timedelta, timezone

import httpx
from redis import Redis
from sqlalchemy import select

from core.config import settings
from core.database import get_sync_session
from models.node import MonitoredNode
from models.service_heartbeat import ServiceHeartbeat
from workers.celery_app import celery_app

logger = logging.getLogger(__name__)

STATE_KEY = "palantir:health_problems"
WATCHED_TASKS = ("celery_beat_dispatch", "metrics_collection")
MIN_FREE_DISK = 0.10  # of the evidence volume, which shares the disk with the database on one server


def _redis() -> Redis:
    return Redis.from_url(settings.REDIS_URL, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)


# httpx logs every request's full URL at INFO, and these two URLs are secrets.
logging.getLogger("httpx").setLevel(logging.WARNING)


def post_webhook(text: str) -> None:
    """Raises so the caller retries. The URL is a secret, so it stays out of the error."""
    try:
        httpx.post(settings.ALERT_WEBHOOK_URL, json={"text": text}, timeout=10).raise_for_status()
    except httpx.HTTPError as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        raise RuntimeError(f"Webhook failed: {status or type(exc).__name__}") from None


@celery_app.task(name="workers.notify_tasks.send_notification", autoretry_for=(RuntimeError,),
                 retry_backoff=30, max_retries=5, ignore_result=True)
def send_notification(text: str, node_id: int | None = None) -> None:
    if node_id is not None:
        with get_sync_session() as session:
            node = session.get(MonitoredNode, node_id)
            text = f"{node.hostname if node else f'host {node_id}'}: {text}"
    post_webhook(f"PALANTIR {text}")


def notify(text: str, node_id: int | None = None) -> None:
    """Queue a message without ever failing or delaying the caller."""
    if not settings.ALERT_WEBHOOK_URL:
        return
    try:
        send_notification.apply_async((text, node_id), retry=False)
    except Exception:
        logger.warning("Could not queue a notification", exc_info=True)


def _disk_problem() -> str | None:
    try:
        usage = shutil.disk_usage(settings.PCAP_STORAGE_DIR)
    except OSError:
        return None
    return "disk is over 90% full" if usage.free / usage.total < MIN_FREE_DISK else None


def _problems() -> list[str]:
    """Short, stable wording: a message is sent only when this list changes."""
    problems = [disk] if (disk := _disk_problem()) else []
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=settings.WORKER_HEARTBEAT_STALE_SECONDS)
    try:
        with get_sync_session() as session:
            rows = session.execute(select(ServiceHeartbeat).where(ServiceHeartbeat.name.in_(WATCHED_TASKS))).scalars().all()
            problems += [
                f"{row.name} has stopped" for row in rows
                if row.last_completed_at and row.last_completed_at.replace(tzinfo=timezone.utc) < cutoff
            ]
    except Exception:
        logger.warning("Health watch cannot read the database", exc_info=True)
        problems.append("database is unreachable")
    return sorted(problems)


@celery_app.task(name="workers.notify_tasks.watch_health", ignore_result=True)
def watch_health() -> None:
    """Runs every minute. Pings an outside dead-man check while all is well, and reports changes."""
    if not (settings.HEARTBEAT_PING_URL or settings.ALERT_WEBHOOK_URL):
        return
    problems = _problems()
    # No ping while something is wrong, so the outside check also speaks for a stopped worker or database.
    if settings.HEARTBEAT_PING_URL and not problems:
        try:
            httpx.get(settings.HEARTBEAT_PING_URL, timeout=10).raise_for_status()
        except httpx.HTTPError as exc:
            logger.warning("Heartbeat ping failed: %s", type(exc).__name__)
    if not settings.ALERT_WEBHOOK_URL:
        return
    current = "; ".join(problems)
    client = _redis()
    try:
        if current == (client.get(STATE_KEY) or ""):
            return
        post_webhook(f"PALANTIR unhealthy: {current}" if current else "PALANTIR is healthy again")
        client.set(STATE_KEY, current)  # only after it was delivered, so a failed send is tried again
    finally:
        client.close()
