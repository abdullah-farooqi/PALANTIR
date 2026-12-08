import asyncio
import logging
from datetime import datetime, timedelta, timezone
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from core.config import settings
from workers.celery_app import celery_app
from services.metrics import MetricsService
from core.database import get_sync_session
from models.collection_settings import CollectionSettings
from models.node import MonitoredNode
from models.service_heartbeat import ServiceHeartbeat
from services.task_heartbeats import record_task_finish

logger = logging.getLogger(__name__)

NODE_COLLECTION_TIMEOUT_SECONDS = 55
# Hosts that answered recently are polled every interval and must answer quickly. Hosts that did not are retried
# at most once a minute with a short timeout, so one offline host can no longer hold every other host's next poll
# back for the length of its own timeout.
FAST_NODE_TIMEOUT_SECONDS = 20
SLOW_NODE_TIMEOUT_SECONDS = 12
SLOW_RETRY_SECONDS = 60
SLOW_HEARTBEAT = "metrics_collection_offline_hosts"
MAX_CONCURRENT_NODE_COLLECTIONS = 8
HEARTBEAT = "metrics_collection"
TICK_SLACK_SECONDS = 2.5  # beat ticks every 5 s, so a poll due "almost now" runs on this tick
# A poll that has not finished after this long is taken as dead (worker killed), not still running.
# shortcut: assumes a full fleet poll ends within 5 minutes, raise it for fleets well past ~40 nodes.
ABANDONED_POLL_SECONDS = 300


async def _collect_one(node_id: int, hostname: str, collector_url: str | None, token: str | None = None,
                       timeout: float = NODE_COLLECTION_TIMEOUT_SECONDS) -> bool:
    """Collect one node with its OWN database session so nodes cannot commit/rollback each other."""
    try:
        with get_sync_session() as node_session:
            svc = MetricsService()
            svc.use_collector(collector_url, token)
            reached = await asyncio.wait_for(
                svc.collect_and_persist(node_id, node_session),
                timeout=timeout,
            )
            if not reached:
                logger.warning("Node %s (%s): host collector not reachable", node_id, hostname)
            return bool(reached)
    except Exception as exc:
        logger.warning("Node %s (%s) collection failed: %s", node_id, hostname, exc)
        return False


async def _collect_batch(batch: list[tuple[int, str, str | None, str | None]], timeout: float = NODE_COLLECTION_TIMEOUT_SECONDS) -> int:
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_NODE_COLLECTIONS)

    async def collect_one(item: tuple[int, str, str | None, str | None]):
        async with semaphore:
            return await _collect_one(*item, timeout=timeout)

    results = await asyncio.gather(*(collect_one(item) for item in batch), return_exceptions=True)
    return sum(1 for result in results if result is not True)


def claim_poll(session, now: datetime | None = None, name: str = HEARTBEAT, interval: float | None = None) -> bool:
    """Record a poll as started when the configured interval has passed and no poll is still running.

    The heartbeat row is locked, so ticks running on two workers at once never both start a poll.
    """
    now = now or datetime.now(timezone.utc)
    config = session.get(CollectionSettings, 1)
    if interval is None:
        interval = config.interval_seconds if config else 60
    row = session.execute(
        select(ServiceHeartbeat).where(ServiceHeartbeat.name == name).with_for_update()
    ).scalar_one_or_none()
    if row is None:
        session.add(ServiceHeartbeat(name=name, last_started_at=now, status="running"))
        try:
            session.commit()
        except IntegrityError:  # another worker created it first and is polling
            session.rollback()
            return False
        return True
    started, completed = row.last_started_at, row.last_completed_at
    if started is not None:
        age = (now - started).total_seconds()
        running = completed is None or completed < started
        if age < interval - TICK_SLACK_SECONDS or (running and age < ABANDONED_POLL_SECONDS):
            session.rollback()  # releases the row lock
            return False
    row.last_started_at, row.status, row.error_code = now, "running", None
    session.commit()
    return True


def _split_by_reachability(nodes, now: datetime):
    """(answered recently, did not) as batches of (id, hostname, collector url, host key)."""
    cutoff = now - timedelta(seconds=settings.NODE_REACHABLE_SECONDS)
    fast, slow = [], []
    for node in nodes:
        seen = node.last_seen_at
        if seen is not None and seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        (fast if seen is not None and seen >= cutoff else slow).append((node.id, node.hostname, node.collector_url, node.agent_token))
    return fast, slow


@celery_app.task(name="workers.metrics_tasks.release_interrupted_polls")
def release_interrupted_polls(started_before: str):
    """A restart cuts a poll off; without this the next one waits ABANDONED_POLL_SECONDS for it."""
    cutoff = datetime.fromisoformat(started_before)
    with get_sync_session() as session:
        for name in (HEARTBEAT, SLOW_HEARTBEAT):
            row = session.get(ServiceHeartbeat, name)
            if row and row.status == "running" and row.last_started_at and row.last_started_at < cutoff:
                record_task_finish(session, name, failed=True, error_code="worker_restarted")


@celery_app.task(bind=True, max_retries=3, default_retry_delay=10)
def collect_all_nodes(self):
    """Poll the active fleet every collection_settings.interval_seconds with bounded DB concurrency.

    Hosts that answered recently are polled on that interval. Hosts that did not are retried once a minute with
    a short timeout, in a poll of their own, so an offline host never delays the others.
    """
    with get_sync_session() as session:
        if claim_poll(session):
            try:
                nodes = session.execute(select(MonitoredNode).where(MonitoredNode.active == True).order_by(MonitoredNode.id)).scalars().all()  # noqa: E712
                fast, _slow = _split_by_reachability(nodes, datetime.now(timezone.utc))
                session.commit()  # release the read transaction before the long-running collection
                failures = asyncio.run(_collect_batch(fast, FAST_NODE_TIMEOUT_SECONDS)) if fast else 0
                record_task_finish(
                    session,
                    HEARTBEAT,
                    failed=failures > 0,
                    error_code="node_collection_failures" if failures else None,
                )
            except Exception:
                session.rollback()
                record_task_finish(session, HEARTBEAT, failed=True, error_code="task_failed")
                raise
        if claim_poll(session, name=SLOW_HEARTBEAT, interval=SLOW_RETRY_SECONDS):
            try:
                nodes = session.execute(select(MonitoredNode).where(MonitoredNode.active == True).order_by(MonitoredNode.id)).scalars().all()  # noqa: E712
                _fast, slow = _split_by_reachability(nodes, datetime.now(timezone.utc))
                session.commit()
                if slow:
                    asyncio.run(_collect_batch(slow, SLOW_NODE_TIMEOUT_SECONDS))
                record_task_finish(session, SLOW_HEARTBEAT)
            except Exception:
                session.rollback()
                record_task_finish(session, SLOW_HEARTBEAT, failed=True, error_code="task_failed")
                raise
