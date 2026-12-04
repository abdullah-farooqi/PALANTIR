import asyncio
import logging
from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from workers.celery_app import celery_app
from services.metrics import MetricsService
from core.database import get_sync_session
from models.collection_settings import CollectionSettings
from models.node import MonitoredNode
from models.service_heartbeat import ServiceHeartbeat
from services.task_heartbeats import record_task_finish

logger = logging.getLogger(__name__)

NODE_COLLECTION_TIMEOUT_SECONDS = 55
MAX_CONCURRENT_NODE_COLLECTIONS = 8
HEARTBEAT = "metrics_collection"
TICK_SLACK_SECONDS = 2.5  # beat ticks every 5 s, so a poll due "almost now" runs on this tick
# A poll that has not finished after this long is taken as dead (worker killed), not still running.
# shortcut: assumes a full fleet poll ends within 5 minutes, raise it for fleets well past ~40 nodes.
ABANDONED_POLL_SECONDS = 300


async def _collect_one(node_id: int, hostname: str, collector_url: str | None) -> bool:
    """Collect one node with its OWN database session so nodes cannot commit/rollback each other."""
    try:
        with get_sync_session() as node_session:
            svc = MetricsService()
            svc.use_collector(collector_url)
            reached = await asyncio.wait_for(
                svc.collect_and_persist(node_id, node_session),
                timeout=NODE_COLLECTION_TIMEOUT_SECONDS,
            )
            if not reached:
                logger.warning("Node %s (%s): host collector not reachable", node_id, hostname)
            return bool(reached)
    except Exception as exc:
        logger.warning("Node %s (%s) collection failed: %s", node_id, hostname, exc)
        return False


async def _collect_batch(batch: list[tuple[int, str, str | None]]) -> int:
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_NODE_COLLECTIONS)

    async def collect_one(item: tuple[int, str, str | None]):
        async with semaphore:
            return await _collect_one(*item)

    results = await asyncio.gather(*(collect_one(item) for item in batch), return_exceptions=True)
    return sum(1 for result in results if result is not True)


def claim_poll(session, now: datetime | None = None) -> bool:
    """Record a poll as started when the configured interval has passed and no poll is still running.

    The heartbeat row is locked, so ticks running on two workers at once never both start a poll.
    """
    now = now or datetime.now(timezone.utc)
    config = session.get(CollectionSettings, 1)
    interval = config.interval_seconds if config else 60
    row = session.execute(
        select(ServiceHeartbeat).where(ServiceHeartbeat.name == HEARTBEAT).with_for_update()
    ).scalar_one_or_none()
    if row is None:
        session.add(ServiceHeartbeat(name=HEARTBEAT, last_started_at=now, status="running"))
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


@celery_app.task(bind=True, max_retries=3, default_retry_delay=10)
def collect_all_nodes(self):
    """Poll the active fleet every collection_settings.interval_seconds with bounded DB concurrency."""
    with get_sync_session() as session:
        if not claim_poll(session):
            return
        failures = 0
        try:
            stmt = select(MonitoredNode).where(MonitoredNode.active == True).order_by(MonitoredNode.id)
            nodes = session.execute(stmt).scalars().all()
            total_nodes = len(nodes)

            if total_nodes == 0:
                record_task_finish(session, HEARTBEAT, failed=False)
                return

            batch = [(node.id, node.hostname, node.collector_url) for node in nodes]
            session.commit()  # release the read transaction before the long-running collection
            failures += asyncio.run(_collect_batch(batch))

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
