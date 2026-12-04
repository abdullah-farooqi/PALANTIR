"""PALANTIR's own health in Prometheus text format. Optional: nothing depends on being scraped."""

import asyncio
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.api_auth import require_read
from core.config import settings
from core.database import get_session
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode
from models.pcap_analysis import PcapAnalysisRuns
from models.service_heartbeat import ServiceHeartbeat
from services.threat_feeds import load_feeds

router = APIRouter(tags=["Metrics"])


def _queue_depths() -> dict[str, int]:
    from redis import Redis

    client = Redis.from_url(settings.REDIS_URL, socket_timeout=2)
    try:
        return {name: int(client.llen(name)) for name in ("default", "pcap_transfer", "pcap_analysis")}
    finally:
        client.close()


class _Page:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def gauge(self, name: str, help_text: str, samples: list[tuple[dict[str, str], float]]) -> None:
        self.lines += [f"# HELP {name} {help_text}", f"# TYPE {name} gauge"]
        for labels, value in samples:
            inner = ",".join(
                f'{key}="{str(item).replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"'
                for key, item in labels.items()
            )
            self.lines.append(f"{name}{{{inner}}} {value}" if inner else f"{name} {value}")


@router.get("/metrics", response_class=PlainTextResponse, dependencies=[Depends(require_read)])
async def prometheus_metrics(session: AsyncSession = Depends(get_session)) -> PlainTextResponse:
    page = _Page()
    now = datetime.now(timezone.utc)
    try:
        async def grouped(column):
            return (await session.execute(select(column, func.count()).group_by(column))).all()

        runs = await grouped(PcapAnalysisRuns.status)
        evidence = await grouped(InvestigationEvidence.status)
        nodes = await grouped(MonitoredNode.active)
        beats = (await session.execute(select(ServiceHeartbeat))).scalars().all()
        page.gauge("palantir_database_up", "1 when PostgreSQL answers.", [({}, 1)])
        page.gauge("palantir_pcap_runs", "PCAP analysis runs by status.", [({"status": s}, c) for s, c in runs])
        page.gauge("palantir_pcap_evidence", "Capture transfers by status.", [({"status": s}, c) for s, c in evidence])
        page.gauge("palantir_nodes", "Monitored hosts.", [({"active": str(bool(a)).lower()}, c) for a, c in nodes])
        page.gauge("palantir_task_last_success_age_seconds", "Seconds since a scheduled task last succeeded.", [
            ({"task": b.name}, round((now - b.last_success_at).total_seconds(), 1)) for b in beats if b.last_success_at
        ])
    except Exception:
        page.gauge("palantir_database_up", "1 when PostgreSQL answers.", [({}, 0)])
    try:
        depths = await asyncio.to_thread(_queue_depths)
        page.gauge("palantir_redis_up", "1 when Redis answers.", [({}, 1)])
        page.gauge("palantir_queue_depth", "Tasks waiting in each queue.", [({"queue": q}, d) for q, d in depths.items()])
    except Exception:
        page.gauge("palantir_redis_up", "1 when Redis answers.", [({}, 0)])
    feeds = await asyncio.to_thread(load_feeds)
    page.gauge("palantir_threat_feed_entries", "Networks loaded per blocklist.",
               [({"feed": feed.key}, index.size) for feed, _state, index in feeds])
    return PlainTextResponse("\n".join(page.lines) + "\n", media_type="text/plain; version=0.0.4")
