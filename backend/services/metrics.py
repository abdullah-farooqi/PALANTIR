import hashlib
import logging
import math
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, NamedTuple, Optional

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from core.filesystems import root_filesystem
from integrations.agent.client import AgentCollectorClient
from models.alert import AlertEvent
from models.category_status import CategoryCollectionStatus
from models.log_event import LogEvent
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from models.threshold import SystemAlertThreshold
from services import log_rules
from services.investigations import enqueue_investigation_async, queue_trigger_capture, repeated_alert
from workers.notify_tasks import notify

logger = logging.getLogger(__name__)

SOURCE = "palantir-agent"
KNOWN_CATEGORIES = (
    "system", "storage", "network", "services", "processes",
    "connections", "containers", "vms",
)
# Per-second CPU rows are stored in category "system" next to the once-a-minute full snapshot.
# They carry data["sample"] == CPU_SAMPLE_MARKER and only the total CPU figure.
CPU_SAMPLE_MARKER = "cpu_1s"
CPU_FIRST_BACKFILL_SAMPLES = 120      # how much history to pull the very first time a node is polled
CPU_MAX_SAMPLES_PER_POLL = 900
CAPABILITY_REFRESH_SECONDS = 600      # capability discovery is comparatively expensive on the host
# Log lines stamped later than this past our clock do not move the log cursor: a host that once sent local time
# as UTC would otherwise skip every line until its clock caught up. Matches the heartbeat's allowed clock skew.
LOG_CURSOR_FUTURE_SECONDS = 300
LOG_MAX_PAGES = 5  # one service may write 10,000 journal lines in 30 s; a page is 5,000
LOG_INSERT_BATCH = 1000  # rows per INSERT; 11 columns each stays far below Postgres' 65535 parameters
MIB = 1024 * 1024


def _finite(value: Any) -> Optional[float]:
    """float(value) when it is a real, finite number - otherwise None (never a made-up 0)."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _mb(value: Any) -> Optional[float]:
    number = _finite(value)
    return round(number / MIB, 2) if number is not None else None


async def _maybe_await(value):
    """The workers use a synchronous Session, the API an AsyncSession - support both."""
    if hasattr(value, "__await__"):
        return await value
    return value


def system_typed_values(data: Dict[str, Any]) -> Dict[str, Optional[float]]:
    """Typed snapshot columns derived from a collector `system` payload (None = not reported)."""
    memory = data.get("memory") if isinstance(data.get("memory"), dict) else {}
    swap = data.get("swap") if isinstance(data.get("swap"), dict) else {}
    load = data.get("load_average")
    load1 = _finite(load[0]) if isinstance(load, list) and load else None
    swap_total = _finite(swap.get("total_bytes"))
    times = data.get("cpu_times") if isinstance(data.get("cpu_times"), dict) else {}
    cache_parts = [_finite(memory.get("cached_bytes")), _finite(memory.get("buffers_bytes"))]
    return {
        "cpu_pct": _finite(data.get("cpu_pct")),
        "ram_used_mb": _mb(memory.get("used_bytes")),
        "ram_total_mb": _mb(memory.get("total_bytes")),
        "load_avg": load1,
        "swap_used_mb": _mb(swap.get("used_bytes")) if swap_total else None,
        "ram_cached_mb": _mb(sum(part for part in cache_parts if part is not None)) if any(p is not None for p in cache_parts) else None,
        **cpu_breakdown(times),
    }


def cpu_breakdown(times: Dict[str, Any]) -> Dict[str, Optional[float]]:
    """User, system, iowait and steal shares (%) from a collector's CPU time percentages; None when not reported."""
    def share(*keys: str) -> Optional[float]:
        parts = [_finite(times.get(key)) for key in keys]
        parts = [part for part in parts if part is not None]
        return round(sum(parts), 2) if parts else None

    return {
        "cpu_user_pct": share("user", "nice"),
        "cpu_system_pct": share("system", "irq", "softirq"),
        "cpu_iowait_pct": share("iowait"),
        "cpu_steal_pct": share("steal"),
    }


# Bridges, veth pairs and tunnels count the same traffic again, so host traffic is the physical interfaces only.
_VIRTUAL_INTERFACE = re.compile(r"^(veth|vnet|br-|docker|virbr|cni|flannel|cali|tun|tap)")
# Partitions and ram-backed devices repeat their parent disk's I/O.
_IGNORED_DISK = re.compile(r"^(zram|loop|ram)")
_DISK_PARTITION = re.compile(r"^([a-z]+|nvme\d+n\d+)p?\d+$")


def _sum_reported(values: List[Optional[float]]) -> Optional[float]:
    reported = [value for value in values if value is not None]
    return sum(reported) if reported else None


def network_typed_values(data: Dict[str, Any]) -> Dict[str, Optional[float]]:
    """Host traffic in bytes/s: the physical interfaces added together. None when none is reported."""
    interfaces = data.get("interfaces") if isinstance(data.get("interfaces"), dict) else {}
    physical = [
        info for name, info in interfaces.items()
        if isinstance(info, dict) and name != "lo" and not info.get("is_loopback")
        and (info.get("kind") in {"ethernet", "wireless"} or (info.get("kind") is None and not _VIRTUAL_INTERFACE.match(name)))
    ]
    return {
        "net_rx_bps": _sum_reported([_finite(info.get("rx_bytes_per_sec")) for info in physical]),
        "net_tx_bps": _sum_reported([_finite(info.get("tx_bytes_per_sec")) for info in physical]),
    }


def storage_typed_values(data: Dict[str, Any]) -> Dict[str, Optional[float]]:
    """Disk throughput in bytes/s over whole disks (not partitions), and the busiest disk's utilisation."""
    rows = [row for row in data.get("disk_io") or [] if isinstance(row, dict)]
    names = {row.get("device") or row.get("name") for row in rows} - {None, ""}
    disks = []
    for row in rows:
        name = row.get("device") or row.get("name") or ""
        parent = _DISK_PARTITION.match(name)
        if not name or _IGNORED_DISK.match(name) or (parent and parent.group(1) != name and parent.group(1) in names):
            continue
        disks.append(row)
    busy = [value for value in (_finite(row.get("busy_pct")) for row in disks) if value is not None]
    return {
        "disk_read_bps": _sum_reported([_finite(row.get("read_bytes_per_sec")) for row in disks]),
        "disk_write_bps": _sum_reported([_finite(row.get("write_bytes_per_sec")) for row in disks]),
        "disk_busy_pct": max(busy) if busy else None,
    }


class Metric(NamedTuple):
    category: str  # the collected category that carries the value
    chart: str  # with the threshold's name, the identity of its alert events
    units: str
    label: str


# Every value a threshold in system_alert_thresholds can watch, by metric_key.
METRICS = {
    "cpu_pct": Metric("system", "system.cpu", "%", "Host CPU use"),
    "ram_pct": Metric("system", "system.ram", "%", "Host memory use"),
    "swap_pct": Metric("system", "system.swap", "%", "Swap use"),
    "load_avg_1m": Metric("system", "system.load", "load", "Load average (1 min)"),
    "root_used_pct": Metric("storage", "system.disk", "%", "Root disk use"),
    "max_disk_used_pct": Metric("storage", "system.disk_max", "%", "Fullest filesystem use"),
    "rx_packets_per_sec": Metric("network", "net.packets", "packets/s", "Inbound packets"),
    "rx_mbit_per_sec": Metric("network", "net.bandwidth", "Mbit/s", "Inbound traffic"),
    "tx_mbit_per_sec": Metric("network", "net.bandwidth_out", "Mbit/s", "Outbound traffic"),
    "syn_recv": Metric("connections", "net.tcp_half_open", "connections", "Half-open TCP connections"),
    "established_connections": Metric("connections", "net.tcp_established", "connections", "Established TCP connections"),
}
# A raised alert clears only once its value is this far below the level, so a value hovering at it does not flap.
CLEAR_MARGIN = 0.9


def alert_level(value: float, warning: float, critical: float, last: str) -> str:
    raised = last in {"WARNING", "CRITICAL"}
    if value >= critical * (CLEAR_MARGIN if last == "CRITICAL" else 1.0):
        return "CRITICAL"
    if value >= warning * (CLEAR_MARGIN if raised else 1.0):
        return "WARNING"
    return "CLEAR"


def alert_values(category: str, data: Dict[str, Any], typed: Dict[str, Optional[float]]) -> Dict[str, Optional[float]]:
    """The METRICS values one collected category carries (None = not reported)."""
    if category == "system":
        used, total = typed.get("ram_used_mb"), typed.get("ram_total_mb")
        swap = data.get("swap") if isinstance(data.get("swap"), dict) else {}
        return {"cpu_pct": typed.get("cpu_pct"), "ram_pct": used / total * 100.0 if used is not None and total else None,
                "swap_pct": _finite(swap.get("percent")), "load_avg_1m": typed.get("load_avg")}
    if category == "storage":
        filesystems = [f for f in data.get("filesystems") or [] if isinstance(f, dict)]
        root = root_filesystem(filesystems) or {}
        used = [v for v in (_finite(f.get("percent")) for f in filesystems) if v is not None]
        return {"root_used_pct": _finite(root.get("percent")), "max_disk_used_pct": max(used, default=None)}
    if category == "network":
        # The busiest interface: traffic bridged to containers is counted again on docker0 and each veth.
        interfaces = [i for i in (data.get("interfaces") or {}).values() if isinstance(i, dict) and not i.get("is_loopback")]

        def busiest(field: str) -> Optional[float]:
            return max((v for v in (_finite(i.get(field)) for i in interfaces) if v is not None), default=None)

        rx, tx = busiest("rx_bytes_per_sec"), busiest("tx_bytes_per_sec")
        return {"rx_packets_per_sec": busiest("rx_packets_per_sec"),
                "rx_mbit_per_sec": rx * 8 / 1e6 if rx is not None else None,
                "tx_mbit_per_sec": tx * 8 / 1e6 if tx is not None else None}
    if category == "connections" and isinstance(data.get("states"), dict):  # older collectors do not count states
        states = data["states"]
        return {"syn_recv": _finite(states.get("SYN_RECV", 0)), "established_connections": _finite(states.get("ESTABLISHED", 0))}
    return {}


def top_processes_from_payload(data: Dict[str, Any], limit: int = 25) -> Optional[List[Dict[str, Any]]]:
    rows = data.get("top_by_rss")
    if not isinstance(rows, list):
        return None
    cleaned = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        cleaned.append({
            "pid": row.get("pid"),
            "name": row.get("name"),
            "cpu_pct": _finite(row.get("cpu_pct")),          # None until the collector has measured it twice
            "mem_mb": _mb(row.get("rss_bytes")),
        })
    cleaned.sort(key=lambda item: ((item["cpu_pct"] or 0.0), (item["mem_mb"] or 0.0)), reverse=True)
    return cleaned[:limit]


LOG_EVENT_ID_LENGTH = 64
POSTGRES_INTEGER_MAX = 2**31 - 1


def _text(value: Any) -> str:
    """Text the database can store: a lone surrogate (from a JSON escape) cannot be encoded as UTF-8."""
    return str(value).encode("utf-8", "replace").decode("utf-8")


def _data_time(payload: Dict[str, Any], now: Optional[datetime] = None) -> datetime:
    """When the readings in ``payload`` were taken, on this machine's clock.

    A collector reuses a category for a few seconds, so a snapshot can hold readings older than the poll that fetched
    it. The age comes from the collector's own two timestamps, so a host whose clock is off still gets the right age.
    Without them (older collectors) the readings are taken as fresh.
    """
    now = now or datetime.now(timezone.utc)
    try:
        taken = datetime.fromisoformat(str(payload["collected_at"]).replace("Z", "+00:00"))
        served = datetime.fromisoformat(str(payload["served_at"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        return now
    try:
        age = (served - taken).total_seconds()
    except TypeError:  # one time has a zone and the other does not
        return now
    return now - timedelta(seconds=age) if 0 <= age <= 3600 else now


class MetricsService:
    """
    Pull flow - business logic for metric collection.
    The PALANTIR host collector is the only telemetry source.
    """

    def __init__(self, node_url: Optional[str] = None):
        # `node_url` is accepted for backwards compatibility with older callers and ignored.
        self.collector: Optional[AgentCollectorClient] = None
        self.contact_successful = False
        # (round trip in ms, collector clock minus ours in s) for each category answered this poll.
        self.clock_samples: List[tuple] = []
        self.collector_version: Optional[str] = None

    def use_collector(self, collector_url: Optional[str], token: Optional[str] = None) -> None:
        self.collector = AgentCollectorClient(collector_url, token=token) if collector_url else None

    # ------------------------------------------------------------------ entry point
    async def collect_and_persist(self, node_id: int, session) -> bool:
        """
        Called by Celery beat every 60 seconds.
        Collects every category, writes to metric_snapshots and returns True when the
        collector answered at least one request.  One failing category never fails the rest.
        """
        if self.collector:
            await self._collect_host_agent(node_id, session)
        else:
            for category in KNOWN_CATEGORIES:
                await self._record_category_status(
                    session, node_id, category, SOURCE, "not_configured",
                    error_code="collector_not_configured",
                    error_message="No PALANTIR host collector is configured for this node.",
                )

        node = (await _maybe_await(
            session.execute(select(MonitoredNode).where(MonitoredNode.id == node_id))
        )).scalar_one_or_none()
        if node is not None:
            now = datetime.now(timezone.utc)
            node.last_collection_at = now
            if self.contact_successful:
                node.last_seen_at = now
                if self.clock_samples:
                    # The answer with the shortest round trip pins the offset most tightly.
                    node.clock_offset_error_ms, node.clock_offset_seconds = min(self.clock_samples)
                if self.collector_version:
                    node.collector_version = self.collector_version
        try:
            if hasattr(session, "commit"):
                await _maybe_await(session.commit())
        except Exception as exc:
            if hasattr(session, "rollback"):
                await _maybe_await(session.rollback())
            logger.error("Failed to commit snapshots for node %s: %s", node_id, exc)
            raise
        return self.contact_successful

    # ------------------------------------------------------------------ status bookkeeping
    async def _record_category_status(
        self,
        session,
        node_id: int,
        category: str,
        source: str,
        status: str,
        attempted_at: Optional[datetime] = None,
        succeeded_at: Optional[datetime] = None,
        error_code: Optional[str] = None,
        error_message: Optional[str] = None,
        report: Optional[Dict[str, Any]] = None,
    ) -> None:
        """`report` carries what this poll learned: collector_state, collector_reason, duration_ms, data_age_seconds."""
        result = await _maybe_await(session.execute(
            select(CategoryCollectionStatus).where(
                CategoryCollectionStatus.node_id == node_id,
                CategoryCollectionStatus.category == category,
                CategoryCollectionStatus.source == source,
            )
        ))
        record = result.scalar_one_or_none()
        if record is None:
            record = CategoryCollectionStatus(
                node_id=node_id, category=category, source=source, status=status,
            )
            session.add(record)
        record.status = status
        for field in ("collector_state", "collector_reason", "duration_ms", "data_age_seconds"):
            if report is not None:  # a poll that learned nothing clears the old reading instead of keeping it
                setattr(record, field, report.get(field))
        if attempted_at is not None:
            record.last_attempt_at = attempted_at
        if succeeded_at is not None:
            record.last_success_at = succeeded_at
            record.error_code = None
            record.error_message = None
        else:
            record.error_code = error_code
            record.error_message = error_message

    # ------------------------------------------------------------------ per-second CPU
    async def _last_cpu_sample_time(self, node_id: int, session, now: datetime) -> Optional[float]:
        """Collector-clock time of the newest per-second sample we already stored (watermark)."""
        try:
            result = await _maybe_await(session.execute(
                select(MetricSnapshot.data)
                .where(
                    MetricSnapshot.node_id == node_id,
                    MetricSnapshot.category == "system",
                    MetricSnapshot.collected_at >= now - timedelta(minutes=20),
                    MetricSnapshot.data["sample"].as_string() == CPU_SAMPLE_MARKER,
                )
                .order_by(MetricSnapshot.collected_at.desc(), MetricSnapshot.id.desc())
                .limit(1)
            ))
            row = result.scalar_one_or_none()
            inner = row.get("data") if isinstance(row, dict) else None
            return _finite(inner.get("t")) if isinstance(inner, dict) else None
        except Exception as exc:  # a watermark miss only means we re-request a short backfill
            logger.debug("Could not read CPU sample watermark for node %s: %s", node_id, exc)
            return None

    async def _cpu_sample_rows(self, node_id: int, session) -> List[MetricSnapshot]:
        """New one-second CPU samples as snapshot rows, timestamped on THIS server's clock."""
        assert self.collector is not None
        now = datetime.now(timezone.utc)
        last_t = await self._last_cpu_sample_time(node_id, session, now)
        try:
            payload = await self.collector.get_cpu_samples(
                since=last_t or 0.0,
                limit=CPU_MAX_SAMPLES_PER_POLL if last_t else CPU_FIRST_BACKFILL_SAMPLES,
            )
            collector_now = _finite(payload.get("now"))
            if collector_now is None or not isinstance(payload.get("samples"), list):
                return []
            if last_t is not None and collector_now < last_t - 1.0:
                # The collector's clock went backwards (NTP step / restart): start a short backfill again.
                last_t = None
                payload = await self.collector.get_cpu_samples(
                    since=max(0.0, collector_now - CPU_FIRST_BACKFILL_SAMPLES),
                    limit=CPU_FIRST_BACKFILL_SAMPLES,
                )
                if not isinstance(payload.get("samples"), list):
                    return []
        except Exception as exc:  # older collectors have no samples endpoint: per-minute snapshots only
            logger.debug("CPU samples unavailable for node %s: %s", node_id, exc)
            return []

        received = datetime.now(timezone.utc)
        rows: List[MetricSnapshot] = []
        for sample in payload["samples"]:
            if not isinstance(sample, dict):
                continue
            t = _finite(sample.get("t"))
            cpu = _finite(sample.get("cpu_pct"))
            if t is None or cpu is None or not 0.0 <= cpu <= 100.0:
                continue
            if last_t is not None and t <= last_t:
                continue
            # Convert via "age" so a skewed clock on the monitored host cannot put samples in the future.
            stamp = received - timedelta(seconds=max(0.0, collector_now - t))
            rows.append(MetricSnapshot(
                node_id=node_id,
                category="system",
                collected_at=stamp,
                data={
                    "schema_version": 1,
                    "source": SOURCE,
                    "status": "available",
                    "sample": CPU_SAMPLE_MARKER,
                    "observed_at": stamp.isoformat(),
                    "data": {"t": t, "cpu_pct": cpu},
                },
                cpu_pct=cpu,
                **(cpu_breakdown(sample["times"]) if isinstance(sample.get("times"), dict) else {}),  # absent on older collectors
            ))
        return rows

    # ------------------------------------------------------------------ host collector
    async def _collect_host_agent(self, node_id: int, session) -> None:
        """Collect all host telemetry categories and structured journal/application events."""
        assert self.collector is not None
        # "system" goes first: its CPU figure is a window that ended *before* this poll started to
        # load the host with the heavier process / socket / container scans.
        for category in KNOWN_CATEGORIES:
            attempted_at = datetime.now(timezone.utc)
            started = time.monotonic()
            try:
                payload = await self.collector.get_metrics(category)
                self.contact_successful = True
                report = self._poll_report(payload, int((time.monotonic() - started) * 1000), datetime.now(timezone.utc))
                await self._persist_category(node_id, session, category, payload, attempted_at, report)
                if category == "system":  # at once: a poll cut off by its time limit must not show the host as gone
                    await _maybe_await(session.execute(update(MonitoredNode).where(MonitoredNode.id == node_id)
                                                       .values(last_seen_at=datetime.now(timezone.utc))))
                # Save each category as soon as it is collected: a slow later category must never
                # throw away the CPU/memory data already gathered in this poll.
                await _maybe_await(session.commit())
            except Exception as exc:
                if hasattr(session, "rollback"):
                    await _maybe_await(session.rollback())
                await self._record_category_status(
                    session, node_id, category, SOURCE, "collection_error",
                    attempted_at=attempted_at,
                    error_code="collector_request_failed",
                    error_message="The host collector category request failed.",
                    report={"collector_state": "unreachable", "collector_reason": (str(exc) or type(exc).__name__)[:300],
                            "duration_ms": int((time.monotonic() - started) * 1000), "data_age_seconds": None},
                )
                await _maybe_await(session.commit())  # or the next category's rollback discards it
                logger.info("Host collector %s category unavailable for node %s: %s", category, node_id, exc)
            if category == "system":
                # Logs feed the tampering alerts: fetch them before the slow scans can use up the poll's time.
                await self._collect_logs(node_id, session)

        await self._refresh_capabilities(node_id, session)

    def _poll_report(self, payload: Dict[str, Any], duration_ms: int, received_at: datetime) -> Dict[str, Any]:
        """What one category answer says about the pipeline: the collector's own state and reason, the poll's
        duration, how old the readings were when served, and (for the clock) served time against our receive time."""
        detail = payload.get("status_detail") if isinstance(payload.get("status_detail"), dict) else {}
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        state = detail.get("state") or str(payload.get("status") or "unavailable")  # an older collector sends only the legacy word
        reason = detail.get("reason") or data.get("reason")
        age = None
        try:
            served = datetime.fromisoformat(str(payload["served_at"]).replace("Z", "+00:00"))
            taken = datetime.fromisoformat(str(payload["collected_at"]).replace("Z", "+00:00"))
            age = round(max(0.0, (served - taken).total_seconds()), 1)
            self.clock_samples.append((duration_ms, round((served - received_at).total_seconds(), 3)))
        except (KeyError, ValueError, TypeError):
            pass
        if payload.get("collector_version"):
            self.collector_version = str(payload["collector_version"])[:32]
        return {"collector_state": str(state)[:32], "collector_reason": str(reason)[:300] if reason else None,
                "duration_ms": duration_ms, "data_age_seconds": age}

    async def _persist_category(self, node_id: int, session, category: str, payload: Dict[str, Any],
                                attempted_at: datetime, report: Optional[Dict[str, Any]] = None) -> None:
        payload_status = str(payload.get("status", "unavailable"))
        payload_data = payload.get("data")

        if payload_status in {"available", "partial"} and isinstance(payload_data, dict):
            payload["source"] = SOURCE
            typed: Dict[str, Optional[float]] = {}
            top_processes = None
            floor: Optional[datetime] = None

            if category == "system":
                typed = system_typed_values(payload_data)
                # The per-second rows must sort BEFORE the full snapshot, so "newest system snapshot" is always the full one.
                sample_rows = await self._cpu_sample_rows(node_id, session) if self.collector is not None else []  # a streaming host sends no per-second samples yet
                for sample_row in sample_rows:
                    session.add(sample_row)
                if sample_rows:
                    floor = max(row.collected_at for row in sample_rows) + timedelta(milliseconds=1)
                # Keep os_type as the platform family accepted by the node
                # registry. Distro details remain in this JSONB snapshot.
            elif category == "network":
                typed = network_typed_values(payload_data)
            elif category == "storage":
                typed = storage_typed_values(payload_data)
            elif category == "processes":
                top_processes = top_processes_from_payload(payload_data)

            collected_at = _data_time(payload)
            if floor is not None and floor > collected_at:
                collected_at = floor
            session.add(MetricSnapshot(
                node_id=node_id,
                category=category,
                collected_at=collected_at,
                data=payload,
                top_processes=top_processes,
                **typed,
            ))
            await self._evaluate_alerts(node_id, session, alert_values(category, payload_data, typed))
            await self._record_category_status(
                session, node_id, category, SOURCE, "available",
                attempted_at=attempted_at, succeeded_at=datetime.now(timezone.utc), report=report,
            )
        elif payload_status == "not_configured":
            await self._record_category_status(
                session, node_id, category, SOURCE, "not_configured",
                attempted_at=attempted_at,
                error_code="integration_not_configured",
                error_message="The host collector integration required for this category is not configured.",
                report=report,
            )
        elif payload_status in {"unsupported", "unavailable"}:
            await self._record_category_status(
                session, node_id, category, SOURCE, "unsupported",
                attempted_at=attempted_at,
                error_code="category_unavailable",
                error_message="No supported host source is available for this category.",
                report=report,
            )
        elif payload_status == "permission_denied":
            await self._record_category_status(
                session, node_id, category, SOURCE, "collection_error",
                attempted_at=attempted_at,
                error_code="permission_denied",
                error_message="The host collector lacks permission to read this category.",
                report=report,
            )
        else:
            await self._record_category_status(
                session, node_id, category, SOURCE, "collection_error",
                attempted_at=attempted_at,
                error_code="invalid_collector_response",
                error_message="The host collector returned an invalid category response.",
                report=report,
            )

    async def _refresh_capabilities(self, node_id: int, session) -> None:
        """Capability discovery is expensive on the host, so refresh it every few minutes only."""
        assert self.collector is not None
        try:
            node = (await _maybe_await(
                session.execute(select(MonitoredNode).where(MonitoredNode.id == node_id))
            )).scalar_one_or_none()
            if node is None:
                return
            current = node.capabilities if isinstance(node.capabilities, dict) else None
            observed = None
            if current and isinstance(current.get("observed_at"), str):
                try:
                    observed = datetime.fromisoformat(current["observed_at"].replace("Z", "+00:00"))
                    if observed.tzinfo is None:
                        observed = observed.replace(tzinfo=timezone.utc)
                except ValueError:
                    observed = None
            if observed is not None and (datetime.now(timezone.utc) - observed).total_seconds() < CAPABILITY_REFRESH_SECONDS:
                return
            node.capabilities = await self.collector.capabilities()
            self.contact_successful = True
        except Exception as exc:
            logger.warning("Could not refresh collector capabilities for node %s: %s", node_id, exc)

    @staticmethod
    def _log_rows(node_id: int, events: list) -> list[dict]:
        rows = []
        for event in events:
            try:
                event_at = datetime.fromisoformat(str(event["timestamp"]).replace("Z", "+00:00"))
                if event_at.tzinfo is None:
                    event_at = event_at.replace(tzinfo=timezone.utc)
                event_id = _text(event["event_id"])
                pid = int(event["pid"]) if str(event.get("pid", "")).isdigit() else None
                rows.append({
                    "node_id": node_id,
                    # The column holds 64 characters: a longer id is replaced by its hash, so it still repeats identically on a retry.
                    "event_id": event_id if len(event_id) <= LOG_EVENT_ID_LENGTH else hashlib.sha256(event_id.encode()).hexdigest(),
                    "event_at": event_at,
                    "source": _text(event.get("source", "unknown"))[:255],
                    "severity": _text(event.get("severity", "unknown"))[:32],
                    "service": _text(event["service"])[:255] if event.get("service") is not None else None,
                    "pid": pid if pid is not None and pid <= POSTGRES_INTEGER_MAX else None,
                    "message": _text(event.get("message", ""))[:16_384],
                    "fields": event.get("fields") if isinstance(event.get("fields"), dict) else {},
                    "parser": _text(event.get("parser", "unknown"))[:64],
                })
            except (KeyError, TypeError, ValueError) as exc:
                logger.debug("Skipping malformed host log event from node %s: %s", node_id, exc)
        return rows

    async def log_resume_point(self, node_id: int, session) -> float:
        """Where to ask a host for log lines from: just behind the newest one stored."""
        ceiling = datetime.now(timezone.utc) + timedelta(seconds=LOG_CURSOR_FUTURE_SECONDS)
        newest = (await _maybe_await(session.execute(
            select(func.max(LogEvent.event_at)).where(LogEvent.node_id == node_id, LogEvent.event_at <= ceiling)
        ))).scalar()
        if newest is None:
            return (datetime.now(timezone.utc) - timedelta(seconds=70)).timestamp()
        if newest.tzinfo is None:
            newest = newest.replace(tzinfo=timezone.utc)
        # Small overlap protects events sharing a timestamp; event_id makes retries idempotent.
        return max(0.0, newest.timestamp() - 2.0)

    async def _store_log_rows(self, session, rows: list[dict]) -> List[str]:
        """Insert parsed log rows once each; returns the messages stored for the first time."""
        fresh: List[str] = []
        for start in range(0, len(rows), LOG_INSERT_BATCH):
            statement = pg_insert(LogEvent).values(rows[start:start + LOG_INSERT_BATCH]).on_conflict_do_nothing(
                constraint="uq_log_events_node_event"
            ).returning(LogEvent.message)
            fresh.extend(row[0] for row in await _maybe_await(session.execute(statement)))
        await _maybe_await(session.commit())  # per page: the host has already moved past these file lines
        return fresh

    async def store_log_events(self, node_id: int, session, events: list) -> tuple[List[str], int]:
        """Log events a host pushed: same parse and same once-only insert as a poll. Returns (new messages, unreadable lines)."""
        rows = self._log_rows(node_id, events)
        rejected = len(events) - len(rows)
        try:
            return await self._store_log_rows(session, rows), rejected
        except Exception as exc:  # one line the database refuses must cost that line, not the whole batch
            await _maybe_await(session.rollback())
            logger.warning("A batch of %d log lines for node %s failed as a whole (%s); storing them one by one", len(rows), node_id, exc)
        fresh: List[str] = []
        for row in rows:
            try:
                async with session.begin_nested():
                    statement = pg_insert(LogEvent).values([row]).on_conflict_do_nothing(
                        constraint="uq_log_events_node_event"
                    ).returning(LogEvent.message)
                    fresh.extend(r[0] for r in await _maybe_await(session.execute(statement)))
            except Exception as exc:
                rejected += 1
                logger.debug("Log line %s of node %s was refused by the database: %s", row.get("event_id"), node_id, exc)
        await _maybe_await(session.commit())
        return fresh, rejected

    async def _collect_logs(self, node_id: int, session) -> None:
        assert self.collector is not None
        fresh: List[str] = []  # messages stored for the first time in this poll
        try:
            since = await self.log_resume_point(node_id, session)
            for _ in range(LOG_MAX_PAGES):
                data = (await self.collector.get_logs(since=since)).get("data") or {}
                rows = self._log_rows(node_id, data.get("events", []))
                fresh.extend(await self._store_log_rows(session, rows))
                last = max((row["event_at"].timestamp() for row in rows), default=since)
                if not data.get("has_more") or last <= since:
                    break
                since = last  # no overlap here, or a burst of one full page within it would repeat for ever
        except Exception as exc:
            logger.info("Host log collection unavailable for node %s: %s", node_id, exc)
        try:
            await self._log_alerts(node_id, session, fresh)
        except Exception as exc:  # a failing rule must not cost the logs already stored
            logger.warning("Log rules failed for node %s: %s", node_id, exc)
        try:
            await _maybe_await(session.commit())  # or a later category's rollback discards them
        except Exception as exc:
            await _maybe_await(session.rollback())
            logger.warning("Could not save host logs for node %s: %s", node_id, exc)

    async def _log_alerts(self, node_id: int, session, fresh: List[str]) -> None:
        """Raise an alert for each rule the new lines matched; clear the ones whose rule has been quiet for an hour."""
        now = datetime.now(timezone.utc)
        for rule in log_rules.RULES:
            hits = sum(1 for message in fresh if rule in log_rules.matching(message))
            last = (await _maybe_await(session.execute(
                select(AlertEvent).where(AlertEvent.node_id == node_id, AlertEvent.alert_name == rule.alert_name,
                                         AlertEvent.chart == log_rules.CHART)
                .order_by(AlertEvent.received_at.desc(), AlertEvent.id.desc()).limit(1)))).scalar_one_or_none()
            if hits:
                event = AlertEvent(node_id=node_id, alert_name=rule.alert_name, chart=log_rules.CHART, status=rule.severity,
                                   value=float(hits), units="log lines", triggered_agent=False, received_at=now)
                session.add(event)
                await _maybe_await(session.flush())
                await self._investigate(session, node_id, event)
            elif last is not None and last.status != "CLEAR" and (now - last.received_at).total_seconds() > log_rules.QUIET_SECONDS:
                session.add(AlertEvent(node_id=node_id, alert_name=rule.alert_name, chart=log_rules.CHART, status="CLEAR",
                                       triggered_agent=False, received_at=now))

    async def _evaluate_alerts(self, node_id: int, session, values: Dict[str, Optional[float]]) -> None:
        """Compare collected values with the stored thresholds and record one event per change of level."""
        if not any(v is not None for v in values.values()):
            return
        try:
            rules = (await _maybe_await(session.execute(
                select(SystemAlertThreshold).where(SystemAlertThreshold.metric_key.in_(list(values)))
            ))).scalars().all()
        except Exception as exc:
            logger.warning("Could not load alert thresholds for node %s: %s", node_id, exc)
            return

        for rule in rules:
            val = values.get(rule.metric_key)
            if val is None or not math.isfinite(val):
                continue
            stmt = (
                select(AlertEvent)
                .where(AlertEvent.node_id == node_id, AlertEvent.alert_name == rule.name, AlertEvent.chart == rule.chart)
                .order_by(AlertEvent.received_at.desc(), AlertEvent.id.desc())
                .limit(1)
            )
            last_event = (await _maybe_await(session.execute(stmt))).scalar_one_or_none()
            last_status = last_event.status if last_event else "CLEAR"
            new_status = alert_level(val, rule.warning_val, rule.critical_val, last_status)
            if new_status == last_status:
                continue
            threshold = {"WARNING": rule.warning_val, "CRITICAL": rule.critical_val}.get(new_status)
            event = AlertEvent(node_id=node_id, alert_name=rule.name, chart=rule.chart, status=new_status,
                               value=round(val, 2), units=rule.units, threshold=threshold, triggered_agent=False,
                               received_at=datetime.now(timezone.utc))
            session.add(event)
            await _maybe_await(session.flush())
            if new_status not in {"WARNING", "CRITICAL"}:
                continue
            await self._investigate(session, node_id, event)

    async def _investigate(self, session, node_id: int, event: AlertEvent) -> None:
        """Open an investigation, and ask the host for the traffic around it, unless this alert's episode already has one."""
        try:
            earlier = await repeated_alert(session, event)
            if earlier is not None:
                # The same episode: the open investigation and its capture already cover it.
                event.investigation_id = earlier.investigation_id
                return
            notify(f"{event.status}: {event.alert_name} is {event.value}{event.units or ''} (limit {event.threshold})", node_id)
            investigation, dispatched = await enqueue_investigation_async(
                session, node_id=node_id, trigger_type="alert", trigger_id=event.id,
            )
            if dispatched:
                await queue_trigger_capture(
                    session, node_id=node_id, investigation_id=investigation.id, trigger_type="alert",
                    alert_event_id=event.id,
                )
        except Exception as inv_exc:
            logger.warning("Could not auto-enqueue investigation for native alert %s: %s", event.id, inv_exc)

