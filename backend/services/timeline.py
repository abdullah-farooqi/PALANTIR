"""What happened on a host around an alert: processes, connections, captured traffic and logs.

Everything here is observation placed side by side. Nearness in time suggests a
cause but does not prove it, and the host is sampled once per collection interval (10 s to 2 min).
"""

import inspect
import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from statistics import median
from typing import Any

from sqlalchemy import func, select

from models.alert import AlertEvent
from models.anomaly import AnomalyEvent
from models.collection_settings import MIN_INTERVAL_SECONDS
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.log_event import LogEvent
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from models.pcap_analysis import PcapAnalysisRuns, PcapFlows, TcpSessions
from services.pcap_views import collector_endpoints

BEFORE_MINUTES = 30
AFTER_MINUTES = 10
_LOG_SEVERITIES = ("emergency", "alert", "critical", "error", "warning")
_MAX_PER_KIND = 100
_RECENT = timedelta(minutes=5)
_CPU_RISE = 10.0               # percent of one core
_MEMORY_RISE = 100 * 1024**2   # bytes


def _is_own_recorder(row: dict) -> bool:
    """The collector starts a new tcpdump every minute; other tcpdumps stay visible."""
    command = row.get("command") or ""
    return row.get("name") == "tcpdump" and "-Z root -w " in command and "/ring/capture_" in command


async def _execute(session, statement):
    result = session.execute(statement)
    return await result if inspect.isawaitable(result) else result


def _address(value: Any) -> str:
    """One spelling per address, so sockets, flows and trim summaries can be matched."""
    try:
        parsed = ipaddress.ip_address(str(value).split("/")[0].split("%")[0])
    except ValueError:
        return str(value)
    mapped = getattr(parsed, "ipv4_mapped", None)
    return str(mapped or parsed)


def _pair(a_ip, a_port, b_ip, b_port) -> frozenset:
    return frozenset({(_address(a_ip), int(a_port or 0)), (_address(b_ip), int(b_port or 0))})


def _is_loopback(value: str) -> bool:
    try:
        return ipaddress.ip_address(_address(value)).is_loopback
    except ValueError:
        return False


def _event(at: datetime, anchor: datetime, kind: str, title: str, detail: str = "", **extra: Any) -> dict[str, Any]:
    return {"at": at.isoformat(), "offset_seconds": int((at - anchor).total_seconds()),
            "kind": kind, "title": title, "detail": detail, **extra}


def process_changes(samples: list[tuple[datetime, list[dict]]], anchor: datetime) -> list[dict[str, Any]]:
    """Processes whose CPU or memory rose in the last minutes before the alert compared with earlier."""
    earlier: dict[tuple, dict[str, list[float]]] = defaultdict(lambda: {"cpu": [], "rss": []})
    recent: dict[tuple, dict[str, Any]] = {}
    had_earlier = False
    for at, rows in samples:
        if at > anchor + timedelta(minutes=1):
            continue
        for row in rows:
            key = (row.get("pid"), int(row.get("started_at") or 0))
            if at <= anchor - _RECENT:
                had_earlier = True
                earlier[key]["cpu"].append(row.get("cpu_core_pct") or 0.0)
                earlier[key]["rss"].append(row.get("rss_bytes") or 0)
            else:
                peak = recent.setdefault(key, {"cpu": 0.0, "rss": 0, "row": row})
                peak["cpu"] = max(peak["cpu"], row.get("cpu_core_pct") or 0.0)
                peak["rss"] = max(peak["rss"], row.get("rss_bytes") or 0)
    changes = []
    for key, peak in recent.items():
        base = earlier.get(key)
        base_cpu = median(base["cpu"]) if base else None
        base_rss = median(base["rss"]) if base else None
        cpu_rise = peak["cpu"] - (base_cpu or 0.0)
        row = peak["row"]
        # Hosts report only their busiest processes, so an old one can enter the list without
        # having grown. Count all its memory as new only if it really started recently.
        newly_started = (row.get("started_at") or 0) >= (anchor - _RECENT).timestamp()
        rss_rise = peak["rss"] - base_rss if base_rss is not None else (peak["rss"] if newly_started else 0)
        # Without an earlier sample there is nothing to compare with, so only heavy use counts.
        if cpu_rise < _CPU_RISE and rss_rise < (_MEMORY_RISE if had_earlier else 5 * _MEMORY_RISE):
            continue
        changes.append({
            "pid": row.get("pid"), "name": row.get("name"), "user": row.get("username"),
            "command": (row.get("command") or "")[:400],
            "cpu_core_pct_before": round(base_cpu, 1) if base_cpu is not None else None,
            "cpu_core_pct_peak": round(peak["cpu"], 1),
            "rss_bytes_before": int(base_rss) if base_rss is not None else None,
            "rss_bytes_peak": int(peak["rss"]),
            "seen_before": base is not None,
            # One core fully used weighs the same as 1 GB of new memory.
            "score": max(cpu_rise, 0) / 100 + max(rss_rise, 0) / 1024**3,
        })
    return sorted(changes, key=lambda item: item["score"], reverse=True)[:6]


def new_connections(samples: list[tuple[datetime, list[dict]]], collectors: list[tuple[str, int]]) -> tuple[list[dict], dict]:
    """Connections absent from the first sample, and which process owns each socket, by (its end, the other end)."""
    own = {(_address(host), port) for host, port in collectors}
    owners: dict[tuple, dict[str, Any]] = {}
    seen: set[tuple] = set()
    found: list[dict[str, Any]] = []
    for index, (at, sockets) in enumerate(samples):
        listening = {(row.get("type"), row.get("local_port")) for row in sockets if row.get("state") == "LISTEN"}
        for row in sockets:
            remote, port = row.get("remote_address"), row.get("remote_port")
            if not remote or not port:
                continue
            process = row.get("process") or row.get("owner_name")
            pid = row.get("pid") or row.get("owner_pid")
            pair = _pair(row.get("local_address"), row.get("local_port"), remote, port)
            # Directed: when both ends are on this host, each has its own process.
            ends = ((_address(row.get("local_address")), int(row.get("local_port") or 0)), (_address(remote), int(port)))
            if process:
                owners[ends] = {"process": process, "pid": pid}
            if _is_loopback(remote) or (_address(remote), port) in own or (
                    _address(row.get("local_address")), row.get("local_port")) in own:
                continue
            inbound = (row.get("type"), row.get("local_port")) in listening
            # An accepted client reconnects from a new port each time, so group by the listening port.
            key = (inbound, process, _address(remote), row.get("local_port") if inbound else port)
            if key in seen:
                continue
            seen.add(key)
            if index:  # the first sample is what was already there
                found.append({"at": at, "process": process, "pid": pid, "remote": _address(remote),
                              "port": row.get("local_port") if inbound else port, "inbound": inbound, "pair": pair})
    return found, owners


async def captured_transfers(session, investigation_id: int) -> dict[frozenset, dict[str, Any]]:
    """Bytes per connection in this investigation's analysed captures.

    Within one snapshot the files cover different times, so they add up. A follow-up
    snapshot repeats some of the same time, so between snapshots the larger wins.
    """
    rows = (await _execute(session, select(InvestigationEvidence, PcapAnalysisRuns.run_id).join(
        PcapAnalysisRuns, PcapAnalysisRuns.evidence_id == InvestigationEvidence.id
    ).where(InvestigationEvidence.investigation_id == investigation_id, PcapAnalysisRuns.status == "complete")
        .order_by(PcapAnalysisRuns.id.desc()))).all()
    latest: dict[int, tuple[Any, str]] = {}
    for evidence, run_id in rows:
        latest.setdefault(evidence.id, (evidence, run_id))
    snapshots: dict[str, dict[frozenset, dict[str, Any]]] = defaultdict(dict)

    def add(group: dict, pair: frozenset, client: tuple, server: tuple, sent: int, received: int) -> None:
        item = group.setdefault(pair, {"client": client, "server": server, "client_bytes": 0, "server_bytes": 0})
        if item["client"] != client:
            sent, received = received, sent
        item["client_bytes"] += sent
        item["server_bytes"] += received

    for evidence, run_id in latest.values():
        group = snapshots[evidence.capture_snapshot_id or str(evidence.id)]
        # A cut connection's packets are partly gone, so the collector's count is the true one.
        cut: set[frozenset] = set()
        for row in (evidence.capture_trim or {}).get("connections", []):
            pair = _pair(row["client_ip"], row["client_port"], row["server_ip"], row["server_port"])
            cut.add(pair)
            add(group, pair, (_address(row["client_ip"]), row["client_port"]),
                (_address(row["server_ip"]), row["server_port"]), row["client_bytes"], row["server_bytes"])
        queries = (
            select(TcpSessions.src_ip, TcpSessions.src_port, TcpSessions.dst_ip, TcpSessions.dst_port,
                   TcpSessions.client_bytes, TcpSessions.server_bytes).where(TcpSessions.run_id == run_id)
            .order_by((TcpSessions.client_bytes + TcpSessions.server_bytes).desc()).limit(500),
            select(PcapFlows.src_ip, PcapFlows.src_port, PcapFlows.dst_ip, PcapFlows.dst_port,
                   PcapFlows.byte_count, PcapFlows.reverse_byte_count)
            .where(PcapFlows.run_id == run_id, func.lower(PcapFlows.protocol) == "udp")
            .order_by((PcapFlows.byte_count + PcapFlows.reverse_byte_count).desc()).limit(200),
        )
        for statement in queries:
            for src_ip, src_port, dst_ip, dst_port, sent, received in (await _execute(session, statement)).all():
                pair = _pair(src_ip, src_port, dst_ip, dst_port)
                if pair not in cut:
                    add(group, pair, (_address(src_ip), src_port or 0), (_address(dst_ip), dst_port or 0),
                        sent or 0, received or 0)
    merged: dict[frozenset, dict[str, Any]] = {}
    for group in snapshots.values():
        for pair, item in group.items():
            current = merged.get(pair)
            if current is None or (item["client_bytes"] + item["server_bytes"]
                                   > current["client_bytes"] + current["server_bytes"]):
                merged[pair] = item
    return merged


def _largest_gap(times: list[datetime], start: datetime, end: datetime) -> int | None:
    if not times:
        return None
    points = [start, *times, end]
    return int(max((b - a).total_seconds() for a, b in zip(points, points[1:])))


def _typical_gap(times: list[datetime]) -> int | None:
    """The usual time between samples, so a gap is judged against the interval the user set."""
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    return int(median(gaps)) if gaps else None


def _sample_limit(window_minutes: int) -> int:
    """Room for both sample kinds at the shortest collection interval, so no part of the window is cut."""
    return 2 * (window_minutes * 60 // MIN_INTERVAL_SECONDS + 1)


def _nearest(column, anchor: datetime):
    return func.abs(func.extract("epoch", column) - anchor.timestamp())


async def build_timeline(session, investigation: AgentInvestigation, *, now: datetime | None = None,
                         before_minutes: int = BEFORE_MINUTES, after_minutes: int = AFTER_MINUTES,
                         anchor_at: datetime | None = None) -> dict[str, Any]:
    """``anchor_at`` centres the window on a moment of the caller's choice (a capture) instead of the trigger."""
    now = now or datetime.now(timezone.utc)
    node_id = investigation.node_id
    trigger = None
    anchor = investigation.queued_at or investigation.started_at or now
    if anchor_at is not None:
        anchor = anchor_at
    elif investigation.trigger_type in ("alert", "anomaly") and investigation.trigger_id:
        model = AlertEvent if investigation.trigger_type == "alert" else AnomalyEvent
        trigger = (await _execute(session, select(model).where(
            model.id == investigation.trigger_id, model.node_id == node_id))).scalar_one_or_none()
        if trigger is not None:
            anchor = trigger.received_at if model is AlertEvent else trigger.detected_at
    start = anchor - timedelta(minutes=before_minutes)
    end = min(now, anchor + timedelta(minutes=after_minutes))
    events: list[dict[str, Any]] = []

    # Nearest the anchor first, so a noisy half hour cannot push the triggering event out.
    for alert in (await _execute(session, select(AlertEvent).where(
            AlertEvent.node_id == node_id, AlertEvent.received_at.between(start, end))
            .order_by(_nearest(AlertEvent.received_at, anchor)).limit(_MAX_PER_KIND))).scalars():
        value = f"{alert.value:g}{alert.units or ''}" if alert.value is not None else ""
        rule = f" (rule: {alert.status.lower()} at {alert.threshold:g}{alert.units or ''})" if alert.threshold is not None else ""
        events.append(_event(alert.received_at, anchor, "alert", f"{alert.status}: {alert.alert_name}",
                             f"{alert.chart} {value}{rule}".strip(), severity=alert.status.lower(),
                             is_trigger=investigation.trigger_type == "alert" and alert.id == investigation.trigger_id))
    for anomaly in (await _execute(session, select(AnomalyEvent).where(
            AnomalyEvent.node_id == node_id, AnomalyEvent.detected_at.between(start, end))
            .order_by(_nearest(AnomalyEvent.detected_at, anchor)).limit(_MAX_PER_KIND))).scalars():
        events.append(_event(anomaly.detected_at, anchor, "anomaly", "Anomaly detected",
                             ", ".join(anomaly.contexts or []), severity="warning",
                             is_trigger=investigation.trigger_type == "anomaly" and anomaly.id == investigation.trigger_id))

    samples: dict[str, list[tuple[datetime, list[dict]]]] = {"processes": [], "connections": []}
    for category, at, data in (await _execute(session, select(
            MetricSnapshot.category, MetricSnapshot.collected_at, MetricSnapshot.data).where(
            MetricSnapshot.node_id == node_id, MetricSnapshot.category.in_(tuple(samples)),
            MetricSnapshot.collected_at.between(start, end)).order_by(MetricSnapshot.collected_at)
            .limit(_sample_limit(before_minutes + after_minutes)))).all():
        inner = (data or {}).get("data") or {}
        if category == "connections":
            rows = inner.get("sockets") or []
        else:  # the busiest and the largest processes; both lists matter
            rows = list({row.get("pid"): row for row in
                         [*(inner.get("top_by_rss") or []), *(inner.get("rows") or [])]
                         if isinstance(row, dict) and not _is_own_recorder(row)}.values())
        if rows:
            samples[category].append((at, rows))

    started: dict[tuple, dict] = {}
    for _at, rows in samples["processes"]:
        for row in rows:
            at = row.get("started_at")
            if at and start.timestamp() <= at <= end.timestamp():
                started.setdefault((row.get("pid"), int(at)), row)
    suspects = process_changes(samples["processes"], anchor)
    suspect_pids = {item["pid"] for item in suspects}
    # When there are too many, keep the ones that changed most and then those nearest the alert.
    ordered = sorted(started.values(), key=lambda row: (row.get("pid") not in suspect_pids,
                                                       abs(row["started_at"] - anchor.timestamp())))
    for row in ordered[:_MAX_PER_KIND]:
        events.append(_event(datetime.fromtimestamp(row["started_at"], timezone.utc), anchor, "process",
                             f"Process started: {row.get('name')} (PID {row.get('pid')})",
                             f"user {row.get('username')} · {(row.get('command') or '')[:300]}", pid=row.get("pid")))

    collectors = collector_endpoints((await _execute(session, select(MonitoredNode.collector_url))).scalars())
    connections, owners = new_connections(samples["connections"], collectors)
    transfers = await captured_transfers(session, investigation.id)
    shown = sorted(connections, key=lambda item: (item["pid"] not in suspect_pids,
                                                  abs((item["at"] - anchor).total_seconds())))
    for item in shown[:_MAX_PER_KIND]:
        who = f"{item['process']} (PID {item['pid']})" if item["process"] else "A process the host could not name"
        title = (f"{who} accepted a connection from {item['remote']} on port {item['port']}" if item["inbound"]
                 else f"{who} connected to {item['remote']}:{item['port']}")
        seen = transfers.get(item["pair"])
        events.append(_event(item["at"], anchor, "connection", title, "First seen in this sample.", pid=item["pid"],
                             bytes={"client": seen["client_bytes"], "server": seen["server_bytes"]} if seen else None))

    for log in (await _execute(session, select(LogEvent).where(
            LogEvent.node_id == node_id, LogEvent.event_at.between(start, end),
            func.lower(LogEvent.severity).in_(_LOG_SEVERITIES))
            .order_by(_nearest(LogEvent.event_at, anchor))
            .limit(_MAX_PER_KIND))).scalars():
        events.append(_event(log.event_at, anchor, "log", f"{log.severity}: {log.service or log.source}",
                             log.message[:300], severity=log.severity.lower(), pid=log.pid))

    top = sorted(transfers.items(), key=lambda kv: kv[1]["client_bytes"] + kv[1]["server_bytes"], reverse=True)
    top_transfers = []
    for pair, item in top:
        if all(_is_loopback(address) for address, _port in pair):
            continue
        # Prefer the side that opened the connection; on most hosts only one side is local.
        owner = owners.get((item["client"], item["server"])) or owners.get((item["server"], item["client"])) or {}
        top_transfers.append({
            "client": f"{item['client'][0]}:{item['client'][1]}", "server": f"{item['server'][0]}:{item['server'][1]}",
            "client_bytes": item["client_bytes"], "server_bytes": item["server_bytes"],
            "process": owner.get("process"), "pid": owner.get("pid"),
        })
        if len(top_transfers) == 10:
            break

    spans = (await _execute(session, select(
        func.min(InvestigationEvidence.capture_started_at), func.max(InvestigationEvidence.capture_finished_at)
    ).where(InvestigationEvidence.investigation_id == investigation.id,
            InvestigationEvidence.status == "complete"))).one()
    events.sort(key=lambda item: item["at"])
    return {
        "schema_version": 1,
        "investigation_id": investigation.id,
        "anchor": anchor.isoformat(),
        "node_id": node_id,
        "anchor_kind": investigation.trigger_type if trigger is not None else ("capture" if anchor_at is not None else "investigation start"),
        "window": {"start": start.isoformat(), "end": end.isoformat(),
                   "complete": now >= anchor + timedelta(minutes=after_minutes)},
        "events": events,
        "process_changes": suspects,
        "top_transfers": top_transfers,
        "coverage": {
            "process_samples": len(samples["processes"]),
            "connection_samples": len(samples["connections"]),
            "largest_sample_gap_seconds": _largest_gap([at for at, _rows in samples["processes"]], start, end),
            "typical_sample_gap_seconds": _typical_gap([at for at, _rows in samples["processes"]]),
            "capture_from": spans[0].isoformat() if spans[0] else None,
            "capture_to": spans[1].isoformat() if spans[1] else None,
        },
    }


async def timeline_for(session, investigation: AgentInvestigation) -> dict[str, Any]:
    """The saved timeline when there is one, with transfer sizes refreshed from captures analysed since."""
    live = await build_timeline(session, investigation)
    saved = investigation.timeline
    if not saved or live["coverage"]["process_samples"] >= saved["coverage"]["process_samples"]:
        return {**live, "source": "live"}
    return {**saved, "source": "saved", "top_transfers": live["top_transfers"] or saved["top_transfers"],
            "coverage": {**saved["coverage"], "capture_from": live["coverage"]["capture_from"],
                         "capture_to": live["coverage"]["capture_to"]}}
