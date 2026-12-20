from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4
import time


try:
    from celery import chain
except ImportError:
    class chain:  # type: ignore
        def __init__(self, *tasks):
            self.tasks = tasks
        def apply_async(self, *args, **kwargs):
            return None

from billiard.exceptions import WorkerLostError
from sqlalchemy import delete, or_, select

from core.config import settings
from core.database import get_sync_session
from core.storage import (
    compression_for_path,
    get_storage_backend,
    validate_pcap_magic,
)
from models.investigation_evidence import InvestigationEvidence
from models.pcap_analysis import (
    PcapAnalysisRuns,
    PcapArtifacts,
    PcapCveMatches,
    PcapFlows,
    PcapIocs,
    PcapSeverityScores,
    TcpSessions,
)
from workers.celery_app import celery_app
from workers.pcap import certs, dissect, limits
from workers.pcap.artifacts import _ArtifactCollector, _HTTP_STARTS, _iter_dns_tcp_messages
from workers.pcap.capture import ENGINE_NAME, _CopyFilter, _LINK_TYPES, iter_capture_packets, normalize_flow_key, open_decompressed_pcap, read_capture_header
from workers.pcap.common import _evidence_path, _heartbeat, _pipeline_step, _select_run, _task_ids
from workers.pcap.detections import CVE_SIGNATURES, pcap_analysis_enrich_iocs, pcap_analysis_extract_iocs, pcap_analysis_match_cve
from workers.pcap.flows import TCPStreamReassembler, _ByteBudget, _add_in_batches, _new_flow, _reverse_flow, _sender_is_initiator, _session_row
from workers.pcap.limits import _HEARTBEAT_SECONDS

# shortcut: a fixed budget for the extra tshark pass, not tied to the task's remaining time; revisit if captures near the upload cap time out.
_TSHARK_SECONDS = 300
from workers.pcap.scoring import pcap_analysis_score_severity

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Step 1: PCAP Validation Task
# ─────────────────────────────────────────────────────────────────────────────

@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_validate")
def pcap_analysis_validate(self, evidence_id: int, run_id: str) -> dict[str, Any]:
    """Check the capture header only; packets are read once, by the parse task."""
    logger.info("Validating PCAP evidence %s for run %s", evidence_id, run_id)
    with _pipeline_step(run_id, "validate"):
        path = _evidence_path(evidence_id)
        snaplen, linktype = read_capture_header(validate_pcap_magic(path, compression_for_path(path)))
        if linktype not in _LINK_TYPES:
            raise ValueError(f"Unsupported capture link type {linktype}")
        with get_sync_session() as session:
            run = _select_run(session, run_id)
            run.snaplen = snaplen
            run.engine_versions = {
                "display_string": ENGINE_NAME,
                "ruleset": f"{len(CVE_SIGNATURES)} built-in CVE signatures",
            }
            session.commit()
    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "status": "valid",
        "snaplen": snaplen,
        "payload_available": snaplen > 128,
        "link_type": _LINK_TYPES[linktype],
        "file_size": path.stat().st_size,
    }


# This task does the work of three former tasks, so it gets three time budgets,
# kept below the Redis visibility timeout of one hour.
@celery_app.task(
    bind=True,
    name="workers.pcap_pipeline.pcap_analysis_parse_capture",
    soft_time_limit=min(3 * settings.PCAP_TASK_SOFT_TIME_LIMIT, 3000),
    time_limit=min(3 * settings.PCAP_TASK_TIME_LIMIT, 3300),
)
def pcap_analysis_parse_capture(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Read the capture once, then persist flows, TCP sessions and carved artifacts."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)
    logger.info("Parsing capture for evidence %s (run %s)", evidence_id, run_id)

    flows: dict[str, dict[str, Any]] = {}
    sessions: dict[str, dict[str, Any]] = {}
    retired: list[tuple[str, dict[str, Any]]] = []
    udp_dns: list[tuple[str, bytes]] = []
    udp_dns_dropped = 0
    packets_over_connection_cap = 0
    budget = _ByteBudget(limits._STREAM_BUDGET_BYTES)
    copies = _CopyFilter()
    skipped: dict[str, int] = {}
    # shortcut: fragments are matched to their first fragment by (addresses, protocol, id) only; a reused id could mix two datagrams.
    fragment_ports: dict[tuple, tuple[int, int]] = {}
    head_count = 0
    wire_payload = 0
    kept_payload = 0
    interfaces_seen = False
    stream_cap = 4 * settings.PCAP_ARTIFACT_MAX_SIZE_MB * 1024 * 1024
    packet_count = 0
    truncated_packets = 0

    # "extract_flows" covers the single packet pass, which also feeds reassembly.
    with _pipeline_step(run_id, "extract_flows"):
        pcap_path = _evidence_path(evidence_id)
        with open_decompressed_pcap(pcap_path) as capture:
            with capture.open("rb") as stream:
                snaplen, _linktype = read_capture_header(stream.read(4096))
            last_beat = time.monotonic()
            for pkt in iter_capture_packets(capture, skipped):
                packet_count += 1
                if packet_count % 5000 == 0 and time.monotonic() - last_beat >= _HEARTBEAT_SECONDS:
                    _heartbeat(run_id, "extract_flows", packets_processed=packet_count)
                    last_beat = time.monotonic()
                interfaces_seen = interfaces_seen or pkt["capture_point"] is not None
                if copies.is_copy(pkt):
                    continue
                if pkt["frag_id"] is not None:
                    fragment = (pkt["src_ip"], pkt["dst_ip"], pkt["protocol"], pkt["frag_id"])
                    if pkt["src_port"] is not None:
                        if len(fragment_ports) < limits._MAX_FLOWS_PER_RUN:
                            fragment_ports[fragment] = (pkt["src_port"], pkt["dst_port"])
                    elif fragment in fragment_ports:  # only the first fragment carries ports; count the rest in its flow
                        pkt = {**pkt, "src_port": fragment_ports[fragment][0], "dst_port": fragment_ports[fragment][1],
                               "later_fragment": True}
                truncated_packets += pkt["truncated"]
                wire_payload += pkt["wire_payload_len"]
                kept_payload += len(pkt["payload"])

                flow_key, is_forward = normalize_flow_key(
                    pkt["src_ip"], pkt["dst_ip"], pkt["src_port"], pkt["dst_port"], pkt["protocol"]
                )
                ts = pkt["timestamp"]
                flow = flows.get(flow_key)
                if flow is None:
                    if len(flows) >= limits._MAX_FLOWS_PER_RUN:
                        packets_over_connection_cap += 1
                        continue
                    flow = flows[flow_key] = _new_flow(pkt, flow_key, _sender_is_initiator(pkt))
                elif pkt["flags"].get("SYN") and not pkt["flags"].get("ACK") and not flow["syn_oriented"] \
                        and (pkt["src_ip"], pkt["src_port"]) != (flow["src_ip"], flow["src_port"]):
                    _reverse_flow(flow)
                if pkt["flags"].get("SYN") and not pkt["flags"].get("ACK"):
                    flow["syn_oriented"] = True
                flow["first_seen"] = min(flow["first_seen"], ts)
                flow["last_seen"] = max(flow["last_seen"], ts)
                from_initiator = (pkt["src_ip"], pkt["src_port"]) == (flow["src_ip"], flow["src_port"])
                prefix = "" if from_initiator else "reverse_"
                flow[f"{prefix}packet_count"] += 1
                flow[f"{prefix}byte_count"] += pkt["length"]
                flow["fragment_count"] += pkt["fragment_count"]
                for flag, value in pkt["flags"].items():
                    flow["flags"][flag] += value

                if pkt["src_port"] is None or pkt.get("later_fragment"):
                    continue
                if pkt["protocol"] == "udp":
                    if 53 in (pkt["src_port"], pkt["dst_port"]) and pkt["payload"]:
                        if len(udp_dns) < limits._MAX_ARTIFACTS_PER_RUN:
                            udp_dns.append((flow_key, pkt["payload"]))
                        else:
                            udp_dns_dropped += 1
                    continue
                if pkt["protocol"] != "tcp":
                    continue

                src = (pkt["src_ip"], pkt["src_port"])
                dst = (pkt["dst_ip"], pkt["dst_port"])
                is_syn = bool(pkt["flags"]["SYN"] and not pkt["flags"]["ACK"])
                entry = sessions.get(flow_key)
                # A fresh SYN with a new ISN is port reuse: never splice two connections.
                if entry is not None and is_syn and entry["reassembler"].client_isn not in (None, pkt["seq"]):
                    retired.append((flow_key, sessions.pop(flow_key)))
                    entry = None
                if entry is None:
                    if len(sessions) + len(retired) >= limits._MAX_FLOWS_PER_RUN:
                        packets_over_connection_cap += 1
                        continue
                    client, server = (src, dst) if _sender_is_initiator(pkt) else (dst, src)
                    entry = sessions[flow_key] = {
                        "client_ip": client[0], "client_port": client[1],
                        "server_ip": server[0], "server_port": server[1],
                        "first_seen": ts, "last_seen": ts, "truncated": False, "heads": [], "head_keys": set(),
                        "reassembler": TCPStreamReassembler(snaplen=snaplen, max_bytes=stream_cap, budget=budget),
                    }
                if is_syn:
                    entry.update(client_ip=src[0], client_port=src[1], server_ip=dst[0], server_port=dst[1])
                entry["first_seen"] = min(entry["first_seen"], ts)
                entry["last_seen"] = max(entry["last_seen"], ts)
                entry["truncated"] = entry["truncated"] or pkt["truncated"]
                from_client = src == (entry["client_ip"], entry["client_port"])
                entry["reassembler"].add_packet(pkt, is_client=from_client)
                if pkt["payload"].startswith(_HTTP_STARTS) and head_count < limits._MAX_ARTIFACTS_PER_RUN \
                        and (from_client, pkt["seq"]) not in entry["head_keys"]:
                    head_count += 1
                    entry["head_keys"].add((from_client, pkt["seq"]))
                    entry["heads"].append((ts.isoformat(), from_client, pkt["payload"][:4096]))

        if not flows:
            raise ValueError("No supported network flows could be extracted from this capture")

        flow_rows = [
            PcapFlows(
                run_id=run_id, evidence_id=evidence_id,
                duration_seconds=max(0.0, (f["last_seen"] - f["first_seen"]).total_seconds()),
                bidirectional=f["packet_count"] > 0 and f["reverse_packet_count"] > 0,
                **{k: v for k, v in f.items() if k not in ("flags", "syn_oriented")},
                flags=f["flags"] if f["protocol"] == "tcp" else None,
            )
            for f in flows.values()
        ]
        with get_sync_session() as session:
            for model in (PcapArtifacts, TcpSessions, PcapFlows):
                session.execute(delete(model).where(model.run_id == run_id))
            _add_in_batches(session, flow_rows)
            flow_ids = {row.flow_key: row.id for row in flow_rows}
            run = _select_run(session, run_id)
            evidence = session.get(InvestigationEvidence, evidence_id)
            run.snaplen = snaplen
            run.is_truncated = truncated_packets > 0 or snaplen <= 128
            run.capture_summary = {
                "packets_in_file": packet_count + skipped.get("not_decoded", 0),
                "packets_not_decoded": skipped.get("not_decoded", 0),
                "not_decoded_by_kind": {k[len("skipped_"):]: v for k, v in sorted(skipped.items()) if k.startswith("skipped_")},
                # Lost on the host before the Master ever saw the file; None for captures from older collectors.
                "host_dropped_packets": evidence.capture_dropped_packets if evidence else None,
                "duplicate_copies_removed": copies.removed,
                "packets_analysed": packet_count - copies.removed,
                "truncated_packets": truncated_packets,
                "snaplen": snaplen,
                "payload_bytes_on_wire": wire_payload,
                "payload_bytes_captured": kept_payload,
                "multi_interface": interfaces_seen,
            }
            session.commit()

    all_sessions = retired + list(sessions.items())
    linked: list[tuple[str, dict[str, Any], tuple[int | None, int | None]]] = []
    with _pipeline_step(run_id, "reconstruct_sessions"):
        rows = [
            _session_row(run_id, evidence_id, flow_ids.get(key), entry, snaplen)
            for key, entry in all_sessions
        ]
        with get_sync_session() as session:
            _add_in_batches(session, rows)
            linked = [(key, entry, (row.flow_id, row.id)) for (key, entry), row in zip(all_sessions, rows)]
            session.commit()

    with _pipeline_step(run_id, "carve_artifacts"):
        collector = _ArtifactCollector(run_id, evidence_id)
        for key, payload in udp_dns:
            collector.dns(payload, (flow_ids.get(key), None), "udp", key)

        last_beat = time.monotonic()
        for index, (key, entry, ids) in enumerate(linked):
            if time.monotonic() - last_beat >= _HEARTBEAT_SECONDS:
                _heartbeat(run_id, "carve_artifacts", streams_processed=index, streams_total=len(linked))
                last_beat = time.monotonic()
            r = entry["reassembler"]
            client, server = bytes(r.client_stream), bytes(r.server_stream)
            # Midstream captures can guess the direction wrong.
            if client.startswith(b"HTTP/1.") and not server.startswith(b"HTTP/1."):
                client, server = server, client
            if 53 in (entry["client_port"], entry["server_port"]):
                for data in (client, server):
                    for message in _iter_dns_tcp_messages(data):
                        collector.dns(message, ids, "tcp", key)
            elif client[:2] == b"\x16\x03":
                collector.tls(client, ids, key)
            elif (r.client_cut or r.server_cut) and entry["heads"]:
                # A cut stream cannot be continued, so read each message head from its own packet.
                collector.http_heads(entry["heads"], ids, key)
            else:
                collector.http(
                    client, server, ids, key, closed=r.server_closed_whole(), seen_at=entry["first_seen"].isoformat(),
                    after_gap=(r.client_islands, r.server_islands),
                )
            r.client_stream, r.server_stream = bytearray(), bytearray()

        # What the hand-written parser cannot see (TLS server side, QUIC). An extra: the run finishes without it.
        tshark_version, tshark_skipped = None, 0
        try:
            with open_decompressed_pcap(pcap_path) as capture:
                extra = dissect.dissect(capture, _TSHARK_SECONDS)
            tshark_version = dissect.version()
        except Exception as exc:
            logger.warning("tshark pass skipped for run %s: %s", run_id, exc)
            extra, tshark_version, tshark_skipped = [], f"unavailable: {exc}"[:200], 1
        by_key = {key: ids for key, _entry, ids in linked}
        for item in extra:
            key, _forward = normalize_flow_key(item["src"], item["dst"], item["sport"], item["dport"], item["proto"])
            collector.add(item["type"], by_key.get(key) or (flow_ids.get(key), None),
                          {**item["metadata"], "flow_key": key}, item["size"], source_protocol=item["protocol"])

        reassemblers = [entry["reassembler"] for _key, entry in all_sessions]
        partial = {
            name: count
            for name, count in (
                ("artifacts_dropped", collector.dropped + udp_dns_dropped),
                ("bodies_not_unpacked", collector.not_unpacked),  # the run's total unpacking budget ran out
                ("packets_over_connection_cap", packets_over_connection_cap),
                ("capped_streams", sum(r.client_capped or r.server_capped for r in reassemblers)),
                ("ooo_dropped_bytes", sum(r.ooo_dropped_bytes for r in reassemblers)),
                ("tshark_pass_skipped", tshark_skipped),  # TLS server side, QUIC and other tshark findings are missing
                ("certificates_unreadable", 0 if certs.AVAILABLE else 1),  # the cryptography library is not installed in this worker
            )
            if count
        }
        if partial:
            logger.warning("Run %s results are partial: %s", run_id, partial)
        with get_sync_session() as session:
            _add_in_batches(session, collector.rows)
            run = _select_run(session, run_id)
            run.result_limits = partial or None
            run.engine_versions = {**(run.engine_versions or {}), "tshark": tshark_version}
            session.commit()

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "packet_count": packet_count,
        "flow_count": len(flow_rows),
        "session_count": len(rows),
        "artifact_count": len(collector.rows),
        "artifacts_dropped": collector.dropped,
        "status": "complete",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Resiliency & Rollback Handler (Milestone 5)
# ─────────────────────────────────────────────────────────────────────────────

def _purge_run_child_rows(session: Any, run_id: str) -> None:
    """Delete partial analysis rows for a failed run. Evidence file stays untouched."""
    session.execute(delete(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id))
    session.execute(delete(PcapCveMatches).where(PcapCveMatches.run_id == run_id))
    session.execute(delete(PcapIocs).where(PcapIocs.run_id == run_id))
    session.execute(delete(PcapArtifacts).where(PcapArtifacts.run_id == run_id))
    session.execute(delete(TcpSessions).where(TcpSessions.run_id == run_id))
    session.execute(delete(PcapFlows).where(PcapFlows.run_id == run_id))


_TASK_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


# Not bound: Celery calls an unbound errback in place with (request, exc, traceback), so a lost worker is seen as one.
@celery_app.task(name="workers.pcap_pipeline.handle_chain_failure")
def handle_chain_failure(
    *args: Any,
    run_id: str | None = None,
    evidence_id: int | None = None,
    **kwargs: Any,
) -> None:
    """Purge staged artifacts and partial DB rows upon pipeline failure."""
    exc = None
    if len(args) >= 2:
        exc = args[1]
    elif args:
        exc = args[0]
    elif "exc" in kwargs:
        exc = kwargs["exc"]

    if not run_id and "run_id" in kwargs:
        run_id = kwargs["run_id"]
    if not evidence_id and "evidence_id" in kwargs:
        evidence_id = kwargs["evidence_id"]

    logger.error("PCAP pipeline execution failed for run %s: %s", run_id, exc)
    if not run_id:
        return

    # For this handler signature Celery passes the failed task's ID, not the exception.
    if isinstance(exc, str) and _TASK_ID.fullmatch(exc):
        exc = None
    rollback_run(run_id, str(exc) if exc else "Pipeline task error")
    if isinstance(exc, WorkerLostError) and evidence_id:
        from workers import maintenance_tasks

        maintenance_tasks._rerun_after_crash(evidence_id)  # same cap as a reaped run


def rollback_run(run_id: str, message: str, exit_code: str | None = None) -> None:
    """Purge a dead run's staged files and partial rows, then mark it rolled back."""
    with get_sync_session() as session:
        run = _select_run(session, run_id)
        # Redis redelivers a killed task about an hour later. Its failure must not rewrite
        # why the run was rolled back, because the automatic re-run limit counts that.
        if run is not None and run.status in ("rolled_back", "complete"):
            return
    started = datetime.now(timezone.utc)
    deleted = get_storage_backend().purge_prefix(f"analysis-{run_id}")
    logger.info("Purged %d staged files for run %s", deleted, run_id)

    with get_sync_session() as session:
        _purge_run_child_rows(session, run_id)
        run = _select_run(session, run_id)
        if run:
            now = datetime.now(timezone.utc)
            # The failing step already recorded the real exception; never overwrite it.
            if run.error_step and run.error_message:
                message = run.error_message
            run.error_step = run.error_step or run.current_step
            if exit_code is None:
                text = message.lower()
                oom = re.search(r"memory|\boom\b|\b137\b|sigkill", text)
                exit_code = "137 (SIGKILL / OOM)" if oom else "1 (PIPELINE_ERROR)"
            run.status = "rolled_back"
            run.rollback_started_at = started
            run.rollback_completed_at = now
            run.rollback_id = f"rb_{run_id[:8]}"
            run.exit_code = exit_code
            run.purged_scratch_files = deleted
            run.error_message = message[:1000]
            run.step_progress = None
            run.completed_at = now
            session.commit()


# ─────────────────────────────────────────────────────────────────────────────
# Dispatcher: Entry point for analysis chain
# ─────────────────────────────────────────────────────────────────────────────

_DEAD_AFTER = timedelta(minutes=5)


def _replace_dead_active_run(evidence_id: int) -> None:
    """A forced re-run must not hand back a run whose worker was killed; the reaper alone waits 30 minutes.

    Only a run that is mid-step and has gone quiet counts: one waiting for a worker has no heartbeat yet.
    """
    from workers import maintenance_tasks

    cutoff = datetime.now(timezone.utc) - _DEAD_AFTER
    with get_sync_session() as session:
        run = session.execute(
            select(PcapAnalysisRuns)
            .where(PcapAnalysisRuns.evidence_id == evidence_id, PcapAnalysisRuns.status == "running")
            .order_by(PcapAnalysisRuns.started_at.desc()).limit(1)
        ).scalar_one_or_none()
        if run is None or maintenance_tasks._is_waiting_for_worker(run) \
                or maintenance_tasks._last_sign_of_life(run) >= cutoff:
            return
        run_id = run.run_id
    if run_id not in maintenance_tasks.active_task_text():
        rollback_run(run_id, "The worker stopped before this analysis finished; a forced re-run replaced it.", "SUPERSEDED")


def start_pcap_analysis(evidence_id: int, run_id: str | None = None, force: bool = False,
                        countdown: int | None = None) -> dict[str, Any]:
    """Initialize analysis run and launch the Celery task chain through all phases."""
    if force:
        _replace_dead_active_run(evidence_id)
    with get_sync_session() as session:
        evidence = session.execute(
            select(InvestigationEvidence)
            .where(InvestigationEvidence.id == evidence_id)
            .with_for_update()
        ).scalar_one_or_none()
        if evidence is None:
            raise ValueError(f"Evidence {evidence_id} not found")
        if evidence.status != "complete" or not evidence.storage_key:
            raise ValueError("PCAP evidence transfer must complete before analysis starts")

        if run_id is not None:
            existing = session.execute(
                select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)
            ).scalar_one_or_none()
            if existing is not None:
                if existing.evidence_id != evidence_id:
                    raise ValueError("Analysis run ID is already attached to different evidence")
                return {"run_id": existing.run_id, "reused": True, "status": existing.status}

        active = session.execute(
            select(PcapAnalysisRuns)
            .where(
                PcapAnalysisRuns.evidence_id == evidence_id,
                PcapAnalysisRuns.status.in_(("pending", "running")),
            )
            .order_by(PcapAnalysisRuns.started_at.desc(), PcapAnalysisRuns.id.desc())
            .limit(1)
        ).scalar_one_or_none()
        if active is not None:
            return {"run_id": active.run_id, "reused": True, "status": active.status}

        if not force:
            fingerprint = evidence.sha256 or evidence.collector_sha256
            if fingerprint:
                prior = session.execute(
                    select(PcapAnalysisRuns)
                    .join(InvestigationEvidence, InvestigationEvidence.id == PcapAnalysisRuns.evidence_id)
                    .where(
                        PcapAnalysisRuns.status == "complete",
                        # Another investigation's run is not visible here, so it cannot stand in.
                        PcapAnalysisRuns.investigation_id == evidence.investigation_id,
                        or_(
                            InvestigationEvidence.sha256 == fingerprint,
                            InvestigationEvidence.collector_sha256 == fingerprint,
                        ),
                    )
                    .order_by(PcapAnalysisRuns.completed_at.desc().nullslast(), PcapAnalysisRuns.id.desc())
                    .limit(1)
                ).scalar_one_or_none()
                if prior is not None:
                    return {"run_id": prior.run_id, "reused": True, "status": prior.status}

        run_id = run_id or uuid4().hex

        analysis_run = PcapAnalysisRuns(
            run_id=run_id,
            evidence_id=evidence_id,
            investigation_id=evidence.investigation_id,
            node_id=evidence.node_id,
            status="pending",
            current_step="validate",
            started_at=datetime.now(timezone.utc),
        )
        session.add(analysis_run)
        session.commit()

    pipeline_chain = chain(
        pcap_analysis_validate.s(evidence_id, run_id),
        pcap_analysis_parse_capture.s(run_id=run_id),
        pcap_analysis_extract_iocs.s(run_id=run_id),
        pcap_analysis_enrich_iocs.s(run_id=run_id),
        pcap_analysis_match_cve.s(run_id=run_id),
        pcap_analysis_score_severity.s(run_id=run_id),
    )
    pipeline_chain.link_error(handle_chain_failure.s(run_id=run_id, evidence_id=evidence_id))
    try:
        pipeline_chain.apply_async(countdown=countdown)
    except Exception as exc:
        with get_sync_session() as session:
            failed_run = session.execute(
                select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)
            ).scalar_one_or_none()
            if failed_run is not None:
                failed_run.status = "failed"
                failed_run.error_step = "dispatch"
                failed_run.error_message = "PCAP analysis could not be submitted to the worker queue."
                failed_run.completed_at = datetime.now(timezone.utc)
                session.commit()
        raise RuntimeError("PCAP analysis could not be submitted to the worker queue") from exc
    logger.info("Enqueued full PCAP analysis pipeline for evidence %s with run_id %s", evidence_id, run_id)
    return {"run_id": run_id, "reused": False, "status": "pending"}
