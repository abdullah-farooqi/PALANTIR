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
from workers.pcap.artifacts import _ArtifactCollector, _iter_dns_tcp_messages
from workers.pcap.capture import ENGINE_NAME, _LINK_TYPES, normalize_flow_key, open_decompressed_pcap, read_capture_header
from workers.pcap.common import _evidence_path, _heartbeat, _pipeline_step, _select_run, _task_ids
from workers.pcap.detections import CVE_SIGNATURES, pcap_analysis_enrich_iocs, pcap_analysis_extract_iocs, pcap_analysis_match_cve
from workers.pcap.extract import extract_capture, flow_columns
from workers.pcap.flows import _add_in_batches, _session_row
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

    # "extract_flows" covers the single packet pass, which also feeds reassembly.
    with _pipeline_step(run_id, "extract_flows"):
        pcap_path = _evidence_path(evidence_id)
        last_beat = time.monotonic()

        def beat(packets: int) -> None:
            nonlocal last_beat
            if time.monotonic() - last_beat >= _HEARTBEAT_SECONDS:
                _heartbeat(run_id, "extract_flows", packets_processed=packets)
                last_beat = time.monotonic()

        with open_decompressed_pcap(pcap_path) as capture:
            found = extract_capture(capture, beat)
        snaplen = found.snaplen
        if not found.flows:
            raise ValueError("No supported network flows could be extracted from this capture")

        flow_rows = [
            PcapFlows(run_id=run_id, evidence_id=evidence_id, **flow_columns(flow)) for flow in found.flows.values()
        ]
        with get_sync_session() as session:
            for model in (PcapArtifacts, TcpSessions, PcapFlows):
                session.execute(delete(model).where(model.run_id == run_id))
            _add_in_batches(session, flow_rows)
            flow_ids = {row.flow_key: row.id for row in flow_rows}
            run = _select_run(session, run_id)
            evidence = session.get(InvestigationEvidence, evidence_id)
            run.snaplen = snaplen
            run.is_truncated = found.truncated_packets > 0 or snaplen <= 128
            run.capture_summary = {
                "packets_in_file": found.packet_count + found.skipped.get("not_decoded", 0),
                "packets_not_decoded": found.skipped.get("not_decoded", 0),
                "not_decoded_by_kind": {k[len("skipped_"):]: v for k, v in sorted(found.skipped.items()) if k.startswith("skipped_")},
                # Lost on the host before the Master ever saw the file; None for captures from older collectors.
                "host_dropped_packets": evidence.capture_dropped_packets if evidence else None,
                "duplicate_copies_removed": found.copies_removed,
                "packets_analysed": found.packet_count - found.copies_removed,
                "truncated_packets": found.truncated_packets,
                "snaplen": snaplen,
                "payload_bytes_on_wire": found.wire_payload,
                "payload_bytes_captured": found.kept_payload,
                "multi_interface": found.interfaces_seen,
            }
            session.commit()

    all_sessions = found.sessions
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
        # A DNS flood must not push web and TLS records out of the store: until those are in, DNS gets half of it.
        # shortcut: DNS over TCP is carved with the other streams and is not held to this half.
        dns_first = limits._MAX_ARTIFACTS_PER_RUN // 2
        for key, payload in found.udp_dns[:dns_first]:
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
        for key, payload in found.udp_dns[dns_first:]:
            collector.dns(payload, (flow_ids.get(key), None), "udp", key)

        reassemblers = [entry["reassembler"] for _key, entry in all_sessions]
        partial = {
            name: count
            for name, count in (
                ("artifacts_dropped", collector.dropped + found.udp_dns_dropped),
                ("packets_over_connection_cap", found.packets_over_connection_cap),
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
        "packet_count": found.packet_count,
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


@celery_app.task(bind=True, name="workers.pcap_pipeline.handle_chain_failure")
def handle_chain_failure(
    self,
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
