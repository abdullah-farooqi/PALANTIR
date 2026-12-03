from __future__ import annotations

import contextlib
import functools
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator
import time
from sqlalchemy import select

from core.config import settings
from core.database import get_sync_session
from models.investigation_evidence import InvestigationEvidence
from models.pcap_analysis import (
    PcapAnalysisRuns,
)

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Step tracking: real durations, heartbeat and failure bookkeeping
# ─────────────────────────────────────────────────────────────────────────────

def _select_run(session: Any, run_id: str) -> Any:
    return session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one_or_none()


def _task_ids(prev_result_or_evidence_id: Any, run_id: str | None) -> tuple[int, str]:
    if isinstance(prev_result_or_evidence_id, dict):
        evidence_id = prev_result_or_evidence_id.get("evidence_id")
        run_id = prev_result_or_evidence_id.get("run_id", run_id)
    else:
        evidence_id = int(prev_result_or_evidence_id)
    if not run_id:
        raise ValueError("Missing run_id for PCAP analysis task")
    return evidence_id, run_id


def _heartbeat(run_id: str, step: str, **progress: Any) -> None:
    with get_sync_session() as session:
        run = _select_run(session, run_id)
        if run is None or run.status != "running":
            raise RuntimeError(f"Analysis run {run_id} is no longer active; aborting task")
        run.step_progress = {
            **(run.step_progress or {}),
            "step": step,
            "heartbeat_at": datetime.now(timezone.utc).isoformat(),
            **progress,
        }
        session.commit()


def _tracked_step(step: str, *, final: bool = False) -> Any:
    """Wrap a whole task body in _pipeline_step."""
    def decorator(fn: Any) -> Any:
        @functools.wraps(fn)
        def wrapper(self: Any, prev_result_or_evidence_id: Any, run_id: str | None = None, **kwargs: Any) -> Any:
            _evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)
            with _pipeline_step(run_id, step, final=final):
                return fn(self, prev_result_or_evidence_id, run_id=run_id, **kwargs)
        return wrapper
    return decorator


@contextlib.contextmanager
def _pipeline_step(run_id: str, step: str, *, final: bool = False) -> Generator[None, None, None]:
    """Mark a step active, then persist its measured monotonic duration or its failure."""
    with get_sync_session() as session:
        run = _select_run(session, run_id)
        if run is None:
            raise ValueError(f"Analysis run {run_id} not found in database")
        # A reaped or rolled back run must not be revived by a redelivered task.
        if run.status in ("complete", "failed", "rolled_back"):
            raise RuntimeError(f"Analysis run {run_id} is {run.status}; refusing to run {step}")
        now = datetime.now(timezone.utc).isoformat()
        run.status = "running"
        run.current_step = step
        run.step_progress = {"step": step, "started_at": now, "heartbeat_at": now}
        session.commit()

    started = time.monotonic()
    try:
        yield
    except Exception as exc:
        logger.warning("PCAP step %s failed for run %s: %s", step, run_id, exc)
        with get_sync_session() as session:
            run = _select_run(session, run_id)
            if run is not None and run.status == "running":
                run.status = "failed"
                run.error_step = step
                run.error_message = (str(exc) or type(exc).__name__)[:1000]  # MemoryError() has no text
                run.completed_at = datetime.now(timezone.utc)
                session.commit()
        raise

    with get_sync_session() as session:
        run = _select_run(session, run_id)
        if run is None:
            return
        run.step_durations = {**(run.step_durations or {}), step: round(time.monotonic() - started, 3)}
        if final:
            run.status = "complete"
            run.completed_at = datetime.now(timezone.utc)
            run.step_progress = None
        session.commit()


def _evidence_path(evidence_id: int) -> Path:
    with get_sync_session() as session:
        evidence = session.execute(
            select(InvestigationEvidence).where(InvestigationEvidence.id == evidence_id)
        ).scalar_one_or_none()
        if evidence is None or not evidence.storage_key:
            raise FileNotFoundError("Stored PCAP evidence record or storage reference is unavailable.")
        path = settings.PCAP_STORAGE_DIR / evidence.storage_key
    if not path.is_file():
        raise FileNotFoundError(f"Evidence capture file is missing from disk: {path.name}")
    return path
