"""Recovery after reboot, sleep, Docker crash or OOM kill. Scoped to rows each test creates."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import select

from core.database import get_sync_session
from models.investigation import AgentInvestigation
from models.investigation_evidence import InvestigationEvidence
from models.pcap_analysis import PcapAnalysisRuns
from tests.test_pcap_forensics import _seed_run
from tests.test_pcap_pipeline import make_custom_pcap
from workers import maintenance_tasks, reconcile
from workers.celery_app import celery_app
from workers.pcap_pipeline import handle_chain_failure, pcap_analysis_parse_capture, rollback_run

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(hours=2)


def _evidence(tmp_path, monkeypatch, **values):
    ev_id, inv_id, _run = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    with get_sync_session() as session:
        row = session.get(InvestigationEvidence, ev_id)
        for name, value in values.items():
            setattr(row, name, value)
        session.commit()
    return ev_id, inv_id


def _transfers(ev_id, active="", idle=True):
    with get_sync_session() as session:
        retry = reconcile.reconcile_transfers(session, datetime.now(timezone.utc), active, idle, only={ev_id})
        session.commit()
        row = session.get(InvestigationEvidence, ev_id)
        return retry, row.status, row.recovery_attempts


def test_interrupted_upload_is_requeued_with_backoff_then_gives_up(tmp_path, monkeypatch):
    ev_id, _ = _evidence(tmp_path, monkeypatch, status="uploading", upload_started_at=OLD)
    for attempt, delay in ((1, 60), (2, 120), (3, 240)):
        assert _transfers(ev_id) == ([(ev_id, delay)], "queued", attempt)
        with get_sync_session() as session:
            row = session.get(InvestigationEvidence, ev_id)
            row.status, row.upload_started_at = "uploading", OLD
            session.commit()
    assert _transfers(ev_id) == ([], "failed", 3)


def test_live_or_recent_uploads_are_left_alone(tmp_path, monkeypatch):
    recent, _ = _evidence(tmp_path, monkeypatch, status="uploading", upload_started_at=datetime.now(timezone.utc))
    assert _transfers(recent)[0] == []
    # After a laptop wakes the lease looks expired, but the worker still reports the task.
    woken, _ = _evidence(tmp_path, monkeypatch, status="uploading", upload_started_at=OLD)
    active = f"workers.pcap_tasks.transfer_pcap_artifact|[{woken}]|{{}}|"
    assert _transfers(woken, active=active)[:2] == ([], "uploading")


def test_queued_rows_are_only_requeued_when_nothing_is_waiting(tmp_path, monkeypatch):
    ev_id, _ = _evidence(tmp_path, monkeypatch, status="queued", captured_at=OLD)
    assert _transfers(ev_id, idle=False)[0] == []  # a backlog means it is just waiting
    assert _transfers(ev_id, idle=True)[0] == [(ev_id, 60)]


def test_investigations_that_died_mid_run_are_failed_and_lost_ones_requeued(tmp_path, monkeypatch):
    _, running = _evidence(tmp_path, monkeypatch)
    _, queued = _evidence(tmp_path, monkeypatch)
    with get_sync_session() as session:
        first, second = session.get(AgentInvestigation, running), session.get(AgentInvestigation, queued)
        first.status, first.queued_at, first.started_at, first.completed_at = "running", OLD, OLD, None
        second.status, second.queued_at, second.started_at, second.completed_at = "queued", OLD, None, None
        second.job_id = f"job-{queued}"
        session.commit()
        requeue = reconcile.reconcile_investigations(session, datetime.now(timezone.utc), "", True, only={running, queued})
        session.commit()
        assert session.get(AgentInvestigation, running).error_code == "interrupted"
    assert requeue == [(queued, f"job-{queued}")]


def _stale_run(tmp_path, monkeypatch, previous_crashes: int):
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="running", started_at=OLD)
    with get_sync_session() as session:
        base = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
        for number in range(previous_crashes):
            session.add(PcapAnalysisRuns(
                run_id=f"{run_id[:28]}{number:04d}", evidence_id=ev_id, investigation_id=base.investigation_id,
                node_id=base.node_id, status="rolled_back", exit_code="STALE_RUN", started_at=OLD,
            ))
        session.commit()
    return ev_id, run_id


def test_crashed_analysis_is_rerun_twice_at_most_and_active_work_is_not_touched(tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(maintenance_tasks, "start_pcap_analysis", lambda ev, **kw: started.append((ev, kw["countdown"])))
    monkeypatch.setattr(maintenance_tasks, "_pipeline_is_active", lambda *_: False)
    first, first_run = _stale_run(tmp_path, monkeypatch, 0)
    second, second_run = _stale_run(tmp_path, monkeypatch, 1)
    exhausted, exhausted_run = _stale_run(tmp_path, monkeypatch, 2)
    live, live_run = _stale_run(tmp_path, monkeypatch, 0)
    monkeypatch.setattr(maintenance_tasks, "active_task_text", lambda: f"parse|[]|{{'run_id': '{live_run}'}}|")

    reaped = maintenance_tasks.reap_stale_analysis_runs()

    assert {first_run, second_run, exhausted_run} <= set(reaped) and live_run not in reaped
    mine = [entry for entry in started if entry[0] in (first, second, exhausted, live)]
    assert sorted(mine) == sorted([(first, 60), (second, 120)])


def test_a_redelivered_task_cannot_rewrite_a_reaped_run(tmp_path, monkeypatch):
    ev_id, run_id = _stale_run(tmp_path, monkeypatch, 0)
    rollback_run(run_id, "worker killed", "STALE_RUN")
    with pytest.raises(RuntimeError, match="refusing"):
        pcap_analysis_parse_capture(ev_id, run_id=run_id)  # redelivery
    handle_chain_failure(str(uuid4()), run_id=run_id, evidence_id=ev_id)
    with get_sync_session() as session:
        run = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()
    assert (run.exit_code, run.error_message) == ("STALE_RUN", "worker killed")


def test_no_rerun_without_a_capture_file_or_when_results_already_exist(tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(maintenance_tasks, "start_pcap_analysis", lambda ev, **kw: started.append(ev))
    gone, _ = _stale_run(tmp_path, monkeypatch, 0)
    done, done_run = _stale_run(tmp_path, monkeypatch, 0)
    with get_sync_session() as session:
        (tmp_path / session.get(InvestigationEvidence, gone).storage_key).unlink()
        base = session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == done_run)).scalar_one()
        session.add(PcapAnalysisRuns(
            run_id=f"{done_run[:28]}done", evidence_id=done, investigation_id=base.investigation_id,
            node_id=base.node_id, status="complete", started_at=NOW,
        ))
        session.commit()
    maintenance_tasks._rerun_after_crash(gone)
    maintenance_tasks._rerun_after_crash(done)
    assert started == []


def test_recovery_is_scheduled_and_survives_redelivery_settings():
    assert celery_app.conf.beat_schedule["reconcile-interrupted-work-5min"]["task"] == "workers.reconcile.reconcile_interrupted_work"
    assert celery_app.conf.broker_transport_options["visibility_timeout"] > min(3 * celery_app.conf.task_time_limit, 3300)
    assert celery_app.conf.task_acks_late  # a lost worker fails the run instead: tests/test_pcap_worker_lost.py


def test_a_queued_transfer_that_lost_its_message_is_picked_up_within_minutes(tmp_path, monkeypatch):
    four_minutes_ago = datetime.now(timezone.utc) - timedelta(minutes=4)
    ev_id, _ = _evidence(tmp_path, monkeypatch, status="queued", captured_at=four_minutes_ago)
    assert _transfers(ev_id, idle=True)[0] == [(ev_id, 60)]
    fresh, _ = _evidence(tmp_path, monkeypatch, status="queued", captured_at=datetime.now(timezone.utc))
    assert _transfers(fresh, idle=True)[0] == []
