"""What the server keeps, and for how long: metric partitions, events, investigations and analysis rows."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import select, text

from core.config import settings
from core.database import get_sync_session
from models.alert import AlertEvent
from models.anomaly import AnomalyEvent
from models.investigation import AgentInvestigation, InvestigationComment, InvestigationPin
from models.investigation_evidence import InvestigationEvidence
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from models.pcap_analysis import PcapAnalysisRuns
from tests.test_pcap_forensics import _seed_run
from tests.test_pcap_pipeline import make_custom_pcap
from workers import maintenance_tasks
from workers.maintenance_tasks import drop_expired_metric_partitions, ensure_metric_partitions

NOW = datetime(2031, 4, 1, 6, tzinfo=timezone.utc)


def _node(session) -> int:
    node = MonitoredNode(hostname=f"retention-{uuid4().hex[:8]}", collector_url="http://127.0.0.1:20000", active=False)
    session.add(node)
    session.flush()
    return node.id


def _where(session, node_id) -> dict[str, str]:
    """collected_at -> the table each row is stored in."""
    return {
        row.collected_at.isoformat(): row.table
        for row in session.execute(text(
            "SELECT collected_at, tableoid::regclass::text AS table FROM metric_snapshots WHERE node_id = :id"
        ), {"id": node_id})
    }


def test_an_upgraded_database_moves_monthly_and_default_rows_into_daily_partitions(monkeypatch):
    """The shape an existing install has: an old monthly partition, and rows that fell into DEFAULT."""
    monkeypatch.setattr(settings, "METRICS_RETENTION_HOURS", 24)  # cutoff 2031-03-31 06:00
    kept_monthly, old_monthly = datetime(2031, 3, 31, 20, tzinfo=timezone.utc), datetime(2031, 3, 20, tzinfo=timezone.utc)
    kept_default, old_default = datetime(2031, 4, 1, 5, tzinfo=timezone.utc), datetime(2031, 2, 10, tzinfo=timezone.utc)
    future = datetime(2031, 4, 20, tzinfo=timezone.utc)
    with get_sync_session() as session:
        session.execute(text("CREATE TABLE metric_snapshots_y2031m03 (LIKE metric_snapshots INCLUDING DEFAULTS INCLUDING CONSTRAINTS)"))
        session.execute(text("ALTER TABLE metric_snapshots ATTACH PARTITION metric_snapshots_y2031m03 "
                             "FOR VALUES FROM ('2031-03-01 00:00+00') TO ('2031-04-01 00:00+00')"))
        node_id = _node(session)
        for at in (kept_monthly, old_monthly, kept_default, old_default, future):
            session.add(MetricSnapshot(node_id=node_id, collected_at=at, category="system", data={}))
        session.commit()
        assert set(_where(session, node_id).values()) == {"metric_snapshots_y2031m03", "metric_snapshots_default"}
    try:
        with get_sync_session() as session:
            created = ensure_metric_partitions(session, NOW)
            assert ensure_metric_partitions(session, NOW) == []  # safe to run again
            drop_expired_metric_partitions(session, NOW)
            assert created == [f"metric_snapshots_d203{day}" for day in ("10331", "10401", "10402", "10403")]
            assert _where(session, node_id) == {
                kept_monthly.isoformat(): "metric_snapshots_d20310331",
                kept_default.isoformat(): "metric_snapshots_d20310401",
                future.isoformat(): "metric_snapshots_default",  # its day has no partition yet
            }
            assert session.execute(text("SELECT to_regclass('metric_snapshots_y2031m03')")).scalar() is None

            # A day later, 31 March is wholly past the 24 hours and leaves by DROP.
            assert drop_expired_metric_partitions(session, NOW + timedelta(days=1)) == ["metric_snapshots_d20310331"]
            assert kept_monthly.isoformat() not in _where(session, node_id)
    finally:
        with get_sync_session() as session:
            session.execute(text("DELETE FROM metric_snapshots WHERE node_id = :id"), {"id": node_id})
            for name in session.execute(text(
                "SELECT relname FROM pg_class WHERE relkind = 'r' AND (relname LIKE 'metric\\_snapshots\\_d2031%' "
                "OR relname = 'metric_snapshots_y2031m03')"
            )).scalars().all():
                session.execute(text(f"DROP TABLE {name}"))
            session.execute(text("DELETE FROM monitored_nodes WHERE id = :id"), {"id": node_id})
            session.commit()


def test_events_and_investigations_age_out_but_an_active_alert_never_does(monkeypatch):
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=maintenance_tasks.EVENT_RETENTION_DAYS + 1)
    with get_sync_session() as session:
        node_id = _node(session)
        # A series still firing since long ago, and one that cleared long ago.
        firing = [AlertEvent(node_id=node_id, alert_name="cpu", chart="system.cpu", status=s, received_at=old - timedelta(hours=h))
                  for s, h in (("WARNING", 2), ("CLEAR", 1), ("CRITICAL", 0))]
        cleared = [AlertEvent(node_id=node_id, alert_name="ram", chart="system.ram", status=s, received_at=old - timedelta(hours=h))
                   for s, h in (("WARNING", 1), ("CLEAR", 0))]
        recent = AlertEvent(node_id=node_id, alert_name="disk", chart="system.disk", status="WARNING", received_at=now)
        anomalies = [AnomalyEvent(node_id=node_id, detected_at=at, contexts=["cpu"], scores={}, max_score=1.0) for at in (old, now)]
        investigations = {
            name: AgentInvestigation(node_id=node_id, trigger_type="manual", status=status, queued_at=old,
                                     completed_at=old if status != "running" else None, is_workspace=workspace, case_status=case)
            for name, status, workspace, case in (
                ("done", "complete", False, "new"), ("closed", "failed", False, "closed"),
                ("workspace", "complete", True, "new"), ("worked_on", "complete", False, "in_progress"),
                ("running", "running", False, "new"), ("noted", "complete", False, "new"), ("pinned", "complete", False, "new"),
                ("assigned", "complete", False, "new"), ("tagged", "complete", False, "new"),
            )
        }
        investigations["assigned"].assignee, investigations["tagged"].tags = "alice", ["beacon"]
        session.add_all([*firing, *cleared, recent, *anomalies, *investigations.values()])
        session.flush()
        session.add_all([InvestigationComment(investigation_id=investigations["noted"].id, body="Looks like a beacon."),
                         InvestigationPin(investigation_id=investigations["pinned"].id, kind="connection", label="10.0.0.9")])
        session.commit()
        ids = {name: row.id for name, row in investigations.items()}

    maintenance_tasks.prune_old_snapshots()

    with get_sync_session() as session:
        alerts = session.execute(select(AlertEvent.alert_name, AlertEvent.status).where(AlertEvent.node_id == node_id)).all()
        assert sorted(alerts) == [("cpu", "CRITICAL"), ("disk", "WARNING"), ("ram", "CLEAR")]
        assert session.execute(select(AnomalyEvent.detected_at).where(AnomalyEvent.node_id == node_id)).scalars().all() == [now]
        left = set(session.execute(select(AgentInvestigation.id).where(AgentInvestigation.node_id == node_id)).scalars())
        assert left == {ids[name] for name in ("closed", "workspace", "worked_on", "running", "noted", "pinned", "assigned", "tagged")}


def test_analysis_rows_go_when_their_capture_has_expired(tmp_path, monkeypatch):
    ev_id, _inv, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    keep_ev, _inv2, keep_run = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="complete")
    with get_sync_session() as session:
        session.get(InvestigationEvidence, ev_id).uploaded_at = datetime(2000, 1, 1, tzinfo=timezone.utc)
        session.get(InvestigationEvidence, keep_ev).uploaded_at = datetime.now(timezone.utc)
        session.commit()

    maintenance_tasks.prune_old_snapshots()

    with get_sync_session() as session:
        assert session.get(InvestigationEvidence, ev_id).status == "unavailable"
        runs = set(session.execute(select(PcapAnalysisRuns.run_id).where(
            PcapAnalysisRuns.run_id.in_((run_id, keep_run)))).scalars())
    assert runs == {keep_run}


def test_expired_partitions_are_dropped_even_when_the_upgrade_copy_fails(monkeypatch):
    dropped = []
    monkeypatch.setattr(maintenance_tasks, "drop_expired_metric_partitions", lambda _session, now: dropped.append(now) or [])

    def timed_out(_session, _now):
        raise RuntimeError("soft time limit")

    monkeypatch.setattr(maintenance_tasks, "ensure_metric_partitions", timed_out)
    with pytest.raises(RuntimeError):
        maintenance_tasks.create_metric_partitions()
    assert len(dropped) == 1
    assert maintenance_tasks.create_metric_partitions.soft_time_limit >= 3600
