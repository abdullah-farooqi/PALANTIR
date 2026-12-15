"""Host log lines that show someone covering their tracks raise an alert, and so open an investigation like any other."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

from core.database import get_sync_session
from models.alert import AlertEvent
from models.node import MonitoredNode
from services import log_rules

SUDO = "vboxuser : TTY=pts/0 ; PWD=/home/vboxuser ; USER=root ; COMMAND={command}"


@pytest.mark.parametrize("command,rule", [
    ("/usr/bin/journalctl --vacuum-time=1s", "journal_vacuumed"),
    ("/usr/bin/journalctl --rotate --vacuum-size=1M", "journal_vacuumed"),
    ("/usr/bin/systemctl stop systemd-journald", "logging_stopped"),
    ("/bin/systemctl mask --now rsyslog.service", "logging_stopped"),
    ("/usr/bin/systemctl disable auditd", "logging_stopped"),
    ("/usr/sbin/service rsyslog stop", "logging_stopped"),
    ("/usr/bin/rm -rf /var/log/journal", "logs_deleted"),
    ("/usr/bin/shred -u /var/log/auth.log", "logs_deleted"),
    ("/usr/bin/truncate -s 0 /var/log/syslog", "logs_deleted"),
])
def test_commands_that_cover_tracks_match_their_rule(command, rule):
    assert [r.key for r in log_rules.matching(SUDO.format(command=command))] == [rule]


@pytest.mark.parametrize("message", [
    SUDO.format(command="/usr/bin/journalctl -u ssh --since today"),
    SUDO.format(command="/usr/bin/systemctl restart rsyslog"),
    SUDO.format(command="/usr/bin/systemctl status auditd"),
    SUDO.format(command="/usr/bin/systemctl stop nginx"),
    SUDO.format(command="/usr/bin/rm /tmp/report.log"),
    SUDO.format(command="/usr/bin/less /var/log/syslog"),
    "Stopping Journal Service...",  # happens on every shutdown
    "systemd-journald[210]: Journal stopped",
    "Started Flush Journal to Persistent Storage.",
    "",
])
def test_ordinary_lines_match_nothing(message):
    assert log_rules.matching(message) == []


@pytest.fixture
def node_id():
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"logs-{uuid4().hex[:8]}", os_type="linux", active=True, collector_url="http://10.99.0.4:20000")
        session.add(node)
        session.commit()
        ident = node.id
    yield ident
    with get_sync_session() as session:
        session.execute(delete(MonitoredNode).where(MonitoredNode.id == ident))
        session.commit()


def _event(command: str, stamp: str = "a") -> dict:
    return {"event_id": f"e-{stamp}", "timestamp": datetime.now(timezone.utc).isoformat(), "source": "journald", "severity": "notice",
            "service": "sudo", "pid": 1, "message": SUDO.format(command=command), "fields": {}, "parser": "journald"}


def _service(monkeypatch, events: list[dict]):
    import services.metrics as metrics

    async def no_investigation(*_args, **_kwargs):
        return None, False

    monkeypatch.setattr(metrics, "enqueue_investigation_async", no_investigation)
    service = metrics.MetricsService()

    async def get_logs(since):
        return {"data": {"events": events}}

    service.collector = SimpleNamespace(get_logs=get_logs)
    return service


def _alerts(node: int) -> list[tuple[str, str, str, float | None]]:
    with get_sync_session() as session:
        return [tuple(r) for r in session.execute(select(AlertEvent.alert_name, AlertEvent.chart, AlertEvent.status, AlertEvent.value)
                                                  .where(AlertEvent.node_id == node).order_by(AlertEvent.id))]


async def _poll(service, node: int) -> None:
    with get_sync_session() as session:
        await service._collect_logs(node, session)
        session.commit()


@pytest.mark.asyncio
async def test_a_tampering_line_raises_one_alert_once_and_clears_after_a_quiet_hour(node_id, monkeypatch):
    events = [_event("/usr/bin/journalctl --vacuum-time=1s"), _event("/usr/bin/ls /root", "b")]
    service = _service(monkeypatch, events)
    await _poll(service, node_id)
    await _poll(service, node_id)  # the same lines again: stored once, alerted once
    assert _alerts(node_id) == [("Log tampering: journal vacuumed (T1070.002)", "logs", "WARNING", 1.0)]

    with get_sync_session() as session:
        session.execute(AlertEvent.__table__.update().where(AlertEvent.node_id == node_id)
                        .values(received_at=datetime.now(timezone.utc) - timedelta(hours=2)))
        session.commit()
    await _poll(service, node_id)
    assert [status for _n, _c, status, _v in _alerts(node_id)] == ["WARNING", "CLEAR"]
    await _poll(service, node_id)
    assert len(_alerts(node_id)) == 2  # cleared once, not again


@pytest.mark.asyncio
async def test_two_rules_in_one_poll_raise_two_alerts_and_ordinary_logs_none(node_id, monkeypatch):
    service = _service(monkeypatch, [_event("/usr/bin/systemctl stop auditd", "a"), _event("/usr/bin/rm -rf /var/log/journal", "b")])
    await _poll(service, node_id)
    assert sorted(name for name, *_ in _alerts(node_id)) == ["Log tampering: log files deleted (T1070.002)", "Log tampering: logging service stopped (T1562.001)"]

    other = _service(monkeypatch, [_event("/usr/bin/ls /var/log", "c")])
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"logs-{uuid4().hex[:8]}", os_type="linux", active=True, collector_url="http://10.99.0.5:20000")
        session.add(node)
        session.commit()
        quiet = node.id
    try:
        await _poll(other, quiet)
        assert _alerts(quiet) == []
    finally:
        with get_sync_session() as session:
            session.execute(delete(MonitoredNode).where(MonitoredNode.id == quiet))
            session.commit()


def test_every_rule_names_a_technique_the_report_can_explain():
    from services.attack_reference import ATTACK
    assert all(rule.technique in ATTACK for rule in log_rules.RULES)
