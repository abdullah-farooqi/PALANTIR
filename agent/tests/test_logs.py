import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402
from collectors import logs as logs_collector  # noqa: E402
from routes import telemetry  # noqa: E402

KARACHI = timezone(timedelta(hours=5))  # Asia/Karachi: UTC+5, no daylight saving. No tz database needed here


@pytest.fixture
def karachi_host(tmp_path, monkeypatch):
    """A host whose /etc/localtime says UTC+5."""
    if not Path("/usr/share/zoneinfo/Asia/Karachi").exists():
        pytest.skip("needs the Linux time zone database")
    (tmp_path / "etc").mkdir()
    shutil.copy("/usr/share/zoneinfo/Asia/Karachi", tmp_path / "etc" / "localtime")
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path)
    logs_collector._host_zone.cache_clear()
    yield tmp_path
    logs_collector._host_zone.cache_clear()


def _freeze(monkeypatch, moment: datetime) -> None:
    monkeypatch.setattr(logs_collector, "time", SimpleNamespace(time=lambda: moment.timestamp()))


def _syslog(moment: datetime, rest: str = "web01 sshd[812]: Accepted publickey for root") -> str:
    return f"{moment.strftime('%b')} {moment.day:>2} {moment.strftime('%H:%M:%S')} {rest}"


def test_a_syslog_line_is_read_in_the_hosts_time_zone(karachi_host, monkeypatch):
    now = datetime(2026, 12, 19, 15, 0, 0, tzinfo=KARACHI)
    _freeze(monkeypatch, now)
    written = now - timedelta(hours=1)

    event = logs_collector._parse_file_log(_syslog(written), "/var/log/auth.log", 1, 0)

    assert event["timestamp_epoch"] == written.timestamp()
    assert event["service"] == "sshd" and event["pid"] == 812


def test_an_rfc3339_syslog_line_keeps_its_service_and_time(karachi_host, monkeypatch):
    now = datetime(2026, 12, 19, 15, 0, 0, tzinfo=KARACHI)
    _freeze(monkeypatch, now)

    event = logs_collector._parse_file_log(
        "2026-12-19T14:00:00.250000+05:00 web01 sshd[812]: Failed password", "/var/log/auth.log", 1, 0)

    assert event["timestamp_epoch"] == datetime(2026, 12, 19, 14, 0, 0, 250000, tzinfo=KARACHI).timestamp()
    assert event["service"] == "sshd"


def test_a_december_line_read_in_january_belongs_to_last_year(karachi_host, monkeypatch):
    _freeze(monkeypatch, datetime(2027, 1, 1, 0, 0, 30, tzinfo=KARACHI))
    written = datetime(2026, 12, 31, 23, 59, 50, tzinfo=KARACHI)

    event = logs_collector._parse_file_log(_syslog(written), "/var/log/syslog", 1, 0)

    assert event["timestamp_epoch"] == written.timestamp()


def test_no_log_line_is_ever_stamped_in_the_future(monkeypatch):
    now = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)
    _freeze(monkeypatch, now)

    event = logs_collector._parse_file_log('{"message":"x","time":"2026-12-19T12:00:00Z"}', "/a.log", 1, 0)

    assert event["timestamp_epoch"] == now.timestamp()


@pytest.mark.parametrize("stamp", [1797674400, 1797674400_000, 1797674400_000_000, 1797674400_000_000_000])
def test_numeric_timestamps_in_seconds_milliseconds_micro_and_nanoseconds(monkeypatch, stamp):
    _freeze(monkeypatch, datetime(2027, 1, 1, tzinfo=timezone.utc))

    event = logs_collector._parse_file_log(f'{{"message":"x","time":{stamp}}}', "/a.log", 1, 0)

    assert event["timestamp_epoch"] == 1797674400


@pytest.mark.parametrize(("level", "severity"), [
    (10, "debug"), (20, "debug"), (30, "info"), (40, "warning"), (50, "error"), (60, "critical"), (3, "error"),
])
def test_numeric_levels_from_pino_and_bunyan_and_syslog(level, severity):
    event = logs_collector._parse_file_log(f'{{"message":"x","level":{level}}}', "/a.log", 1, 0)

    assert event["severity"] == severity


FAKE_JOURNALCTL = r'''#!{python}
"""Prints the entries in entries.json the way journalctl does: oldest first from --since, or the newest N with --lines."""
import json, sys
args = sys.argv[1:]
since = float(args[args.index("--since") + 1].lstrip("@")) if "--since" in args else 0
entries = [entry for entry in json.load(open({entries!r})) if int(entry["__REALTIME_TIMESTAMP"]) / 1e6 >= since]
if "--lines" in args:
    entries = entries[-int(args[args.index("--lines") + 1]):]
for name in (arg.split("=", 1)[1] for arg in args if arg.startswith("--file=")):
    if open(name, "rb").read() == b"damaged":
        sys.exit("Failed to open files: Bad message")
for entry in entries:
    print(json.dumps(entry))
'''


@pytest.fixture
def fake_journal(tmp_path, monkeypatch):
    """A host journal served by a fake journalctl. Returns a function that fills it."""
    if not sys.platform.startswith("linux"):
        pytest.skip("needs a fake journalctl script and O_NOFOLLOW")
    host = tmp_path / "host"
    (host / "var/log/journal/machine").mkdir(parents=True)
    (host / "var/log/journal/machine/system.journal").write_bytes(b"")
    entries = tmp_path / "entries.json"
    entries.write_text("[]")
    tool = tmp_path / "journalctl"
    tool.write_text(FAKE_JOURNALCTL.format(python=sys.executable, entries=str(entries)))
    tool.chmod(0o755)
    monkeypatch.setattr(agent_config, "ALLOW_ANONYMOUS_KILL", True)  # routes called without a key
    monkeypatch.setattr(agent_config, "HOST_ROOT", host)
    monkeypatch.setattr(agent_config, "HOST_LOG", host / "var/log")
    monkeypatch.setattr(agent_config, "APP_LOG_GLOBS", [str(host / "var/log/*.log")])
    monkeypatch.setattr(agent_config, "LOG_STATE", tmp_path / "offsets.json")
    monkeypatch.setattr(logs_collector, "_LOG_OFFSETS", {})
    monkeypatch.setattr(logs_collector.shutil, "which", lambda name: str(tool) if name == "journalctl" else None)

    def fill(count: int, start: float) -> None:
        entries.write_text(json.dumps([
            {"__REALTIME_TIMESTAMP": str(int((start + index) * 1e6)), "__CURSOR": f"c{index}", "PRIORITY": "6",
             "MESSAGE": f"line {index}", "SYSLOG_IDENTIFIER": "app"}
            for index in range(count)
        ]))
    return fill


def test_a_journal_backlog_arrives_complete_over_several_polls(fake_journal):
    start = float(int(time.time()) - 30_000)
    fake_journal(12_000, start)
    seen: set[str] = set()
    since = start
    for _ in range(10):  # the server's loop: ask from the newest stored line, minus 2 s
        events = logs_collector.collect_logs(since, 5000)["data"]["events"]
        if not events:
            break
        seen.update(event["message"] for event in events)
        since = max(event["timestamp_epoch"] for event in events) - 2

    assert len(seen) == 12_000


def test_the_canonical_route_says_when_more_lines_wait(fake_journal):
    fake_journal(5_001, time.time() - 6_000)

    first = telemetry.canonical_logs(
        since_cursor="0", limit=5000, service=None, severity=None, contains=None,
        pid=None, source=None, since=None, until=None, x_palantir_agent_token=None,
    )["data"]

    assert len(first["events"]) == 5000 and first["has_more"] is True
    assert first["events"][0]["message"] == "line 0"


def test_file_lines_beyond_the_limit_wait_for_the_next_poll(fake_journal):
    fake_journal(3, time.time() - 100)
    log = agent_config.HOST_LOG / "app.log"
    log.write_text("")
    logs_collector.collect_logs(time.time(), 10)  # first sight starts at the end of the file
    log.write_text("file 1\nfile 2\nfile 3\n")

    messages = []
    for _ in range(3):
        result = telemetry.canonical_logs(
            since_cursor=str(time.time() - 200), limit=4, service=None, severity=None, contains=None,
            pid=None, source=None, since=None, until=None, x_palantir_agent_token=None,
        )["data"]
        messages += [event["message"] for event in result["events"]]

    assert {"file 1", "file 2", "file 3"} <= set(messages)


def test_a_rotated_file_loses_no_lines(fake_journal):
    log = agent_config.HOST_LOG / "app.log"
    log.write_text("before the collector\n")
    logs_collector.collect_logs(time.time(), 100)
    with log.open("a") as stream:
        stream.write("old 1\nold 2\n")
    log.rename(log.with_name("app.log.1"))
    log.write_text("new 1\n")

    messages = [event["message"] for event in logs_collector.collect_logs(time.time(), 100)["data"]["events"]]

    assert messages.count("old 1") == messages.count("old 2") == messages.count("new 1") == 1


def test_a_half_written_line_is_read_whole_on_the_next_poll(fake_journal):
    log = agent_config.HOST_LOG / "app.log"
    log.write_text("")
    logs_collector.collect_logs(time.time(), 100)
    log.write_text("start of a li")
    first = logs_collector.collect_logs(time.time(), 100)["data"]["events"]
    with log.open("a") as stream:
        stream.write("ne\n")

    second = logs_collector.collect_logs(time.time(), 100)["data"]["events"]

    assert first == [] and [event["message"] for event in second] == ["start of a line"]


@pytest.mark.linux_only
def test_a_native_install_finds_file_logs_and_the_run_journal(tmp_path):
    (tmp_path / "run/log/journal").mkdir(parents=True)
    script = (
        "import agent_config; from collectors import logs;"
        "print(agent_config.APP_LOG_GLOBS); print([str(p) for p in logs.journal_dirs()])"
    )
    output = subprocess.run(
        [sys.executable, "-c", script], cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, check=True,
        env={k: v for k, v in {**os.environ, "HOST_ROOT": str(tmp_path), "HOST_LOG": "/var/log"}.items() if k != "APP_LOG_GLOBS"},
    ).stdout

    assert "['/var/log/**/*.log']" in output
    assert str(tmp_path / "run/log/journal") in output


def test_a_log_that_becomes_a_symlink_out_of_the_log_folder_is_not_read(fake_journal, tmp_path):
    folder = agent_config.HOST_LOG
    secret = tmp_path / "shadow"
    secret.write_text("root:$6$secret-hash:1:::\n")
    log = folder / "app.log"
    log.write_text("error: before\n")
    logs_collector._collect_application_logs(100)

    log.unlink()
    log.symlink_to(secret)
    events, _ = logs_collector._collect_application_logs(100)

    assert events == []


def test_a_log_symlinked_within_the_log_folder_is_still_read(fake_journal):
    folder = agent_config.HOST_LOG
    (folder / "real").mkdir()
    (folder / "real/target").write_text("")
    (folder / "app.log").symlink_to(folder / "real/target")
    logs_collector._collect_application_logs(100)

    (folder / "real/target").write_text("error: disk failing\n")
    events, _ = logs_collector._collect_application_logs(100)

    assert [event["message"] for event in events] == ["error: disk failing"]


def test_one_damaged_journal_file_does_not_hide_the_others(fake_journal):
    fake_journal(3, time.time() - 60)
    (agent_config.HOST_LOG / "journal/machine/system@0001.journal~").write_bytes(b"damaged")

    for _ in range(2):  # the file stays damaged
        data = logs_collector.collect_logs(time.time() - 600, 100)
        assert data["status"] == "available" and len(data["data"]["events"]) == 3


def test_a_reply_too_big_for_the_server_is_split_not_lost(fake_journal, monkeypatch):
    monkeypatch.setattr(logs_collector, "REPLY_BUDGET_BYTES", 20_000)
    log = agent_config.HOST_LOG / "app.log"
    log.write_text("")
    logs_collector._collect_application_logs(100)
    log.write_text("".join(f"error: {n} " + "x" * 3_000 + "\n" for n in range(30)))

    seen: list[str] = []
    for _ in range(30):
        events, more = logs_collector._collect_application_logs(100)
        assert len(json.dumps(events)) < 30_000
        seen += [event["message"].split()[1] for event in events]
        if not more:
            break

    assert seen == [str(n) for n in range(30)]
