import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402
import capabilities  # noqa: E402
from collectors import logs as logs_collector  # noqa: E402

SSHD_LINE = "Dec 22 11:00:00 web01 sshd[812]: Accepted publickey for root from 10.0.0.9"


@pytest.fixture
def host(tmp_path, monkeypatch):
    """A fake host root with a /var/log, and a collector pointed at it."""
    log_dir = tmp_path / "var/log"
    log_dir.mkdir(parents=True)
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path)
    monkeypatch.setattr(agent_config, "HOST_LOG", log_dir)
    monkeypatch.setattr(agent_config, "APP_LOG_GLOBS", [str(log_dir / "**/*.log")])
    monkeypatch.setattr(agent_config, "SYSLOG_FILE_NAMES", ["messages", "syslog", "secure", "cron", "maillog"])
    monkeypatch.setattr(agent_config, "CONTAINER_LOGS_ENABLED", False)
    monkeypatch.setattr(agent_config, "LOG_STATE", tmp_path / "state/offsets.json")
    monkeypatch.setattr(logs_collector, "_LOG_OFFSETS", {})
    return tmp_path


def _append(path: Path, *lines: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as stream:
        stream.writelines(line + "\n" for line in lines)


def _poll(**kwargs):
    events, _more = logs_collector._collect_application_logs(100, **kwargs)
    return events


@pytest.mark.linux_only
def test_classic_syslog_files_are_read_when_the_host_has_no_journal(host):
    log_dir = host / "var/log"
    _append(log_dir / "messages", "Dec 22 10:00:00 web01 kernel: old line")
    _append(log_dir / "secure", "Dec 22 10:00:00 web01 sshd[1]: old line")
    _poll(journal_active=False)  # the first sight of a file starts at its end

    _append(log_dir / "messages", "Dec 22 11:00:01 web01 chronyd[700]: Selected source 10.0.0.1")
    _append(log_dir / "secure", SSHD_LINE)
    events = _poll(journal_active=False)

    assert {(event["source"], event["service"]) for event in events} == {("messages", "chronyd"), ("secure", "sshd")}


@pytest.mark.linux_only
def test_a_journal_that_cannot_be_read_does_not_hide_the_classic_files(host, monkeypatch):
    # journalctl is installed and a journal file exists, but reading it fails (permission, damage): the files are all there is.
    journal_dir = host / "var/log/journal"
    journal_dir.mkdir()
    (journal_dir / "system.journal").write_bytes(b"")

    def refuse(*_args, **_kwargs):
        raise OSError("journal not readable")

    monkeypatch.setattr(logs_collector.shutil, "which", lambda _name: "/usr/bin/journalctl")
    monkeypatch.setattr(logs_collector, "journal_dirs", lambda: [journal_dir])
    monkeypatch.setattr(logs_collector, "_read_journals", refuse)
    syslog = host / "var/log/syslog"
    _append(syslog, "Dec 22 10:00:00 host app: old line")
    logs_collector.collect_logs(0.0, 100)  # the first sight of a file starts at its end

    _append(syslog, "Dec 22 10:00:05 host app: new line")
    result = logs_collector.collect_logs(0.0, 100)

    assert [event["message"] for event in result["data"]["events"]] == ["new line"]


@pytest.mark.linux_only
def test_they_are_skipped_when_the_journal_already_carries_the_same_lines(host):
    log_dir = host / "var/log"
    _append(log_dir / "messages", "Dec 22 10:00:00 web01 kernel: old line")
    _append(log_dir / "app.log", "plain old line")
    _poll(journal_active=True)

    _append(log_dir / "messages", SSHD_LINE)
    _append(log_dir / "app.log", "a new application line")
    events = _poll(journal_active=True)

    assert [event["source"] for event in events] == ["app.log"]


def test_a_host_without_those_files_is_not_an_error(host):
    assert _poll(journal_active=False) == []


def test_the_list_of_classic_files_can_be_emptied(host, monkeypatch):
    monkeypatch.setattr(agent_config, "SYSLOG_FILE_NAMES", [])
    _append(host / "var/log/messages", "Dec 22 10:00:00 web01 kernel: old line")
    _poll(journal_active=False)
    _append(host / "var/log/messages", SSHD_LINE)

    assert _poll(journal_active=False) == []


@pytest.mark.linux_only
def test_a_classic_log_replaced_by_a_link_to_another_file_is_never_read(host, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "shadow"
    outside.write_text("root:$6$secret:19000::::::\n")
    (host / "var/log/secure").symlink_to(outside)

    assert _poll(journal_active=False) == []
    _append(outside, "another:$6$secret:19000::::::")
    assert _poll(journal_active=False) == []


@pytest.mark.linux_only
def test_a_log_and_the_link_to_it_are_read_once(host):
    pod_log = host / "var/log/pods/default_web_uid/nginx/0.log"
    _append(pod_log, "2026-12-22T10:00:00.000000000Z stdout F old")
    link = host / "var/log/containers/web_default_nginx-abc.log"
    link.parent.mkdir(parents=True)
    link.symlink_to(pod_log)
    _poll(journal_active=True)

    _append(pod_log, "2026-12-22T11:00:00.000000000Z stdout F request served")
    events = _poll(journal_active=True)

    assert [event["message"] for event in events] == ["request served"]


def test_a_docker_json_line_gives_the_message_the_container_and_the_time():
    path = "/host/var/lib/docker/containers/abcdef1234567890aa/abcdef1234567890aa-json.log"
    raw = json.dumps({"log": "listening on :8080\n", "stream": "stderr", "time": "2026-12-22T10:00:00.123456789Z"})

    event = logs_collector._parse_file_log(raw, path, 1, 0)

    assert event["message"] == "listening on :8080"
    assert event["service"] == "abcdef123456"
    assert event["fields"]["stream"] == "stderr"
    assert event["timestamp"].startswith("2026-12-22T10:00:00.123456")


def test_a_kubernetes_cri_line_gives_the_message_and_the_container_name():
    path = "/var/log/pods/default_web-7d9_8f3c/nginx/0.log"

    event = logs_collector._parse_file_log("2026-12-22T10:00:00.123456789Z stderr F upstream timed out", path, 1, 0)

    assert event["message"] == "upstream timed out"
    assert event["service"] == "nginx"
    assert event["timestamp"].startswith("2026-12-22T10:00:00.123456")


def _parse_within(seconds, raw, path):
    """Run the parser on a side thread: the bug under test is a loop that never ends, and that must fail, not hang."""
    import threading

    result: list = []
    worker = threading.Thread(target=lambda: result.append(logs_collector._parse_file_log(raw, path, 1, 0)), daemon=True)
    worker.start()
    worker.join(seconds)
    assert not worker.is_alive(), "the parser did not return"
    return result[0]


def test_a_huge_number_in_a_log_line_cannot_hang_the_reader():
    # Any local user can write a line like this with `logger`; a number too big for a float became infinity,
    # and the loop that scales milliseconds down to seconds never ended.
    huge = "9" * 400
    for raw, path in (
        (f"type=USER msg=audit({huge}:1): x", "/var/log/audit/audit.log"),
        (f"Dec 22 10:00:00 host app: msg=audit({huge}.5:1) hello", "/var/log/messages"),
        ('{"time": 1e999, "message": "x"}', "/var/log/app.log"),
    ):
        event = _parse_within(5, raw, path)
        assert event["timestamp_epoch"] <= time.time() + 1, raw


def test_a_huge_audit_number_is_not_taken_as_a_time():
    event = _parse_within(5, f"type=USER msg=audit({'9' * 400}:1): x", "/var/log/audit/audit.log")
    assert abs(event["timestamp_epoch"] - time.time()) < 5  # read time, not a made-up one


def test_an_audit_line_takes_its_time_from_the_audit_stamp():
    raw = "type=USER_LOGIN msg=audit(1700000000.123:456): pid=812 uid=0 auid=1000 res=success"

    event = logs_collector._parse_file_log(raw, "/var/log/audit/audit.log", 1, 0)

    assert event["timestamp_epoch"] == pytest.approx(1700000000.123)
    assert event["service"] == "auditd"
    assert event["message"] == raw


@pytest.mark.linux_only
def test_docker_container_logs_are_only_read_when_switched_on(host, monkeypatch):
    docker_log = host / "var/lib/docker/containers/c0ffee1234567890/c0ffee1234567890-json.log"
    _append(docker_log, json.dumps({"log": "old\n", "stream": "stdout", "time": "2026-12-22T10:00:00Z"}))
    _poll(journal_active=True)
    _append(docker_log, json.dumps({"log": "served\n", "stream": "stdout", "time": "2026-12-22T11:00:00Z"}))
    assert _poll(journal_active=True) == []

    monkeypatch.setattr(agent_config, "CONTAINER_LOGS_ENABLED", True)
    _poll(journal_active=True)  # first sight of the file with the switch on: from its end
    _append(docker_log, json.dumps({"log": "again\n", "stream": "stdout", "time": "2026-12-22T12:00:00Z"}))
    events = _poll(journal_active=True)

    assert [event["message"] for event in events] == ["again"]


def test_the_capabilities_name_classic_files_as_a_log_source_when_there_is_no_journal(host, monkeypatch):
    _append(host / "var/log/messages", SSHD_LINE)
    monkeypatch.setattr(capabilities.shutil, "which", lambda name: None)
    capabilities.clear_cache()

    logs = capabilities.discover_capabilities()["logs"]
    capabilities.clear_cache()

    assert logs["status"] == "available"
    assert "classic syslog files" in logs["sources"]


@pytest.mark.parametrize("line, service, pid, severity, message", [
    ("Dec 22 11:53:30 alpine-test user.notice palantir-test: first test line", "palantir-test", None, "notice", "first test line"),
    ("Dec 22 11:53:30 alpine-test auth.info sshd-session[2341]: Accepted publickey for root", "sshd-session", 2341, "info", "Accepted publickey for root"),
    ("Dec 22 11:53:30 alpine-test kern.err kernel: disk failure", "kernel", None, "error", "disk failure"),
    ("Dec 22 11:53:30 alpine-test daemon.crit crond[88]: job crashed", "crond", 88, "critical", "job crashed"),
    ("Dec 22 11:53:30 alpine-test user.emerg app: going down", "app", None, "emergency", "going down"),
])
def test_busybox_syslog_lines_with_a_facility_and_level_are_understood(line, service, pid, severity, message):
    event = logs_collector._parse_file_log(line, "/var/log/messages", 1, 0)

    assert (event["service"], event["pid"], event["severity"], event["message"]) == (service, pid, severity, message)


def test_a_classic_syslog_line_without_a_facility_is_still_parsed_as_before():
    event = logs_collector._parse_file_log(SSHD_LINE, "/var/log/secure", 1, 0)

    assert (event["service"], event["pid"], event["message"]) == ("sshd", 812, "Accepted publickey for root from 10.0.0.9")
