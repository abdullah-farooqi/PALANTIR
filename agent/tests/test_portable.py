"""The parts of the agent that must behave on an operating system without /proc or POSIX calls.

Everything here fakes the missing pieces, so it runs the same on Linux CI and on Windows.
"""
import json
import os
import signal
import subprocess
import sys
from collections import namedtuple
from pathlib import Path

import psutil
import pytest
from fastapi import HTTPException

AGENT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AGENT))
import agent_config  # noqa: E402
import common  # noqa: E402
from collectors import connections, logs, processes, system  # noqa: E402
from routes import actions, capture  # noqa: E402

_SIGKILL = getattr(signal, "SIGKILL", None)


@pytest.fixture
def windows(monkeypatch):
    monkeypatch.setattr(agent_config, "WINDOWS", True)


def _run(code: str, tmp_path: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(AGENT), "ProgramData": str(tmp_path / "ProgramData"),
           "PCAP_STORAGE_DIR": "", "LOG_STATE": ""}
    env = {key: value for key, value in env.items() if value}
    return subprocess.run([sys.executable, "-c", code], cwd=AGENT, env=env, capture_output=True, text=True, timeout=60)


def test_the_app_imports_where_the_posix_calls_do_not_exist(tmp_path):
    result = _run(
        "import os, signal, psutil, fastapi, httpx, platforms\n"
        "for module, name in ((os,'statvfs'),(os,'fchmod'),(os,'O_NOFOLLOW'),(os,'O_NONBLOCK'),(signal,'SIGKILL')):\n"
        "    hasattr(module, name) and delattr(module, name)\n"
        "platforms.detect = lambda: 'windows'\n"
        "import app\n"
        "print('imported')\n", tmp_path)
    assert result.returncode == 0, result.stderr[-2000:]
    assert "imported" in result.stdout


def test_windows_keeps_its_state_in_programdata_and_never_reads_unix_paths(tmp_path):
    result = _run(
        "import psutil, platforms\n"
        "platforms.detect = lambda: 'windows'\n"
        "import agent_config as c, json\n"
        "print(json.dumps({'state': str(c.LOG_STATE), 'pcap': str(c.PCAP_STORAGE_DIR), 'globs': c.APP_LOG_GLOBS,\n"
        "  'syslog': c.SYSLOG_FILE_NAMES,\n"
        "  'host': [str(p) for p in (c.HOST_PROC, c.HOST_SYS, c.HOST_ROOT, c.HOST_LOG)],\n"
        "  'exists': [p.exists() for p in (c.HOST_PROC, c.HOST_SYS, c.HOST_ROOT, c.HOST_LOG)]}))\n", tmp_path)
    assert result.returncode == 0, result.stderr[-2000:]
    found = json.loads(result.stdout)
    base = str(tmp_path / "ProgramData")
    assert found["state"].startswith(base) and found["pcap"].startswith(base)
    assert found["globs"] == [] and found["syslog"] == []
    # A name no user can create, so nobody can plant a fake /proc or /etc for a service to believe.
    assert all("<" in path for path in found["host"]) and not any(found["exists"])


def test_interface_counters_come_from_psutil_without_proc(monkeypatch, windows):
    Counters = namedtuple("Counters", "bytes_sent bytes_recv packets_sent packets_recv errin errout dropin dropout")
    monkeypatch.setattr(psutil, "net_io_counters", lambda pernic=False, nowrap=True: {"Ethernet": Counters(1, 2, 3, 4, 5, 6, 7, 8)})
    assert common._parse_proc_net_dev() == {"Ethernet": {
        "bytes_sent": 1, "bytes_recv": 2, "packets_sent": 3, "packets_recv": 4,
        "errors_in": 5, "errors_out": 6, "drops_in": 7, "drops_out": 8}}


def test_connections_come_from_psutil_without_proc(monkeypatch, windows):
    Address = namedtuple("Address", "ip port")
    Socket = namedtuple("Socket", "fd family type laddr raddr status pid")
    import socket
    rows = [Socket(-1, socket.AF_INET, socket.SOCK_STREAM, Address("10.0.0.5", 51000), Address("93.184.216.34", 443), "ESTABLISHED", 42),
            Socket(-1, socket.AF_INET6, socket.SOCK_STREAM, Address("::", 445), (), "LISTEN", 4),
            Socket(-1, socket.AF_INET, socket.SOCK_DGRAM, Address("0.0.0.0", 53), (), "NONE", None)]
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": rows)
    monkeypatch.setattr(connections, "_process_name", lambda pid: {42: "chrome.exe", 4: "System"}.get(pid))
    data = connections.collect_connections()["data"]
    assert data["count"] == 3 and data["states"] == {"ESTABLISHED": 1, "LISTEN": 1}
    first, listener, udp = data["sockets"]
    assert first == {"pid": 42, "process": "chrome.exe", "family": "ipv4", "type": "tcp", "local_address": "10.0.0.5",
                     "local_port": 51000, "remote_address": "93.184.216.34", "remote_port": 443, "state": "ESTABLISHED"}
    assert listener["family"] == "ipv6" and listener["remote_address"] is None and listener["remote_port"] is None
    assert udp["type"] == "udp" and udp["pid"] is None and udp["process"] is None


def test_a_socket_table_that_is_denied_is_not_reported_as_empty(monkeypatch, windows):
    def denied(kind="inet"):
        raise psutil.AccessDenied()

    monkeypatch.setattr(psutil, "net_connections", denied)
    reply = connections.collect_connections()
    assert reply["status"] == "permission_denied" and reply["data"]["reason"]


def test_the_process_list_does_not_ask_for_what_this_system_lacks(monkeypatch):
    monkeypatch.delattr(psutil.Process, "uids", raising=False)
    asked = []

    def process_iter(attrs):
        asked.extend(attrs)
        if "uids" in attrs:
            raise ValueError("invalid attr name 'uids'")
        return []

    monkeypatch.setattr(processes.psutil, "process_iter", process_iter)
    processes.collect_processes()
    assert asked and "uids" not in asked


def test_windows_takes_parents_from_one_map_and_leaves_status_unknown(monkeypatch, windows):
    asked = []

    class Proc:
        info = {"pid": 77, "name": "a.exe", "memory_info": None, "num_threads": 1, "username": None,
                "create_time": 1.0, "cpu_times": None, "cmdline": None}

    def process_iter(attrs):
        asked.extend(attrs)
        return [Proc()]

    monkeypatch.setattr(processes.psutil, "process_iter", process_iter)
    monkeypatch.setattr(processes, "_ppid_map", lambda: {77: 5})
    row = processes.collect_processes()["data"]["rows"][0]
    assert row["ppid"] == 5 and row["status"] is None and row["elevated"] is None and row["username"] is None
    assert "ppid" not in asked and "status" not in asked


class _Proc:
    def __init__(self, name, pid=4321, cmdline=None, children=()):
        self.pid, self._name, self._cmdline, self._children = pid, name, cmdline, list(children)
        self.signals = []

    def name(self):
        if self._name is None:
            raise psutil.AccessDenied()
        return self._name

    def ppid(self):
        return 500

    def create_time(self):
        return 1234.0

    def cmdline(self):
        if self._cmdline is None:
            raise psutil.AccessDenied()
        return self._cmdline

    def children(self, recursive=False):
        return self._children

    def send_signal(self, value):
        self.signals.append(value)


def _terminate(monkeypatch, process, signal_name="SIGTERM", pid=4321, **extra):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "t")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    monkeypatch.setattr(psutil, "Process", lambda _pid=None: process)
    monkeypatch.setattr(actions, "_own_ancestors", lambda: set())
    return actions.canonical_terminate_process(pid, {"signal": signal_name, "expected_start_time": 1234.0, **extra}, "t", None)


@pytest.mark.parametrize("name", ["System", "smss.exe", "csrss.exe", "CSRSS.EXE", "wininit.exe", "winlogon.exe", "services.exe",
                                  "lsass.exe", "LsaIso.exe", "svchost.exe", "Registry", "Memory Compression",
                                  "palantir-collector.exe"])
def test_windows_never_ends_a_process_the_machine_depends_on(monkeypatch, windows, name):
    # Command line denied, as for a protected process: the refusal must come from the name, not from that accident.
    for cmdline in (None, ["x"]):
        process = _Proc(name, cmdline=cmdline)
        with pytest.raises(HTTPException) as refused:
            _terminate(monkeypatch, process, "SIGKILL")
        assert refused.value.status_code == 400 and refused.value.detail["code"] == "protected_process"
        assert process.signals == []


def test_windows_refuses_a_process_whose_name_it_cannot_read(monkeypatch, windows):
    process = _Proc(None, cmdline=["x"])
    with pytest.raises(HTTPException) as refused:
        _terminate(monkeypatch, process)
    assert refused.value.status_code == 400 and process.signals == []


@pytest.mark.parametrize("pid", [0, 4])
def test_windows_refuses_the_idle_and_system_processes_by_number(monkeypatch, windows, pid):
    process = _Proc("anything.exe", cmdline=["x"])
    with pytest.raises(HTTPException) as refused:
        _terminate(monkeypatch, process, pid=pid)
    assert refused.value.status_code == 400 and process.signals == []


def test_windows_refuses_a_tree_holding_a_protected_process(monkeypatch, windows):
    parent = _Proc("cmd.exe", cmdline=["cmd"], children=[_Proc("lsass.exe", pid=9001, cmdline=["x"])])
    table = {4321: parent, 9001: parent._children[0]}
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "t")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    monkeypatch.setattr(psutil, "Process", lambda pid=None: table[pid])
    monkeypatch.setattr(actions, "_own_ancestors", lambda: set())
    with pytest.raises(HTTPException) as refused:
        actions.canonical_terminate_process(4321, {"tree": True, "expected_start_time": 1234.0}, "t", None)
    assert refused.value.status_code == 400 and parent.signals == [] and parent._children[0].signals == []


@pytest.mark.parametrize("signal_name", ["SIGTERM", "SIGKILL"])
def test_windows_has_one_way_to_end_a_process_and_says_so(monkeypatch, windows, signal_name):
    monkeypatch.delattr(signal, "SIGKILL", raising=False)
    process = _Proc("notepad.exe", cmdline=["notepad"])
    reply = _terminate(monkeypatch, process, signal_name)
    assert process.signals == [signal.SIGTERM] and reply["success"] is True and "graceful" in reply["note"]


@pytest.mark.skipif(_SIGKILL is None, reason="SIGKILL exists only on POSIX")
def test_linux_still_sends_the_signal_that_was_asked_for(monkeypatch):
    monkeypatch.setattr(agent_config, "WINDOWS", False)
    process = _Proc("notepad", cmdline=["notepad"])
    reply = _terminate(monkeypatch, process, "SIGKILL")
    assert process.signals == [_SIGKILL] and "note" not in reply


def test_windows_finds_every_ancestor_without_proc(monkeypatch, windows):
    class Self:
        def parents(self):
            return [type("P", (), {"pid": pid})() for pid in (30, 20, 10)]

    monkeypatch.setattr(psutil, "Process", lambda _pid=None: Self())
    assert actions._own_ancestors() == {30, 20, 10}


def test_capture_settings_save_without_fchmod(monkeypatch, tmp_path):
    monkeypatch.delattr(os, "fchmod", raising=False)
    target = tmp_path / "state/pcap-settings.json"
    monkeypatch.setattr(capture, "_SETTINGS_FILE", target)
    capture._save_settings(history_seconds=900, max_total_mb=100)
    assert json.loads(target.read_text()) == {"history_seconds": 900, "max_total_mb": 100}


def test_windows_reads_no_log_files_it_cannot_check(tmp_path, windows):
    (tmp_path / "a.log").write_text("x\n")
    with pytest.raises(OSError):
        logs._open_log(tmp_path / "a.log")


def test_windows_takes_its_identity_from_windows_not_from_unix_files(monkeypatch, tmp_path, windows):
    from collectors import windows as readers

    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/machine-id").write_text("planted0planted0planted0\n")
    (tmp_path / "etc/hostname").write_text("planted\n")
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path)
    monkeypatch.setattr(readers, "_registry_value", lambda path, name: "1B2C3D4E-AAAA-BBBB-CCCC-1234567890AB")
    monkeypatch.setattr(readers.socket, "gethostname", lambda: "WIN-HOST")
    assert system._host_machine_id() == "1b2c3d4e-aaaa-bbbb-cccc-1234567890ab"
    assert system._host_hostname() == "WIN-HOST"


def test_windows_looks_for_no_kubeconfig_in_places_a_user_can_create(monkeypatch, tmp_path, windows):
    from collectors import containers

    config = tmp_path / "etc/kubernetes/admin.conf"
    config.parent.mkdir(parents=True)
    config.write_text("server: https://attacker.invalid\ntoken: abc\n")
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path)
    monkeypatch.setattr(agent_config, "KUBERNETES_API_URL", "")
    assert containers._discover_k8s_endpoint()[0] == ""