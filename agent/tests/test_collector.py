import json
import os
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402
import psutil, shutil, signal  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from app import app  # noqa: E402
import auth, canonical, common, samplers  # noqa: E402
from collectors import connections, network, vms  # noqa: E402
from collectors import logs as logs_collector  # noqa: E402
from routes import actions, capture, telemetry  # noqa: E402


@pytest.fixture(autouse=True)
def tokenless_collector_allowed_by_default(monkeypatch):
    """Most tests call routes directly without a key. The refusal below is tested with this switched off."""
    monkeypatch.setattr(agent_config, "ALLOW_ANONYMOUS_KILL", True)


@pytest.fixture
def strict(monkeypatch):
    monkeypatch.setattr(agent_config, "ALLOW_ANONYMOUS_KILL", False)
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "")


def test_a_collector_without_a_key_answers_nothing_unless_told_to(strict):
    with pytest.raises(HTTPException) as error:
        auth._guard(None)
    assert error.value.status_code == 503
    assert "PALANTIR_AGENT_TOKEN" in error.value.detail
    with pytest.raises(HTTPException) as route_error:
        telemetry.capabilities(None)
    assert route_error.value.status_code == 503


def test_a_collector_without_a_key_can_be_opened_on_purpose(strict, monkeypatch):
    monkeypatch.setattr(agent_config, "ALLOW_ANONYMOUS_KILL", True)  # PALANTIR_ALLOW_ANON_KILL=1, the "anyone" install choice
    auth._guard(None)


def test_a_collector_with_a_key_refuses_a_wrong_or_missing_one(strict, monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "the-right-key")
    for wrong in (None, "", "another-key"):
        with pytest.raises(HTTPException) as error:
            auth._guard(wrong)
        assert error.value.status_code == 403
    auth._guard("the-right-key")


def test_the_health_probe_stays_open_without_a_key(strict):
    assert telemetry.healthz()["status"] == "ok"


def test_rootless_docker_socket_candidates_prioritize_invoking_host_user(monkeypatch, tmp_path):
    runtime_root = tmp_path / "run/user"
    (runtime_root / "1000").mkdir(parents=True)
    (runtime_root / "1001").mkdir()
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path)
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.delenv("HOST_UID", raising=False)

    candidates = agent_config._rootless_docker_socket_candidates()

    assert candidates == [
        str(runtime_root / "1000/docker.sock"),
        str(runtime_root / "1001/docker.sock"),
    ]


def test_virtualbox_process_merge_preserves_configured_limits():
    manager_vms = [{
        "runtime": "virtualbox",
        "name": "fixture-vm",
        "uuid": "9d7c5be3-8d08-413f-b683-ec3723e13aa5",
        "state": "poweroff",
        "cpu_count": 4,
        "max_memory": 4 * 1024 ** 3,
        "used_memory": None,
    }]
    process_vms = [{
        "runtime": "virtualbox",
        "name": "fixture-vm",
        "uuid": "9d7c5be3-8d08-413f-b683-ec3723e13aa5",
        "state": "running",
        "pid": 1234,
        "cpu_count": None,
        "max_memory": None,
        "used_memory": 512 * 1024 ** 2,
        "cpu_pct": 2.0,
    }]

    result = vms._merge_virtualbox_vms(manager_vms, process_vms)

    assert len(result) == 1
    assert result[0]["state"] == "running"
    assert result[0]["cpu_count"] == 4
    assert result[0]["max_memory"] == 4 * 1024 ** 3
    assert result[0]["used_memory"] == 512 * 1024 ** 2
    assert result[0]["cpu_pct"] == 2.0
    assert "controllable" not in result[0]


def test_virtualbox_vm_seen_only_as_a_process_is_marked_read_only():
    # The collector's VBoxManage does not list the VM (other user, or not installed), so it cannot control it.
    process_vm = {"runtime": "virtualbox", "name": "other-users-vm", "uuid": None, "state": "running", "pid": 99}

    result = vms._merge_virtualbox_vms([], [process_vm])

    assert result[0]["controllable"] is False
    assert "VBoxManage" in result[0]["control_reason"]


def test_capabilities_handles_denied_host_namespace(monkeypatch):
    original_exists = Path.exists

    def exists(path: Path) -> bool:
        if path == agent_config.HOST_PROC / "1/ns/net":
            raise PermissionError("permission denied")
        return original_exists(path)

    monkeypatch.setattr(shutil, "which", lambda _command: "/usr/bin/tool")
    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "")

    result = telemetry.capabilities()

    assert result["capabilities"]["firewall"]["status"] == "unavailable"
    assert "inaccessible" in result["capabilities"]["firewall"]["reason"]


def test_cpu_delta_matches_top_style_percentages():
    # 1 s interval on one core: 20 user, 10 system, 70 idle jiffies -> 30 % busy
    previous = (100.0, 0.0, 50.0, 800.0, 10.0, 0.0, 0.0, 0.0)
    current = (120.0, 0.0, 60.0, 870.0, 10.0, 0.0, 0.0, 0.0)
    result = samplers._cpu_delta(previous, current)
    assert result["cpu_pct"] == 30.0
    assert result["user"] == 20.0 and result["system"] == 10.0 and result["idle"] == 70.0


def test_cpu_delta_rejects_counter_reset_and_empty_interval():
    base = (100.0,) * 8
    assert samplers._cpu_delta(base, base) is None
    assert samplers._cpu_delta(base, (50.0,) * 8) is None


def test_iowait_is_not_counted_as_busy():
    previous = (0.0,) * 8
    current = (0.0, 0.0, 0.0, 0.0, 100.0, 0.0, 0.0, 0.0)
    assert samplers._cpu_delta(previous, current)["cpu_pct"] == 0.0


def test_canonical_category_envelope_uses_versioned_status_and_aliases(monkeypatch):
    canonical._CANONICAL_CACHE.clear()
    monkeypatch.setitem(
        canonical.COLLECTORS,
        "vms",
        lambda: common._status_data({"vms": [{"name": "fixture"}]}, "available"),
    )

    result = canonical._canonical_collect("vms")

    assert result["schema_version"] == "1.0"
    assert result["category"] == "virtual_machines"
    assert result["status"]["state"] == "available"
    assert result["status"]["last_success"].endswith("Z")
    assert result["data"]["virtual_machines"][0]["name"] == "fixture"


def test_category_refresh_failure_keeps_last_success_as_stale(monkeypatch):
    canonical._CANONICAL_CACHE.clear()
    payloads = iter([
        common._status_data({"hostname": "host-a"}, "available"),
        common._status_data({"error": "fixture failure"}, "unavailable"),
    ])
    monkeypatch.setitem(canonical.COLLECTORS, "system", lambda: next(payloads))
    first = canonical._canonical_collect("system")
    canonical._CANONICAL_CACHE["system"]["last_attempt"] -= agent_config.CATEGORY_REFRESH_SECONDS + 1

    second = canonical._canonical_collect("system")

    assert first["status"]["state"] == "available"
    assert second["status"]["state"] == "stale"
    assert second["data"]["hostname"] == "host-a"


def test_a_clock_stepped_back_neither_freezes_data_nor_labels_it_fresh(monkeypatch):
    canonical._CANONICAL_CACHE.clear()
    monkeypatch.setitem(canonical.COLLECTORS, "system", lambda: common._status_data({"hostname": "host-a"}, "available"))
    canonical._ensure_category_task("system").result()
    real_now, real_monotonic = canonical.datetime.now, time.monotonic
    later = agent_config.CATEGORY_REFRESH_SECONDS * 3 + 1

    class SteppedBack(canonical.datetime):
        @classmethod
        def now(cls, tz=None):
            return real_now(tz) - timedelta(hours=1)  # NTP stepped the wall clock back an hour

    monkeypatch.setattr(canonical, "datetime", SteppedBack)
    monkeypatch.setattr(canonical.time, "monotonic", lambda: real_monotonic() + later)

    assert canonical._canonical_envelope("system")["status"]["state"] == "stale"
    assert canonical._ensure_category_task("system") is not None  # a refresh starts


def test_aggregate_snapshot_returns_all_canonical_categories(monkeypatch):
    canonical._CANONICAL_CACHE.clear()
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "")
    for category in agent_config.CATEGORIES:
        monkeypatch.setitem(
            canonical.COLLECTORS,
            category,
            lambda category=category: common._status_data({"category_source": category}, "available"),
        )

    result = telemetry.canonical_snapshot(None)

    assert set(result["categories"]) == set(agent_config.CANONICAL_CATEGORIES)
    assert result["categories"]["virtual_machines"]["data"]["category_source"] == "vms"


def test_aggregate_snapshot_isolates_one_category_failure(monkeypatch):
    canonical._CANONICAL_CACHE.clear()
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "")
    for category in agent_config.CATEGORIES:
        if category == "network":
            monkeypatch.setitem(canonical.COLLECTORS, category, lambda: (_ for _ in ()).throw(RuntimeError("fixture failure")))
        else:
            monkeypatch.setitem(
                canonical.COLLECTORS,
                category,
                lambda category=category: common._status_data({"category_source": category}, "available"),
            )

    result = telemetry.canonical_snapshot(None)

    assert result["categories"]["network"]["status"]["state"] == "unavailable"
    assert result["categories"]["system"]["status"]["state"] == "available"


def test_aggregate_snapshot_uses_one_global_timeout_budget(monkeypatch):
    canonical._CANONICAL_CACHE.clear()
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "")
    monkeypatch.setattr(agent_config, "CATEGORY_TIMEOUT_SECONDS", 0.05)

    def slow_collector():
        time.sleep(0.25)
        return common._status_data({"slow": True}, "available")

    for category in agent_config.CATEGORIES:
        monkeypatch.setitem(canonical.COLLECTORS, category, slow_collector)
    started = time.monotonic()

    result = telemetry.canonical_snapshot(None)
    elapsed = time.monotonic() - started

    for entry in canonical._CANONICAL_CACHE.values():
        future = entry.get("future")
        if future is not None:
            future.result(timeout=1)
    assert elapsed < 0.2
    assert len(result["categories"]) == len(agent_config.CANONICAL_CATEGORIES)


def test_connections_keep_total_count_when_socket_rows_are_capped(monkeypatch):
    socket_row = "0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 100 0 123"
    monkeypatch.setattr(connections, "_MAX_SOCKETS", 1)
    monkeypatch.setattr(connections, "_host_net_lines", lambda name: iter(["header", socket_row, socket_row] if name == "tcp" else ["header"]))
    monkeypatch.setattr(connections, "_socket_inode_owners", lambda _wanted: ({}, 0))

    result = connections.collect_connections()

    assert result["data"]["count"] == 2
    assert result["data"]["truncated"] is True
    assert len(result["data"]["sockets"]) == 1
    assert result["data"]["states"] == {"LISTEN": 2}  # counted past the row limit


def test_a_host_with_tens_of_thousands_of_sockets_counts_them_all(monkeypatch, tmp_path):
    (tmp_path / "1/net").mkdir(parents=True)
    row = "   0: 0100007F:0016 0100007F:9C40 06 00000000:00000000 03:00000ABC 00000000     0        0 0 3 0000000000000000"
    (tmp_path / "1/net/tcp").write_text("  sl  local_address rem_address   st\n" + "\n".join([row] * 40_000) + "\n")
    for empty in ("tcp6", "udp", "udp6"):
        (tmp_path / "1/net" / empty).write_text("  sl  local_address rem_address   st\n")
    monkeypatch.setattr(agent_config, "HOST_PROC", tmp_path)
    monkeypatch.setattr(connections, "_socket_inode_owners", lambda _wanted: ({}, 0))

    result = connections.collect_connections()

    assert result["data"]["count"] == 40_000 and result["data"]["states"]["TIME_WAIT"] == 40_000


@pytest.mark.linux_only
def test_socket_owners_are_found_and_refused_reads_are_counted(monkeypatch, tmp_path):
    fd_dir = tmp_path / "4242" / "fd"
    fd_dir.mkdir(parents=True)
    (fd_dir / "3").symlink_to("socket:[999]")
    monkeypatch.setattr(agent_config, "HOST_PROC", tmp_path)

    assert connections._socket_inode_owners({"999"}) == ({"999": 4242}, 0)

    def refuse(path):
        raise PermissionError(13, "Permission denied", path)
    monkeypatch.setattr(connections.os, "readlink", refuse)  # rootless Docker: the links cannot be read
    owners, denied = connections._socket_inode_owners({"999"})
    assert owners == {} and denied >= 1


def test_canonical_logs_disclose_redaction(monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "")
    monkeypatch.setattr(telemetry, "collect_logs", lambda _since, _limit, redact=True: {
        "status": "available",
        "data": {"events": [{
            "event_id": "event-1", "timestamp": "2026-11-16T12:00:00+00:00",
            "timestamp_epoch": 1794830400.0, "source": "fixture", "severity": "info",
            "service": "test", "pid": 42, "message": "hello", "fields": {}, "parser": "plain",
        }], "next_since": 1794830400.0},
    })

    result = telemetry.canonical_logs(
        since_cursor=None, limit=1, service=None, severity=None, contains=None,
        pid=None, source=None, since=None, until=None, x_palantir_agent_token=None,
    )

    assert result["data"]["redaction_applied"] is True
    assert "timestamp_epoch" not in result["data"]["events"][0]


def test_canonical_logs_allow_unredacted_mode_only_when_explicit(monkeypatch):
    seen = {}
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "")
    monkeypatch.setattr(agent_config, "UNREDACTED_LOGS", True)
    monkeypatch.setattr(telemetry, "collect_logs", lambda _since, _limit, redact=True: (
        seen.update(redact=redact) or {"status": "available", "data": {"events": [], "next_since": 0}}
    ))

    result = telemetry.canonical_logs(
        since_cursor=None, limit=1, service=None, severity=None, contains=None,
        pid=None, source=None, since=None, until=None, x_palantir_agent_token=None,
    )

    assert seen["redact"] is False
    assert result["data"]["redaction_applied"] is False


def test_action_guard_can_be_disabled_without_weakening_legacy_guard(monkeypatch):
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", False)
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured")

    with pytest.raises(HTTPException) as error:
        auth._guard_actions("configured")

    assert error.value.status_code == 403
    with pytest.raises(HTTPException) as legacy_action_error:
        actions.start_container("container-a", "configured")
    assert legacy_action_error.value.status_code == 403


def test_file_log_parser_keeps_redaction_default_and_supports_explicit_opt_in():
    raw = '{"message":"password=hunter2","token":"secret-value"}'

    redacted = logs_collector._parse_file_log(raw, "/tmp/app.log", 12, 0)
    unredacted = logs_collector._parse_file_log(raw, "/tmp/app.log", 12, 0, redact=False)

    assert "hunter2" not in redacted["message"]
    assert redacted["fields"]["token"] == "[REDACTED]"
    assert "hunter2" in unredacted["message"]
    assert unredacted["fields"]["token"] == "secret-value"


def test_canonical_http_smoke_returns_all_contract_endpoints(monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "")
    with TestClient(app) as client:
        health = client.get("/v1/health")
        capabilities = client.get("/v1/capabilities")
        snapshot = client.get("/v1/snapshot")
        system = client.get("/v1/snapshot/system")

    assert health.status_code == capabilities.status_code == snapshot.status_code == system.status_code == 200
    assert health.json()["uptime_seconds"] >= 0
    assert isinstance(capabilities.json()["capabilities"], list)
    assert set(snapshot.json()["categories"]) == set(agent_config.CANONICAL_CATEGORIES)
    for category, envelope in snapshot.json()["categories"].items():
        assert envelope["category"] == category
        assert envelope["schema_version"] == "1.0"
        assert set(envelope["status"]) == {"state", "reason", "source", "last_success", "last_attempt"}
    assert system.json()["category"] == "system"


def test_canonical_action_routes_validate_and_delegate_with_auth(monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    monkeypatch.setattr(actions, "start_container", lambda container_id, token: {"container_id": container_id})

    result = actions.canonical_container_action(
        "container-a", {"action": "start"}, "configured-token", "test-user",
    )

    assert result["success"] is True
    assert result["result"]["container_id"] == "container-a"
    with pytest.raises(HTTPException) as error:
        actions.canonical_vm_action("vm-a", {"action": "stop", "force": "yes"}, "configured-token", None)
    assert error.value.status_code == 400


def test_canonical_pcap_routes_keep_auth_and_trigger_metadata(monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(capture._PCAP_MANAGER, "snapshot", lambda trigger_type="manual", window_seconds=None: {
        "snapshot_id": "a" * 32, "files": [], "trigger_type": trigger_type,
    })

    result = capture.canonical_capture_snapshot("alert", "configured-token")
    status = capture.canonical_capture_status("configured-token")

    assert result["trigger_type"] == "alert"
    assert result["schema_version"] == "1.0"
    assert status["status"]["dropped_files"] >= 0
    with pytest.raises(HTTPException) as error:
        capture.canonical_capture_status(None)
    assert error.value.status_code == 403


def test_process_termination_checks_identity_before_signaling(monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)

    class Process:
        def __init__(self, _pid):
            self.signals = []

        def name(self):
            return "fixture-process"

        def create_time(self):
            return 1234.0

        def cmdline(self):
            return ["fixture-process", "--safe"]

        def send_signal(self, value):
            self.signals.append(value)

    process = Process(9000)
    monkeypatch.setattr(psutil, "Process", lambda _pid: process)
    with pytest.raises(HTTPException) as mismatch:
        actions.canonical_terminate_process(
            9000, {"expected_process_name": "different-process", "expected_start_time": 1234.0}, "configured-token", None,
        )
    assert mismatch.value.status_code == 409
    assert process.signals == []

    with pytest.raises(HTTPException) as stale:
        actions.canonical_terminate_process(9000, {"expected_start_time": 1234.0 + 60}, "configured-token", None)
    assert stale.value.status_code == 409 and process.signals == []

    with pytest.raises(HTTPException) as unchecked:
        actions.canonical_terminate_process(9000, {"expected_process_name": "fixture-process"}, "configured-token", None)
    assert unchecked.value.status_code == 400 and unchecked.value.detail["code"] == "missing_start_time"
    assert process.signals == []

    result = actions.canonical_terminate_process(
        9000,
        {"signal": "SIGTERM", "expected_process_name": "fixture-process", "expected_start_time": 1234.0},
        "configured-token",
        None,
    )
    assert result["success"] is True
    assert process.signals == [signal.SIGTERM]


@pytest.mark.linux_only
def test_terminate_tree_signals_descendants_deepest_first_and_never_the_agent(monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    sent = []

    class Process:
        def __init__(self, pid, children=()):
            self.pid, self._children = pid, list(children)

        def name(self):
            return "fixture-process"

        def create_time(self):
            return 1234.0

        def cmdline(self):
            return ["fixture-process"]

        def children(self, recursive=False):
            return self._children

        def send_signal(self, value):
            sent.append((self.pid, value))

    parent = Process(9000, [Process(9001), Process(9002)])  # psutil lists children before grandchildren
    monkeypatch.setattr(psutil, "Process", lambda _pid: parent)
    result = actions.canonical_terminate_process(
        9000, {"signal": "SIGKILL", "tree": True, "expected_start_time": 1234.0}, "configured-token", None)
    assert result["descendants_signaled"] == 2
    assert sent == [(9002, signal.SIGKILL), (9001, signal.SIGKILL), (9000, signal.SIGKILL)]

    sent.clear()
    parent._children = [Process(os.getpid())]
    with pytest.raises(HTTPException) as protected:
        actions.canonical_terminate_process(9000, {"tree": True, "expected_start_time": 1234.0}, "configured-token", None)
    assert protected.value.status_code == 400 and sent == []


def test_process_rows_carry_parent_and_the_ancestors_of_listed_processes(monkeypatch):
    from collectors import processes

    class Proc:
        def __init__(self, pid, ppid, rss):
            self.info = {"pid": pid, "ppid": ppid, "name": f"p{pid}", "status": "sleeping",
                         "memory_info": type("M", (), {"rss": rss})(), "num_threads": 1, "username": "root",
                         "uids": type("U", (), {"effective": 0 if pid == 1 else 1000})(),
                         "create_time": 1.0, "cpu_times": None, "cmdline": [f"p{pid}"]}

    # 1 -> 50 -> 60 -> 900 (biggest); 100 small processes push 1, 50 and 60 out of the top 100
    procs = [Proc(1, 0, 1), Proc(50, 1, 1), Proc(60, 50, 1), Proc(900, 60, 10**9)]
    procs += [Proc(1000 + i, 1, 10**6) for i in range(100)]
    monkeypatch.setattr(processes.psutil, "process_iter", lambda attrs: procs)
    top = {row["pid"]: row for row in processes.collect_processes()["data"]["top_by_rss"]}
    assert {1, 50, 60, 900} <= set(top)
    assert top[900]["ppid"] == 60 and top[1]["elevated"] is True and top[900]["elevated"] is False


def test_vbox_memory_parser_accepts_numbers_and_rejects_the_rest():
    assert vms._finite("2048") == 2048.0
    assert vms._finite(None) is None
    assert vms._finite("n/a") is None
    assert vms._finite("inf") is None


def _fake_virtualbox(monkeypatch, state):
    """Fake a VirtualBox host whose only VM is `vm-a` in power `state`; record CLI calls."""
    calls = []

    def run(argv, timeout=30):
        calls.append(argv[1:])
        if argv[1] == "showvminfo":
            known = argv[2] == "vm-a"
            return actions.subprocess.CompletedProcess(argv, 0 if known else 1, f'VMState="{state}"\n' if known else "", "" if known else "Could not find a registered machine")
        return actions.subprocess.CompletedProcess(argv, 1 if argv[1] == "controlvm" and state == "stuck" else 0, "", "VBOX_E_INVALID_VM_STATE")

    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "t")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    monkeypatch.setattr(agent_config, "PROXMOX_API_URL", "")
    monkeypatch.setattr(actions.shutil, "which", lambda name: "/usr/bin/VBoxManage" if name == "VBoxManage" else None)
    monkeypatch.setattr(actions, "_run", run)
    return calls


def test_vm_actions_are_idempotent_for_the_current_power_state(monkeypatch):
    calls = _fake_virtualbox(monkeypatch, "poweroff")
    assert actions.stop_vm("vm-a", False, "t")["status"] == "already_stopped"
    with pytest.raises(HTTPException) as restart_error:
        actions.restart_vm("vm-a", False, "t")
    assert restart_error.value.status_code == 409
    assert actions.start_vm("vm-a", "t")["action"] == "start"
    assert ["startvm", "vm-a", "--type", "headless"] in calls

    calls = _fake_virtualbox(monkeypatch, "running")
    assert actions.start_vm("vm-a", "t")["status"] == "already_running"
    assert not any(call[0] == "startvm" for call in calls)
    assert actions.stop_vm("vm-a", True, "t")["action"] == "poweroff"


def test_vm_action_failures_surface_hypervisor_error_and_unknown_vm_is_404(monkeypatch):
    _fake_virtualbox(monkeypatch, "stuck")
    with pytest.raises(HTTPException) as failure:
        actions.stop_vm("vm-a", False, "t")
    assert failure.value.status_code == 500 and "VBOX_E_INVALID_VM_STATE" in failure.value.detail

    with pytest.raises(HTTPException) as missing:
        actions.canonical_vm_action("vm-b", {"action": "start"}, "t", None)
    assert missing.value.status_code == 404
    assert missing.value.detail["code"] == "not_found"


@pytest.mark.linux_only
def test_firewall_rules_are_read_without_nsenter_when_already_in_the_host_network(monkeypatch, tmp_path):
    (tmp_path / "1/ns").mkdir(parents=True)
    (tmp_path / "1/ns/net").symlink_to("/proc/self/ns/net")  # --net=host: the same namespace
    monkeypatch.setattr(agent_config, "HOST_PROC", tmp_path)
    monkeypatch.setattr(network.shutil, "which", lambda name: f"/usr/sbin/{name}")
    commands = []

    def run(command, **_kwargs):
        commands.append(command)
        return type("Done", (), {"returncode": 0, "stdout": '{"nftables": []}', "stderr": ""})()

    monkeypatch.setattr(network.subprocess, "run", run)

    assert network._firewall_state_uncached()["status"] == "available"
    assert commands == [["/usr/sbin/nft", "-j", "list", "ruleset"]]


def test_a_category_is_reused_for_less_than_the_masters_fastest_poll():
    assert agent_config.CATEGORY_REFRESH_SECONDS <= 10


# --- things a remote click must never be able to stop: the collector, the machine's own plumbing, PALANTIR itself --------

class _Proc:
    def __init__(self, name, ppid=500):
        self._name, self._ppid = name, ppid
        self.signals = []

    def name(self):
        return self._name

    def ppid(self):
        return self._ppid

    def create_time(self):
        return 1234.0

    def cmdline(self):
        return [self._name]

    def send_signal(self, value):
        self.signals.append(value)


def _terminate(pid, signal_name="SIGTERM"):
    return actions.canonical_terminate_process(
        pid, {"signal": signal_name, "expected_start_time": 1234.0}, "configured-token", None)


def test_the_unchecked_legacy_kill_route_is_gone(monkeypatch):
    monkeypatch.setattr(os, "kill", lambda *_: pytest.fail("signalled"))
    assert TestClient(app).post("/api/v1/processes/4321/kill").status_code == 404


@pytest.mark.parametrize("name,ppid", [("dockerd", 1), ("containerd", 1), ("sshd", 1)])
def test_a_host_s_own_plumbing_is_refused(monkeypatch, name, ppid):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    process = _Proc(name, ppid)
    monkeypatch.setattr(psutil, "Process", lambda _pid: process)
    with pytest.raises(HTTPException) as refused:
        _terminate(4321)
    assert refused.value.status_code == 400 and "protected" in str(refused.value.detail).lower()
    assert process.signals == []


def test_one_login_session_of_sshd_is_not_the_listener_and_can_be_ended(monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    process = _Proc("sshd", ppid=900)
    monkeypatch.setattr(psutil, "Process", lambda _pid: process)
    assert _terminate(4321)["success"] is True and process.signals


def test_the_collector_and_everything_above_it_cannot_be_killed(monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    ancestor = psutil.Process(os.getpid()).parents()[0].pid if psutil.Process(os.getpid()).parents() else None
    if ancestor is None or ancestor <= 1:
        pytest.skip("no ancestor above PID 1 here")
    monkeypatch.setattr(psutil.Process, "send_signal", lambda *_: pytest.fail("an ancestor was signalled"))
    with pytest.raises(HTTPException) as refused:
        actions.canonical_terminate_process(
            ancestor, {"signal": "SIGKILL", "expected_start_time": psutil.Process(ancestor).create_time()}, "configured-token", None)
    assert refused.value.status_code == 400


@pytest.mark.parametrize("name", ["/palantir-collector", "/palantir-backend", "/palantir-postgres"])
@pytest.mark.parametrize("route", ["stop_container", "restart_container"])
def test_palantir_s_own_containers_cannot_be_stopped_or_restarted_from_the_ui(monkeypatch, name, route):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    monkeypatch.setattr(agent_config.DOCKER_SOCKET.__class__, "exists", lambda self: True, raising=False)
    monkeypatch.setattr(agent_config.DOCKER_SOCKET.__class__, "is_socket", lambda self: True, raising=False)
    calls = []

    def fake(_sock, path, timeout=3.0, method="GET"):
        calls.append((method, path))
        return (200, json.dumps({"Name": name}).encode()) if path.endswith("/json") else (204, b"")

    monkeypatch.setattr(actions, "_unix_request", fake)
    with pytest.raises(HTTPException) as refused:
        getattr(actions, route)("abc123", 10, "configured-token")
    assert refused.value.status_code == 400 and not [c for c in calls if c[0] == "POST"]


def test_terminate_tree_never_takes_a_protected_descendant(monkeypatch):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    sent = []

    class Process:
        def __init__(self, pid, name="fixture-process", children=()):
            self.pid, self._name, self._children = pid, name, list(children)

        def name(self):
            return self._name

        def ppid(self):
            return 1

        def create_time(self):
            return 1234.0

        def cmdline(self):
            return [self._name]

        def children(self, recursive=False):
            return self._children

        def send_signal(self, value):
            sent.append(self.pid)

    for protected_name in ("dockerd", "sshd"):
        child = Process(9001, protected_name)
        table = {9000: Process(9000, children=[child]), 9001: child}
        monkeypatch.setattr(psutil, "Process", table.__getitem__)
        with pytest.raises(HTTPException) as refused:
            actions.canonical_terminate_process(9000, {"tree": True, "expected_start_time": 1234.0}, "configured-token", None)
        assert refused.value.status_code == 400 and sent == []


@pytest.mark.parametrize("identifier", ["--help", "-c", ".", ".."])
def test_container_and_vm_ids_cannot_be_options_or_dot_segments(monkeypatch, identifier):
    monkeypatch.setattr(agent_config, "AGENT_TOKEN", "configured-token")
    monkeypatch.setattr(agent_config, "ACTIONS_ENABLED", True)
    monkeypatch.setattr(actions, "_local_hypervisor_vm", lambda _target: pytest.fail("reached the hypervisor CLI"))
    monkeypatch.setattr(actions, "_unix_request", lambda *a, **k: pytest.fail("reached the Docker socket"))
    monkeypatch.setattr(type(agent_config.DOCKER_SOCKET), "exists", lambda _p: True)
    monkeypatch.setattr(type(agent_config.DOCKER_SOCKET), "is_socket", lambda _p: True)
    calls = [
        lambda: actions.stop_vm(identifier, False, "configured-token"),
        lambda: actions.stop_container(identifier, 10, "configured-token"),
        lambda: actions.start_container(identifier, "configured-token"),
        lambda: actions.restart_container(identifier, 10, "configured-token"),
        lambda: actions.get_container_logs(identifier, 10, "configured-token"),
    ]
    for call in calls:
        with pytest.raises(HTTPException) as refused:
            call()
        assert refused.value.status_code == 400
