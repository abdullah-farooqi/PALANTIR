"""Service managers beyond systemd: detection and listing from fixture folders shaped like real hosts.

The OpenRC layout (/run/openrc/<state>/<name> links, /etc/runlevels/<level>/<name>) was copied from a real Alpine 3.25 host."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import agent_config
from collectors import init_systems, services


@pytest.fixture
def host(tmp_path, monkeypatch):
    (tmp_path / "proc/1").mkdir(parents=True)
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path)
    monkeypatch.setattr(agent_config, "HOST_PROC", tmp_path / "proc")
    return tmp_path


def _pid1(host: Path, name: str) -> None:
    (host / "proc/1/comm").write_text(name + "\n")


def _openrc(host: Path, started=(), stopped=(), failed=(), starting=(), stopping=(), inactive=(), runlevel="default") -> None:
    for state, names in (("started", started), ("failed", failed), ("starting", starting), ("stopping", stopping), ("inactive", inactive)):
        (host / "run/openrc" / state).mkdir(parents=True, exist_ok=True)
        for name in names:
            (host / "run/openrc" / state / name).symlink_to(f"/etc/init.d/{name}")
    (host / "etc/runlevels" / runlevel).mkdir(parents=True, exist_ok=True)
    for name in (*started, *stopped, *failed, *starting, *stopping, *inactive):
        (host / "etc/runlevels" / runlevel / name).symlink_to(f"/etc/init.d/{name}")


def _runit(host: Path, services_dir: str = "etc/service", **states: str) -> None:
    for name, stat in states.items():
        supervise = host / services_dir / name / "supervise"
        supervise.mkdir(parents=True)
        (supervise / "stat").write_text(stat + "\n")
        (supervise / "pid").write_text("4242\n" if stat == "run" else "")


def test_systemd_is_recognised_by_the_name_of_pid_1(host):
    _pid1(host, "systemd")

    assert init_systems.detect_manager() == "systemd"


def test_openrc_is_recognised_by_its_state_folder_because_pid_1_is_plain_init(host):
    _pid1(host, "init")
    _openrc(host, started=["sshd"])

    assert init_systems.detect_manager() == "openrc"


def test_runit_is_recognised_by_supervise_folders(host):
    _pid1(host, "runit")
    _runit(host, sshd="run")

    assert init_systems.detect_manager() == "runit"


def test_runit_under_var_service_is_recognised_too(host):
    _pid1(host, "runit")
    _runit(host, services_dir="var/service", sshd="run")

    assert init_systems.detect_manager() == "runit"


def test_a_host_with_only_init_scripts_is_sysv(host):
    _pid1(host, "init")
    (host / "etc/init.d").mkdir(parents=True)
    (host / "etc/init.d/cron").write_text("#!/bin/sh\n")

    assert init_systems.detect_manager() == "sysv"


def test_a_host_with_no_known_manager_is_none(host):
    _pid1(host, "init")

    assert init_systems.detect_manager() == "none"


def test_openrc_services_report_state_and_runlevel(host):
    _openrc(host, started=["sshd", "crond"], stopped=["killprocs"], failed=["chronyd"], starting=["networking"])

    rows = {row["unit"]: row for row in init_systems.list_openrc()}

    assert (rows["sshd"]["active"], rows["sshd"]["sub"]) == ("active", "started")
    assert (rows["killprocs"]["active"], rows["killprocs"]["sub"]) == ("inactive", "stopped")
    assert (rows["chronyd"]["active"], rows["chronyd"]["sub"]) == ("failed", "failed")
    assert (rows["networking"]["active"], rows["networking"]["sub"]) == ("activating", "starting")
    assert rows["sshd"]["description"] == "OpenRC service, runlevel default"
    assert set(rows["sshd"]) == {"unit", "load", "active", "sub", "description"}


def test_an_openrc_service_that_is_running_but_in_no_runlevel_is_still_listed(host):
    _openrc(host, started=["sysfs"])
    (host / "etc/runlevels/default/sysfs").unlink()

    rows = {row["unit"]: row for row in init_systems.list_openrc()}

    assert rows["sysfs"]["active"] == "active"
    assert rows["sysfs"]["description"] == "OpenRC service"


def test_runit_services_report_run_and_down(host):
    _runit(host, sshd="run", cron="down")

    rows = {row["unit"]: row for row in init_systems.list_runit()}

    assert (rows["sshd"]["active"], rows["sshd"]["sub"]) == ("active", "run")
    assert (rows["cron"]["active"], rows["cron"]["sub"]) == ("inactive", "down")


def test_a_runit_folder_without_supervise_is_not_a_service(host):
    (host / "etc/service/notes").mkdir(parents=True)

    assert init_systems.list_runit() == []


def test_sysv_status_lines_are_parsed():
    out = " [ + ]  cron\n [ - ]  nfs-common\n [ ? ]  hwclock.sh\n garbage line\n"

    rows = {row["unit"]: row for row in init_systems.parse_sysv_status(out)}

    assert [rows[n]["active"] for n in ("cron", "nfs-common", "hwclock.sh")] == ["active", "inactive", "unknown"]


def test_a_service_command_that_hangs_is_given_up_on(host, monkeypatch):
    _pid1(host, "init")
    (host / "etc/init.d").mkdir(parents=True)
    (host / "etc/init.d/cron").write_text("")
    monkeypatch.setattr(init_systems.shutil, "which", lambda name: "/usr/sbin/service")

    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 5)
    monkeypatch.setattr(init_systems.subprocess, "run", hang)

    result = services.collect_services()

    assert result["status"] == "unavailable"
    assert result["data"]["manager"] == "sysv"


def test_collect_services_on_openrc_returns_the_existing_shape(host):
    _pid1(host, "init")
    _openrc(host, started=["sshd"], stopped=["killprocs"])

    result = services.collect_services()

    assert result["status"] == "available"
    assert result["data"]["manager"] == "openrc"
    assert {row["unit"] for row in result["data"]["services"]} == {"sshd", "killprocs"}


def test_collect_services_on_a_host_with_no_manager_says_why(host):
    _pid1(host, "init")

    result = services.collect_services()

    assert result["status"] == "unsupported"
    assert result["data"]["manager"] == "none"
    assert result["data"]["services"] == []
    assert "no supported service manager" in result["data"]["reason"].lower()


def test_collect_services_on_sysv_is_partial(host, monkeypatch):
    _pid1(host, "init")
    (host / "etc/init.d").mkdir(parents=True)
    (host / "etc/init.d/cron").write_text("")
    monkeypatch.setattr(init_systems.shutil, "which", lambda name: "/usr/sbin/service")
    monkeypatch.setattr(init_systems.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a[0], 0, " [ + ]  cron\n", ""))

    result = services.collect_services()

    assert (result["status"], result["data"]["manager"]) == ("partial", "sysv")
    assert result["data"]["services"][0]["unit"] == "cron"
