"""Kernel readers. File contents are copied from a real Ubuntu 24.04 host; a missing file is "unsupported" with a reason, never zero."""
from __future__ import annotations

import subprocess

import pytest

import agent_config
from collectors import kernel_stats


@pytest.fixture
def proc(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_config, "HOST_PROC", tmp_path)
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path / "root")
    monkeypatch.setattr(kernel_stats, "_time_sync_cache", None)  # each test asks the host afresh
    return tmp_path


def _write(proc, relative: str, text: str) -> None:
    path = proc / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_pressure_reads_some_and_full_for_each_resource(proc):
    _write(proc, "pressure/cpu", "some avg10=0.00 avg60=0.10 avg300=0.09 total=621363634\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    _write(proc, "pressure/memory", "some avg10=1.50 avg60=0.00 avg300=0.00 total=17685161\nfull avg10=0.25 avg60=0.00 avg300=0.00 total=16991860\n")
    _write(proc, "pressure/io", "some avg10=0.00 avg60=0.00 avg300=0.00 total=99773027\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=89647793\n")

    result = kernel_stats.read_pressure()

    assert result["status"] == "available"
    assert result["cpu"]["some"] == {"avg10": 0.0, "avg60": 0.1, "avg300": 0.09, "total_us": 621363634}
    assert result["memory"]["some"]["avg10"] == 1.5 and result["memory"]["full"]["avg10"] == 0.25


def test_pressure_on_an_older_kernel_without_a_full_line_for_cpu(proc):
    _write(proc, "pressure/cpu", "some avg10=0.00 avg60=0.00 avg300=0.00 total=5\n")
    _write(proc, "pressure/memory", "some avg10=0.00 avg60=0.00 avg300=0.00 total=5\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=5\n")
    _write(proc, "pressure/io", "some avg10=0.00 avg60=0.00 avg300=0.00 total=5\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=5\n")

    result = kernel_stats.read_pressure()

    assert result["status"] == "available" and "full" not in result["cpu"]


def test_pressure_is_unsupported_without_the_files_and_says_why(proc):
    result = kernel_stats.read_pressure()

    assert result["status"] == "unsupported"
    assert "pressure" in result["reason"].lower()
    assert "cpu" not in result


def test_pressure_with_one_unreadable_resource_keeps_the_others(proc):
    _write(proc, "pressure/cpu", "some avg10=0.00 avg60=0.00 avg300=0.00 total=5\n")
    _write(proc, "pressure/memory", "garbage\n")

    result = kernel_stats.read_pressure()

    assert result["status"] == "partial" and "cpu" in result and "memory" not in result


def test_file_handles(proc):
    _write(proc, "sys/fs/file-nr", "17139\t0\t9223372036854775807\n")

    assert kernel_stats.read_file_handles() == {"status": "available", "allocated": 17139, "unused": 0, "max": 9223372036854775807}


def test_file_handles_unsupported_when_missing_or_garbled(proc):
    assert kernel_stats.read_file_handles()["status"] == "unsupported"
    _write(proc, "sys/fs/file-nr", "nonsense")
    assert kernel_stats.read_file_handles()["status"] == "unsupported"


def test_entropy(proc):
    _write(proc, "sys/kernel/random/entropy_avail", "256\n")

    assert kernel_stats.read_entropy() == {"status": "available", "bits": 256}


def test_entropy_unsupported_when_missing(proc):
    assert kernel_stats.read_entropy()["status"] == "unsupported"


def test_conntrack_reports_count_max_and_percent(proc):
    _write(proc, "sys/net/netfilter/nf_conntrack_count", "195\n")
    _write(proc, "sys/net/netfilter/nf_conntrack_max", "262144\n")

    result = kernel_stats.read_conntrack()

    assert (result["status"], result["count"], result["max"]) == ("available", 195, 262144)
    assert result["percent"] == pytest.approx(0.07, abs=0.01)


def test_conntrack_unsupported_when_the_module_is_not_loaded(proc):
    result = kernel_stats.read_conntrack()

    assert result["status"] == "unsupported" and "nf_conntrack" in result["reason"]


def test_conntrack_with_a_zero_max_has_no_percent(proc):
    _write(proc, "sys/net/netfilter/nf_conntrack_count", "5\n")
    _write(proc, "sys/net/netfilter/nf_conntrack_max", "0\n")

    assert kernel_stats.read_conntrack()["percent"] is None


def test_sockstat_reads_v4_and_v6(proc):
    _write(proc, "net/sockstat", "sockets: used 1521\nTCP: inuse 26 orphan 0 tw 5 alloc 234 mem 480\nUDP: inuse 30 mem 478\nUDPLITE: inuse 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n")
    _write(proc, "net/sockstat6", "TCP6: inuse 29\nUDP6: inuse 12\nUDPLITE6: inuse 0\nRAW6: inuse 1\nFRAG6: inuse 0 memory 0\n")

    result = kernel_stats.read_sockstat()

    assert result["status"] == "available"
    assert result["used"] == 1521
    assert result["tcp"] == {"inuse": 26, "orphan": 0, "time_wait": 5, "allocated": 234}
    assert result["udp_inuse"] == 30 and result["tcp6_inuse"] == 29 and result["udp6_inuse"] == 12


def test_sockstat_without_ipv6_still_reports_v4(proc):
    _write(proc, "net/sockstat", "sockets: used 10\nTCP: inuse 2 orphan 0 tw 0 alloc 3 mem 1\nUDP: inuse 1 mem 1\n")

    result = kernel_stats.read_sockstat()

    assert result["status"] == "available" and result["tcp6_inuse"] is None


def test_sockstat_unsupported_when_missing(proc):
    assert kernel_stats.read_sockstat()["status"] == "unsupported"


def test_time_sync_asks_the_host_once_a_minute_not_on_every_refresh(proc, monkeypatch):
    calls = []

    def run(*args, **kwargs):
        calls.append(args[0])
        return subprocess.CompletedProcess(args[0], 0, "NTP=yes\nNTPSynchronized=yes\n", "")

    clock = [1000.0]
    monkeypatch.setattr(kernel_stats.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(kernel_stats.shutil, "which", lambda name: "/usr/bin/timedatectl")
    monkeypatch.setattr(kernel_stats.subprocess, "run", run)

    first = kernel_stats.read_time_sync()
    clock[0] += 30
    second = kernel_stats.read_time_sync()
    clock[0] += 31
    kernel_stats.read_time_sync()

    assert len(calls) == 2 and first == second
    first["synchronized"] = False  # a caller changing its copy must not change the cached answer
    assert kernel_stats.read_time_sync()["synchronized"] is True


def test_time_sync_from_timedatectl(proc, monkeypatch):
    monkeypatch.setattr(kernel_stats.shutil, "which", lambda name: "/usr/bin/timedatectl")
    monkeypatch.setattr(kernel_stats.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a[0], 0, "NTP=yes\nNTPSynchronized=yes\n", ""))

    assert kernel_stats.read_time_sync() == {"status": "available", "synchronized": True, "ntp_enabled": True, "source": "timedatectl"}


def test_time_sync_reports_not_synchronized(proc, monkeypatch):
    monkeypatch.setattr(kernel_stats.shutil, "which", lambda name: "/usr/bin/timedatectl")
    monkeypatch.setattr(kernel_stats.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a[0], 0, "NTP=no\nNTPSynchronized=no\n", ""))

    result = kernel_stats.read_time_sync()

    assert result["synchronized"] is False and result["ntp_enabled"] is False


def test_time_sync_falls_back_to_the_timesyncd_marker_when_the_tool_is_missing(proc, monkeypatch):
    monkeypatch.setattr(kernel_stats.shutil, "which", lambda name: None)
    marker = agent_config.HOST_ROOT / "run/systemd/timesync/synchronized"
    marker.parent.mkdir(parents=True)
    marker.write_text("")

    result = kernel_stats.read_time_sync()

    assert (result["status"], result["synchronized"], result["source"]) == ("available", True, "systemd-timesyncd marker")


def test_time_sync_is_unsupported_with_no_tool_and_no_marker(proc, monkeypatch):
    monkeypatch.setattr(kernel_stats.shutil, "which", lambda name: None)

    result = kernel_stats.read_time_sync()

    assert result["status"] == "unsupported" and "timedatectl" in result["reason"]


def test_time_sync_gives_up_on_a_hanging_command(proc, monkeypatch):
    monkeypatch.setattr(kernel_stats.shutil, "which", lambda name: "/usr/bin/timedatectl")

    def hang(*a, **k):
        raise subprocess.TimeoutExpired(a[0], 5)
    monkeypatch.setattr(kernel_stats.subprocess, "run", hang)

    assert kernel_stats.read_time_sync()["status"] == "unsupported"


def test_a_host_with_none_of_the_files_still_reports_every_field_as_unsupported(proc, monkeypatch):
    monkeypatch.setattr(kernel_stats.shutil, "which", lambda name: None)

    system_stats, network_stats = kernel_stats.system_stats(), kernel_stats.network_stats()

    assert set(system_stats) == {"pressure", "file_handles", "entropy", "time_sync"}
    assert set(network_stats) == {"conntrack", "sockets"}
    assert {value["status"] for value in (*system_stats.values(), *network_stats.values())} == {"unsupported"}
