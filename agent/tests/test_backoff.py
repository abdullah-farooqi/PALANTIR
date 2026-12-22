import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402
import canonical  # noqa: E402
import capabilities  # noqa: E402
import common  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_caches(monkeypatch):
    monkeypatch.setattr(canonical, "_CANONICAL_CACHE", {})
    # The real firewall probe has its own cache; filling it here would leak a host-dependent answer into other tests.
    monkeypatch.setattr(capabilities, "_firewall_state", lambda: {"status": "unavailable", "reason": "stubbed"})
    capabilities.clear_cache()
    yield
    capabilities.clear_cache()


def _fail(*_args):
    raise RuntimeError("daemon is down")


def _run_cycle(category):
    """One refresh the way the scheduler runs it, with the wait skipped so cycles can follow each other."""
    entry = canonical._CANONICAL_CACHE.get(category)
    if entry is not None:
        entry["last_attempt"] = None
    canonical._ensure_category_task(category).result(timeout=5)


@pytest.mark.parametrize("misses, expected", [(0, 5), (1, 10), (2, 20), (3, 40), (6, 300), (50, 300)])
def test_the_wait_doubles_with_each_miss_up_to_a_cap(monkeypatch, misses, expected):
    monkeypatch.setattr(agent_config, "CATEGORY_REFRESH_SECONDS", 5.0)
    monkeypatch.setattr(agent_config, "CATEGORY_BACKOFF_MAX_SECONDS", 300.0)

    assert canonical._refresh_interval({"misses": misses}) == expected


def test_a_cap_below_the_refresh_never_shortens_the_normal_wait(monkeypatch):
    monkeypatch.setattr(agent_config, "CATEGORY_REFRESH_SECONDS", 60.0)
    monkeypatch.setattr(agent_config, "CATEGORY_BACKOFF_MAX_SECONDS", 30.0)

    assert canonical._refresh_interval({"misses": 0}) == 60.0
    assert canonical._refresh_interval({"misses": 4}) == 60.0


@pytest.mark.parametrize("raises", [True, False])
def test_failures_and_unconfigured_sources_count_as_misses(monkeypatch, raises):
    fallback = lambda: common._status_data({"reason": "no docker"}, "not_configured")  # noqa: E731
    monkeypatch.setitem(canonical.COLLECTORS, "containers", _fail if raises else fallback)

    for _ in range(3):
        _run_cycle("containers")

    assert canonical._CANONICAL_CACHE["containers"]["misses"] == 3


def test_a_success_resets_the_wait(monkeypatch):
    monkeypatch.setitem(canonical.COLLECTORS, "containers", _fail)
    _run_cycle("containers")
    _run_cycle("containers")
    monkeypatch.setitem(canonical.COLLECTORS, "containers", lambda: common._status_data({"containers": []}, "available"))

    _run_cycle("containers")

    assert canonical._CANONICAL_CACHE["containers"]["misses"] == 0


def test_a_failing_category_is_not_asked_again_inside_its_longer_wait(monkeypatch):
    monkeypatch.setattr(agent_config, "CATEGORY_REFRESH_SECONDS", 5.0)
    monkeypatch.setitem(canonical.COLLECTORS, "containers", _fail)
    for _ in range(3):  # three misses: the wait is now 40 s
        _run_cycle("containers")
    entry = canonical._CANONICAL_CACHE["containers"]

    now = entry["last_attempt"] + 0.0
    monkeypatch.setattr(canonical.time, "monotonic", lambda: now + 30)
    assert canonical._ensure_category_task("containers") is None

    monkeypatch.setattr(canonical.time, "monotonic", lambda: now + 41)
    assert canonical._ensure_category_task("containers") is not None


def test_a_healthy_category_still_refreshes_every_few_seconds(monkeypatch):
    monkeypatch.setattr(agent_config, "CATEGORY_REFRESH_SECONDS", 5.0)
    monkeypatch.setitem(canonical.COLLECTORS, "containers", lambda: common._status_data({"containers": []}, "available"))
    _run_cycle("containers")
    now = canonical._CANONICAL_CACHE["containers"]["last_attempt"]

    monkeypatch.setattr(canonical.time, "monotonic", lambda: now + 6)

    assert canonical._ensure_category_task("containers") is not None


def test_capability_discovery_reuses_the_expensive_host_probe_within_its_window(monkeypatch):
    probes = []
    monkeypatch.setattr(capabilities, "_qemu_processes", lambda: probes.append(1) or [])

    capabilities.discover_capabilities()
    capabilities.discover_capabilities()

    assert len(probes) == 1


def test_capability_discovery_probes_again_after_the_window(monkeypatch):
    probes = []
    monkeypatch.setattr(capabilities, "_qemu_processes", lambda: probes.append(1) or [])
    clock = {"now": 1000.0}
    monkeypatch.setattr(capabilities.time, "monotonic", lambda: clock["now"])

    capabilities.discover_capabilities()
    clock["now"] += capabilities._HOST_PROBE_TTL_SECONDS + 1
    capabilities.discover_capabilities()

    assert len(probes) == 2


def test_capture_and_cpu_state_are_never_served_from_the_window(monkeypatch):
    states = iter([False, True])
    monkeypatch.setattr(capabilities._PCAP_MANAGER, "status", lambda: {
        "running": next(states), "enabled": True, "interface": "eth0", "snaplen": 96, "coverage_seconds": 0, "last_error": None,
    })

    first = capabilities.discover_capabilities()["packet_capture"]["running"]
    second = capabilities.discover_capabilities()["packet_capture"]["running"]

    assert (first, second) == (False, True)
