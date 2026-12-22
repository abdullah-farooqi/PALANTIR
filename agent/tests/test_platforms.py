import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402
import canonical  # noqa: E402
import platforms  # noqa: E402


@pytest.mark.parametrize("reported, expected", [
    ("linux", "linux"), ("win32", "windows"), ("cygwin", "windows"), ("darwin", "macos"), ("freebsd14", "freebsd14"),
])
def test_detect_names_the_operating_system(monkeypatch, reported, expected):
    monkeypatch.setattr(sys, "platform", reported)
    assert platforms.detect() == expected


def test_linux_has_every_category():
    chosen = platforms.select("linux")
    assert chosen.name == "linux"
    assert set(chosen.collectors) == set(agent_config.CATEGORIES)


def test_a_registered_platform_brings_its_own_collectors(monkeypatch):
    table = {category: (lambda: {"status": "available", "data": {}}) for category in agent_config.CATEGORIES}
    monkeypatch.setitem(platforms._LOADERS, "fakeos", lambda: table)
    chosen = platforms.select("fakeos")
    assert chosen.name == "fakeos"
    assert chosen.collectors == table
    assert chosen.source == "fakeos-host-collector"
    assert chosen.title == "PALANTIR Fakeos Host Collector"


def test_each_selection_gets_its_own_table():
    # canonical.COLLECTORS is changed by tests and must never leak into the next selection.
    first = platforms.select("linux").collectors
    first["system"] = None
    assert platforms.select("linux").collectors["system"] is not None


@pytest.mark.parametrize("reported", ["win32", "darwin", "sunos5"])
def test_a_platform_without_collectors_falls_back_to_linux_instead_of_failing(monkeypatch, reported):
    monkeypatch.setattr(sys, "platform", reported)
    chosen = platforms.select()
    assert chosen.name == "linux"
    assert set(chosen.collectors) == set(agent_config.CATEGORIES)


def test_the_canonical_layer_reads_the_selected_platform():
    assert canonical.COLLECTORS.keys() == platforms.select("linux").collectors.keys()
    canonical._CANONICAL_CACHE.clear()
    envelope = canonical._canonical_collect("system")
    assert envelope["status"]["source"] == canonical.PLATFORM.source == "linux-host-collector"
