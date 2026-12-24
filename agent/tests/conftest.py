"""Which tests run where.

Most tests fake a Linux host (its /proc, its processes) and check logic that runs anywhere, so they are run with
Linux behaviour even on Windows. A test of Windows behaviour asks for it with its own `windows` fixture. A test that
needs a real Linux feature (symlinks, file modes, /proc/self) is marked `linux_only`.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402


def pytest_configure(config):
    config.addinivalue_line("markers", "linux_only: needs a real Linux feature")


def pytest_collection_modifyitems(config, items):
    if sys.platform.startswith("linux"):
        return
    skip = pytest.mark.skip(reason="needs a real Linux feature")
    for item in items:
        if "linux_only" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _linux_behaviour(monkeypatch):
    monkeypatch.setattr(agent_config, "WINDOWS", False)
