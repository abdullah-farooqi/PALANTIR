"""Which operating system the collector reads, and which collectors that means.

Named `platforms`, not `platform`: the agent runs with this folder on the import path, and a `platform`
package here would hide the standard library module of that name. A new operating system adds one module
that builds its table and one entry in `_LOADERS`; nothing else changes.
"""

from __future__ import annotations

import sys
from importlib import import_module
from typing import Any, Callable, NamedTuple

CollectorTable = dict[str, Callable[[], dict[str, Any]]]


class Platform(NamedTuple):
    name: str
    collectors: CollectorTable

    @property
    def source(self) -> str:
        """What `status.source` says in every category reply."""
        return f"{self.name}-host-collector"

    @property
    def title(self) -> str:
        return f"PALANTIR {self.name.title()} Host Collector"


def _linux() -> CollectorTable:
    return import_module("platforms.linux").build_collectors()


def _windows() -> CollectorTable:
    return import_module("platforms.windows").build_collectors()


# Loaders run on first use, so a host never imports another operating system's collectors.
_LOADERS: dict[str, Callable[[], CollectorTable]] = {"linux": _linux, "windows": _windows}


def detect() -> str:
    """The operating system this process runs on, by the names the master and the plans use."""
    reported = sys.platform
    if reported.startswith(("win", "cygwin")):
        return "windows"
    if reported == "darwin":
        return "macos"
    return "linux" if reported.startswith("linux") else reported


def select(name: str | None = None) -> Platform:
    """The platform named, or the detected one. Without collectors of its own it falls back to Linux, as
    before, and says so in its name: a macOS host must not report `macos-host-collector` for Linux code."""
    wanted = name or detect()
    loader = _LOADERS.get(wanted)
    if loader is None:
        wanted, loader = "linux", _LOADERS["linux"]
    return Platform(wanted, loader())
