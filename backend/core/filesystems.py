"""Which filesystem a host runs from: the one the Disk figure and the root-disk alert are about."""
from __future__ import annotations

from typing import Any, Iterable

# Linux and macOS have "/". The Windows collector reports drive letters, and Windows is installed on C:.
# shortcut: a Windows installed on another letter has no root figure (the fullest-disk alert still covers it);
# have the collector mark its system drive if that ever matters.
_ROOT_MOUNTPOINTS = ("/", "C:\\")


def root_filesystem(filesystems: Iterable[Any]) -> dict | None:
    """The row of the host's root disk, or None when the host reported none."""
    rows = [item for item in filesystems if isinstance(item, dict)]
    for mountpoint in _ROOT_MOUNTPOINTS:
        for item in rows:
            if item.get("mountpoint") == mountpoint:
                return item
    return None
