"""Readers for Windows. Importable everywhere: winreg is only touched when a value is read."""

from __future__ import annotations

import socket

_CRYPTOGRAPHY_KEY = r"SOFTWARE\Microsoft\Cryptography"


def _registry_value(path: str, name: str) -> object | None:
    """One value under HKEY_LOCAL_MACHINE (the 64-bit view), or None when it is not there or cannot be read."""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return winreg.QueryValueEx(key, name)[0]
    except (ImportError, OSError):
        return None


def machine_id() -> str | None:
    """Windows' own installation id. The network card's address, the other candidate, changes with adapters."""
    value = str(_registry_value(_CRYPTOGRAPHY_KEY, "MachineGuid") or "").strip().lower()
    return value if 16 <= len(value) <= 128 else None


def hostname() -> str:
    return socket.gethostname()
