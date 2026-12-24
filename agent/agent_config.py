from __future__ import annotations

import ipaddress
import logging
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

import psutil

import platforms


WINDOWS = platforms.detect() == "windows"


APP_VERSION = os.getenv("APP_VERSION", "0.1.0")  # the image sets it from its build (git tag or commit)


SCHEMA_VERSION = "1.0"


logger = logging.getLogger("palantir.agent")


if WINDOWS:
    # There is no /proc, /sys or /etc here. Those paths would resolve to C:\proc and C:\etc, which any user can
    # create and fill with made-up data for a LocalSystem service to believe. "<" cannot be part of a file name.
    HOST_PROC = HOST_SYS = HOST_ROOT = HOST_LOG = Path("<not-on-windows>")
    STATE_DIR = Path(os.getenv("ProgramData", r"C:\ProgramData")) / "PALANTIR"
else:
    HOST_PROC = Path(os.getenv("HOST_PROC", "/host/proc" if Path("/host/proc").exists() else "/proc"))
    HOST_SYS = Path(os.getenv("HOST_SYS", "/host/sys" if Path("/host/sys").exists() else "/sys"))
    HOST_ROOT = Path(os.getenv("HOST_ROOT", "/host" if Path("/host").exists() else "/"))
    HOST_LOG = Path(os.getenv("HOST_LOG", str(HOST_ROOT / "var/log")))
    STATE_DIR = Path("/var/lib/palantir-agent")


def _agent_token() -> str:
    """This collector's key: from the environment, or from a file that the service settings only name."""
    value, path = os.getenv("PALANTIR_AGENT_TOKEN", ""), os.getenv("PALANTIR_AGENT_TOKEN_FILE", "")
    if value or not path:
        return value
    try:
        with open(path, encoding="utf-8-sig") as handle:
            return handle.readline(512).strip()
    except (OSError, UnicodeError):
        return ""  # no key: every guarded route refuses and streaming does not start


AGENT_TOKEN = _agent_token()


LOG_MIN_PRIORITY = int(os.getenv("LOG_MIN_PRIORITY", "7"))


LOG_LIMIT_MAX = int(os.getenv("LOG_LIMIT_MAX", "5000"))


APP_LOG_GLOBS = [item for item in os.getenv("APP_LOG_GLOBS", "" if WINDOWS else f"{HOST_LOG}/**/*.log").split(",") if item]


# The classic syslog files, read only where no journal carries the same lines (Alpine, minimal and older hosts).
# Names under HOST_LOG; set to an empty value to read none.
SYSLOG_FILE_NAMES = [item for item in os.getenv("SYSLOG_FILE_NAMES", "" if WINDOWS else "messages,syslog,secure,cron,maillog").split(",") if item]


# Docker's json-file logs (var/lib/docker/containers/*/*-json.log). Off by default: container output is noisy and
# may hold data the host's own logs do not. Kubernetes pod logs under HOST_LOG/pods need no switch.
CONTAINER_LOGS_ENABLED = os.getenv("CONTAINER_LOGS_ENABLED", "0") == "1"


def _first_socket(candidates: list[str], default: str) -> Path:
    """First candidate that is a live unix socket (blank candidates are skipped), else `default`."""
    for candidate in candidates:
        if candidate:
            path = Path(candidate)
            try:
                if path.exists() and path.is_socket():
                    return path
            except OSError:
                continue
    return Path(default)


def _rootless_docker_socket_candidates() -> list[str]:
    """Prefer the launching host user's rootless Docker socket when present."""
    user_ids: list[str] = []
    for key in ("HOST_UID", "SUDO_UID"):
        value = os.getenv(key, "")
        if value.isdigit() and value not in user_ids:
            user_ids.append(value)
    runtime_root = HOST_ROOT / "run/user"
    try:
        runtime_dirs = sorted(
            (path for path in runtime_root.iterdir() if path.name.isdigit()),
            key=lambda path: path.name,
        )
    except OSError:
        runtime_dirs = []
    user_ids.extend(path.name for path in runtime_dirs if path.name not in user_ids)
    return [str(runtime_root / user_id / "docker.sock") for user_id in user_ids]


# Docker and Podman (Podman exposes a Docker-compatible API), LXD / Incus, libvirt: first live socket wins.
DOCKER_SOCKET = _first_socket([
    os.getenv("DOCKER_SOCKET", ""), *_rootless_docker_socket_candidates(),
    "/host/run/docker.sock", "/host/var/run/docker.sock", "/var/run/docker.sock",
    "/run/docker.sock", "/host/run/podman/podman.sock", "/run/podman/podman.sock",
], "/host/run/docker.sock")


LXD_SOCKET = _first_socket([
    os.getenv("LXD_SOCKET", ""), "/host/var/lib/lxd/unix.socket", "/host/var/snap/lxd/common/lxd/unix.socket",
    "/host/run/lxd/unix.socket", "/host/var/lib/incus/unix.socket", "/host/run/incus/unix.socket",
], "/host/var/lib/lxd/unix.socket")


LIBVIRT_SOCKET = _first_socket([
    os.getenv("LIBVIRT_SOCKET", ""), "/host/run/libvirt/libvirt-sock", "/host/run/libvirt/virtqemud-sock",
    "/run/libvirt/libvirt-sock", "/run/libvirt/virtqemud-sock",
], "/host/run/libvirt/libvirt-sock")


ALLOW_ANONYMOUS_KILL = os.getenv("PALANTIR_ALLOW_ANON_KILL", "") == "1"


PROXMOX_INSECURE_TLS = os.getenv("PROXMOX_INSECURE_TLS", "") == "1"  # Proxmox ships a self-signed certificate


KUBERNETES_API_URL = os.getenv("KUBERNETES_API_URL", "").rstrip("/")


KUBERNETES_TOKEN = os.getenv("KUBERNETES_TOKEN", "")


KUBERNETES_CA_CERT = os.getenv("KUBERNETES_CA_CERT", "")


PROXMOX_API_URL = os.getenv("PROXMOX_API_URL", "").rstrip("/")


PROXMOX_API_TOKEN = os.getenv("PROXMOX_API_TOKEN", "")


PROXMOX_CA_CERT = os.getenv("PROXMOX_CA_CERT", "")


LOG_STATE = Path(os.getenv("LOG_STATE") or STATE_DIR / "log-offsets.json")


SENSITIVE_KEY = re.compile(r"password|passwd|token|secret|api[_-]?key|authorization|credential", re.IGNORECASE)


# Each pattern's first group is kept and what follows it is replaced. A value is a quoted string or one word.
_SECRET = r"""(?:"[^"\r\n]*"|'[^'\r\n]*'|["']?[^\s,;'"]+)"""  # the last: a quote that is never closed
_SECRET_NAME = r"(?:password|passwd|token|secret|api[_-]?key|authorization)"
SENSITIVE_VALUES = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    rf"""({_SECRET_NAME}["']?\s*[:=]\s*)(?:(?:bearer|basic)\s+)?{_SECRET}""",   # name=value, name: value, "name": "value"
    rf"""((?<![A-Za-z])pwd["']?\s*[:=]\s*)(?![/~$.]){_SECRET}""",                  # Pwd=value, but not the shell's PWD=/path
    rf"((?<![\w-])(?:--?|/)(?:password|passwd|pwd|token|secret|api[_-]?key|rp)\s+)(?!HTTP/){_SECRET}",   # -Password value, /rp value
    r"(<(?:password|passwd|pwd|secret|token)>)[^<]+",                               # task and settings XML
    r"""(\bcurl(?:\.exe)?\b[^\r\n]{0,300}?\s(?:-u|--user)\s+["']?[^\s:"']+:)[^\s"']+""",   # curl -u user:value
    r"""(\bnet1?(?:\.exe)?["']?\s+use\b[^\r\n]{0,300}?\s)(?![/*\\"])[^\s"]+(?=\s+/user:)""",    # bounded: see the test
    r"""(\bnet1?(?:\.exe)?["']?\s+use\b[^\r\n]{0,300}?\s/user:\S{1,200}\s+)(?![/*])[^\s"]+""",
    r"(\bnet1?(?:\.exe)?\s+user\s+[^\s/]+\s+)(?![/*])\S+",                         # net user name value
))


if HOST_PROC.exists():
    psutil.PROCFS_PATH = str(HOST_PROC)


CATEGORIES = ("system", "storage", "network", "services", "processes", "connections", "containers", "vms")


CANONICAL_CATEGORIES = (*CATEGORIES[:-1], "virtual_machines")


# --------------------------------------------------------------------------------------
# Sampling configuration (all optional environment variables)
# --------------------------------------------------------------------------------------
# CPU is sampled continuously (default every 1 s) from /proc/stat deltas.  Every number the
# API reports for CPU (total, per core, user/system/iowait split, per-second history) comes
# from these same samples, so they always agree with each other and with tools such as the
# GNOME System Monitor / top / htop, which also use 1 s deltas.  Nothing is ever measured
# over a tiny ad-hoc window at request time (that is what produced spurious 100 % cores).
CPU_SAMPLE_INTERVAL = max(0.5, float(os.getenv("CPU_SAMPLE_INTERVAL", "1")))   # seconds between CPU samples


CPU_SAMPLE_BUFFER = max(60, int(os.getenv("CPU_SAMPLE_BUFFER", "900")))        # samples kept in memory (15 min @ 1 s)


CPU_CURRENT_WINDOW = max(1, int(os.getenv("CPU_CURRENT_WINDOW", "5")))         # samples averaged for "current" CPU


RATE_SAMPLE_SECONDS = max(2.0, float(os.getenv("RATE_SAMPLE_SECONDS", "5")))   # process / network / disk rates


PID_REUSE_TOLERANCE_SECONDS = 5.0                                              # create_time jitter vs. PID reuse


# How long a collected category is reused. It must stay below the master's polling interval (10 s at the fastest),
# otherwise the master is handed the same readings again and the screen shows old values as new.
CATEGORY_REFRESH_SECONDS = min(300.0, max(5.0, float(os.getenv("CATEGORY_REFRESH_SECONDS", "5"))))


# A category that keeps failing or finding nothing waits twice as long after each miss, up to this many seconds.
CATEGORY_BACKOFF_MAX_SECONDS = min(3600.0, max(5.0, float(os.getenv("CATEGORY_BACKOFF_MAX_SECONDS", "300"))))


CATEGORY_TIMEOUT_SECONDS = min(10.0, max(0.5, float(os.getenv("CATEGORY_TIMEOUT_SECONDS", "4"))))


PROCESS_LIMIT = min(5000, max(1, int(os.getenv("PROCESS_LIMIT", "100"))))


SOCKET_LIMIT = min(50000, max(1, int(os.getenv("SOCKET_LIMIT", "5000"))))


# Ask the cloud's link-local metadata service (169.254.169.254) who this host is. Only ever done when the host's
# hardware labels say it is an AWS, Google or Azure instance. Set to 0 where that address must never be contacted.
CLOUD_METADATA_ENABLED = os.getenv("CLOUD_METADATA_ENABLED", "1") == "1"


# How long one cycle waits for the filesystems to answer before it calls the slow ones unresponsive.
# Capped under the 4 s the category scheduler waits, so the answer still arrives in time.
STORAGE_STAT_TIMEOUT_SECONDS = min(3.5, max(0.1, float(os.getenv("STORAGE_STAT_TIMEOUT_SECONDS", "2"))))


ACTIONS_ENABLED = os.getenv("ACTIONS_ENABLED", "1") == "1"


UNREDACTED_LOGS = os.getenv("UNREDACTED_LOGS", "0") == "1"


AGENT_STARTED_MONOTONIC = time.monotonic()


# Packet capture is opt-in because it records network metadata and may include payload bytes.
PCAP_ENABLED = os.getenv("PCAP_ENABLED", "0") == "1"


PCAP_INTERFACE = os.getenv("PCAP_INTERFACE", "any")


PCAP_SNAPLEN = int(os.getenv("PCAP_SNAPLEN", "262144"))


PCAP_ROTATION_SECONDS = int(os.getenv("PCAP_ROTATION_SECONDS", "60"))


PCAP_HISTORY_SECONDS = int(os.getenv("PCAP_HISTORY_SECONDS", "900"))


# Everything in the window stays in full detail; the oldest minutes are trimmed early only when the size cap is reached.
PCAP_FULL_SECONDS = min(PCAP_HISTORY_SECONDS, int(os.getenv("PCAP_FULL_SECONDS", str(PCAP_HISTORY_SECONDS))))


PCAP_TRIM_ENABLED = os.getenv("PCAP_TRIM_ENABLED", "1") != "0"


PCAP_MAX_SIZE_MB = int(os.getenv("PCAP_MAX_SIZE_MB", "50"))


def _default_pcap_exclude() -> str:
    """The collector's own port, and the agent's own calls to its master: that address and port only,
    so other traffic on the master's port stays in the capture."""
    own = f"port {os.getenv('PALANTIR_COLLECTOR_PORT', '20000')}"
    url = urlsplit(os.getenv("PALANTIR_MASTER_URL", "").strip())
    try:
        master = ipaddress.ip_address(url.hostname or "")
        return f"{own} or (host {master} and port {url.port or (443 if url.scheme == 'https' else 80)})"
    except ValueError:
        # shortcut: no master URL, or a master named by hostname, keeps the old default; resolve the name here if that matters
        return f"{own} or port 8000"


PCAP_FILTER_EXCLUDE = os.getenv("PCAP_FILTER_EXCLUDE") or _default_pcap_exclude()


PCAP_STORAGE_DIR = Path(os.getenv("PCAP_STORAGE_DIR") or STATE_DIR / "pcap")


PCAP_COMPRESSION = os.getenv("PCAP_COMPRESSION", "zstd").strip().lower()


PCAP_SNAPSHOT_TTL_SECONDS = int(os.getenv("PCAP_SNAPSHOT_TTL_SECONDS", "21600"))


PCAP_MAX_ACTIVE_SNAPSHOTS = int(os.getenv("PCAP_MAX_ACTIVE_SNAPSHOTS", "6"))


PCAP_ALERT_SNAPLEN = min(262144, max(PCAP_SNAPLEN, int(os.getenv("PCAP_ALERT_SNAPLEN", "4096"))))


PCAP_ALERT_WINDOW_SECONDS = min(30, max(1, int(os.getenv("PCAP_ALERT_WINDOW_SECONDS", "10"))))


PCAP_MAX_TOTAL_SIZE_MB = int(os.getenv("PCAP_MAX_TOTAL_SIZE_MB", "300"))


PCAP_MAX_PINNED_SIZE_MB = int(os.getenv("PCAP_MAX_PINNED_SIZE_MB", str(PCAP_MAX_TOTAL_SIZE_MB)))
