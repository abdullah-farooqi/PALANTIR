import asyncio
import ipaddress
import re
import socket
import time
from urllib.parse import urlparse

from core.config import settings

# RFC 1123 hostname validation
HOSTNAME_REGEX = re.compile(
    r"^([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-_]{0,61}[a-zA-Z0-9])"
    r"(\.([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-_]{0,61}[a-zA-Z0-9]))*$"
)

# Known cloud metadata service hostnames
BLOCKED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

# Dangerous internal service ports that must never be probed via loopback
FORBIDDEN_LOOPBACK_PORTS = {
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    5432,  # PostgreSQL
    6379,  # Redis
    8000,  # Palantir Backend (prevents recursive denial-of-service loops)
    2375,  # Docker Daemon HTTP
    2376,  # Docker Daemon HTTPS
}


# The master's own containers. A collector is on another machine, so none of these can be one.
INTERNAL_SERVICE_NAMES = {
    "backend", "postgres", "redis", "caddy", "ui", "authentik-server", "authentik-worker", "authentik-postgres",
    "celery_worker", "celery_worker_core", "celery_worker_transfer", "celery_worker_metrics", "celery_beat",
}
NOT_A_COLLECTOR = "This address cannot be used as a collector"
HOST_CHECK_TTL_SECONDS = 60
_MAX_CHECKED_HOSTS = 1024
_checked: dict[str, float] = {}  # "host:port" -> monotonic time until which the last lookup is trusted


def _address_problem(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int) -> str | None:
    """Why a collector may not be at this address (None: it may). Applies to literals and to what a name resolves to."""
    # Unmap IPv4-mapped IPv6 address (e.g. ::ffff:169.254.169.254)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # 0.0.0.0 connects to this machine, so it would slip past the loopback port list below
    if ip.is_unspecified:
        return "The unspecified address 0.0.0.0 is not a collector"
    if ip.is_link_local:
        return "Access to link-local / cloud metadata IP addresses is forbidden"
    if str(ip).lower() == "fd00:ec2::254":  # AWS IMDSv2 over IPv6
        return "Access to cloud metadata endpoints is forbidden"
    gateway = None
    try:
        network = ipaddress.ip_network(settings.PALANTIR_SUBNET, strict=False)
    except ValueError:
        network = None
    if network is not None and network.version == ip.version and ip in network:
        gateway = network.network_address + 1  # the docker host: LOCAL_COLLECTOR_URL points here
        if ip != gateway:
            return NOT_A_COLLECTOR  # a container of the master itself
    if (ip.is_loopback or ip == gateway) and port in FORBIDDEN_LOOPBACK_PORTS:
        return f"Loopback access to sensitive port {port} is forbidden"
    return None


async def _resolve(host: str, port: int) -> list[str]:
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []  # it will fail to connect with the usual message; there is nothing to refuse here
    return sorted({str(info[4][0]).split("%")[0] for info in infos})


async def ensure_collector_host_allowed(url: str, now: float | None = None) -> None:
    """Refuse a name that leads to a forbidden address. Names can change their answer, so this runs before each
    request, with the last answer trusted for HOST_CHECK_TTL_SECONDS.

    shortcut: the connection resolves the name again itself, so a name that flips between this check and the connect
    is not stopped; pin the address in a custom httpx transport if rebinding becomes a real threat.
    """
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        ipaddress.ip_address(host)
        return  # a literal address was judged by validate_collector_url
    except ValueError:
        pass
    now = time.monotonic() if now is None else now
    key = f"{host}:{port}"
    if _checked.get(key, 0) > now:
        return
    for answer in await _resolve(host, port):
        if _address_problem(ipaddress.ip_address(answer), port):
            raise ValueError(NOT_A_COLLECTOR)  # the same words for every cause, so refusals do not map the network
    if len(_checked) >= _MAX_CHECKED_HOSTS:
        _checked.clear()
    _checked[key] = now + HOST_CHECK_TTL_SECONDS


def redact_sensitive_message(value: str | None) -> str | None:
    """Remove embedded URL credentials, auth tokens, and absolute paths from API errors."""
    if not value:
        return None
    message = str(value)
    message = re.sub(r"(?i)(https?://)[^/@\s]+(?::[^/@\s]*)?@", r"\1[redacted]@", message)
    message = re.sub(
        r"(?i)((?:authorization|(?:x-)?agent[_ -]?token|access[_ -]?token|token)\s*[:=]\s*)"
        r"(?:bearer\s+)?[^&,\s]+",
        r"\1[redacted]",
        message,
    )
    message = re.sub(r"(?<![:\w/])(?:[A-Za-z]:)?/(?!/)(?:[^/\s]+/)*[^/\s]*", "[path]", message)
    message = re.sub(r"(?i)(?<![\w])(?:[A-Z]:\\)(?:[^\\\s]+\\)*[^\\\s]*", "[path]", message)
    return message[:1000]


def validate_collector_url(url: str) -> str:
    """
    Strict SSRF and URI validation for remote sensor and collector endpoints.

    Protections:
    - Enforces http or https scheme (blocks file://, gopher://, dict://, etc.).
    - Disallows embedded user credentials (user:pass@host).
    - Blocks access to cloud metadata services (169.254.169.254, fe80::/10, fd00:ec2::254, GCP metadata).
    - Prevents loopback port scanning against sensitive internal infrastructure (PostgreSQL, Redis, Docker).
    - Validates hostname syntax against RFC 1123 standards.
    - Strips query parameters, fragments, and trailing slashes for canonical base URLs.
    """
    if not url or not isinstance(url, str):
        raise ValueError("URL must be a non-empty string")

    url = url.strip()
    parsed = urlparse(url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Invalid URL scheme: only 'http' and 'https' are permitted")

    if not parsed.hostname:
        raise ValueError("Invalid URL: missing hostname")

    if parsed.username or parsed.password:
        raise ValueError("Invalid URL: embedded user credentials are not allowed")

    # Determine port
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if not (1 <= port <= 65535):
        raise ValueError("Invalid port: must be between 1 and 65535")

    hostname_lower = parsed.hostname.lower()

    if hostname_lower in BLOCKED_HOSTNAMES:
        raise ValueError("Access to cloud metadata endpoints is forbidden")

    is_ip = False
    try:
        ip = ipaddress.ip_address(hostname_lower)
        is_ip = True
    except ValueError:
        # libc accepts abbreviated and octal IPv4 forms such as 127.1 and
        # 0177.0.0.1. Treat those as IP literals too, instead of allowing them
        # through hostname checks with different semantics at connect time.
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(hostname_lower))
            is_ip = True
        except (OSError, OverflowError):
            pass

    if is_ip:
        problem = _address_problem(ip, port)
        if problem:
            raise ValueError(problem)
    else:
        # Validate hostname syntax
        if not HOSTNAME_REGEX.match(hostname_lower):
            raise ValueError("Invalid hostname format")

        if hostname_lower in INTERNAL_SERVICE_NAMES:
            raise ValueError(NOT_A_COLLECTOR)

        if hostname_lower in ("localhost",) and port in FORBIDDEN_LOOPBACK_PORTS:
            raise ValueError(f"Loopback access to sensitive port {port} is forbidden")

    # Construct clean canonical base URL
    normalized = f"{parsed.scheme.lower()}://{parsed.hostname.lower()}"
    if parsed.port:
        normalized += f":{parsed.port}"
    if parsed.path and parsed.path.rstrip("/"):
        normalized += parsed.path.rstrip("/")

    return normalized
