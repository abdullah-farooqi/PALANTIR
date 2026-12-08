"""Gateway-origin and rate-limit checks applied to every request before routing."""

import ipaddress
import time

from starlette.requests import Request
from starlette.responses import JSONResponse

from core.config import settings


MAX_TRACKED_CLIENTS = 10_000


class RateLimiter:
    """Fixed one-minute window per client.

    shortcut: counters live in this process, move them to Redis if the API runs
    more than one uvicorn worker or replica.
    """

    def __init__(self) -> None:
        self.window = 0
        self.hits: dict[str, int] = {}

    def retry_after(self, client: str, limit: int, now: float) -> int:
        """Record a request. Returns 0 if allowed, else seconds until the window resets."""
        window = int(now // 60)
        if window != self.window:
            self.window, self.hits = window, {}
        if client not in self.hits and len(self.hits) >= MAX_TRACKED_CLIENTS:
            client = "*overflow*"  # memory stays bounded when a caller invents identities
        self.hits[client] = self.hits.get(client, 0) + 1
        return 60 - int(now % 60) if self.hits[client] > limit else 0


limiter = RateLimiter()


def client_key(request: Request) -> str:
    # Our own proxies append the last X-Forwarded-For entry. Caddy runs inside the Docker network and the Vite
    # proxy arrives from its gateway; any other peer, a private LAN address included, could send any value.
    peer = request.client.host if request.client else "unknown"
    try:
        address = ipaddress.ip_address(peer)
        ours = address.is_loopback or address in ipaddress.ip_network(settings.PALANTIR_SUBNET)
    except ValueError:
        ours = False
    forwarded = request.headers.get("x-forwarded-for", "").rsplit(",", 1)[-1].strip() if ours else ""
    return forwarded or peer


async def guard_request(request: Request, call_next):
    # Caddy strips every X-Authentik-* header before proxying here and the backend
    # authenticates with bearer tokens only. One arriving means the gateway was
    # bypassed or the caller is spoofing identity claims.
    if any(name.startswith("x-authentik-") for name in request.headers.keys()):
        return JSONResponse({"detail": "Identity headers are only accepted by the gateway"}, status_code=400)

    limit = settings.API_RATE_LIMIT_PER_MINUTE
    if limit and request.url.path != "/healthz":
        wait = limiter.retry_after(client_key(request), limit, time.time())
        if wait:
            return JSONResponse(
                {"detail": "Rate limit exceeded"}, status_code=429, headers={"Retry-After": str(wait)}
            )
    return await call_next(request)
