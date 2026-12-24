"""The audit trail: who changed what, what was refused, and which evidence was taken out.

Recorded: every POST, PUT, PATCH and DELETE, every 401 and 403 (a flood from one address is capped), and the
downloads, streams and exports of evidence. Never recorded: request bodies, tokens, query strings.

The person is the name Authentik gave the proxy, passed on as X-Palantir-Actor. It is only believed from our own
proxy network (see from_our_proxy); from anywhere else it is dropped, so a host cannot name itself "alice".

A failed write is logged and the request still completes: a full disk must not lock the operators out of the
tool they need to investigate it.

shortcut: the table is protected by a trigger, not by a separate database role, because the app connects as the
database owner; give the app a role without UPDATE and DELETE if the database is ever shared.
"""

import logging
import re
import time
from typing import Any

from starlette.requests import Request

from core.database import AsyncSessionLocal
from core.request_guards import RateLimiter, client_key, from_our_proxy
from models.audit_log import AuditLog

logger = logging.getLogger("palantir.audit")

CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
EVIDENCE_READS = re.compile(r"/(download|stream|export)$|/containers/[^/]+/logs$")
# Constant and harmless when they succeed (one heartbeat a minute per host, a question to the copilot); a refusal is still recorded.
QUIET_WHEN_ALLOWED = {"/api/v1/nodes/heartbeat", "/api/v1/stream/hello", "/api/v1/stream/batch", "/api/v1/copilot/query"}
DENIED_ROWS_PER_MINUTE = 30
ACTOR_MAX_LENGTH = 128

denied_limiter = RateLimiter()


def actor_of(request: Request) -> str | None:
    if not from_our_proxy(request):
        return None
    name = "".join(ch for ch in request.headers.get("x-palantir-actor", "") if ch.isprintable()).strip()
    return name[:ACTOR_MAX_LENGTH] or None


def _worth_recording(request: Request, status: int) -> bool:
    if status in (401, 403):
        return denied_limiter.retry_after(client_key(request), DENIED_ROWS_PER_MINUTE, time.time()) == 0
    path = request.url.path
    if request.method in CHANGING_METHODS:
        return path not in QUIET_WHEN_ALLOWED
    return request.method == "GET" and bool(EVIDENCE_READS.search(path))


def _entry(request: Request, status: int) -> dict[str, Any]:
    route = request.scope.get("route")
    params = request.scope.get("path_params") or {}
    return {
        "actor": actor_of(request),
        "role": getattr(request.state, "api_role", None),
        "client_ip": client_key(request),
        "method": request.method,
        "route": getattr(route, "path", None) or request.url.path,
        "target": ",".join(f"{key}={value}" for key, value in params.items())[:255] or None,
        "status": status,
    }


async def _insert(entry: dict[str, Any]) -> None:
    async with AsyncSessionLocal() as session:
        session.add(AuditLog(**entry))
        await session.commit()


async def audit_request(request: Request, call_next):
    status = 500  # an exception that escapes the app is a server error
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        if _worth_recording(request, status):
            try:
                await _insert(_entry(request, status))
            except Exception:
                logger.exception("Audit log write failed for %s %s (%s)", request.method, request.url.path, status)
