"""Accept signed collector address reports, so a host with its own key that changes IP is not lost."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import settings
from core.security import ensure_collector_host_allowed, validate_collector_url
from models.node import MonitoredNode

MAX_CLOCK_SKEW_SECONDS = 300
MAX_FUTURE_SKEW_SECONDS = 30  # a future stamp is stored and would block honest reports until the clock catches up


class HeartbeatRejected(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def expected_signature(token: str, machine_id: str, collector_url: str, timestamp: int) -> str:
    # Must match agent/heartbeat.py: sign().
    message = f"{machine_id}\n{collector_url}\n{timestamp}".encode()
    return hmac.new(token.encode(), message, hashlib.sha256).hexdigest()


def _require_remote_address(url: str) -> str:
    """A report may only move a host to another machine's address, never to the master itself."""
    try:
        normalized = validate_collector_url(url)
    except ValueError as exc:
        raise HeartbeatRejected(400, str(exc)) from exc
    host = urlsplit(normalized).hostname or ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # Service names such as "redis" have no dot; DNS and tailnet names do.
        if "." not in host or host.endswith((".localhost", ".internal")):
            raise HeartbeatRejected(400, "Report an IP address or a fully qualified host name")
    else:
        if address.is_loopback or address.is_unspecified or address.is_multicast:
            raise HeartbeatRejected(400, "Loopback and unspecified addresses are not accepted")
    return normalized


async def apply_heartbeat(
    session: AsyncSession, *, machine_id: str, collector_url: str, timestamp: int, signature: str,
    now: float | None = None,
) -> dict[str, object]:
    machine = machine_id.strip().lower()
    own_key = (await session.execute(
        select(MonitoredNode.agent_token).where(MonitoredNode.machine_id == machine)
    )).scalar_one_or_none()
    if not own_key and not settings.ALLOW_SHARED_AGENT_TOKEN:
        raise HeartbeatRejected(401, "This host has no key of its own on the master, and the shared key is turned off. Run host setup again so it makes its own key")
    token = own_key or settings.AGENT_AUTH_TOKEN
    if not token:
        raise HeartbeatRejected(503, "Heartbeats need AGENT_AUTH_TOKEN on the master")
    if not hmac.compare_digest(
        expected_signature(token, machine_id, collector_url, timestamp).encode(), signature.encode()
    ):
        raise HeartbeatRejected(
            401, "Invalid heartbeat signature: the master holds a different key for this host. An admin must register the host again"
        )
    age = int(now if now is not None else time.time()) - timestamp
    if age > MAX_CLOCK_SKEW_SECONDS or -age > MAX_FUTURE_SKEW_SECONDS:
        side = f"{age} s behind the master" if age > 0 else f"{-age} s ahead of the master"
        raise HeartbeatRejected(401, f"Heartbeat timestamp is {side}; check the host clock")
    url = _require_remote_address(collector_url)
    try:
        await ensure_collector_host_allowed(url)
    except ValueError as exc:
        raise HeartbeatRejected(400, str(exc)) from exc

    node = (await session.execute(
        select(MonitoredNode).where(MonitoredNode.machine_id == machine).with_for_update()
    )).scalar_one_or_none()
    if node is None:
        raise HeartbeatRejected(404, "No enrolled host has this machine ID; enroll it first")
    if not node.active:  # a deactivated host stays deactivated
        return {"status": "ignored", "node_id": node.id}
    if (node.collector_url or "").startswith("stream://"):  # it connects out, so it has no address to report
        raise HeartbeatRejected(409, "This host streams to the master, so it must not report an address. Turn the heartbeat off on it")
    if node.heartbeat_ts is not None and timestamp <= node.heartbeat_ts:
        raise HeartbeatRejected(409, "This heartbeat is older than one already accepted")

    changed = node.collector_url != url
    if changed and not own_key:
        # Every shared-key host holds the same key, so this report could come from any of them.
        raise HeartbeatRejected(
            403, "This host uses the shared key, so a report cannot change its address. Run host setup again on it so it makes its own key"
        )
    node.collector_url = url
    node.heartbeat_ts = timestamp
    node.last_seen_at = datetime.now(timezone.utc)
    await session.commit()
    return {"status": "updated" if changed else "unchanged", "node_id": node.id}
