"""Hosts that connect out and push their telemetry: the store half of a poll, plus the signed handshake around it.

The host sends what the master used to fetch (category envelopes, log events). Everything after that is the code a poll
already runs, so alerts, reachability and logs behave the same for a streaming host and a pulled one.

shortcut: a re-sent snapshot is spotted by a Redis key kept for an hour, so a Redis flush inside that hour lets one
retry store a second identical row. Harmless for charts; move to a unique index on (node_id, category, collected_at)
if exact counts ever matter (tested on Postgres 16: the app's partition DDL keeps the index on new days).
shortcut: no cap on how many batches are stored at once (only the per-caller rate bucket); add one before the fleet is
large, see docs/plans/2026-12-24-collector-streaming.plan.md Phase 1.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import time
import zlib
from datetime import datetime, timezone
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.collection_settings import CollectionSettings
from models.node import MonitoredNode
from services.metrics import KNOWN_CATEGORIES, SOURCE, MetricsService

logger = logging.getLogger(__name__)

PROTOCOL = 1
MAX_BODY_BYTES = 2 * 1024 * 1024  # on the wire
MAX_INFLATED_BYTES = 8 * 1024 * 1024  # after gzip: a small body must not unpack into memory without limit
MAX_LOG_EVENTS = 5000
MAX_CLOCK_SKEW_SECONDS = 300
MAX_FUTURE_SKEW_SECONDS = 30
NONCE_TTL_SECONDS = 2 * MAX_CLOCK_SKEW_SECONDS  # a signed request is only valid this long anyway
SEEN_TTL_SECONDS = 3600
MAX_SEEN_TIME_LENGTH = 64  # the host picks this text; it is part of a Redis key
RETRY_AFTER_STORAGE_SECONDS = 30
# A JSON NUL escape is valid JSON but Postgres cannot store it in text or jsonb, so one such line would block a host for ever.
_NUL_ESCAPE = re.compile(r"(?<!\\)((?:\\\\)*)\\u0000")
DEFAULT_INTERVAL_SECONDS = 60
UNAUTHORIZED = "The master did not accept this host's signature. Check the host's key and that it is enrolled as a streaming host"


class StreamRejected(Exception):
    """A refusal the host acts on: `code` names it, the status says whether to retry."""

    def __init__(self, status: int, code: str, detail: str, headers: dict[str, str] | None = None) -> None:
        super().__init__(detail)
        self.status, self.code, self.detail, self.headers = status, code, detail, headers or {}


def sign(key: str, machine: str, method: str, path: str, timestamp: int, nonce: str, body: bytes) -> str:
    # Must match agent/stream.py: sign(). The body is what travels (compressed when it is compressed).
    message = f"{machine}\n{method}\n{path}\n{timestamp}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def inflate(body: bytes) -> bytes:
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        data = inflater.decompress(body, MAX_INFLATED_BYTES + 1)
    except zlib.error as exc:
        raise StreamRejected(400, "bad_request", "The body is not valid gzip") from exc
    if len(data) > MAX_INFLATED_BYTES or inflater.unconsumed_tail:
        raise StreamRejected(413, "too_large", "The body is too large once unpacked")
    return data


async def authenticate(session: AsyncSession, redis: Redis, *, machine: str, method: str, path: str, timestamp: str,
                       nonce: str, signature: str, body: bytes, now: float | None = None) -> MonitoredNode:
    """The host's own key signs every request. A wrong key and an unknown host get the same answer."""
    machine = (machine or "").strip().lower()
    node = (await session.execute(select(MonitoredNode).where(MonitoredNode.machine_id == machine))).scalar_one_or_none() if machine else None
    key = node.agent_token if node is not None else None  # the shared key is never enough to stream
    try:
        stamp = int(timestamp)
    except (TypeError, ValueError):
        stamp = 0
    expected = sign(key or "-", machine, method, path, stamp, nonce or "", body)
    if not key or not nonce or not hmac.compare_digest(expected.encode(), (signature or "").encode()):
        raise StreamRejected(401, "unauthorized", UNAUTHORIZED)
    age = int(now if now is not None else time.time()) - stamp
    if age > MAX_CLOCK_SKEW_SECONDS or -age > MAX_FUTURE_SKEW_SECONDS:
        side = f"{age} s behind the master" if age > 0 else f"{-age} s ahead of the master"
        raise StreamRejected(401, "stale_timestamp", f"The request timestamp is {side}; check the host clock")
    try:
        first_use = await redis.set(f"palantir:stream:nonce:{machine}:{nonce}", 1, nx=True, ex=NONCE_TTL_SECONDS)
    except Exception as exc:  # not knowing whether it is a replay means not accepting it
        logger.warning("Stream nonce store unavailable: %s", exc)
        raise StreamRejected(503, "busy_try_later", "The master cannot take this request right now", {"Retry-After": "10"}) from exc
    if not first_use:
        raise StreamRejected(409, "replayed", "This signed request was already used")
    if not node.active:
        raise StreamRejected(403, "inactive", "This host is not active on the master: it may be waiting for an admin to approve it, or it was deactivated")
    if not (node.collector_url or "").startswith("stream://"):
        raise StreamRejected(403, "wrong_mode", "This host is registered as one the master pulls from, not as a streaming host")
    return node


def parse(body: bytes, gzipped: bool) -> dict[str, Any]:
    try:
        text = (inflate(body) if gzipped else body).decode("utf-8")
        data = json.loads(_NUL_ESCAPE.sub(r"\1", text) if "\\u0000" in text else text, parse_constant=lambda _name: None)
    except (ValueError, RecursionError) as exc:  # UnicodeDecodeError is a ValueError
        raise StreamRejected(400, "bad_request", "The body is not valid JSON") from exc
    if not isinstance(data, dict):
        raise StreamRejected(400, "bad_request", "The body must be a JSON object")
    return data


def _protocol(data: dict[str, Any]) -> int:
    version = data.get("protocol")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise StreamRejected(400, "bad_request", "protocol must be a whole number from 1")
    return version


async def hello(session: AsyncSession, node: MonitoredNode, data: dict[str, Any]) -> dict[str, Any]:
    """Versions are negotiated down: the host says its newest, the master answers with what it speaks."""
    host_protocol = _protocol(data)
    config = await session.get(CollectionSettings, 1)
    return {
        "protocol": min(host_protocol, PROTOCOL), "interval_seconds": config.interval_seconds if config else DEFAULT_INTERVAL_SECONDS,
        "max_batch_bytes": MAX_BODY_BYTES, "server_time": time.time(),
        # Where to resume: the newest stored line, the same point a poll would ask from.
        "logs_since": await MetricsService().log_resume_point(node.id, session),
    }


def _validated(data: dict[str, Any]) -> tuple[list[dict[str, Any]], list[Any]]:
    if _protocol(data) != PROTOCOL:
        raise StreamRejected(400, "unsupported_version", f"This master speaks protocol {PROTOCOL}; say hello first")
    snapshots, logs = data.get("snapshots", []), data.get("logs", [])
    if not isinstance(snapshots, list) or not isinstance(logs, list) or len(snapshots) > len(KNOWN_CATEGORIES) or len(logs) > MAX_LOG_EVENTS:
        raise StreamRejected(400, "bad_request", f"snapshots and logs must be lists of at most {len(KNOWN_CATEGORIES)} and {MAX_LOG_EVENTS}")
    for item in snapshots:
        if not isinstance(item, dict) or item.get("category") not in KNOWN_CATEGORIES or not isinstance(item.get("payload"), dict):
            raise StreamRejected(400, "bad_request", "each snapshot needs a known category and an object payload")
    return snapshots, logs


def _seen_key(node_id: int, category: str, host_time: Any) -> str | None:
    if not isinstance(host_time, str) or not host_time or len(host_time) > MAX_SEEN_TIME_LENGTH:
        return None  # without a usable time there is nothing to recognise a retry by
    return f"palantir:stream:seen:{node_id}:{category}:{host_time}"


async def _record_storage_failure(service: MetricsService, session: AsyncSession, node_id: int, category: str, attempted_at: datetime) -> None:
    """The poll path records a failed category; so does this, or the operator would only see a status growing old."""
    try:
        await service._record_category_status(
            session, node_id, category, SOURCE, "collection_error", attempted_at=attempted_at,
            error_code="storage_failed", error_message="The master could not store this category from the host.",
        )
        await session.commit()
    except Exception as exc:
        await session.rollback()
        logger.warning("Could not record the failed %s of node %s: %s", category, node_id, exc)


async def ingest(session: AsyncSession, redis: Redis, node: MonitoredNode, data: dict[str, Any]) -> dict[str, Any]:
    snapshots, logs = _validated(data)
    node_id = node.id  # read now: a rollback expires the object, and reading it then would fail
    service = MetricsService()
    attempted_at = datetime.now(timezone.utc)
    stored = failed = skipped = 0
    for item in snapshots:
        category, payload = item["category"], item["payload"]
        seen_key = _seen_key(node_id, category, payload.get("collected_at"))
        try:
            if seen_key and await redis.exists(seen_key):
                skipped += 1  # a retry of a batch whose answer was lost
                continue
            await service._persist_category(node_id, session, category, payload, attempted_at, service._poll_report(payload, 0, attempted_at))
            await session.commit()
        except Exception as exc:  # one bad category must not cost the rest, as in a poll
            await session.rollback()
            failed += 1
            logger.warning("Streamed %s from node %s was not stored: %s", category, node_id, exc)
            await _record_storage_failure(service, session, node_id, category, attempted_at)
            continue
        stored += 1
        if seen_key:  # after the commit: a failed save must not make the retry look like a duplicate
            try:
                await redis.set(seen_key, 1, ex=SEEN_TTL_SECONDS)
            except Exception as exc:  # the data is stored; a missed mark only lets a retry store one more identical row
                logger.warning("Could not mark %s of node %s as stored: %s", category, node_id, exc)
    logs_stored = logs_rejected = 0
    if logs:
        try:
            fresh, logs_rejected = await service.store_log_events(node_id, session, logs)
        except Exception as exc:
            await session.rollback()
            logger.warning("Streamed log lines from node %s were not stored: %s", node_id, exc)
            raise StreamRejected(503, "storage_failed", "The master could not store these log lines", {"Retry-After": str(RETRY_AFTER_STORAGE_SECONDS)}) from exc
        logs_stored = len(fresh)
        if logs_rejected:
            logger.warning("Rejected %d unreadable log lines from node %s", logs_rejected, node_id)
        try:
            await service._log_alerts(node_id, session, fresh)
        except Exception as exc:  # a failing rule must not cost the logs already stored
            await session.rollback()
            logger.warning("Log rules failed for node %s: %s", node_id, exc)
    if snapshots and stored == 0 and failed > 0:  # nothing was kept: the host is not delivering, so it must not look reachable
        raise StreamRejected(503, "storage_failed", "The master could not store any of these categories", {"Retry-After": str(RETRY_AFTER_STORAGE_SECONDS)})
    row = await session.get(MonitoredNode, node_id)
    row.last_seen_at = row.last_collection_at = datetime.now(timezone.utc)
    version = data.get("collector_version")
    if isinstance(version, str) and version:
        row.collector_version = version[:32]
    await session.commit()
    return {"stored": stored, "failed": failed, "skipped": skipped, "logs_stored": logs_stored, "logs_rejected": logs_rejected, "server_time": time.time()}
