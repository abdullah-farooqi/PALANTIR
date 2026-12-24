"""Streaming hosts push to the master here. No bearer token: the host's own key signs each request (services/stream.py)."""

import asyncio
import logging
from typing import Any, Awaitable, Callable

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import settings
from core.database import get_session
from services import stream

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/stream", tags=["stream"])


async def _read_limited(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > stream.MAX_BODY_BYTES:
        raise stream.StreamRejected(413, "too_large", f"Batches may be at most {stream.MAX_BODY_BYTES} bytes")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > stream.MAX_BODY_BYTES:
            raise stream.StreamRejected(413, "too_large", f"Batches may be at most {stream.MAX_BODY_BYTES} bytes")
    return bytes(body)


async def _handle(request: Request, session: AsyncSession,
                  action: Callable[..., Awaitable[dict[str, Any]]]) -> JSONResponse:
    redis = Redis.from_url(settings.REDIS_URL, socket_timeout=2)
    headers = request.headers
    try:
        body = await _read_limited(request)
        node = await stream.authenticate(
            session, redis, machine=headers.get("x-palantir-machine", ""), method=request.method, path=request.url.path,
            timestamp=headers.get("x-palantir-timestamp", ""), nonce=headers.get("x-palantir-nonce", ""),
            signature=headers.get("x-palantir-signature", ""), body=body,
        )
        data = await asyncio.to_thread(stream.parse, body, headers.get("content-encoding", "").lower() == "gzip")  # up to 8 MB of JSON
        return JSONResponse(await action(session, redis, node, data))
    except stream.StreamRejected as exc:
        # Who sent it, so a misconfigured host can be found (unauthenticated: %r keeps hostile text on one line).
        logger.warning("Refused stream request from machine %.12r: %s: %s", headers.get("x-palantir-machine", ""), exc.code, exc.detail)
        return JSONResponse({"error": exc.code, "detail": exc.detail}, status_code=exc.status, headers=exc.headers)
    finally:
        await redis.aclose()


@router.post("/hello")
async def stream_hello(request: Request, session: AsyncSession = Depends(get_session)) -> JSONResponse:
    async def answer(session, _redis, node, data):
        return await stream.hello(session, node, data)
    return await _handle(request, session, answer)


@router.post("/batch")
async def stream_batch(request: Request, session: AsyncSession = Depends(get_session)) -> JSONResponse:
    return await _handle(request, session, stream.ingest)
