"""Put a capture taken somewhere else on a host's evidence, so it gets the same analysis as one the collector sent."""
import asyncio
import hashlib
import logging
import os
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.api_auth import require_operator
from core.audit import actor_of
from core.config import settings
from core.database import get_session
from core.storage import validate_pcap_magic
from models.investigation_evidence import InvestigationEvidence
from models.node import MonitoredNode
from services.investigations import host_workspace
from workers.pcap_pipeline import start_pcap_analysis

router = APIRouter(prefix="/nodes", tags=["Host network evidence"])
logger = logging.getLogger(__name__)

STORAGE_LOCK = 739104221  # the same advisory lock the collector transfers take, so the two cannot both fill the last space
BYTES_PER_MB = 1024 * 1024


def _name_of(raw: str) -> str:
    """What the person called the file, kept only for display: no folders, no control characters."""
    name = "".join(ch for ch in raw.replace("\\", "/").rsplit("/", 1)[-1] if ch.isprintable()).strip()
    return name if name not in {"", ".", ".."} else "upload.pcap"


def _refuse(code: int, detail: str) -> HTTPException:
    return HTTPException(status_code=code, detail=detail)


async def _reserve(session: AsyncSession, node_id: int, investigation_id: int, name: str, uploader: str, reserve: int) -> InvestigationEvidence:
    """Take the space under the storage lock and record the file as arriving."""
    await session.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": STORAGE_LOCK})
    used = (await session.execute(
        select(func.coalesce(func.sum(func.coalesce(InvestigationEvidence.size_bytes, InvestigationEvidence.collector_size_bytes, 0)), 0))
        .where(InvestigationEvidence.status.in_(("complete", "uploading")))
    )).scalar_one()
    if used + reserve > settings.PCAP_EVIDENCE_STORAGE_LIMIT_GB * 1024**3:
        await session.rollback()
        raise _refuse(status.HTTP_507_INSUFFICIENT_STORAGE, "The evidence store is full. Delete old captures first.")
    now = datetime.now(timezone.utc)
    row = InvestigationEvidence(
        investigation_id=investigation_id, node_id=node_id, evidence_type="pcap_upload", file_name=name, size_bytes=reserve,
        status="uploading", upload_started_at=now, capture_trigger_type="manual", uploaded_by=uploader, compression="none",
    )
    session.add(row)
    await session.commit()
    return row


@router.post("/{node_id}/evidence/upload", status_code=status.HTTP_201_CREATED)
async def upload_capture(
    request: Request,
    node_id: int = Path(..., ge=1),
    filename: str = Query(..., min_length=1, max_length=255, description="The file's name, for display only"),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_operator),
) -> dict[str, Any]:
    """The request body is the capture itself, streamed to disk. Only plain PCAP and PCAPNG are accepted."""
    limit = settings.PCAP_MAX_UPLOAD_MB * BYTES_PER_MB
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise _refuse(status.HTTP_413_CONTENT_TOO_LARGE, f"The file is over the {settings.PCAP_MAX_UPLOAD_MB} MB upload limit.")
    if await session.get(MonitoredNode, node_id) is None:
        raise _refuse(status.HTTP_404_NOT_FOUND, "Node not found")
    workspace = await host_workspace(session, node_id)
    uploader = actor_of(request) or getattr(request.state, "api_role", None) or "unknown"
    row = await _reserve(session, node_id, workspace.id, _name_of(filename), uploader, int(declared) if declared.isdigit() else limit)

    directory = settings.PCAP_STORAGE_DIR / str(node_id) / str(workspace.id)
    partial, destination = directory / f"evidence-{row.id}.partial", directory / f"evidence-{row.id}.pcap"
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        digest, size = hashlib.sha256(), 0
        with partial.open("wb") as out:  # shortcut: a megabyte write blocks the loop for a moment, move to a thread if uploads get busy
            async for chunk in request.stream():
                size += len(chunk)
                if size > limit:
                    raise _refuse(status.HTTP_413_CONTENT_TOO_LARGE, f"The file is over the {settings.PCAP_MAX_UPLOAD_MB} MB upload limit.")
                digest.update(chunk)
                out.write(chunk)
        if size == 0:
            raise _refuse(status.HTTP_400_BAD_REQUEST, "The file is empty.")
        try:
            validate_pcap_magic(partial, "none")
        except ValueError as exc:
            raise _refuse(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, f"{exc}. Compressed files are not accepted: upload the .pcap or .pcapng itself.") from exc
        os.replace(partial, destination)
    except BaseException:
        partial.unlink(missing_ok=True)
        destination.unlink(missing_ok=True)
        await session.delete(row)
        await session.commit()
        raise

    row.storage_key = destination.relative_to(settings.PCAP_STORAGE_DIR).as_posix()
    row.size_bytes, row.sha256, row.hash_status = size, digest.hexdigest(), "complete"
    row.status, row.uploaded_at, row.upload_started_at = "complete", datetime.now(timezone.utc), None
    await session.commit()
    try:
        await asyncio.to_thread(start_pcap_analysis, row.id)
    except Exception:  # the file is safe; analysis can be started again from the evidence list
        logger.exception("Uploaded capture %s is stored but its analysis did not start", row.id)
    return {"file_id": row.id, "investigation_id": workspace.id, "filename": row.file_name, "size_bytes": size, "sha256": row.sha256}
