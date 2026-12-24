from __future__ import annotations

import json
import os
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from pcap import PCapError, PCapFileNotReady, PCapManager, validate_user_filter

import agent_config
from auth import _guard_pcap
from common import _iso_z


router = APIRouter()
logger = logging.getLogger(__name__)

# The master can change how much history is kept; the choice survives a restart of the collector.
_SETTINGS_FILE = agent_config.PCAP_STORAGE_DIR.parent / "pcap-settings.json"


def _read_settings() -> dict[str, Any]:
    try:
        data = json.loads(_SETTINGS_FILE.read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _saved_settings() -> dict[str, int]:
    data = _read_settings()
    try:
        history, total = int(data["history_seconds"]), int(data["max_total_mb"])
    except (KeyError, TypeError, ValueError):
        return {}
    return {"history_seconds": history, "max_total_mb": total} if 60 <= history <= 7 * 86400 and total >= 1 else {}


def _saved_user_filter() -> str:
    value = _read_settings().get("user_filter", "")
    try:
        # Read back with the same character check, so an edited file cannot carry anything the route would refuse.
        return validate_user_filter(value, compile_check=False) if isinstance(value, str) else ""
    except ValueError:
        return ""


def _save_settings(**changes: Any) -> None:
    """Merge into the settings file: history and the filter are saved by different routes and must not erase each other."""
    merged = json.dumps({**_read_settings(), **changes})  # read before the file is opened for writing (that empties it)
    try:
        _SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(_SETTINGS_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        if hasattr(os, "fchmod"):  # not on Windows, where the state folder's access list protects the file
            os.fchmod(descriptor, 0o600)  # an older, looser file is tightened too
        with os.fdopen(descriptor, "w") as stream:
            stream.write(merged)
    except OSError:
        logger.warning("Could not save the capture settings; they last until the collector restarts", exc_info=True)


def _make_manager(history_seconds: int, full_seconds: int, max_total_mb: int, user_filter: str = "") -> PCapManager:
    return PCapManager(
        enabled=agent_config.PCAP_ENABLED,
        interface=agent_config.PCAP_INTERFACE,
        snaplen=agent_config.PCAP_SNAPLEN,
        rotation_seconds=agent_config.PCAP_ROTATION_SECONDS,
        history_seconds=history_seconds,
        full_seconds=full_seconds,
        trim_enabled=agent_config.PCAP_TRIM_ENABLED,
        max_size_mb=agent_config.PCAP_MAX_SIZE_MB,
        filter_exclude=agent_config.PCAP_FILTER_EXCLUDE,
        user_filter=user_filter,
        storage_dir=agent_config.PCAP_STORAGE_DIR,
        compression=agent_config.PCAP_COMPRESSION,
        snapshot_ttl_seconds=agent_config.PCAP_SNAPSHOT_TTL_SECONDS,
        max_active_snapshots=agent_config.PCAP_MAX_ACTIVE_SNAPSHOTS,
        alert_snaplen=agent_config.PCAP_ALERT_SNAPLEN,
        alert_window_seconds=agent_config.PCAP_ALERT_WINDOW_SECONDS,
        max_total_bytes=max_total_mb * 1024 * 1024,
        max_pinned_bytes=(agent_config.PCAP_MAX_PINNED_SIZE_MB if max_total_mb == agent_config.PCAP_MAX_TOTAL_SIZE_MB else max_total_mb) * 1024 * 1024,
    )


_SAVED = _saved_settings()
_PCAP_MANAGER = _make_manager(
    _SAVED.get("history_seconds", agent_config.PCAP_HISTORY_SECONDS),
    _SAVED.get("history_seconds", agent_config.PCAP_FULL_SECONDS),
    _SAVED.get("max_total_mb", agent_config.PCAP_MAX_TOTAL_SIZE_MB),
    _saved_user_filter(),
)
if _SAVED:
    _PCAP_MANAGER.settings_source = "saved"


class _HistorySettings(BaseModel):
    history_seconds: int = Field(ge=60, le=7 * 86400)
    max_total_mb: int = Field(ge=1, le=10_485_760)


@router.post("/api/v1/capture/settings")
def capture_settings(body: _HistorySettings, x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    try:
        _PCAP_MANAGER.apply_history(history_seconds=body.history_seconds, max_total_bytes=body.max_total_mb * 1024 * 1024)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _save_settings(**body.model_dump())
    return {"schema_version": 1, **_PCAP_MANAGER.status()}


class _FilterSettings(BaseModel):
    filter: str = Field(default="", max_length=512)


@router.post("/api/v1/capture/filter")
def capture_filter(body: _FilterSettings, x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    """Keep only the traffic that matches (blank keeps everything). Starts with the next capture segment."""
    _guard_pcap(x_palantir_agent_token)
    try:
        tidy = _PCAP_MANAGER.apply_filter(body.filter)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _save_settings(user_filter=tidy)
    return {"schema_version": 1, **_PCAP_MANAGER.status()}




@router.get("/api/v1/capture/status")
def capture_status(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    return {"schema_version": 1, **_PCAP_MANAGER.status()}


@router.get("/v1/pcap/status")
def canonical_capture_status(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    return {
        "schema_version": agent_config.SCHEMA_VERSION,
        "collector_version": agent_config.APP_VERSION,
        "checked_at": _iso_z(datetime.now(timezone.utc)),
        "status": _PCAP_MANAGER.status(),
    }


@router.post("/api/v1/capture/start")
def capture_start(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    if not _PCAP_MANAGER.start():
        raise HTTPException(status_code=503, detail=_PCAP_MANAGER.status()["last_error"] or "Packet capture could not start")
    return {"schema_version": 1, **_PCAP_MANAGER.status()}


@router.post("/api/v1/capture/stop")
def capture_stop(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    _PCAP_MANAGER.stop()
    return {"schema_version": 1, **_PCAP_MANAGER.status()}


@router.post("/api/v1/capture/snapshot")
def capture_snapshot(x_palantir_agent_token: str | None = Header(default=None)) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    try:
        return {"schema_version": 1, **_PCAP_MANAGER.snapshot()}
    except PCapError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/v1/pcap/snapshot")
def canonical_capture_snapshot(
    trigger_type: str = Query(default="manual", pattern="^(manual|alert|anomaly)$"),
    x_palantir_agent_token: str | None = Header(default=None),
    window_seconds: int | None = Query(default=None, ge=60, le=604800, description="Only the most recent part of the history"),
) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    try:
        # A direct call (tests, scripts) leaves FastAPI's Query default object in place.
        window = window_seconds if isinstance(window_seconds, int) else None
        manifest = _PCAP_MANAGER.snapshot(trigger_type=trigger_type, window_seconds=window)
    except PCapError as exc:
        raise HTTPException(status_code=409, detail={"code": "snapshot_unavailable", "message": str(exc)}) from exc
    return {"schema_version": agent_config.SCHEMA_VERSION, "collector_version": agent_config.APP_VERSION, **manifest}


@router.get("/api/v1/capture/files")
def capture_files(
    snapshot_id: str | None = Query(default=None, pattern=r"^[0-9a-f]{32}$"),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    return {"schema_version": 1, "files": _PCAP_MANAGER.files(snapshot_id)}


@router.get("/v1/pcap/files")
def canonical_capture_files(
    snapshot_id: str | None = Query(default=None, pattern=r"^[0-9a-f]{32}$"),
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    return {
        "schema_version": agent_config.SCHEMA_VERSION,
        "collector_version": agent_config.APP_VERSION,
        "files": _PCAP_MANAGER.files(snapshot_id),
    }


def _pcap_file_response(file_id: str) -> FileResponse:
    try:
        path, media_type = _PCAP_MANAGER.file_path(file_id)
    except PCapFileNotReady as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="PCAP file not found") from exc
    return FileResponse(
        path,
        media_type=media_type,
        filename=path.name,
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


@router.get("/api/v1/capture/files/{file_id}/content")
def capture_file_content(
    file_id: str,
    x_palantir_agent_token: str | None = Header(default=None),
) -> FileResponse:
    _guard_pcap(x_palantir_agent_token)
    return _pcap_file_response(file_id)


@router.get("/v1/pcap/files/{file_id}/content")
def canonical_capture_file_content(
    file_id: str,
    x_palantir_agent_token: str | None = Header(default=None),
) -> FileResponse:
    _guard_pcap(x_palantir_agent_token)
    return _pcap_file_response(file_id)


@router.post("/api/v1/capture/snapshots/{snapshot_id}/release")
def capture_snapshot_release(
    snapshot_id: str,
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    if not _PCAP_MANAGER.release_snapshot(snapshot_id):
        raise HTTPException(status_code=404, detail="PCAP snapshot not found")
    return {"released": True, "snapshot_id": snapshot_id}


@router.post("/v1/pcap/snapshots/{snapshot_id}/release")
def canonical_capture_snapshot_release(
    snapshot_id: str,
    x_palantir_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    _guard_pcap(x_palantir_agent_token)
    if not _PCAP_MANAGER.release_snapshot(snapshot_id):
        raise HTTPException(status_code=404, detail={"code": "snapshot_not_found", "message": "PCAP snapshot not found"})
    return {
        "schema_version": agent_config.SCHEMA_VERSION,
        "collector_version": agent_config.APP_VERSION,
        "released": True,
        "snapshot_id": snapshot_id,
    }
