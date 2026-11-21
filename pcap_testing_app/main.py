"""Standalone PCAP Pipeline Test Harness & Analysis Server.

Provides endpoints to:
1. Upload any raw or compressed (.pcap, .pcap.gz, .pcap.zst) file.
2. Run stages individually:
   - Stage 1: Validation & Header Inspection
   - Stage 2: Flow Extraction (5-tuple aggregation, byte/packet counts, TCP flags)
   - Stage 3: Session Reassembly (TCP stream tracking, bidirectional streams)
   - Stage 4: Artifact Extraction (DNS queries, TLS ClientHello SNI/JA3, HTTP requests)
   - Stage 5: IOC Extraction (IPs, domains, hashes, URLs)
   - Stage 6: Threat Intel Enrichment (AbuseIPDB, VirusTotal, AlienVault OTX)
   - Stage 7: CVE Matching (Correlating extracted services with CVEs)
   - Stage 8: Severity Scoring (CVSS max, composite severity)
3. Run all stages in a single pipeline execution.
4. Inspect intermediate outputs, execution times, and status for each stage independently.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import shutil
import tempfile
import time
from typing import Any, Optional
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

# Import backend pipeline workers and database helpers
import sys
sys.path.insert(0, "/app")

from core.database import get_sync_session
from models.investigation_evidence import InvestigationEvidence
from models.pcap_analysis import (
    PcapAnalysisRuns,
    PcapArtifacts,
    PcapCveMatches,
    PcapFlows,
    PcapIocs,
    PcapSeverityScores,
    TcpSessions,
)
from workers.pcap_pipeline import (
    open_decompressed_pcap,
    pcap_analysis_validate,
    pcap_analysis_extract_flows,
    pcap_analysis_reconstruct_sessions,
    pcap_analysis_extract_artifacts,
    pcap_analysis_extract_iocs,
    pcap_analysis_enrich_iocs,
    pcap_analysis_match_cve,
    pcap_analysis_score_severity,
)
from sqlalchemy import select, func, delete

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("pcap_testing_app")

UPLOAD_DIR = Path("/var/lib/palantir-evidence/testing")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="PALANTIR PCAP Testing Suite", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory registry of uploaded files and individual stage runs
UPLOAD_REGISTRY: dict[str, dict[str, Any]] = {}
RUN_REGISTRY: dict[str, dict[str, Any]] = {}


@app.get("/api/health")
def health():
    return {"status": "ok", "time": datetime.now(timezone.utc).isoformat()}


@app.post("/api/upload")
async def upload_pcap(request: Request, x_filename: Optional[str] = Header(None)):
    """Upload a manual PCAP file (.pcap, .pcap.gz, .pcap.zst) as raw body for step-by-step testing."""
    file_id = uuid4().hex[:12]
    original_filename = x_filename or f"uploaded_{file_id}.pcap"
    saved_path = UPLOAD_DIR / f"{file_id}_{original_filename}"

    body = await request.body()
    if not body:
        raise HTTPException(status_code=400, detail="Empty request body")

    with open(saved_path, "wb") as f:
        f.write(body)

    size_bytes = len(body)

    # Check for existing evidence record or create dummy evidence entry in DB for pipeline stages
    with get_sync_session() as session:
        # Create a mock investigation evidence entry so standard pipeline worker tasks can run
        storage_rel_key = f"testing/{saved_path.name}"
        ev = InvestigationEvidence(
            investigation_id=134,
            node_id=17,
            evidence_type="pcap_collection",
            file_name=original_filename,
            storage_key=storage_rel_key,
            size_bytes=size_bytes,
            status="complete",
            captured_at=datetime.now(timezone.utc),
        )
        session.add(ev)
        session.commit()
        session.refresh(ev)
        db_evidence_id = ev.id

    meta = {
        "file_id": file_id,
        "evidence_id": db_evidence_id,
        "filename": original_filename,
        "filepath": str(saved_path),
        "size_bytes": size_bytes,
        "uploaded_at": datetime.now(timezone.utc).isoformat(),
        "stages": {},
    }
    UPLOAD_REGISTRY[file_id] = meta

    return meta


@app.get("/api/files")
def list_files():
    """List all uploaded PCAP test files."""
    return {"items": list(UPLOAD_REGISTRY.values())}


@app.get("/api/files/{file_id}")
def get_file(file_id: str):
    if file_id not in UPLOAD_REGISTRY:
        raise HTTPException(status_code=404, detail="File not found")
    return UPLOAD_REGISTRY[file_id]


# ─────────────────────────────────────────────────────────────────────────────
# Step-by-Step Stage Runners
# ─────────────────────────────────────────────────────────────────────────────

@app.post("/api/files/{file_id}/stage/1-validate")
def run_stage_validate(file_id: str, run_id: Optional[str] = None):
    """Run Stage 1: Validation, magic bytes inspection, packet counts, duration."""
    if file_id not in UPLOAD_REGISTRY:
        raise HTTPException(status_code=404, detail="File not found")
    meta = UPLOAD_REGISTRY[file_id]
    run_id = run_id or f"test_run_{uuid4().hex[:8]}"

    # Ensure run entry exists
    with get_sync_session() as session:
        existing = session.execute(
            select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)
        ).scalar_one_or_none()
        if not existing:
            run = PcapAnalysisRuns(
                run_id=run_id,
                evidence_id=meta["evidence_id"],
                investigation_id=134,
                node_id=17,
                status="running",
                current_step="validate",
                started_at=datetime.now(timezone.utc),
            )
            session.add(run)
            session.commit()

    start_time = time.perf_counter()
    try:
        # Call stage 1 worker function
        result = pcap_analysis_validate.run(evidence_id=meta["evidence_id"], run_id=run_id)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        stage_info = {
            "stage": "1-validate",
            "run_id": run_id,
            "status": "success",
            "duration_ms": duration_ms,
            "result": result,
        }
        meta["stages"]["1-validate"] = stage_info
        return stage_info
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        err = {"stage": "1-validate", "run_id": run_id, "status": "failed", "duration_ms": duration_ms, "error": str(exc)}
        meta["stages"]["1-validate"] = err
        return JSONResponse(status_code=500, content=err)


@app.post("/api/files/{file_id}/stage/2-flows")
def run_stage_flows(file_id: str, run_id: str = Query(...)):
    """Run Stage 2: 5-tuple flow aggregation, bytes/packets counting, TCP flags extraction."""
    if file_id not in UPLOAD_REGISTRY:
        raise HTTPException(status_code=404, detail="File not found")
    meta = UPLOAD_REGISTRY[file_id]

    start_time = time.perf_counter()
    try:
        result = pcap_analysis_extract_flows.run(meta["evidence_id"], run_id=run_id)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        with get_sync_session() as session:
            flow_count = session.execute(
                select(func.count(PcapFlows.id)).where(PcapFlows.run_id == run_id)
            ).scalar() or 0
            sample_flows = [
                {
                    "src_ip": f.src_ip,
                    "dst_ip": f.dst_ip,
                    "src_port": f.src_port,
                    "dst_port": f.dst_port,
                    "protocol": f.protocol,
                    "packet_count": (f.packet_count or 0) + (f.reverse_packet_count or 0),
                    "forward_packets": f.packet_count,
                    "reverse_packets": f.reverse_packet_count,
                    "byte_count": (f.byte_count or 0) + (f.reverse_byte_count or 0),
                    "flags": f.flags,
                    "duration_seconds": f.duration_seconds,
                }
                for f in session.execute(select(PcapFlows).where(PcapFlows.run_id == run_id).limit(10)).scalars().all()
            ]

        stage_info = {
            "stage": "2-flows",
            "run_id": run_id,
            "status": "success",
            "duration_ms": duration_ms,
            "flow_count": flow_count,
            "sample_flows": sample_flows,
            "result": result,
        }
        meta["stages"]["2-flows"] = stage_info
        return stage_info
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        err = {"stage": "2-flows", "run_id": run_id, "status": "failed", "duration_ms": duration_ms, "error": str(exc)}
        meta["stages"]["2-flows"] = err
        return JSONResponse(status_code=500, content=err)


@app.post("/api/files/{file_id}/stage/3-sessions")
def run_stage_sessions(file_id: str, run_id: str = Query(...)):
    """Run Stage 3: TCP stream reassembly and state machine tracking."""
    if file_id not in UPLOAD_REGISTRY:
        raise HTTPException(status_code=404, detail="File not found")
    meta = UPLOAD_REGISTRY[file_id]

    start_time = time.perf_counter()
    try:
        result = pcap_analysis_reconstruct_sessions.run(meta["evidence_id"], run_id=run_id)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        with get_sync_session() as session:
            sess_count = session.execute(
                select(func.count(TcpSessions.id)).where(TcpSessions.run_id == run_id)
            ).scalar() or 0
            samples = [
                {
                    "src_ip": str(s.src_ip),
                    "dst_ip": str(s.dst_ip),
                    "src_port": s.src_port,
                    "dst_port": s.dst_port,
                    "state": s.state,
                    "total_bytes": s.total_bytes,
                    "reassembled_bytes": s.reassembled_bytes,
                    "retransmit_bytes": s.retransmit_bytes,
                    "reassembly_quality": s.reassembly_quality,
                }
                for s in session.execute(select(TcpSessions).where(TcpSessions.run_id == run_id).limit(10)).scalars().all()
            ]

        stage_info = {
            "stage": "3-sessions",
            "run_id": run_id,
            "status": "success",
            "duration_ms": duration_ms,
            "session_count": sess_count,
            "samples": samples,
            "result": result,
        }
        meta["stages"]["3-sessions"] = stage_info
        return stage_info
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        err = {"stage": "3-sessions", "run_id": run_id, "status": "failed", "duration_ms": duration_ms, "error": str(exc)}
        meta["stages"]["3-sessions"] = err
        return JSONResponse(status_code=500, content=err)


@app.post("/api/files/{file_id}/stage/4-artifacts")
def run_stage_artifacts(file_id: str, run_id: str = Query(...)):
    """Run Stage 4: Artifact extraction (DNS queries/answers, TLS SNI/JA3, HTTP headers)."""
    if file_id not in UPLOAD_REGISTRY:
        raise HTTPException(status_code=404, detail="File not found")
    meta = UPLOAD_REGISTRY[file_id]

    start_time = time.perf_counter()
    try:
        result = pcap_analysis_extract_artifacts.run(meta["evidence_id"], run_id=run_id)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        with get_sync_session() as session:
            art_count = session.execute(
                select(func.count(PcapArtifacts.id)).where(PcapArtifacts.run_id == run_id)
            ).scalar() or 0
            samples = [
                {
                    "artifact_type": a.artifact_type,
                    "content_type": a.content_type,
                    "content_length": a.content_length,
                    "sha256": a.sha256,
                    "source_uri": a.source_uri,
                    "source_protocol": a.source_protocol,
                    "method": (a.metadata_json or {}).get("method") if a.artifact_type == "http_request" else None,
                    "host": (a.metadata_json or {}).get("host") if a.artifact_type == "http_request" else None,
                    "uri": (a.metadata_json or {}).get("uri") if a.artifact_type == "http_request" else None,
                    "filename": (a.metadata_json or {}).get("filename") if a.artifact_type == "http_file" else None,
                }
                for a in session.execute(select(PcapArtifacts).where(PcapArtifacts.run_id == run_id).limit(15)).scalars().all()
            ]

        stage_info = {
            "stage": "4-artifacts",
            "run_id": run_id,
            "status": "success",
            "duration_ms": duration_ms,
            "artifact_count": art_count,
            "samples": samples,
            "result": result,
        }
        meta["stages"]["4-artifacts"] = stage_info
        return stage_info
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        err = {"stage": "4-artifacts", "run_id": run_id, "status": "failed", "duration_ms": duration_ms, "error": str(exc)}
        meta["stages"]["4-artifacts"] = err
        return JSONResponse(status_code=500, content=err)


@app.post("/api/files/{file_id}/stage/5-iocs")
def run_stage_iocs(file_id: str, run_id: str = Query(...)):
    """Run Stage 5: Indicators of Compromise extraction (IPs, domains, hashes, URLs)."""
    if file_id not in UPLOAD_REGISTRY:
        raise HTTPException(status_code=404, detail="File not found")
    meta = UPLOAD_REGISTRY[file_id]

    start_time = time.perf_counter()
    try:
        result = pcap_analysis_extract_iocs.run(meta["evidence_id"], run_id=run_id)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        with get_sync_session() as session:
            ioc_count = session.execute(
                select(func.count(PcapIocs.id)).where(PcapIocs.run_id == run_id)
            ).scalar() or 0
            samples = [
                {
                    "ioc_type": i.ioc_type,
                    "ioc_value": i.ioc_value,
                    "context": i.context,
                    "is_allowlisted": i.is_allowlisted,
                }
                for i in session.execute(select(PcapIocs).where(PcapIocs.run_id == run_id).limit(20)).scalars().all()
            ]

        stage_info = {
            "stage": "5-iocs",
            "run_id": run_id,
            "status": "success",
            "duration_ms": duration_ms,
            "ioc_count": ioc_count,
            "samples": samples,
            "result": result,
        }
        meta["stages"]["5-iocs"] = stage_info
        return stage_info
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        err = {"stage": "5-iocs", "run_id": run_id, "status": "failed", "duration_ms": duration_ms, "error": str(exc)}
        meta["stages"]["5-iocs"] = err
        return JSONResponse(status_code=500, content=err)


@app.post("/api/files/{file_id}/stage/6-enrich")
def run_stage_enrich(file_id: str, run_id: str = Query(...)):
    """Run Stage 6: Threat intelligence enrichment."""
    if file_id not in UPLOAD_REGISTRY:
        raise HTTPException(status_code=404, detail="File not found")
    meta = UPLOAD_REGISTRY[file_id]

    start_time = time.perf_counter()
    try:
        result = pcap_analysis_enrich_iocs.run(meta["evidence_id"], run_id=run_id)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        stage_info = {
            "stage": "6-enrich",
            "run_id": run_id,
            "status": "success",
            "duration_ms": duration_ms,
            "result": result,
        }
        meta["stages"]["6-enrich"] = stage_info
        return stage_info
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        err = {"stage": "6-enrich", "run_id": run_id, "status": "failed", "duration_ms": duration_ms, "error": str(exc)}
        meta["stages"]["6-enrich"] = err
        return JSONResponse(status_code=500, content=err)


@app.post("/api/files/{file_id}/stage/7-cve")
def run_stage_cve(file_id: str, run_id: str = Query(...)):
    """Run Stage 7: CVE matching for extracted protocols and services."""
    if file_id not in UPLOAD_REGISTRY:
        raise HTTPException(status_code=404, detail="File not found")
    meta = UPLOAD_REGISTRY[file_id]

    start_time = time.perf_counter()
    try:
        result = pcap_analysis_match_cve.run(meta["evidence_id"], run_id=run_id)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        with get_sync_session() as session:
            cve_count = session.execute(
                select(func.count(PcapCveMatches.id)).where(PcapCveMatches.run_id == run_id)
            ).scalar() or 0
            samples = [
                {
                    "cve_id": c.cve_id,
                    "cvss_score": float(c.cvss_score) if c.cvss_score else None,
                    "severity": c.severity,
                    "match_type": c.match_type,
                    "description": c.description,
                }
                for c in session.execute(select(PcapCveMatches).where(PcapCveMatches.run_id == run_id).limit(10)).scalars().all()
            ]

        stage_info = {
            "stage": "7-cve",
            "run_id": run_id,
            "status": "success",
            "duration_ms": duration_ms,
            "cve_count": cve_count,
            "samples": samples,
            "result": result,
        }
        meta["stages"]["7-cve"] = stage_info
        return stage_info
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        err = {"stage": "7-cve", "run_id": run_id, "status": "failed", "duration_ms": duration_ms, "error": str(exc)}
        meta["stages"]["7-cve"] = err
        return JSONResponse(status_code=500, content=err)


@app.post("/api/files/{file_id}/stage/8-severity")
def run_stage_severity(file_id: str, run_id: str = Query(...)):
    """Run Stage 8: Composite severity scoring."""
    if file_id not in UPLOAD_REGISTRY:
        raise HTTPException(status_code=404, detail="File not found")
    meta = UPLOAD_REGISTRY[file_id]

    start_time = time.perf_counter()
    try:
        result = pcap_analysis_score_severity.run(meta["evidence_id"], run_id=run_id)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        with get_sync_session() as session:
            score = session.execute(
                select(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id)
            ).scalar_one_or_none()
            score_data = {
                "overall_score": score.overall_score if score else None,
                "overall_severity": score.overall_severity if score else None,
                "cvss_base_max": score.cvss_base_max if score else None,
                "ioc_risk_score": score.ioc_risk_score if score else None,
                "anomaly_score": score.anomaly_score if score else None,
            } if score else {}

        stage_info = {
            "stage": "8-severity",
            "run_id": run_id,
            "status": "success",
            "duration_ms": duration_ms,
            "score": score_data,
            "result": result,
        }
        meta["stages"]["8-severity"] = stage_info
        return stage_info
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        err = {"stage": "8-severity", "run_id": run_id, "status": "failed", "duration_ms": duration_ms, "error": str(exc)}
        meta["stages"]["8-severity"] = err
        return JSONResponse(status_code=500, content=err)


@app.post("/api/files/{file_id}/run-all")
def run_all_stages(file_id: str):
    """Run all 8 stages sequentially on the uploaded PCAP file."""
    run_id = f"test_{uuid4().hex[:10]}"
    results = {}
    for stage_func, name in [
        (run_stage_validate, "1-validate"),
        (run_stage_flows, "2-flows"),
        (run_stage_sessions, "3-sessions"),
        (run_stage_artifacts, "4-artifacts"),
        (run_stage_iocs, "5-iocs"),
        (run_stage_enrich, "6-enrich"),
        (run_stage_cve, "7-cve"),
        (run_stage_severity, "8-severity"),
    ]:
        if name == "1-validate":
            res = stage_func(file_id, run_id=run_id)
        else:
            res = stage_func(file_id, run_id=run_id)
        results[name] = res
        if isinstance(res, JSONResponse) and res.status_code != 200:
            break
    return {"run_id": run_id, "results": results}


# ─────────────────────────────────────────────────────────────────────────────
# Built-in Interactive Web UI
# ─────────────────────────────────────────────────────────────────────────────

INDEX_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>PALANTIR - PCAP Forensic Stage-by-Stage Test Harness</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Space+Grotesk:wght@400;600;700&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #0D0F12;
      --card-bg: #14171B;
      --border: #262B32;
      --accent: #C6FF00;
      --text: #E3E2E5;
      --muted: #8B93A0;
      --danger: #FF5252;
      --success: #00E676;
      --cyan: #00E5FF;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: 'Space Grotesk', sans-serif;
      padding: 24px;
      line-height: 1.5;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 24px;
    }
    .kicker { font-family: 'JetBrains Mono', monospace; font-size: 11px; color: var(--accent); font-weight: 700; text-transform: uppercase; }
    h1 { font-size: 20px; font-weight: 700; }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 700;
      font-family: 'JetBrains Mono', monospace;
      background: #1F252E;
      color: var(--accent);
      border: 1px solid var(--border);
    }
    .container {
      display: grid;
      grid-template-columns: 360px 1fr;
      gap: 24px;
    }
    .panel {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 20px;
    }
    .panel-title {
      font-size: 14px;
      font-weight: 700;
      margin-bottom: 14px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .upload-zone {
      border: 2px dashed var(--border);
      border-radius: 6px;
      padding: 28px 16px;
      text-align: center;
      cursor: pointer;
      transition: all 0.2s;
      background: #101215;
    }
    .upload-zone:hover {
      border-color: var(--accent);
      background: #14181B;
    }
    .upload-zone input { display: none; }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 8px 14px;
      border-radius: 4px;
      border: none;
      background: var(--accent);
      color: #000;
      font-weight: 700;
      font-size: 12px;
      cursor: pointer;
      transition: opacity 0.2s;
    }
    .btn:hover { opacity: 0.9; }
    .btn.secondary {
      background: #20242B;
      color: var(--text);
      border: 1px solid var(--border);
    }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .file-list { margin-top: 16px; display: flex; flex-direction: column; gap: 8px; }
    .file-item {
      padding: 10px 12px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: #101215;
      cursor: pointer;
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 12px;
    }
    .file-item.active {
      border-color: var(--accent);
      background: #171E15;
    }
    .stage-card {
      border: 1px solid var(--border);
      border-radius: 6px;
      background: #101215;
      margin-bottom: 14px;
      overflow: hidden;
    }
    .stage-header {
      padding: 12px 16px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid transparent;
      background: #13161A;
    }
    .stage-card.open .stage-header { border-bottom-color: var(--border); }
    .stage-name { font-weight: 700; font-size: 13px; display: flex; align-items: center; gap: 8px; }
    .stage-body { padding: 16px; display: none; font-size: 13px; }
    .stage-card.open .stage-body { display: block; }
    .summary-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }
    .summary-card {
      background: #181C22;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 14px;
    }
    .summary-card .label {
      font-size: 11px;
      color: var(--muted);
      text-transform: uppercase;
      font-family: 'JetBrains Mono', monospace;
      margin-bottom: 4px;
    }
    .summary-card .val {
      font-size: 16px;
      font-weight: 700;
      color: var(--accent);
      font-family: 'JetBrains Mono', monospace;
    }
    .data-table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 10px;
      margin-bottom: 16px;
      font-size: 12px;
    }
    .data-table th, .data-table td {
      border: 1px solid var(--border);
      padding: 8px 10px;
      text-align: left;
    }
    .data-table th {
      background: #181C22;
      color: var(--muted);
      font-family: 'JetBrains Mono', monospace;
      font-size: 11px;
    }
    .data-table tr:nth-child(even) { background: #13161A; }
    .data-table code {
      font-family: 'JetBrains Mono', monospace;
      color: var(--cyan);
      background: #090B0D;
      padding: 2px 4px;
      border-radius: 3px;
    }
    details.raw-json-details {
      margin-top: 14px;
      border: 1px solid var(--border);
      border-radius: 4px;
      background: #090B0D;
    }
    details.raw-json-details summary {
      padding: 8px 12px;
      cursor: pointer;
      font-family: 'JetBrains Mono', monospace;
      font-size: 11px;
      color: var(--muted);
      user-select: none;
    }
    details.raw-json-details summary:hover {
      color: var(--accent);
    }
    pre {
      background: #090B0D;
      padding: 12px;
      border-radius: 0 0 4px 4px;
      overflow-x: auto;
      max-height: 280px;
      color: #BFC7D5;
      font-family: 'JetBrains Mono', monospace;
      font-size: 11px;
      border-top: 1px solid var(--border);
    }
    .status-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      display: inline-block;
      background: var(--muted);
    }
    .status-dot.success { background: var(--success); }
    .status-dot.failed { background: var(--danger); }
    .status-dot.running { background: var(--accent); animation: pulse 1s infinite alternate; }
    @keyframes pulse { from { opacity: 0.4; } to { opacity: 1; } }
  </style>
</head>
<body>
  <header>
    <div>
      <div class="kicker">PALANTIR Phase 2 Isolation Suite</div>
      <h1>PCAP Step-by-Step Testing & Verification Harness</h1>
    </div>
    <div>
      <span class="badge">Branch: PCAP_Testing</span>
    </div>
  </header>

  <div class="container">
    <!-- Left Panel: File Manager & Upload -->
    <div class="panel">
      <div class="panel-title">
        <span>1. PCAP File Target</span>
      </div>

      <div class="upload-zone" onclick="document.getElementById('fileInput').click()">
        <input type="file" id="fileInput" accept=".pcap,.pcap.gz,.pcap.zst,.cap" onchange="handleUpload(this)">
        <p style="font-weight: 700; font-size: 13px;">Upload PCAP File</p>
        <p style="font-size: 11px; color: var(--muted); margin-top: 4px;">.pcap, .pcap.gz, .pcap.zst</p>
      </div>

      <div style="margin-top: 16px; display: flex; gap: 8px;">
        <button class="btn" style="width: 100%;" onclick="runAll()" id="btnRunAll" disabled>Run All 8 Stages</button>
      </div>

      <div class="file-list" id="fileList">
        <div style="font-size: 12px; color: var(--muted); text-align: center; padding: 12px;">No file uploaded yet.</div>
      </div>
    </div>

    <!-- Right Panel: Step-by-Step Stage Verification -->
    <div class="panel">
      <div class="panel-title">
        <span>2. Isolated Pipeline Stages</span>
        <span id="activeRunLabel" style="font-family: 'JetBrains Mono'; font-size: 11px; color: var(--muted);">No run active</span>
      </div>

      <div id="stagesContainer">
        <!-- Stages will be populated here -->
      </div>
    </div>
  </div>

  <script>
    const STAGES = [
      { id: "1-validate", title: "Stage 1: Validation & Header Inspection", desc: "Checks magic bytes, PCAP format, packet count and capture duration." },
      { id: "2-flows", title: "Stage 2: Flow Extraction", desc: "Aggregates 5-tuple flows, computes volume statistics and TCP flag sequences." },
      { id: "3-sessions", title: "Stage 3: Session Reassembly", desc: "Reconstructs TCP bidirectional byte streams and state machine." },
      { id: "4-artifacts", title: "Stage 4: Protocol Artifacts", desc: "Parses DNS questions/answers, TLS SNI & JA3 hashes, and HTTP traffic." },
      { id: "5-iocs", title: "Stage 5: IOC Extraction", desc: "Extracts IPs, domains, hashes, and filters internal RFC1918 addresses." },
      { id: "6-enrich", title: "Stage 6: Threat Intel Enrichment", desc: "Queries threat intelligence feeds for identified external IOCs." },
      { id: "7-cve", title: "Stage 7: CVE Matching", desc: "Matches detected protocols and application versions against vulnerability catalog." },
      { id: "8-severity", title: "Stage 8: Severity Scoring", desc: "Computes composite CVSS scores and generates risk classification." }
    ];

    let currentFileId = null;
    let currentRunId = null;

    function renderStages() {
      const container = document.getElementById('stagesContainer');
      container.innerHTML = STAGES.map(s => `
        <div class="stage-card" id="card-${s.id}">
          <div class="stage-header">
            <div class="stage-name">
              <span class="status-dot" id="dot-${s.id}"></span>
              <span>${s.title}</span>
            </div>
            <div style="display: flex; gap: 8px; align-items: center;">
              <span id="time-${s.id}" style="font-family: 'JetBrains Mono'; font-size: 11px; color: var(--muted);"></span>
              <button class="btn secondary" style="padding: 4px 10px; font-size: 11px;" onclick="runSingleStage('${s.id}')" id="btn-${s.id}" disabled>Run Stage</button>
              <button class="btn secondary" style="padding: 4px 8px; font-size: 11px;" onclick="toggleDetails('${s.id}')">View</button>
            </div>
          </div>
          <div class="stage-body" id="body-${s.id}">
            <p style="color: var(--muted); margin-bottom: 12px; font-size: 12px;">${s.desc}</p>
            <div id="human-summary-${s.id}" style="margin-bottom: 12px;"></div>
            <details class="raw-json-details" id="details-${s.id}">
              <summary>View Raw JSON Payload</summary>
              <pre id="output-${s.id}">Awaiting execution...</pre>
            </details>
          </div>
        </div>
      `).join('');
    }

    function toggleDetails(stageId) {
      const card = document.getElementById(`card-${stageId}`);
      card.classList.toggle('open');
    }

    async function handleUpload(input) {
      if (!input.files || !input.files[0]) return;
      const file = input.files[0];

      const res = await fetch('/api/upload', {
        method: 'POST',
        headers: { 'X-Filename': encodeURIComponent(file.name) },
        body: file
      });
      if (!res.ok) {
        alert('Upload failed');
        return;
      }
      const data = await res.json();
      currentFileId = data.file_id;
      currentRunId = `run_${Date.now()}`;
      document.getElementById('activeRunLabel').textContent = `Run ID: ${currentRunId}`;

      document.getElementById('fileList').innerHTML = `
        <div class="file-item active">
          <div>
            <div style="font-weight: 700;">${data.filename}</div>
            <div style="color: var(--muted); font-size: 11px;">Size: ${(data.size_bytes / 1024).toFixed(1)} KB</div>
          </div>
          <span class="badge">Ready</span>
        </div>
      `;

      document.getElementById('btnRunAll').disabled = false;
      STAGES.forEach(s => {
        document.getElementById(`btn-${s.id}`).disabled = false;
      });
    }

    async function runSingleStage(stageId) {
      if (!currentFileId) return;
      const dot = document.getElementById(`dot-${stageId}`);
      const btn = document.getElementById(`btn-${stageId}`);
      const out = document.getElementById(`output-${stageId}`);
      const timeSpan = document.getElementById(`time-${stageId}`);
      const card = document.getElementById(`card-${stageId}`);

      dot.className = 'status-dot running';
      btn.disabled = true;
      timeSpan.textContent = 'Running...';
      card.classList.add('open');

      const url = `/api/files/${currentFileId}/stage/${stageId}?run_id=${currentRunId}`;
      try {
        const res = await fetch(url, { method: 'POST' });
        const data = await res.json();
        const humanDiv = document.getElementById(`human-summary-${stageId}`);
        if (res.ok && data.status === 'success') {
          dot.className = 'status-dot success';
          timeSpan.textContent = `${data.duration_ms} ms`;
          out.textContent = JSON.stringify(data, null, 2);
          renderHumanSummary(stageId, data, humanDiv);
        } else {
          dot.className = 'status-dot failed';
          timeSpan.textContent = 'Failed';
          out.textContent = JSON.stringify(data, null, 2);
          humanDiv.innerHTML = `<div style="color: var(--danger); font-weight: 700; margin-bottom: 8px;">Error in ${stageId}: ${data.error || 'Execution failed'}</div>`;
        }
      } catch (err) {
        dot.className = 'status-dot failed';
        timeSpan.textContent = 'Error';
        out.textContent = err.message;
        const humanDiv = document.getElementById(`human-summary-${stageId}`);
        if (humanDiv) humanDiv.innerHTML = `<div style="color: var(--danger);">Network or server error: ${err.message}</div>`;
      } finally {
        btn.disabled = false;
      }
    }

    function renderHumanSummary(stageId, data, container) {
      if (!container) return;
      let html = '';

      if (stageId === '1-validate') {
        const r = data.result || {};
        html = `
          <div class="summary-grid">
            <div class="summary-card"><div class="label">Status</div><div class="val" style="color: var(--success);">${r.status || 'valid'}</div></div>
            <div class="summary-card"><div class="label">Packets Count</div><div class="val">${(r.packet_count || 0).toLocaleString()}</div></div>
            <div class="summary-card"><div class="label">File Size</div><div class="val">${((r.file_size || 0) / 1024).toFixed(1)} KB</div></div>
            <div class="summary-card"><div class="label">Snap Length</div><div class="val">${r.snaplen} B</div></div>
            <div class="summary-card"><div class="label">Link Layer</div><div class="val">${r.link_type || 'Ethernet'}</div></div>
            <div class="summary-card"><div class="label">Payload Available</div><div class="val">${r.payload_available ? 'Yes (Full Inspection)' : 'No (Truncated)'}</div></div>
          </div>
          <div style="font-size: 11px; color: var(--muted); font-family: 'JetBrains Mono';">
            Timeline: ${r.first_seen || 'N/A'} → ${r.last_seen || 'N/A'}
          </div>
        `;
      } else if (stageId === '2-flows') {
        const flows = data.sample_flows || [];
        html = `
          <div class="summary-grid">
            <div class="summary-card"><div class="label">Total 5-Tuple Flows</div><div class="val">${data.flow_count || flows.length}</div></div>
          </div>
          <table class="data-table">
            <thead>
              <tr>
                <th>Protocol</th>
                <th>Source Endpoint</th>
                <th>Destination Endpoint</th>
                <th>Bidirectional Packets</th>
                <th>Total Volume</th>
                <th>Flags Observed</th>
                <th>Duration</th>
              </tr>
            </thead>
            <tbody>
              ${flows.map(f => {
                const flags = Object.entries(f.flags || {}).filter(([k,v]) => v > 0).map(([k,v]) => `${k}:${v}`).join(' ') || 'None';
                return `
                  <tr>
                    <td><code>${(f.protocol || '').toUpperCase()}</code></td>
                    <td>${f.src_ip}:${f.src_port}</td>
                    <td>${f.dst_ip}:${f.dst_port}</td>
                    <td><strong>${f.packet_count}</strong> <span style="color:var(--muted); font-size:10px;">(${f.forward_packets || 0} fwd / ${f.reverse_packets || 0} rev)</span></td>
                    <td>${((f.byte_count || 0) / 1024).toFixed(1)} KB</td>
                    <td><code>${flags}</code></td>
                    <td>${(f.duration_seconds || 0).toFixed(3)}s</td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        `;
      } else if (stageId === '3-sessions') {
        const sessions = data.samples || [];
        html = `
          <div class="summary-grid">
            <div class="summary-card"><div class="label">Reassembled Sessions</div><div class="val">${data.session_count || sessions.length}</div></div>
          </div>
          <table class="data-table">
            <thead>
              <tr>
                <th>Client Endpoint</th>
                <th>Server Endpoint</th>
                <th>TCP State</th>
                <th>Total Bytes</th>
                <th>Stream Reassembled</th>
                <th>Retransmissions</th>
                <th>Quality Index</th>
              </tr>
            </thead>
            <tbody>
              ${sessions.map(s => `
                <tr>
                  <td>${s.src_ip}:${s.src_port}</td>
                  <td>${s.dst_ip}:${s.dst_port}</td>
                  <td><span class="badge" style="background:#131C24;">${s.state}</span></td>
                  <td>${s.total_bytes} B</td>
                  <td><strong>${s.reassembled_bytes} B</strong></td>
                  <td style="color:${s.retransmit_bytes > 0 ? 'var(--danger)' : 'var(--muted)'};">${s.retransmit_bytes} B</td>
                  <td><strong style="color:var(--accent);">${((s.reassembly_quality || 1) * 100).toFixed(1)}%</strong></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        `;
      } else if (stageId === '4-artifacts') {
        const artifacts = data.samples || [];
        html = `
          <div class="summary-grid">
            <div class="summary-card"><div class="label">Forensic Artifacts</div><div class="val">${data.artifact_count || artifacts.length}</div></div>
          </div>
          <table class="data-table">
            <thead>
              <tr>
                <th>Artifact Type</th>
                <th>File / URI Identifier</th>
                <th>MIME Content-Type</th>
                <th>Size</th>
                <th>SHA-256 Digest</th>
              </tr>
            </thead>
            <tbody>
              ${artifacts.map(a => `
                <tr>
                  <td><code>${a.artifact_type}</code></td>
                  <td>${a.filename || a.uri || a.source_uri || '—'}</td>
                  <td>${a.content_type || '—'}</td>
                  <td>${a.content_length != null ? `${a.content_length} B` : '—'}</td>
                  <td>${a.sha256 ? `<code title="${a.sha256}">${a.sha256.substring(0, 16)}...</code>` : '<span style="color:var(--muted)">None (Metadata)</span>'}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        `;
      } else if (stageId === '5-iocs') {
        const iocs = data.samples || [];
        html = `
          <div class="summary-grid">
            <div class="summary-card"><div class="label">Identified IOCs</div><div class="val">${data.ioc_count || iocs.length}</div></div>
            <div class="summary-card"><div class="label">External Public IPs</div><div class="val">${(data.result || {}).public_ip_count || 0}</div></div>
            <div class="summary-card"><div class="label">Allowlisted Entities</div><div class="val">${(data.result || {}).allowlisted_count || 0}</div></div>
          </div>
          <table class="data-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Indicator Value</th>
                <th>Classification</th>
                <th>Origin / Source</th>
              </tr>
            </thead>
            <tbody>
              ${iocs.map(i => {
                let badgeClass = 'badge';
                let label = 'External Threat Surface';
                let style = 'color: #FFB74D; font-weight:600;'; // amber warning for general external
                if (i.is_allowlisted) {
                  style = 'color: var(--muted);';
                  label = 'Allowlisted (RFC1918 / Trusted)';
                } else if (i.ioc_type === 'port') {
                  style = 'color: var(--danger); font-weight:700;';
                  label = 'Suspicious Port';
                } else if (i.ioc_type === 'sha256') {
                  style = 'color: var(--cyan); font-weight:600;';
                  label = 'Extracted File Hash';
                }
                return `
                <tr>
                  <td><code>${i.ioc_type}</code></td>
                  <td><strong>${i.ioc_value}</strong></td>
                  <td><span style="${style}">${label}</span></td>
                  <td>${(i.context || {}).source || 'network_layer'}</td>
                </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        `;
      } else if (stageId === '6-enrich') {
        const res = data.result || {};
        html = `
          <div class="summary-grid">
            <div class="summary-card"><div class="label">Enrichment Status</div><div class="val">${res.status || 'complete'}</div></div>
            <div class="summary-card"><div class="label">Indicators Enriched</div><div class="val">${res.enriched || 0}</div></div>
            <div class="summary-card"><div class="label">Provider Feeds</div><div class="val">${res.skipped || 'AbuseIPDB, OTX'}</div></div>
          </div>
        `;
      } else if (stageId === '7-cve') {
        const matches = data.samples || [];
        html = `
          <div class="summary-grid">
            <div class="summary-card"><div class="label">CVE Signatures Matched</div><div class="val" style="color:${matches.length > 0 ? 'var(--danger)' : 'var(--success)'};">${matches.length}</div></div>
          </div>
          ${matches.length === 0 ? '<p style="color:var(--success); font-size:12px;">No known passive CVE signatures detected in unencrypted traffic payloads.</p>' : `
            <table class="data-table">
              <thead><tr><th>CVE ID</th><th>Severity</th><th>CVSS</th><th>Match Heuristic</th></tr></thead>
              <tbody>
                ${matches.map(m => `<tr><td><code>${m.cve_id}</code></td><td style="color:var(--danger);font-weight:700;">${m.severity}</td><td>${m.cvss_score}</td><td>${m.match_type}</td></tr>`).join('')}
              </tbody>
            </table>
          `}
        `;
      } else if (stageId === '8-severity') {
        const s = data.score || {};
        const scoreColor = (s.overall_score || 0) >= 7.0 ? 'var(--danger)' : ((s.overall_score || 0) >= 4.0 ? 'var(--accent)' : 'var(--success)');
        html = `
          <div class="summary-grid">
            <div class="summary-card"><div class="label">Overall Threat Score</div><div class="val" style="color:${scoreColor}; font-size:22px;">${(s.overall_score || 0).toFixed(1)} / 10</div></div>
            <div class="summary-card"><div class="label">Severity Level</div><div class="val" style="color:${scoreColor};">${(s.overall_severity || 'low').toUpperCase()}</div></div>
            <div class="summary-card"><div class="label">Max CVSS Detected</div><div class="val">${(s.cvss_base_max || 0).toFixed(1)}</div></div>
            <div class="summary-card"><div class="label">IOC Risk Factor</div><div class="val">${(s.ioc_risk_score || 0).toFixed(1)}</div></div>
            <div class="summary-card"><div class="label">Network Anomaly Score</div><div class="val">${(s.anomaly_score || 0).toFixed(1)}</div></div>
          </div>
        `;
      }

      container.innerHTML = html;
    }

    async function runAll() {
      if (!currentFileId) return;
      for (const s of STAGES) {
        await runSingleStage(s.id);
      }
    }

    renderStages();
  </script>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
def index():
    return INDEX_HTML


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8050, reload=False)
