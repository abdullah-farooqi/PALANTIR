import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import cast, func, or_, select, String
from sqlalchemy.ext.asyncio import AsyncSession

from core.api_auth import require_read
from core.config import settings
from core.database import get_session
from models.alert import AlertEvent
from models.node import MonitoredNode
from models.pcap_analysis import (
    PcapAnalysisRuns,
    PcapArtifacts,
    PcapCveMatches,
    PcapFlows,
    PcapIocs,
    PcapSeverityScores,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/copilot", tags=["Copilot Preview"])


class CopilotQueryRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=1000)
    host: Optional[str] = Field(default=None, max_length=128)


PRESET_PROMPTS = [
    {
        "id": "summarize_alerts",
        "label": "Summarize active alerts",
        "prompt": "Summarize active alerts across the fleet and rank by urgency.",
    },
    {
        "id": "pcap_findings",
        "label": "What PCAP findings look worst?",
        "prompt": "What PCAP findings look worst on this host?",
    },
    {
        "id": "ioc_threats",
        "label": "List threat-intel IOCs",
        "prompt": "List non-allowlisted IOCs with threat intel matches.",
    },
    {
        "id": "cve_matches",
        "label": "Show CVE matches from captures",
        "prompt": "Show CVE matches from recent PCAP analysis.",
    },
]


@router.get("/presets")
async def get_copilot_presets(_role: None = Depends(require_read)) -> Dict[str, Any]:
    return {
        "presets": PRESET_PROMPTS,
        **_engine_info(bool(settings.COPILOT_LLM_URL)),
        "state": "LIVE",
        "version": "v1.0",
    }


INTENTS = {
    "alerts": "host monitoring alerts and warnings that are firing now, such as CPU, memory or disk; "
              "never about attacks or network traffic contents",
    "iocs": "suspicious or malicious IP addresses, domains or hashes seen in traffic, and threat intelligence",
    "cves": "exploit attempts, attack signatures or known software vulnerabilities (CVE) detected in traffic",
    "findings": "overall summary or risk assessment of packet capture (PCAP) analysis",
    "search": "the question names one specific IP address, domain, URL or file hash to look up",
}
# Preset buttons have a known meaning, so no model is consulted for them.
PRESET_INTENTS = {"summarize_alerts": "alerts", "pcap_findings": "findings", "ioc_threats": "iocs", "cve_matches": "cves"}


def _keyword_intent(prompt: str) -> str:
    lower = prompt.lower()
    if "summarize active alert" in lower or "summarize alerts" in lower:
        return "alerts"
    if "ioc" in lower or "threat intel" in lower or "indicator" in lower:
        return "iocs"
    if "cve" in lower or "vulnerab" in lower:
        return "cves"
    if any(word in lower for word in ("pcap", "finding", "worst", "tuesday", "server")):
        return "findings"
    return "search"


async def _llm_intent(prompt: str) -> str | None:
    """Ask the configured model which fixed query fits. Only the typed question leaves the server.

    The reply is accepted only if it is exactly one known label, and the answer text
    always comes from the database, so the model cannot invent findings.
    """
    if not settings.COPILOT_LLM_URL or any(prompt == preset["prompt"] for preset in PRESET_PROMPTS):
        return None
    menu = "\n".join(f"{name}: {meaning}" for name, meaning in INTENTS.items())
    headers = {"Authorization": f"Bearer {settings.COPILOT_LLM_API_KEY}"} if settings.COPILOT_LLM_API_KEY else {}
    try:
        # A cold local model takes a while to load.
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                settings.COPILOT_LLM_URL,
                headers=headers,
                json={
                    "model": settings.COPILOT_LLM_MODEL,
                    "temperature": 0,
                    "messages": [
                        {"role": "system", "content": f"Classify the question. Reply with one label only.\n{menu}"},
                        {"role": "user", "content": prompt},
                    ],
                },
            )
        response.raise_for_status()
        label = str(response.json()["choices"][0]["message"]["content"]).strip().strip(".\"'`").lower()
    except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError) as exc:
        logger.warning("Query routing model unavailable, using keywords: %s", type(exc).__name__)
        return None
    return label if label in INTENTS else None


def _engine_info(routed_by_llm: bool) -> dict[str, str]:
    if routed_by_llm:
        return {"engine": "llm_routed_sql", "model": settings.COPILOT_LLM_MODEL or "unnamed model"}
    return {"engine": "rule_based_keyword_sql", "model": "palantir-analysis-sql-v1"}


async def _resolve_node(session: AsyncSession, host: str | None) -> MonitoredNode | None:
    if host:
        node = (
            await session.execute(
                select(MonitoredNode).where(func.lower(MonitoredNode.hostname) == host.lower())
                .order_by(MonitoredNode.active.desc(), MonitoredNode.id).limit(1)
            )
        ).scalar_one_or_none()
        if node is None:  # answering about a different host would look like an answer about this one
            raise HTTPException(status_code=404, detail=f"No registered host is named '{host}'")
        return node
    return None  # no host named: the question covers every host, and the answer says so


@router.post("/query")
async def execute_copilot_query(
    req: CopilotQueryRequest,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_read),
) -> Dict[str, Any]:
    prompt = req.prompt.strip()
    now = datetime.now(timezone.utc)
    llm_intent = await _llm_intent(prompt)
    preset_intent = next((PRESET_INTENTS[p["id"]] for p in PRESET_PROMPTS if p["prompt"] == prompt), None)
    intent = preset_intent or llm_intent or _keyword_intent(prompt)
    node = await _resolve_node(session, req.host)
    target_node = node.hostname if node else "all hosts"

    run_q = select(PcapAnalysisRuns).where(PcapAnalysisRuns.status == "complete")
    if node:
        run_q = run_q.where(PcapAnalysisRuns.node_id == node.id)
    run_q = run_q.order_by(PcapAnalysisRuns.completed_at.desc().nullslast(), PcapAnalysisRuns.id.desc()).limit(5)
    runs = (await session.execute(run_q)).scalars().all()
    run_ids = [r.run_id for r in runs]

    alerts = (
        await session.execute(
            select(AlertEvent)
            .where(AlertEvent.status.in_(("WARNING", "CRITICAL")))
            .order_by(AlertEvent.received_at.desc())
            .limit(10)
        )
    ).scalars().all()

    hostnames = dict((await session.execute(
        select(MonitoredNode.id, MonitoredNode.hostname).where(MonitoredNode.id.in_({a.node_id for a in alerts}))
    )).all()) if alerts else {}

    matches: list[dict[str, Any]] = []
    sources = ["pcap_analysis_runs", "pcap_iocs", "pcap_cve_matches", "pcap_flows"]

    if intent == "alerts":
        crit = sum(1 for a in alerts if a.status == "CRITICAL")
        warn = sum(1 for a in alerts if a.status == "WARNING")
        details = [f"{a.alert_name} on {hostnames.get(a.node_id, f'host {a.node_id}')} ({a.status})" for a in alerts[:5]]
        narrative = (
            f"Newest {len(alerts)} WARNING/CRITICAL alert events fleet-wide (limit 10) "
            f"({crit} critical, {warn} warning); they may since have cleared. "
            + ("; ".join(details) if details else "None recorded.")
        )
        obs = "Alert table query"
        obs_badge = "SYS_WARN" if crit else "SYS_OK"
        sources = ["alert_events"]

    elif intent == "iocs":
        if not run_ids:
            narrative = f"No completed PCAP analysis runs for {target_node}."
            obs = "No runs"
            obs_badge = "NO_DATA"
        else:
            iocs = (
                await session.execute(
                    select(PcapIocs)
                    .where(
                        PcapIocs.run_id.in_(run_ids),
                        PcapIocs.is_allowlisted.is_(False),
                        PcapIocs.threat_intel_match.has_key("providers"),
                    )
                    .order_by(PcapIocs.id.desc())
                    .limit(20)
                )
            ).scalars().all()
            if not iocs:
                narrative = f"No threat-intel IOC hits in the latest {len(run_ids)} runs on {target_node}."
                obs = "No threat-intel hit; enrichment may not have run"
                obs_badge = "NO_HITS"
            else:
                bits = [f"{i.ioc_type}:{i.ioc_value}" for i in iocs[:8]]
                narrative = f"{len(iocs)} non-allowlisted IOCs with threat intel on {target_node}: " + "; ".join(bits)
                obs = "pcap_iocs.threat_intel_match"
                obs_badge = "NET_WARN"
                matches = [
                    {
                        "id": i.id,
                        "label": f"{i.ioc_type}:{i.ioc_value}",
                        "detail": (i.threat_intel_match or {}).get("description", ""),
                    }
                    for i in iocs[:5]
                ]

    elif intent == "cves":
        if not run_ids:
            narrative = f"No completed PCAP analysis runs for {target_node}."
            obs = "No runs"
            obs_badge = "NO_DATA"
        else:
            cves = (
                await session.execute(
                    select(PcapCveMatches)
                    .where(PcapCveMatches.run_id.in_(run_ids))
                    .order_by(PcapCveMatches.cvss_score.desc().nullslast(), PcapCveMatches.id.desc())
                    .limit(20)
                )
            ).scalars().all()
            if not cves:
                narrative = f"No CVE signature matches in latest runs on {target_node}."
                obs = "No built-in signature matched"
                obs_badge = "NO_HITS"
            else:
                bits = [f"{c.cve_id} ({c.severity}, cvss={c.cvss_score})" for c in cves[:8]]
                narrative = f"{len(cves)} CVE matches on {target_node}: " + "; ".join(bits)
                obs = "pcap_cve_matches"
                obs_badge = "NET_WARN" if any(c.severity in ("high", "critical") for c in cves) else "SYS_OK"

    elif intent == "findings":
        if not run_ids:
            narrative = f"No completed PCAP analysis for {target_node}."
            obs = "No runs"
            obs_badge = "NO_DATA"
        else:
            scores = (
                await session.execute(
                    select(PcapSeverityScores)
                    .where(PcapSeverityScores.run_id.in_(run_ids))
                    .order_by(PcapSeverityScores.overall_score.desc(), PcapSeverityScores.id.desc())
                )
            ).scalars().all()
            ioc_threats = (
                await session.execute(
                    select(func.count(PcapIocs.id)).where(
                        PcapIocs.run_id.in_(run_ids),
                        PcapIocs.is_allowlisted.is_(False),
                        PcapIocs.threat_intel_match.has_key("providers"),
                    )
                )
            ).scalar_one()
            cve_count = (
                await session.execute(
                    select(func.count(PcapCveMatches.id)).where(PcapCveMatches.run_id.in_(run_ids))
                )
            ).scalar_one()
            flow_count = (
                await session.execute(
                    select(func.count(PcapFlows.id)).where(PcapFlows.run_id.in_(run_ids))
                )
            ).scalar_one()
            top = scores[0] if scores else None
            factors = (getattr(top, "top_risk_factors", None) or []) if top else []
            factor_txt = "; ".join(
                f.get("title", "") for f in factors[:3] if isinstance(f, dict)
            )
            narrative = (
                f"Latest {len(run_ids)} complete runs on {target_node}: "
                f"flows={flow_count}, threat_iocs={ioc_threats}, cves={cve_count}. "
                + (
                    f"Highest risk {round(float(top.overall_score) * 10)} of 100 ({top.overall_severity}). {factor_txt}"
                    if top
                    else "No severity score rows yet."
                )
            )
            obs = "severity + IOC + CVE aggregates"
            obs_badge = "NET_WARN" if top and str(top.overall_severity) in ("high", "critical") else "SYS_OK"

    else:
        # Free-form: search IOC value / flow IP / artifact hash tokens from the prompt
        token = None
        for part in re.split(r"\s+", prompt):
            if len(part) >= 4 and re.search(r"[.:/\-]", part):
                token = part.strip(".,;\"'")
                break
        if token and run_ids:
            iocs = (
                await session.execute(
                    select(PcapIocs)
                    .where(PcapIocs.run_id.in_(run_ids), PcapIocs.ioc_value.icontains(token, autoescape=True))
                    .limit(10)
                )
            ).scalars().all()
            flows = (
                await session.execute(
                    select(PcapFlows)
                    .where(
                        PcapFlows.run_id.in_(run_ids),
                        or_(
                            cast(PcapFlows.src_ip, String).icontains(token, autoescape=True),
                            cast(PcapFlows.dst_ip, String).icontains(token, autoescape=True),
                        ),
                    )
                    .limit(10)
                )
            ).scalars().all()
            arts = (
                await session.execute(
                    select(PcapArtifacts)
                    .where(
                        PcapArtifacts.run_id.in_(run_ids),
                        or_(
                            PcapArtifacts.sha256.icontains(token, autoescape=True),
                            PcapArtifacts.source_uri.icontains(token, autoescape=True),
                        ),
                    )
                    .limit(10)
                )
            ).scalars().all()
            narrative = (
                f"Search for '{token}' on {target_node}: "
                f"{len(iocs)} IOCs, {len(flows)} flows, {len(arts)} artifacts."
            )
            obs = "token search across analysis tables"
            obs_badge = "NO_HITS" if not iocs and not flows and not arts else "NET_WARN"
        else:
            narrative = (
                "Your question did not match a stored query, so nothing was looked up. "
                "Ask about active alerts, IOCs, CVE matches or PCAP findings, or include an IP address, domain or hash."
                if not token else f"No completed PCAP analysis for {target_node}, so '{token}' could not be searched."
            )
            obs = "No query ran" if not token else "No runs"
            obs_badge = "NOT_ANSWERED" if not token else "NO_DATA"
            sources = []

    return {
        "prompt": prompt,
        "timestamp": now.isoformat(),
        "target_host": target_node,
        **_engine_info(llm_intent is not None),
        "narrative": narrative,
        "matches": matches,
        "diagnostic_observation": obs,
        "diagnostic_badge": obs_badge,
        "evidence_sources": sources,
        "action_workflows": {
            "status": "read_only",
            "note": "Copilot answers from persisted PCAP analysis tables. Mutations require explicit investigation actions.",
            "actions": [],
        },
        "fleet_context": {
            "target_node": target_node,
            "complete_runs": len(run_ids),
            "telemetry_window": "latest complete analysis runs",
        },
    }
