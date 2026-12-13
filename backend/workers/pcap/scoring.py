from __future__ import annotations

import logging
from typing import Any
from sqlalchemy import delete, func, select

from core.database import get_sync_session
from models.node import MonitoredNode
from models.pcap_analysis import (
    PcapCveMatches,
    PcapDetections,
    PcapFlows,
    PcapIocs,
    PcapSeverityScores,
    TcpSessions,
)
from services.pcap_views import collector_endpoints, internal_traffic
from workers.celery_app import celery_app
from workers.pcap.common import _select_run, _task_ids, _tracked_step
from workers.pcap.heuristics import FAILED_ATTEMPT, find_detections, floor, risk_factor

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Step 9: Severity Scoring & Final Reporting (Milestone 4)
# ─────────────────────────────────────────────────────────────────────────────

def _sample(values: list[str], count: int = 3) -> str:
    extra = len(values) - count
    return ", ".join(values[:count]) + (f" (+{extra} more)" if extra > 0 else "")


_MIN_FAILED_ATTEMPTS = 5


def _share_points(total: int, weights: list[float]) -> list[int]:
    """Split whole points in proportion to weights so the parts add up exactly."""
    whole = sum(weights)
    if not total or not whole:
        return [0] * len(weights)
    exact = [total * weight / whole for weight in weights]
    points = [int(value) for value in exact]
    for index in sorted(range(len(exact)), key=lambda k: exact[k] - points[k], reverse=True)[:total - sum(points)]:
        points[index] += 1
    return points


def _unique_factors(factors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One line per reason: two requests hitting one signature give the same title. The first keeps the points of all."""
    unique: dict[str, dict[str, Any]] = {}
    for factor in factors:
        kept = unique.get(factor["title"])
        unique[factor["title"]] = {**kept, "points": kept["points"] + factor["points"]} if kept else factor
    return list(unique.values())


def _risk_factors(overall_score: float, cve_matches: list[Any], intel_hits: list[Any], susp_ports: list[Any],
                  public_ips: list[Any], susp_domains: list[Any], tcp: dict[str, Any], fragmented: int, *,
                  weights: dict[str, float], ioc_parts: dict[str, float],
                  anomaly_parts: dict[str, float]) -> list[dict[str, Any]]:
    """Describe what was observed. Points add up to the 0-100 score; context carries none."""
    scored: list[tuple[float, dict[str, Any]]] = []
    context: list[dict[str, Any]] = []

    def add(share: float, severity: str, title: str, tab: str) -> None:
        factor = {"severity": severity, "title": title, "points": 0, "target_tab": tab}
        if share > 0:
            scored.append((share, factor))
        else:
            context.append({**factor, "severity": "info"})

    ranked = sorted(cve_matches, key=lambda c: float(c.cvss_score or 0), reverse=True)
    for position, match in enumerate(ranked):
        data = match.matched_data or {}
        label = data.get("title") or match.description or "signature match"
        where = f" in {data['location']}" if data.get("location") else ""
        # Only the highest CVSS contributes to the score.
        add(weights["cvss"] if position == 0 else 0, match.severity,
            f"{match.cve_id}: {label}{where}", "cve_matches")

    ioc_total = sum(ioc_parts.values()) or 1
    if intel_hits:
        add(weights["iocs"] * ioc_parts["intel"] / ioc_total, "high",
            f"{len(intel_hits)} indicator(s) on a threat list: {_sample([i.ioc_value for i in intel_hits])}", "iocs")
    if susp_ports:
        add(weights["iocs"] * ioc_parts["ports"] / ioc_total, "medium",
            f"{len(susp_ports)} watch-listed port(s) in use: {_sample([i.ioc_value for i in susp_ports])}", "iocs")

    anomaly_total = sum(anomaly_parts.values()) or 1
    texts = {
        "half_open": (f"{tcp['failed']} of {tcp['count']} TCP sessions are connection attempts that never completed", "sessions", "medium"),
        "retransmits": (f"{tcp['retransmit_bytes'] / (tcp['bytes'] or 1):.0%} of TCP payload bytes "
                        "were retransmitted", "sessions", "low"),
        "fragments": (f"IP fragmentation observed in {fragmented} flow(s)", "connections", "low"),
    }
    for name, part in anomaly_parts.items():
        if part:
            title, tab, severity = texts[name]
            add(weights["anomalies"] * part / anomaly_total, severity, title, tab)

    # Context an analyst may want, which is not evidence of anything by itself.
    if tcp["truncated"]:
        add(0, "info", f"Capture truncation (snaplen {tcp['min_snaplen']}) affects "
                       f"{tcp['truncated']} TCP session(s)", "sessions")
    if public_ips:
        add(0, "info", f"{len(public_ips)} public IP address(es) contacted: "
                       f"{_sample([i.ioc_value for i in public_ips])}", "iocs")
    if susp_domains:
        add(0, "info", f"{len(susp_domains)} domain(s) seen: {_sample([i.ioc_value for i in susp_domains])}", "iocs")

    for (_share, factor), points in zip(
        scored, _share_points(round(overall_score * 10), [share for share, _ in scored])
    ):
        factor["points"] = points
    return sorted((factor for _, factor in scored), key=lambda f: f["points"], reverse=True) + context


@celery_app.task(bind=True, name="workers.pcap_pipeline.pcap_analysis_score_severity")
@_tracked_step("score_severity", final=True)
def pcap_analysis_score_severity(
    self,
    prev_result_or_evidence_id: Any,
    run_id: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Compute multidimensional risk score combining CVSS, IOCs, and network anomalies."""
    evidence_id, run_id = _task_ids(prev_result_or_evidence_id, run_id)
    result = compute_severity(evidence_id, run_id)
    from workers.hash_reputation import prepare_file_checks  # imports this module
    prepare_file_checks(run_id)
    return result


def compute_severity(evidence_id: int, run_id: str) -> dict[str, Any]:
    """Score a run from what is stored. Safe to repeat when file check results arrive later."""
    logger.info("Computing severity score for evidence %s (run %s)", evidence_id, run_id)

    with get_sync_session() as session:
        inv_id = _select_run(session, run_id).investigation_id

        cve_matches = session.execute(
            select(PcapCveMatches).where(PcapCveMatches.run_id == run_id)
        ).scalars().all()

        iocs = session.execute(
            select(PcapIocs).where(PcapIocs.run_id == run_id)
        ).scalars().all()

        own_traffic = collector_endpoints(session.execute(select(MonitoredNode.collector_url)).scalars())
        # Aggregated in SQL: a large capture holds hundreds of thousands of rows.
        count, failed, total_bytes, retransmit_bytes, truncated, min_snaplen = session.execute(
            select(
                func.count(), func.count().filter(FAILED_ATTEMPT),
                func.coalesce(func.sum(TcpSessions.total_bytes), 0), func.coalesce(func.sum(TcpSessions.retransmit_bytes), 0),
                func.count().filter(TcpSessions.payload_truncated),
                func.min(TcpSessions.snaplen).filter(TcpSessions.payload_truncated),
            ).where(TcpSessions.run_id == run_id, ~internal_traffic(TcpSessions, own_traffic))
        ).one()
        tcp = {"count": count, "failed": failed, "bytes": int(total_bytes), "retransmit_bytes": int(retransmit_bytes),
               "truncated": truncated, "min_snaplen": min_snaplen}
        fragmented = session.execute(
            select(func.count()).where(
                PcapFlows.run_id == run_id, PcapFlows.fragment_count > 0, ~internal_traffic(PcapFlows, own_traffic))
        ).scalar_one()
        intel_hits = [i for i in iocs if not i.is_allowlisted and (i.threat_intel_match or {}).get("providers")]
        detections = find_detections(session, run_id, evidence_id, own_traffic, intel_hits)
        # A hash match on a tiny file is shown as a note and never counted: it must not add points through the back door.
        intel_hits = [i for i in intel_hits if not all(m.get("small") for m in i.threat_intel_match["providers"])]

    # 1. CVSS Base Max
    cvss_scores = [float(c.cvss_score) for c in cve_matches if c.cvss_score is not None]
    cvss_base_max = max(cvss_scores) if cvss_scores else 0.0

    # Only evidence scores. A public address or domain on its own is normal traffic.
    public_ips = [i for i in iocs if i.ioc_type in ("ipv4", "ipv6") and not i.is_allowlisted]
    susp_ports = [i for i in iocs if i.ioc_type == "port" and not i.is_allowlisted]
    susp_domains = [i for i in iocs if i.ioc_type == "domain" and not i.is_allowlisted]

    ioc_parts = {"intel": len(intel_hits) * 7.0, "ports": len(susp_ports) * 3.0}
    ioc_risk_score = min(10.0, round(sum(ioc_parts.values()), 1))

    # 3. Anomaly score, ignoring PALANTIR's own polling. Capture truncation is not an anomaly.
    half_open_count, retrans_total, bytes_total = tcp["failed"], tcp["retransmit_bytes"], tcp["bytes"]
    anomaly_parts = {
        "half_open": 3.0 if half_open_count >= _MIN_FAILED_ATTEMPTS and half_open_count / tcp["count"] > 0.3 else 0.0,
        "retransmits": 3.0 if bytes_total and retrans_total / bytes_total > 0.15 else 0.0,
        "fragments": 1.5 if fragmented else 0.0,
    }
    anomaly_score = min(10.0, round(sum(anomaly_parts.values()), 1))

    # 4. Overall Weighted Score
    overall_score = round(
        min(10.0, max(0.0, 0.45 * cvss_base_max + 0.35 * ioc_risk_score + 0.20 * anomaly_score)),
        1,
    )

    # A flood, a disguised program or known malware is that serious whatever else the capture shows.
    measured_score = overall_score
    overall_score = max(overall_score, floor(detections[0].severity) if detections else 0.0)

    if overall_score >= 9.0:
        overall_severity = "critical"
    elif overall_score >= 7.0:
        overall_severity = "high"
    elif overall_score >= 4.0:
        overall_severity = "medium"
    else:
        overall_severity = "low"

    factors = {
        "cvss_base_max": cvss_base_max,
        "cve_match_count": len(cve_matches),
        "ioc_risk_score": ioc_risk_score,
        "threat_intel_hit_count": len(intel_hits),
        "public_ip_count": len(public_ips),
        "suspicious_port_count": len(susp_ports),
        "suspicious_domain_count": len(susp_domains),
        "anomaly_score": anomaly_score,
        "retransmit_bytes": retrans_total,
        "half_open_sessions": half_open_count,
        "truncation_observed": tcp["truncated"] > 0,
        "detection_count": len(detections),
    }

    top_risk_factors = _risk_factors(
        measured_score, cve_matches, intel_hits, susp_ports, public_ips, susp_domains, tcp, fragmented,
        weights={"cvss": cvss_base_max * 4.5, "iocs": ioc_risk_score * 3.5, "anomalies": anomaly_score * 2.0},
        ioc_parts=ioc_parts, anomaly_parts=anomaly_parts,
    )

    # The worst finding carries the points the floor added; the measured factors keep theirs.
    lift = round(overall_score * 10) - round(measured_score * 10)
    top_risk_factors[:0] = [risk_factor(d, lift if n == 0 else 0) for n, d in enumerate([d for d in detections if d.severity != "info"][:5])]
    top_risk_factors = _unique_factors(top_risk_factors)

    composite_weights = {
        "cvss": {"weight_pct": 45, "points": round(cvss_base_max * 4.5, 1)},
        "iocs": {"weight_pct": 35, "points": round(ioc_risk_score * 3.5, 1)},
        "anomalies": {"weight_pct": 20, "points": round(anomaly_score * 2.0, 1)},
    }

    with get_sync_session() as session:
        session.execute(delete(PcapSeverityScores).where(PcapSeverityScores.run_id == run_id))
        session.execute(delete(PcapDetections).where(PcapDetections.run_id == run_id, PcapDetections.source == "heuristic"))
        session.add_all(detections[::-1])  # the API pages newest first, so the worst is saved last
        session.add(
            PcapSeverityScores(
                run_id=run_id,
                evidence_id=evidence_id,
                investigation_id=inv_id,
                overall_score=overall_score,
                overall_severity=overall_severity,
                cvss_base_max=cvss_base_max,
                ioc_risk_score=ioc_risk_score,
                anomaly_score=anomaly_score,
                factors=factors,
                top_risk_factors=top_risk_factors,
                composite_weights=composite_weights,
            )
        )
        session.commit()

    return {
        "run_id": run_id,
        "evidence_id": evidence_id,
        "overall_score": float(overall_score),
        "overall_severity": overall_severity,
        "cvss_base_max": float(cvss_base_max),
        "status": "complete",
    }
