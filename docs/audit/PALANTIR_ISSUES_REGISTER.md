# PALANTIR Full-System Technical Issues Register
**Generated:** 2026-11-30  
**Scope:** Deduplicated Defect & Vulnerability Register from Audit 2.0  

| Issue ID | Title | Category | Severity | Confidence | Affected Files | Priority | Related Pre-Audit Lead |
|---|---|---|---|---|---|---|---|
| **PAL-001** | celery_beat Missing Evidence Volume Mount Breaks PCAP Retention Pruning | Workers / Storage | **HIGH** | CONFIRMED | `docker-compose.yml:215-235`, `backend/workers/maintenance_tasks.py:30-35` | P0 | celery_beat and celery_worker not mounting evidence_data identically |
| **PAL-002** | Misleading Suricata 7.0 & Zeek 6.0 Detection Claims in Forensic UI | UI/UX / Forensics | **HIGH** | CONFIRMED | `frontend/src/components/InvestigationAnalysis.jsx:292,1122`, `sql/init.sql:701` | P1 | InvestigationAnalysis claiming Suricata/Zeek engine versions |
| **PAL-003** | Fabrication of Heuristic Risk Factor Explanations | Forensics / Backend | **MEDIUM** | CONFIRMED | `backend/workers/pcap_pipeline.py:2584-2596` | P1 | QUARANTINE / risk rule heuristics |
| **PAL-004** | Hardcoded Mock Step Durations Written to Database | Database / Forensics | **MEDIUM** | CONFIRMED | `backend/workers/pcap_pipeline.py:2635-2643` | P2 | Forensic integrity / mock duration artifacts |
| **PAL-005** | PcapTab Investigation Auto-Selection Ignores Capture Evidence Presence | UI/UX | **MEDIUM** | CONFIRMED | `frontend/src/components/PcapTab.jsx:13-16` | P1 | PcapTab.jsx auto-selecting investigations[0] without filtering |
| **PAL-006** | 14+ Query Waterfall on Investigation Analysis Detail API | Performance / API | **MEDIUM** | CONFIRMED | `backend/api/v1/investigations.py:545-660` | P2 | 14+ query waterfall on run detail |
| **PAL-007** | Metric Snapshots Partitioning Stalled in Default Partition | Database / Scalability | **HIGH** | CONFIRMED | `sql/init.sql:36-40`, `backend/workers/celery_app.py:65-84` | P1 | future partition creation before rollover |
| **PAL-008** | Unauthenticated Redis Broker and Result Store | Security / DevOps | **HIGH** | CONFIRMED | `docker-compose.yml:21-35`, `backend/core/config.py:34` | P0 | Redis without auth |
| **PAL-009** | Worker Crash or OOM-Kill Leaves In-Flight Analysis Runs Stuck Forever | Reliability / Workers | **HIGH** | CONFIRMED | `backend/workers/pcap_pipeline.py:312-350,2818` | P1 | Worker kill mid-pipeline (OOM, SIGTERM) |
| **PAL-010** | Missing Magic-Byte Header Validation on PCAP Ingest | Security / Forensics | **MEDIUM** | CONFIRMED | `backend/api/v1/investigations.py:305-340`, `agent/pcap.py:52-70` | P2 | no magic-byte validation on PCAP upload |
| **PAL-011** | Direct Backend Bypass Around Caddy Gateway Bypasses Authentik Claims | Security / Architecture | **HIGH** | CONFIRMED | `Caddyfile:60-120`, `docker-compose.yml:45-55`, `backend/core/api_auth.py:30-45` | P1 | whether the backend trusts Authentik headers if reachable directly |
| **PAL-012** | Redundant Multi-Pass Disk I/O Decompressing PCAP per Task | Performance / PCAP | **MEDIUM** | CONFIRMED | `backend/workers/pcap_pipeline.py:357,471,837,1392,1557` | P2 | multiple full passes over the capture |
| **PAL-013** | HTTP Pipelining and Keep-Alive Stream Artifact Parsing Incomplete | Forensics / PCAP | **MEDIUM** | CONFIRMED | `backend/workers/pcap_pipeline.py:1096-1145` | P2 | HTTP keep-alive extraction using a single regex match |
| **PAL-014** | Absence of Global API Rate Limiting on Public Endpoints | Security / API | **MEDIUM** | CONFIRMED | `backend/main.py:1-110` | P2 | no rate limiting |
| **PAL-015** | Copilot Logic Uses Rigid Substring Matchers Rather than LLM Engine | Architecture / Copilot | **LOW** | CONFIRMED | `backend/api/v1/copilot.py:75-230` | P3 | AI copilot prompt injection & execution |
