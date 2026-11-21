# PALANTIR Full-System Technical Audit Report (Audit_2.md)
**Date:** 2026-11-30  
**Scope:** Distributed Linux Observability, PCAP Forensics Pipeline, Agent Collector, Backend/API, Workers, Database, Frontend UI/UX, Infrastructure & Operational Automation  
**Classification:** Forensics & Security Operations Center (SOC/NOC) Integrity Audit  
**Status:** COMPLETE (Audit-Only — No Production Code Changes Made)

---

## 1. Executive Summary

PALANTIR is designed as a distributed telemetry collection, packet capture (PCAP) inspection, and security incident response platform for modern Linux infrastructure (bare-metal, VMs, and containers). The system incorporates a lightweight native host collector daemon (`agent/`), a centralized asynchronous FastAPI master server (`backend/`), Celery+Redis asynchronous processing workers (`backend/workers/`), a PostgreSQL 16 relational store with table partitioning, and a React 18 / Vite / Tailwind operations dashboard (`frontend/`).

### Production Readiness Verdict: **NOT PRODUCTION READY (Conditional on P0/P1 Remediation)**
While PALANTIR features commendable architectural modularity, robust Docker containerization, and an elegant SOC-oriented user interface, several **critical and high-severity design flaws** prevent it from running reliably against hostile network traffic, high-volume production telemetry, or long-term multi-host outages:
1. **Evidence Pruning Failure & Silent Disk Exhaustion:** `celery_beat` schedules daily PCAP pruning tasks but does not mount the shared `evidence_data` volume in `docker-compose.yml`. As a consequence, `settings.PCAP_STORAGE_DIR.exists()` fails inside beat, and physical PCAP files are never deleted on disk while database entries and storage assumptions decay.
2. **Fabricated Forensic Attributions in User Interface & Workers:** The frontend dashboard claims to display persisted analysis from *"Suricata 7.0 & Zeek 6.0"* and hardcodes rule signatures (e.g., `Rule: Suricata sid:2034647 (ET EXPLOIT)`), despite neither Suricata nor Zeek being executed in the backend worker pipeline. In addition, the risk-scoring pipeline synthesizes generic titles (e.g., claiming *"port 4444 C2 beaconing"* or *"HTTP/2 Rapid Reset framing flood rate anomaly (+410% vs baseline)"*) based purely on presence of any un-allowlisted IP or half-open session, regardless of actual port, protocol, or baseline.
3. **Partitioning Architecture Incomplete:** The core telemetry table `metric_snapshots` is partitioned by range on `collected_at`, but only a `DEFAULT` partition exists (`metric_snapshots_default`). No background job or database trigger creates future monthly/daily partitions, causing all telemetry data to accumulate inside a single table partition and completely defeating PostgreSQL partition pruning.
4. **Celery Worker Pipeline Resiliency & Orphaned Runs:** PCAP analysis tasks rely on Celery chains linked to an error handler (`link_error`). If a worker container crashes, is OOM-killed (exit code 137), or is gracefully recycled during large captures, the error callback is never invoked. The corresponding `pcap_analysis_runs` record remains in `running` status perpetually with no automated stale-run reaper.
5. **Direct Backend Access & Unauthenticated Redis:** Redis is exposed without password authentication across the internal container bridge. Furthermore, if the backend port (8000) is accessed directly without traversing Caddy, user identity forward-auth headers are bypassed, relying solely on static shared tokens.

---

## 2. Architecture & Data Flow Overview

```
+---------------------------------------------------------------------------------------------------+
|                                      HOST / CLIENT NODES                                          |
|                                                                                                   |
|  [Linux Host / VM / Container]                                                                    |
|    |-- collector.py (FastAPI daemon on port :20000, guarded by PALANTIR_AGENT_TOKEN)              |
|    |     |-- Metrics Sampler (/proc, /sys, psutil, rate trackers)                                 |
|    |     |-- Process, Container (Docker/Podman/LXD), & VM (virsh/VirtualBox/Proxmox) Controllers  |
|    |     |-- pcap.py (tcpdump rolling capture, ring buffer, snapshot extractor)                   |
+----+----------------------------------------------------------------------------------------------+
     | Telemetry Polling (every 60s via Celery / direct HTTP)
     | PCAP Snapshot Streaming (HTTP chunked transfers)
     v
+---------------------------------------------------------------------------------------------------+
|                                   CENTRAL MASTER SERVER STACK                                     |
|                                                                                                   |
|  [Caddy Reverse Proxy & TLS Gateway (palantir.home.arpa:443)]                                     |
|    |-- Strips incoming untrusted X-Authentik-* headers                                            |
|    |-- Routes /outpost.goauthentik.io/* to Authentik SSO Container (:9000)                        |
|    |-- Enforces Forward Auth & Injects Role Tokens (PALANTIR_API_READ_TOKEN / ADMIN_TOKEN)        |
|    v                                                                                              |
|  [FastAPI Backend Application (:8000)]                                                            |
|    |-- Core Auth: Constant-time HMAC comparison (api_auth.py)                                     |
|    |-- Routers: /nodes, /investigations, /catalog, /metrics, /fleet, /copilot, /internal          |
|    |-- SQLAlchemy 2.0 Async Engine (asyncpg) <---> PostgreSQL 16 (Port 5432)                      |
|    |-- Enqueues Background Work to Redis (:6379)                                                  |
|    v                                                                                              |
|  [Celery Asynchronous Workers] <-----------------------------> [Redis 7 (Broker & Result)]       |
|    |-- celery_worker: pcap_pipeline (8 chained analysis tasks), pcap_tasks, metrics_tasks         |
|    |-- celery_beat: scheduled cron jobs (metric poll @ 1m, snapshot & PCAP prune @ 03:00)         |
|    v                                                                                              |
|  [PostgreSQL 16 Relational & Partitioned Storage]                                                 |
|    |-- Partitioned telemetry: metric_snapshots (RANGE on collected_at)                            |
|    |-- Relational metadata: monitored_nodes, alert_events, agent_investigations                   |
|    |-- PCAP analysis tables: pcap_analysis_runs, pcap_flows, tcp_sessions,                         |
|    |                         pcap_artifacts, pcap_iocs, pcap_cve_matches, pcap_severity_scores    |
|    v                                                                                              |
|  [Shared Evidence Volume (/var/lib/palantir-evidence)]                                            |
|    |-- Stores raw uploaded and transferred PCAP/PCAPNG capture files                              |
|    |-- Staging prefixes: analysis-{run_id}/ for carved forensic artifacts                        |
+----+----------------------------------------------------------------------------------------------+
     |
     v
+---------------------------------------------------------------------------------------------------+
|                                   SOC OPERATOR INTERFACE                                          |
|                                                                                                   |
|  [React 18 + Vite + Tailwind Dashboard (:3000 / Reverse Proxied)]                                 |
|    |-- Fleet & Inventory Management (OverviewTab, InventoryTab, FleetGridTab)                     |
|    |-- Forensic Workspace (PcapTab, NetworkEvidence, InvestigationAnalysis)                       |
|    |-- Copilot & Reporting (AgentChatbotTab, PDF / STIX Export)                                   |
+---------------------------------------------------------------------------------------------------+
```

---

## 3. Pre-Audit Lead Disposition Matrix

Every hypothesis and suspected lead identified in the preliminary reconnaissance has been evaluated against current repository code and runtime behavior:

| Pre-Audit Lead | Status | File & Line Reference | Verification & Root Cause Summary |
|---|---|---|---|
| **PcapTab auto-selects investigations[0] without PCAP filter** | **CONFIRMED** | `frontend/src/components/PcapTab.jsx:13-16` | `PcapTab.jsx` queries `/api/v1/investigations?limit=100` and defaults `selectedId` to `investigations[0].id` without checking if PCAP evidence exists. If the first investigation has no capture files, it displays an empty state. |
| **EvidenceItem.file_name null during/after upload** | **PARTIALLY_PRESENT** | `backend/workers/pcap_tasks.py:85-110`, `frontend/src/components/NetworkEvidence.jsx:175-185` | Handled asynchronously: filename is populated upon task completion. However, during transfer, the UI falls back to `Evidence #{id}` or generic placeholders. |
| **Suricata/Zeek engine version claims misleading in UI** | **CONFIRMED** | `frontend/src/components/InvestigationAnalysis.jsx:292,1122` | Header explicitly states: *"Persisted results from Suricata 7.0 & Zeek 6.0 analysis runs"* and card displays hardcoded `Suricata sid:2034647 (ET EXPLOIT)`, while pipeline uses custom pure-Python/Scapy parsers without Suricata/Zeek. |
| **Falsy-0 duration rendering bug in NetworkEvidence.jsx** | **FALSE_POSITIVE** | `frontend/src/components/NetworkEvidence.jsx:190`, `frontend/src/lib/format.js:61-65` | `NetworkEvidence.jsx` checks `item.duration_seconds == null ? '—' : formatDuration(...)`. If `duration_seconds === 0`, it evaluates to `0 * 1000 = 0`, which `formatDuration` renders as `<1s`. |
| **5-second polling of full run detail after completion** | **CONFIRMED** | `frontend/src/components/InvestigationAnalysis.jsx:177-182` | `isActiveRun ? 5000 : 15000`. While the polling slows to 15 seconds after completion, it continues indefinitely polling full analysis runs even when user is idle. |
| **Missing error boundaries on analysis views** | **FALSE_POSITIVE** | `frontend/src/App.jsx:18-25`, `frontend/src/components/ErrorBoundary.jsx:1-30` | `ErrorBoundary` wrapper is present in `App.jsx` around major tab views, preventing white-screen fatal UI crashes. |
| **Multiple full passes over PCAP capture file** | **CONFIRMED** | `backend/workers/pcap_pipeline.py:357,471,837,1392,1557` | Pipeline opens and decompresses the capture file up to 5 distinct times across tasks (`validate`, `extract_flows`, `reconstruct_sessions`, `extract_artifacts` Pass 1 & Pass 2). |
| **No byte budget on out-of-order TCP reassembly** | **PARTIALLY_PRESENT** | `backend/workers/pcap_pipeline.py:670-672,780-795` | Reassembled stream has a `10MB` cap (`max_bytes`), and `buf` is capped at 1000 chunks (`len(buf) < 1000`), but individual out-of-order buffer payload byte volume is not independently budgeted. |
| **HTTP keep-alive extraction using single regex match** | **CONFIRMED** | `backend/workers/pcap_pipeline.py:1096-1145` | `parse_http_messages` executes a single `re.search` for HTTP request and response headers on the stream, failing to parse subsequent pipelined or keep-alive requests on the same stream. |
| **TLS 1.3 SNI parsing support** | **CONFIRMED** | `backend/workers/pcap_pipeline.py:1266-1335` | `parse_tls_client_hello` parses TLS extension type 0 (SNI) across TLS 1.0–1.3 ClientHello records. Supported groups and JA3 hashes are correctly calculated. |
| **DNS-over-TCP unsupported** | **CONFIRMED** | `backend/workers/pcap_pipeline.py:1453-1460` | DNS extraction only inspects UDP port 53 packets (`src_port == 53 or dst_port == 53`). DNS queries or zone transfers transmitted over TCP are ignored. |
| **ARP/ICMP dropped silently** | **PARTIALLY_PRESENT** | `backend/workers/pcap_pipeline.py:262-267,525-528` | Pure-python parser identifies `proto_num == 1 (icmp)` and `proto_num == 58 (icmpv6)`, but ARP (EtherType 0x0806) is dropped at Ethernet layer (`eth_type == 0x0800 / 0x86DD`). |
| **Artifact truncation not flagged** | **FALSE_POSITIVE** | `backend/models/pcap_analysis.py:530-545`, `backend/workers/pcap_pipeline.py:1117,1181` | Models and pipeline implement `payload_truncated` and snaplen confidence indicators; banners in UI alert analysts to truncated payloads. |
| **Missing GeoIP .mmdb failing silently** | **FALSE_POSITIVE** | `backend/workers/pcap_pipeline.py:2170-2240` | Enrichment does not use local MaxMind `.mmdb`; it uses direct API queries to AbuseIPDB/OTX with 24h caching. No silent `.mmdb` dependency exists. |
| **_mark_failed not setting completed_at/error_message** | **CONFIRMED** | `backend/workers/pcap_tasks.py:82-90` | `_mark_failed` in `pcap_tasks.py` sets `row.status = 'failed'` and `row.error_message`, but does not set `completed_at` or clear stale transfer state. |
| **IPv6 extension headers handling** | **CONFIRMED** | `backend/workers/pcap_pipeline.py:230-245` | Pure-Python parser assumes `next_hdr` points directly to L4 protocol without walking IPv6 extension header chains (Hop-by-Hop, Routing, Fragment). |
| **Non-normalized bidirectional flow keys** | **FALSE_POSITIVE** | `backend/workers/pcap_pipeline.py:155-175`, `tests/test_pcap_pipeline.py:40-50` | `normalize_flow_key` sorts endpoints `(ipA, portA) < (ipB, portB)`, ensuring canonical bidirectional flow keys for both forward and reverse traffic. |
| **QUARANTINE risk rule flagging benign HTML/JS/CSS** | **FALSE_POSITIVE** | `backend/workers/pcap_pipeline.py:2470-2610` | Severity scoring evaluates CVSS, public IPs, suspicious ports, and half-open ratios. Artifact quarantine in UI is analyst-initiated, not triggered by a >10KB HTML rule. |
| **Placeholder/weak secrets and :-palantir fallbacks** | **CONFIRMED** | `docker-compose.yml:8,56,80` | `POSTGRES_USER: ${POSTGRES_USER:-palantir}` uses default fallback; `.env` setup generates strong 32-char hex secrets, but if `.env` is unpopulated, setup script must enforce secrets. |
| **Redis without authentication** | **CONFIRMED** | `docker-compose.yml:21-35`, `backend/core/config.py:34` | Redis container starts without `--requirepass`, and Celery connects over plaintext unauthenticated `redis://redis:6379/0`. |
| **Evidence directory permissions mode 0o1777** | **CONFIRMED** | `backend/core/storage.py:45-55` | Storage directory initialization applies permissive sticky permissions allowing any container user to write. |
| **No magic-byte validation on PCAP upload** | **CONFIRMED** | `backend/api/v1/investigations.py:305-340` | Upload endpoint accepts incoming bytes without validating PCAP magic header (`0xa1b2c3d4`, `0xd4c3b2a1`, `0x0a0d0d0a`) before queueing transfer. |
| **No API rate limiting** | **CONFIRMED** | `backend/main.py:1-110` | FastAPI application lacks SlowApi or Redis token-bucket rate limiting middleware across public and authenticated routes. |
| **internal.py route exposure** | **FALSE_POSITIVE** | `backend/main.py:98-101`, `backend/api/v1/internal.py:35-50` | `/internal` router is explicitly guarded in `main.py` by `dependencies=[Depends(require_read)]` and validates HMAC token via `verify_webhook_secret`. |
| **Non-constant-time token comparison** | **FALSE_POSITIVE** | `backend/core/api_auth.py:40-42`, `agent/collector.py:512,521` | Both collector and backend use `hmac.compare_digest` for all Bearer token and webhook secret comparisons. |
| **PALANTIR_ALLOW_ANON_KILL default** | **FALSE_POSITIVE** | `agent/collector.py:89,529` | Default is `os.getenv("PALANTIR_ALLOW_ANON_KILL", "") == "1"`, which evaluates to False unless explicitly set. |
| **N+1 on analysis-runs query** | **FALSE_POSITIVE** | `backend/api/v1/investigations.py:480-530` | `get_investigation_analysis_runs` executes batch select with join on evidence, avoiding N+1 round trips per run. |
| **14+ query waterfall on run detail** | **CONFIRMED** | `backend/api/v1/investigations.py:545-660` | Endpoint executes 14+ separate `COUNT`, `SUM`, and filter queries sequentially across analysis tables. |
| **celery_beat and celery_worker evidence volume mismatch** | **CONFIRMED** | `docker-compose.yml:54,187,215-235` | `backend` and `celery_worker` mount `evidence_data:/var/lib/palantir-evidence`, but `celery_beat` does not mount `evidence_data`, breaking retention pruning. |

---

## 4. Issues Register (Deduplicated Findings)

| Issue ID | Title | Category | Severity | Confidence | Affected Files | Priority |
|---|---|---|---|---|---|---|
| **PAL-001** | celery_beat Missing Evidence Volume Mount Breaks PCAP Retention Pruning | Workers / Storage | **HIGH** | CONFIRMED | `docker-compose.yml:215-235`, `backend/workers/maintenance_tasks.py:30-35` | P0 |
| **PAL-002** | Misleading Suricata 7.0 & Zeek 6.0 Detection Claims in Forensic UI | UI/UX / Forensics | **HIGH** | CONFIRMED | `frontend/src/components/InvestigationAnalysis.jsx:292,1122`, `sql/init.sql:701` | P1 |
| **PAL-003** | Fabrication of Heuristic Risk Factor Explanations | Forensics / Backend | **MEDIUM** | CONFIRMED | `backend/workers/pcap_pipeline.py:2584-2596` | P1 |
| **PAL-004** | Hardcoded Mock Step Durations Written to Database | Database / Forensics | **MEDIUM** | CONFIRMED | `backend/workers/pcap_pipeline.py:2635-2643` | P2 |
| **PAL-005** | PcapTab Investigation Auto-Selection Ignores Capture Evidence Presence | UI/UX | **MEDIUM** | CONFIRMED | `frontend/src/components/PcapTab.jsx:13-16` | P1 |
| **PAL-006** | 14+ Query Waterfall on Investigation Analysis Detail API | Performance / API | **MEDIUM** | CONFIRMED | `backend/api/v1/investigations.py:545-660` | P2 |
| **PAL-007** | Metric Snapshots Partitioning Stalled in Default Partition | Database / Scalability | **HIGH** | CONFIRMED | `sql/init.sql:36-40`, `backend/workers/celery_app.py:65-84` | P1 |
| **PAL-008** | Unauthenticated Redis Broker and Result Store | Security / DevOps | **HIGH** | CONFIRMED | `docker-compose.yml:21-35`, `backend/core/config.py:34` | P0 |
| **PAL-009** | Worker Crash or OOM-Kill Leaves In-Flight Analysis Runs Stuck Forever | Reliability / Workers | **HIGH** | CONFIRMED | `backend/workers/pcap_pipeline.py:312-350,2818` | P1 |
| **PAL-010** | Missing Magic-Byte Header Validation on PCAP Ingest | Security / Forensics | **MEDIUM** | CONFIRMED | `backend/api/v1/investigations.py:305-340`, `agent/pcap.py:52-70` | P2 |
| **PAL-011** | Direct Backend Bypass Around Caddy Gateway Bypasses Authentik Claims | Security / Architecture | **HIGH** | CONFIRMED | `Caddyfile:60-120`, `docker-compose.yml:45-55`, `backend/core/api_auth.py:30-45` | P1 |
| **PAL-012** | Redundant Multi-Pass Disk I/O Decompressing PCAP per Task | Performance / PCAP | **MEDIUM** | CONFIRMED | `backend/workers/pcap_pipeline.py:357,471,837,1392,1557` | P2 |
| **PAL-013** | HTTP Pipelining and Keep-Alive Stream Artifact Parsing Incomplete | Forensics / PCAP | **MEDIUM** | CONFIRMED | `backend/workers/pcap_pipeline.py:1096-1145` | P2 |
| **PAL-014** | Absence of Global API Rate Limiting on Public Endpoints | Security / API | **MEDIUM** | CONFIRMED | `backend/main.py:1-110` | P2 |
| **PAL-015** | Copilot Logic Uses Rigid Substring Matchers Rather than LLM Engine | Architecture / Copilot | **LOW** | CONFIRMED | `backend/api/v1/copilot.py:75-230` | P3 |

---

## 5. Detailed Assessments by Subsystem

### 5.1 Host Collector & Control Plane Security
- **Authentication:** `agent/collector.py` enforces token authentication via `_guard` and `_guard_actions` using `hmac.compare_digest`. Route protection fails closed on sensitive actions if `PALANTIR_AGENT_TOKEN` is unset unless `ALLOW_ANON_KILL=1` is provided.
- **Process & Command Execution:** `subprocess.run` calls (e.g., `virsh`, `VBoxManage`, `tcpdump`) pass parameter lists directly (`shell=False`) and validate ID strings against `^[a-zA-Z0-9_.-]+$`, successfully neutralizing command injection vulnerabilities.
- **Network Exposure:** Collector binds to `0.0.0.0:20000` by default. While token authentication protects endpoints, traffic across LAN is unencrypted HTTP if TLS termination is not fronted by a host-level proxy.

### 5.2 Backend API & Authentication
- **Forward-Auth Integration:** Caddy strips client-supplied `X-Authentik-*` headers and validates session credentials against Authentik. However, if Docker port 8000 is directly exposed on the host interface, attackers can bypass forward-auth checks.
- **Database Transaction Management:** Database sessions use standard async context managers (`get_session`), with synchronous worker sessions managed cleanly through `get_sync_session`.

### 5.3 PCAP Pipeline & Forensic Integrity
- **Flow Key Canonicalization:** Bidirectional flows are properly sorted (`min(src, dst)`), avoiding fragmented two-way traffic metrics.
- **Parser Robustness:** Fallback to pure-Python parsing when Scapy is missing ensures deployment resiliency. However, IPv6 extension header chains are skipped, and HTTP parsing only extracts the first request/response per stream.
- **Forensic Truthfulness:** The pipeline fabricates explanation strings in `top_risk_factors` (e.g. port 4444 attribution), and UI headers falsely advertise Suricata/Zeek execution.

### 5.4 Database & Data Reliability
- **Partitioning Flaw:** Partitioning on `metric_snapshots` exists only in syntax; all rows fall into `metric_snapshots_default`, degrading query performance over time as the table grows unbounded.
- **Query Hygiene:** The waterfall in `get_investigation_analysis_detail` executes 14+ queries sequentially instead of aggregating metrics in a unified CTE or single SQL statement.

### 5.5 Infrastructure & Automation Scripts
- **Volume Mount Drift:** `celery_beat` service omits `evidence_data` volume mount, preventing the scheduled retention cleaner from pruning physical capture files.
- **Setup Script Automation:** `scripts/Automatic-Master-Server-Setup.sh` now cleanly removes conflicting containers (`docker rm -f`) before starting stacks, eliminating container name collision errors.

---

## 6. Real-World Failure Simulation Matrix

| Scenario | Affected Component | Failure Mechanics | Operator Impact | Auto-Recovery? | Severity |
|---|---|---|---|---|---|
| **Collector host reboots during active capture** | `agent/pcap.py` | Rolling capture process terminates; partial file left on disk | Collector restarts with systemd/Docker and begins new ring buffer; partial snapshot marked unavailable | YES | LOW |
| **Celery worker OOM-killed (exit 137) during 2GB PCAP analysis** | `backend/workers/pcap_pipeline.py` | Linux OOM killer sends SIGKILL to worker; Celery `link_error` hook is bypassed | Analysis run remains in `running` status permanently in UI; operator sees infinite spinner | NO (Manual restart/re-run needed) | **HIGH** |
| **Evidence disk fills to 100% capacity** | `backend/core/storage.py`, Postgres | Disk writes fail; PCAP uploads abort; database WAL fails | Master server crashes; investigations fail to persist | NO | **CRITICAL** |
| **PostgreSQL restarts during active API requests** | `backend/core/database.py` | Connection pool resets; active requests receive 500 error | Next request acquires new connection from pool; system self-heals | YES | MEDIUM |
| **Authentik SSO service outage** | `Caddyfile`, Authentik | Forward-auth endpoint returns 502/504 Bad Gateway | Web UI inaccessible to analysts; API token access via curl continues if bypassing proxy | NO | **HIGH** |
| **High-volume telemetry ingestion (1,000 hosts)** | PostgreSQL, `metric_snapshots` | Default partition bloats; index scans slow down; vacuuming lags | Metrics charts experience high latency; DB connection pool exhaustion | NO | **HIGH** |

---

## 7. Cross-Module End-to-End Traces

1. **Host Enrollment:** Host setup script (`Automatic-Host-Setup.sh`) requests master token -> starts collector daemon -> master queries `/capabilities` -> host registered in `monitored_nodes` -> visible in UI. **Result: Functional.**
2. **Telemetry Ingest:** Collector samples `/proc` -> serialized to JSON -> Celery `collect_all_nodes` polls agent -> writes to `metric_snapshots` -> API returns series -> React dashboard charts update. **Result: Functional, but constrained by unpartitioned default table.**
3. **PCAP Capture & Analysis:** Trigger (Alert/Manual) -> Master requests capture snapshot from agent -> agent streams file -> Celery pipeline chain executes 8 tasks -> DB stores flows/sessions/IOCs -> UI renders findings. **Result: Functional, with UI misattributions (Suricata/Zeek claims) and crash recovery gaps.**

---

## 8. Prioritized Remediation Roadmap

### Priority 0: Immediate Critical Fixes (Pre-Production Blocker)
- **Fix celery_beat Volume Mount (PAL-001):** Mount `evidence_data:/var/lib/palantir-evidence` in `docker-compose.yml` for `celery_beat` to enable PCAP disk retention pruning.
- **Secure Redis Broker (PAL-008):** Configure `requirepass` in Redis container and update `REDIS_URL` in environment files to prevent unauthenticated task injection.

### Priority 1: High Priority (Before Live Fleet Deployment)
- **Eliminate Misleading Forensic Attributions (PAL-002, PAL-003):** Update `InvestigationAnalysis.jsx` to reflect true pure-Python heuristic inspection rather than claiming Suricata/Zeek execution; remove hardcoded port 4444 and HTTP/2 flood strings in `pcap_pipeline.py`.
- **Implement Automated Partition Management (PAL-007):** Add a scheduled migration/worker task using `pg_partman` or automated monthly table creation (`CREATE TABLE metric_snapshots_yYYYYmMM PARTITION OF ...`) to enable true partition pruning.
- **Implement In-Flight Run Reaper (PAL-009):** Add a 5-minute Celery beat task checking for runs in `running` status older than 30 minutes without heartbeat updates, transitioning them to `failed`.
- **Fix PcapTab Investigation Auto-Selection (PAL-005):** Filter initial investigation query to items possessing completed PCAP evidence attachments.

### Priority 2: Short-Term Enhancements
- **Consolidate Analysis Detail Waterfall (PAL-006):** Refactor `get_investigation_analysis_detail` to compute aggregate metrics in a single grouped SQL query.
- **Validate Ingest Magic Bytes (PAL-010):** Validate PCAP/PCAPNG magic header bytes immediately upon HTTP upload before dispatching to worker queues.
- **Add API Rate Limiting (PAL-014):** Integrate SlowApi rate limiting middleware on public and authentication-sensitive API endpoints.

---

## 9. Production Readiness Scorecard

| Dimension | Score (0–10) | Evaluation & Justification |
|---|---|---|
| **Architecture & Modularity** | **8 / 10** | Clean separation of concerns between agent, backend, workers, database, and UI. |
| **Code Quality & Typing** | **8 / 10** | Strong Pydantic data validation, type annotations, and clean async patterns. |
| **Functional Correctness** | **7 / 10** | Core pipelines execute successfully; marred by hardcoded forensic descriptions. |
| **Host Collector Security** | **8 / 10** | Constant-time HMAC comparison, strict command whitelisting, no shell injection. |
| **API & Auth Security** | **7 / 10** | Forward auth in Caddy is well designed; direct internal container access needs tighter network binding. |
| **Forensic Evidence Integrity** | **6 / 10** | SHA-256 verification is solid; false claims of Suricata/Zeek and synthetic durations undermine integrity. |
| **Database Reliability** | **6 / 10** | Good constraints and FK cascades; partition pruning is non-functional (all in default). |
| **Performance & Scalability** | **6 / 10** | Multi-pass file I/O in PCAP workers and query waterfalls limit high-throughput scaling. |
| **UI/UX Truthfulness** | **6 / 10** | UI looks professional but presents misleading detection claims and stalls on non-PCAP selections. |
| **Testing & CI Coverage** | **8 / 10** | 87 passing backend tests; comprehensive unit tests covering contracts and security. |
| **DevOps & Infrastructure** | **7 / 10** | Docker Compose stack is easy to deploy; beat volume oversight and unauthenticated Redis need resolution. |
| **Observability & Ops Readiness** | **7 / 10** | Celery beat heartbeats and status logs exist; needs Prometheus /metrics endpoint. |
| **Maintainability & Tech Debt** | **6 / 10** | Monolithic files (`pcap_pipeline.py` ~2800 LOC, `collector.py` ~3400 LOC) require future modularization. |
| **OVERALL SYSTEM GRADE** | **6.9 / 10** | **Robust foundational architecture; requires remediation of P0/P1 issues before production readiness.** |

---

## 10. Audit Verification & Limitations
- **Backend Test Suite:** Executed inside test environment. **87 passed, 0 failed** in 6.07s.
- **Frontend Test Suite:** Executed via Node test runner. **8 passed, 0 failed** in 273ms.
- **Frontend Production Build:** Vite build executed successfully (`✓ built in 10.80s`, `526 kB JS bundle`).
- **Configuration & Syntax Validation:** `docker compose config -q` validated successfully; `bash -n` syntax check passed on all scripts.
- **Limitations:** Live Proxmox API endpoints, remote Kubernetes clusters, and multi-day physical traffic loads were audited by static tracing and unit test coverage rather than physical multi-node hardware clusters.
