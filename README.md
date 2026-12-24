# PALANTIR — Autonomous Linux Monitoring & Security Investigation Platform

PALANTIR is an autonomous, enterprise-grade Linux observability and security investigation platform. It provides high-frequency telemetry collection, structured security log ingestion, dynamic threshold evaluation, and automated incident investigations across distributed Linux infrastructure.

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph TargetHosts ["Monitored Linux Infrastructure"]
        Host1["Target Host Collector (:20000)"]
        Host2["Target Host Collector (:20000)"]
        HostN["Local / Edge Collector (:20000)"]
    end

    subgraph MasterServer ["PALANTIR Master Server"]
        Browser["Operator Browser"]
        Caddy["Caddy HTTPS + Authentik SSO (:8443 default)"]
        UI["React 18 Dashboard (:3000)"]
        API["FastAPI Backend (:8000)"]
        Beat["Celery Beat (Scheduler)"]
        Worker["Celery Worker (Scraper & Investigation Engine)"]
        DB[(PostgreSQL 16 Partitioned Tables :5432)]
        Broker[(Redis 7 Broker & Cache :6379)]
        
        Browser -->|"HTTPS (SSO Auth)"| Caddy
        Caddy -->|"Proxy /"| UI
        Caddy -->|"Proxy /api/v1 (Injected Bearer Auth)"| API
        API --> DB
        API --> Broker
        Beat -->|"Schedule 60s Scrapes & Retention"| Broker
        Broker --> Worker
        Worker --> DB
    end

    Worker -->|"Pull Telemetry & Logs (Bearer Auth :20000)"| Host1
    Worker -->|"Pull Telemetry & Logs (Bearer Auth :20000)"| Host2
    Worker -->|"Pull Telemetry & Logs (Bearer Auth :20000)"| HostN
    TargetHosts -.->|"Proc / Sysfs / Docker / Systemd"| TargetHosts
```

### Core Architecture Components

1. **Master Control Plane**:
   - **FastAPI Backend (`:8000`)**: Asynchronous REST API serving telemetry querying, host registration, threshold management, and investigation triggering.
   - **React 18 Dashboard (`:3000`)**: Modern terminal-styled dashboard for real-time fleet health, interactive telemetry charts, audit event logs, dynamic threshold customization, and security incident investigations.
   - **PostgreSQL 16 (`:5432`)**: Relational database; metric samples (`metric_snapshots`) live in daily partitions, so expired days are dropped whole instead of deleted row by row.
   - **Redis 7 (`:6379`) & Celery**: Distributed task broker and workers executing 60-second host metrics collection, anomaly detection, automated retention pruning, and incident investigations.
   - **Caddy & Authentik SSO**: Enterprise reverse proxy with automated TLS termination and forward role-based authentication (`read`, `admin`, `enroll`).

2. **Native Host Collector (`:20000`)**:
   - Lightweight, standalone containerized Python daemon located in `agent/` (Docker image: `abdullahahmadfarooqi/palantir-host-collector:latest`).
   - Collects kernel, systemd, process, network, storage, container, and security metrics directly from `/proc`, `/sys`, and `/var/run/docker.sock` without third-party agent dependencies.
   - Protected by a token: each host that registers itself has its own key; `AGENT_AUTH_TOKEN` is only for hosts without one.

---

## Key Features

- **8 Core Telemetry Categories**:
  - `system`: CPU core utilization, load averages, memory, swap, uptime.
  - `storage`: Mount points, disk usage, partition capacity, read/write I/O operations.
  - `network`: Interface bandwidth, packet rates, errors, drop rates.
  - `services`: Systemd units, active/failed service statuses.
  - `processes`: Top resource-consuming processes, thread counts, process states.
  - `connections`: Active listening ports, established TCP/UDP network connections.
  - `containers`: Docker container states, CPU/memory resource usage.
  - `vms`: Virtual machine hypervisor telemetry (LXD, KVM/QEMU, Proxmox).
- **Dynamic Threshold Engine**: Real-time evaluation of metric conditions (Warning/Critical), with thresholds you can add, change and delete in Settings, and a host collection interval from 10 to 120 seconds.
- **Network Evidence by host**: Packet captures and their analysis belong to a host. Take a snapshot of any host without opening an investigation; alerts and anomalies still open investigations that link to their own captures. One page per host, with Overview, Captures, Traffic, Web & files, Threats and Timeline.
- **One snapshot, one result**: The files of a snapshot are merged in time order and analysed once.
- **Packet history you control**: Each host keeps 15 minutes in full detail by default. Change the window and the size limit per host in Settings; the host checks it against its own disk.
- **Honest, instant controls**: Stopping a container or VM, or terminating a process, is shown the moment the host confirms it. Every error says what happened and what to run, and a server outage has its own screen with the commands to bring it back.
- **Automated Security Investigations**: Background correlation of system alerts with audit logs, process anomalies, and network connections.
- **Time-Partitioned Storage**: Daily metric partitions are created ahead and dropped once past the retention by Celery background workers.

---

## 1. Quickstart: Central Master Server (Ubuntu)

Run the automated master installer on your primary Ubuntu server:

```bash
git clone https://github.com/abdullah-farooqi/PALANTIR.git
cd PALANTIR

# Run the master setup script as your normal user (not sudo)
bash scripts/Automatic-Master-Server-Setup.sh
```

### What the Master Setup Script Does:
1. **System & Dependency Verification**: Checks Docker engine and Node.js / npm (v18+) requirements.
2. **Automated Secret Generation**: Generates 32-character cryptographic hex secrets in `.env` with strict permissions (`chmod 600`).
3. **Conflict Resolution**: Removes the previous PALANTIR containers. A port held by anything else is left alone and the next free port is used. See [Automatic conflict handling](#automatic-conflict-handling).
4. **Backend Stack Initialization**: Launches `palantir-backend`, `palantir-celery-worker` (packet analysis), `palantir-celery-worker-transfer` (capture downloads), `palantir-celery-worker-metrics` (fleet polling), `palantir-celery-worker-core` (investigations, hash lookups, maintenance), `palantir-celery-beat`, `palantir-postgres`, and `palantir-redis` via Docker Compose.
5. **Schema update**: The one-shot `migrate` service runs `sql/migrate.sh` before the backend and workers start. It applies `sql/init.sql` once and then every file in `sql/migrations/` that is not yet recorded in `palantir_schema_migrations`, so a fresh install and an upgrade end with the same schema and a second start applies nothing.
6. **Frontend Dashboard Launch**: Installs UI dependencies in `frontend/` and starts the React dashboard on `http://localhost:3000`.
7. **Host command**: Prints one line to run on every host you want to monitor. It carries the tokens and the master's address, so each host registers itself and appears in the UI without typing its address. The first interactive run asks whether other machines will connect. Answering yes starts a small HTTPS front door (compose profile `edge`, port `PALANTIR_EDGE_PORT`, default 8444) that forwards only host registration and signed address reports; the API itself stays on this machine. The command it prints carries the front door's certificate fingerprint (`PALANTIR_MASTER_CA_SHA256`), and each host checks the certificate against it before it sends anything. Unattended runs keep everything on this machine only; pass `PALANTIR_EDGE=1` to the setup command to turn the front door on. `PALANTIR_API_BIND_IP=0.0.0.0` still works, but it serves the API over plain HTTP.

An existing database is upgraded the same way on every `docker compose up`; nothing needs applying by hand. If the update fails, the backend and workers stay down and `docker compose logs migrate` says why.

---

## 2. Quickstart: Monitored Target Hosts (Remote / Edge / VMs)

Remote hosts do not run PostgreSQL, Redis, Celery, or the central backend. Paste the line the master setup printed; no clone is needed:

```bash
curl -fsSL https://raw.githubusercontent.com/abdullah-farooqi/PALANTIR/main/scripts/Automatic-Host-Setup.sh \
  | env PALANTIR_MASTER_URL=https://<master-ip>:8444 PALANTIR_MASTER_CA_SHA256=<fingerprint> PALANTIR_ENROLL_TOKEN=<token> bash
```

No `sudo` is needed. Your user only has to be allowed to use Docker (`sudo usermod -aG docker $USER`, then log out and in again), or run rootless Docker. The few extras that need root (kernel IPv4 forwarding, a firewall rule for VM hosts, stopping an old system service) happen when passwordless sudo is available, and are skipped with a note otherwise.

A host set up this way makes its own key, keeps it in `~/.config/palantir/` and sends it to the master when it registers, so no host holds a key that opens another. Hosts set up before keep using the shared `AGENT_AUTH_TOKEN` until their setup is run again.

Without `PALANTIR_MASTER_URL` and `PALANTIR_ENROLL_TOKEN` the host still works; register it in the UI (Hosts → Register host) with the address the script prints.

### What the Host Setup Script Does:
1. Verifies that Docker is installed and that your user may use it, and says how to fix it when not.
2. After the image is downloaded and access is chosen, replaces the previous collector and frees port `20000`. See [Automatic conflict handling](#automatic-conflict-handling).
3. Opens inbound port `20000/tcp` on the local firewall (UFW or firewalld) when one is active and root access is available, and otherwise prints the command to run.
4. Pulls the latest container image: `abdullahahmadfarooqi/palantir-host-collector:latest`.
5. Deploys the collector daemon (`palantir-collector`) listening on port `20000` with read-only host mounts (`/proc`, `/sys`, `/etc`, `/var/run/docker.sock`).
6. Registers the host on the master (when given `PALANTIR_MASTER_URL` and `PALANTIR_ENROLL_TOKEN`), or prints the address to register by hand. A host that registers itself is monitored only after an admin approves it under Hosts.
7. Checks that packet capture really works and says why when it does not (for example, rootless Docker cannot capture host traffic).

### Automatic conflict handling
Both setup scripts resolve "port already in use" and "container name already in use" themselves.

| What holds the port or name | What the script does |
|---|---|
| A PALANTIR container (`palantir-*`) | Deletes it. Named volumes, so your data, are kept. |
| Anything else | Leaves it running and uses the next free port. The master saves it in `.env`; the host script reports the address it registered. |

With `PALANTIR_FREE_PORTS=1` the scripts free the port instead: another container is stopped (not deleted; `docker start <name>` brings it back), a system service gets `systemctl stop`, another program is asked to exit (`SIGTERM`, never `kill -9`). SSH, Docker's own processes, Kubernetes and programs that will not exit are always left alone.

To inspect the running collector on a target host:
```bash
docker ps --filter "name=palantir-collector"
docker logs -f --tail 50 palantir-collector
```

### Windows hosts (experimental)

A Windows host runs the collector as a native service, not in Docker. It only connects out to the master: it listens on `127.0.0.1` alone and no firewall rule is made.

| Monitored host | What has been tested | Tier |
|---|---|---|
| Windows 11 (x64) | Unit tests on saved samples, and one Windows 11 Enterprise laptop: installed as a service and streaming to a test master over plain `http` on a LAN, where the host and a test Application event arrived. Restart on failure, log rotation, upgrade, uninstall and `https` have not been tested. | Experimental |

You need Python 3.10 or newer installed for all users (`winget install Python.Python.3.12 --scope machine`), a copy of this repository, and a PowerShell opened as administrator. The installer downloads the Python packages from PyPI and WinSW 2.12.0 (the service wrapper, checked against a pinned SHA-256) from GitHub; `-WinSW <file>` uses a copy you already have.

1. Fetch the master's certificate authority and print its fingerprint. It must equal the `PALANTIR_MASTER_CA_SHA256` the master setup printed.

   ```powershell
   curl.exe -sk -o palantir-ca.crt https://<master-ip>:8444/palantir-ca.crt
   ```

   ```powershell
   $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2("$PWD\palantir-ca.crt"); [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)).Replace('-','')
   ```

2. Install. It asks for the enroll token without showing it; paste it with a right-click. Add `-DryRun` first to see every step without changing anything.

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Install-Collector.ps1 -MasterUrl https://<master-ip>:8444 -MasterCa .\palantir-ca.crt
   ```

3. Approve the host in the UI.

Running the installer again upgrades the service and keeps the host's key; `-Uninstall` removes it. The service's log is in `%ProgramData%\PALANTIR\logs`.

Not on Windows yet: containers, virtual machines, temperatures and packet capture, and the web UI cannot show the firewall profiles. Event logs arrive in the host's logs, but the master has no alert rules for them yet. The host card's Disk figure and the root-disk alert are those of drive `C:`. The card's CPU history stays empty, as for any streaming host: the master only fetches CPU samples from hosts it polls. Details are in [docs/agent-contract.md](docs/agent-contract.md#windows-hosts).

---

## 3. VirtualBox / NAT VM Networking Guide

If deploying the host collector inside a virtual machine (e.g., VirtualBox with default NAT IP `10.0.2.15`), the central server cannot route inbound traffic directly into `10.0.2.15:20000`. Choose one of two options:

### Option 1: Bridged Networking (Recommended)
1. In VirtualBox: **VM Settings → Network → Adapter 1 → Attached to: Bridged Adapter**.
2. Inside the VM, renew DHCP lease: `sudo dhclient -v`.
3. The VM receives a direct LAN IP (e.g., `192.168.1.X`), directly reachable by the central server on port `20000`.

### Option 2: Live Port Forwarding (While Keeping NAT)
From the VM host machine, forward a host port (e.g. `20001`) to the guest's port `20000` without restarting the VM:

```bash
VBoxManage controlvm "<VM_NAME>" natpf1 "palantir-collector,tcp,,20001,,20000"
```
Then register the node in the PALANTIR Master UI specifying the host IP and forwarded port `http://<HOST_IP>:20001`.

---

## 4. Reverse Proxy & Authentik SSO Setup (Optional LAN Gateway)

For deployments requiring HTTPS and single sign-on, Caddy and Authentik manage authentication and forward-proxying to the backend. The default host ports are `8080` (HTTP) and `8443` (HTTPS), which work with rootless Docker. Set `PALANTIR_HTTP_PORT=80` and `PALANTIR_HTTPS_PORT=443` in `.env` when using rootful Docker and standard ports are available.

The dashboard is served at `https://palantir.home.arpa:8443` behind that sign-in: each person sees and may do what their group allows, and no token reaches the browser. The page served is the build in `frontend/dist` (master setup builds it; after pulling new code run `cd frontend && npm run build`).

### DNS Configuration
The included Caddy reverse proxy uses `palantir.home.arpa` and `auth.palantir.home.arpa`. Add both domain names to your LAN DNS server (or local `/etc/hosts`), pointing to your central server's static LAN IP:
```
<CENTRAL_SERVER_LAN_IP> palantir.home.arpa auth.palantir.home.arpa
```

### Initial TLS Certificate Setup
Caddy generates an internal Certificate Authority (CA) for private HTTPS. Make an initial TLS handshake from the server:
```bash
openssl s_client -connect <PALANTIR_LAN_IP>:8443 -servername palantir.home.arpa </dev/null
```
Export Caddy's root certificate and install it on client machines:
```bash
# Export from Caddy container
docker cp palantir-caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt

# Install on Ubuntu / Debian client machines:
sudo install -m 0644 caddy-root.crt /usr/local/share/ca-certificates/palantir-caddy.crt
sudo update-ca-certificates
```

### Authentik Group Roles
Open `https://auth.palantir.home.arpa:8443/if/flow/initial-setup/` and complete initial setup. Create the following groups:
- `palantir-read`: UI/API read-only access.
- `palantir-analyst`: Read, plus downloading captures, carved files, reassembled streams and reports.
- `palantir-operator`: Analyst, plus acting on a host (end processes, stop or start containers and VMs, start captures, read container logs).
- `palantir-admin`: Everything, including threshold editing, node registration and deactivation.
- `palantir-enroll`: Machine-to-machine node registration (`POST /api/v1/nodes`).

Caddy takes the highest group a person belongs to, strips browser-supplied authorization headers, and injects the matching server-side Bearer token (`PALANTIR_API_READ_TOKEN`, `..._ANALYST_TOKEN`, `..._OPERATOR_TOKEN`, `..._ADMIN_TOKEN`, `..._ENROLL_TOKEN`) into the backend request. The analyst and operator tokens are optional: leave one empty and that role is off. The username is passed on as `X-Palantir-Actor` and recorded in the audit log.

---

## 5. Backend REST Telemetry APIs & Data Retention

All `/api/v1/*` routes require a Bearer token (`Authorization: Bearer <TOKEN>`).

### Telemetry & Fleet APIs
- `GET /api/v1/fleet/summary`: Fleet-wide summary showing total/enabled/disabled nodes, reachability counts, latest metric timestamp, active alerts, 24h anomaly statistics, and backend/worker health status.
- `GET /api/v1/events`: Fleet-wide alert and anomaly feed supporting `event_type` (`alert` | `anomaly` | `all`), `node_id`, severity, and opaque keyset cursor pagination (`next_cursor`).
- `GET /api/v1/nodes/{node_id}`: Detailed node state including `last_seen_at`, `last_collection_at`, and reachability status (derived via `NODE_REACHABLE_SECONDS=180` and `NODE_STALE_SECONDS=900`).
- `GET /api/v1/nodes/{node_id}/collection-status`: Status report across all 8 categories (`system`, `storage`, `network`, `services`, `processes`, `connections`, `containers`, `vms`) detailing last attempt/success and error details.
- `GET /api/v1/nodes/{node_id}/metrics/{category}/series`: Time-series query route supporting `since`, `until`, `limit` (1–1000), `bucket_seconds` (10–86400 for server-side min/max/avg rollups), and cursor pagination.
- `GET /api/v1/metrics/schema`: Versioned snapshot schema detailing supported categories, metric names, data types, units, and label definitions.

### Investigation & Log APIs
- `GET /api/v1/logs`: Full-text search across ingested fleet logs supporting `q`, `node_id`, `service`, `pid`, `severity`, and cursor pagination.
- `POST /api/v1/investigations`: Enqueues an automated security investigation. Automatically dispatched on `WARNING` or `CRITICAL` alerts or qualifying anomaly events.
- `GET /api/v1/investigations/search`: Query and filter investigations by node, status (`queued`, `running`, `completed`, `failed`), and trigger type.
- `GET /api/v1/health/operations`: Operational health check returning database ping, Redis connectivity, Celery worker status, beat scheduler heartbeat, and task failure rates.
- `GET /api/v1/investigations/{id}/evidence`: Lists PCAP artifacts and transfer status for an investigation.
- `GET /api/v1/investigations/{id}/evidence/{file_id}/download`: Downloads a completed artifact from master storage.
- `GET /api/v1/nodes/{node_id}/capture/status` and `/capture/files`: Read capture state and available collector files.
- `POST /api/v1/nodes/{node_id}/capture/start` and `/capture/stop`: Admin-only capture controls.

### Network Capture Evidence

Packet capture is opt-in. To enable it on a monitored Linux host, set `PCAP_ENABLED=1` in the setup environment and rerun `scripts/Automatic-Host-Setup.sh`. The installer grants the collector `CAP_NET_RAW`, mounts its state volume, and passes the capture settings through to the container. Capture starts automatically after collector startup; WARNING and CRITICAL alerts ask it to capture a bounded larger-snaplen window, pin the capture history, and queue a transfer to the master. Manual snapshots keep the configured regular snap length.

**Capture history.** The collector records one-minute segments. It starts the next `tcpdump` 1.5 seconds before stopping the last, because a stopping `tcpdump` discards packets it has not read yet. It keeps:

| Layer | Contents | Default |
| --- | --- | --- |
| Full | Every captured packet | The whole window by default (`PCAP_FULL_SECONDS` = `PCAP_HISTORY_SECONDS` = 15 minutes) |
| Trimmed | Each connection's first 16 KB (encrypted) or 1 MB (unencrypted) of data, its start and end packets, and all DNS. Copies that `-i any` records on a second interface are removed. | Only when the size limit is reached, or when `PCAP_FULL_SECONDS` is set below the window |

**How much history a host keeps** is set per host in Settings, under Collector: the window (default 15 minutes) and a size limit (default 300 MB). The master sends it to the collector, which checks it against its own free disk (at most 80%) and keeps it across restarts. Everything in the window stays in full detail; the oldest minutes are trimmed early only when the size limit is reached. Alert captures ask for as much as the host is set to keep. The environment values below are the defaults for a host that has not been changed in Settings.

Segments are removed by age. `PCAP_MAX_TOTAL_SIZE_MB` (300) caps the history: at the cap the collector first trims minutes early, then removes the oldest, and the UI shows how much history is really held. Trimming records how many bytes each cut connection really moved. Files larger than the limit cannot be rebuilt from trimmed minutes.

A snapshot merges the history into a few files and pins them for 6 hours or until the master has them. Pinned files count toward the same `PCAP_MAX_TOTAL_SIZE_MB` (300) as the history, so that is the collector's disk ceiling. A WARNING or CRITICAL alert, or an anomaly, fetches as much history as the host is set to keep (`PCAP_ALERT_HISTORY_MINUTES`, 15, for a host with no setting of its own), then again after `PCAP_FOLLOWUP_SECONDS` (180) to show what followed. If the host cannot be reached, the master retries after 1, 3, 10 and 30 minutes. The **alert timeline** in each investigation lines these packets up with processes that started or grew, new connections and the process that opened them, and warning logs. The host is sampled once per collection interval (Settings, 10 to 120 seconds), so short-lived processes can be missed, and nearness in time does not prove cause.

Packets are captured whole by default (`PCAP_SNAPLEN=262144`), because HTTP headers, file reconstruction and payload signatures need the full contents. This records any unencrypted content, including passwords. Capture files are readable only by the collector's user; protect the master's evidence volume too. HTTPS payloads stay encrypted at any snap length. Set `PCAP_FILTER_EXCLUDE` to a libpcap filter expression containing the traffic to exclude.

**Network evidence belongs to a host.** The Network Evidence page starts from a host. A snapshot of a host needs no investigation: the master keeps captures taken by hand under one internal record per host, which never appears in the investigations list. Alerts and anomalies still open investigations that take their own snapshot; the host page lists those too, and each snapshot says what it was taken for. The timeline is centred on a capture, on now, or on an alert's trigger. Host routes: `/nodes/{id}/evidence`, `/analysis`, `/evidence/capture` and `/timeline`; the per-investigation routes still work.

**One snapshot, one result.** A snapshot reaches the master as several files (older minutes, newer minutes, and a split at 128 MB). Once every file has arrived, the master merges them in time order into one combined capture, drops the packets that repeat where two files meet, and analyses that once. The page shows each snapshot as one result with its source files collapsed underneath; they stay downloadable but are not analysed on their own. Snapshots analysed file by file before this show a **Combine into one result** button. Data that arrives after a gap left by trimmed history cannot be placed, and the results say so.

The host collector also serves the versioned telemetry contract at `/v1/health`, `/v1/capabilities`, `/v1/snapshot`, and `/v1/snapshot/{category}`. The old `/api/v1/*` endpoints remain available. Category snapshots are independently cached and identify stale or unsupported sources in their status object. See [the agent contract](docs/agent-contract.md) and [JSON schemas](schemas/agent/) for the response and configuration details.

The master stores transferred artifacts on the shared `evidence_data` volume. `PCAP_EVIDENCE_RETENTION_DAYS` and `PCAP_EVIDENCE_STORAGE_LIMIT_GB` control scheduled cleanup; `PCAP_MAX_UPLOAD_MB` caps each transfer. A new capture is never refused for space: when the store is full, the oldest evidence is removed until it is at 90% of the limit. The investigation detail and Network Evidence views show capture timestamps, available duration, size, transfer status, and download action. Collector files are removed after successful transfer or when their snapshot pin expires.

### Data Retention
- Metric snapshots are retained for 24 hours by default (`METRICS_RETENTION_HOURS=24`).
- Structured security logs are retained for 7 days by default (`LOG_RETENTION_DAYS=7`).
- Alert and anomaly history, and finished investigations nobody touched (no case status, owner, tag, note or pin), are deleted after 180 days (`EVENT_RETENTION_DAYS` in `backend/workers/maintenance_tasks.py`).
- Scheduled Celery maintenance tasks drop expired daily metric partitions and prune expired data based on these settings.

---

## 6. Verification & Testing

### Verify Live Ingestion on Central Master
```bash
# 1. Watch incoming metric snapshot ingestion (a new set every collection interval; Settings, default 60 s)
watch -n 5 "docker exec palantir-postgres psql -U palantir -d palantir -c \
  'SELECT category, count(*), max(collected_at) AS latest_stream FROM metric_snapshots GROUP BY category;'"

# 2. Query live node metrics via REST API
curl -s -H "Authorization: Bearer $PALANTIR_API_READ_TOKEN" 'http://localhost:8000/api/v1/nodes/1/metrics/system/series?limit=1' | python3 -m json.tool

# 3. Stream background Celery worker collection logs
docker logs -f --tail 25 palantir-celery-worker
```

### Running Backend Integration & Unit Tests
```bash
# The runtime image has no pip and no pytest. Build the test stage (the same image plus pytest) and run the API from it
docker build --target test -t palantir-backend:test backend
PALANTIR_BACKEND_IMAGE=palantir-backend:test docker compose up -d --no-deps --force-recreate backend

# Run prioritized API contract test suite
docker exec palantir-backend pytest -v tests/test_priority_api_contracts.py

# Run security & authentication test suite
docker exec palantir-backend pytest -v tests/test_security.py
```

The backend tests create their own `*_test` database and Redis database 15, so run them against a throwaway Postgres and Redis (as CI does), not the stack that holds your data. The other suites:

```bash
cd frontend && npm test                      # UI logic tests (Node's test runner)
pip install -r agent/requirements.txt pytest && pytest agent/tests   # host collector
for t in scripts/tests/*.sh; do bash "$t"; done                      # installer scripts (all tools stubbed)
```

The backend supports Python 3.11 and 3.12; the native collector installer needs Python 3.10 or newer. `opentelemetry-api` is capped below 1.46 in both `requirements.txt` files because FastAPI's tracing hook breaks with the newer release.

### If the server stops

The UI shows "Can't reach the PALANTIR server" and retries by itself. On the master, in the PALANTIR folder:

```bash
docker compose ps                                                          # what is running
docker compose up -d postgres redis backend celery_worker celery_beat     # start what stopped
docker logs --tail 50 palantir-backend                                     # why it stopped
```

---

## 7. Configuration Reference

All environment variables are declared in `.env` (template provided in `.env.example`).

| Variable | Description | Default / Example |
| :--- | :--- | :--- |
| `POSTGRES_USER` | PostgreSQL database user | `palantir` |
| `POSTGRES_PASSWORD` | PostgreSQL database password | Secure random hex |
| `POSTGRES_DB` | Primary database name | `palantir` |
| `DATABASE_URL` | Async SQLAlchemy database URL | `postgresql+asyncpg://palantir:...@localhost:5432/palantir` |
| `SYNC_DATABASE_URL` | Sync psycopg database URL for Celery | `postgresql+psycopg://palantir:...@localhost:5432/palantir` |
| `REDIS_PASSWORD` | Redis broker password (required by Compose) | Secure random hex |
| `REDIS_URL` | Redis broker and caching URL | `redis://:<password>@localhost:6379/0` |
| `PALANTIR_API_READ_TOKEN` | Bearer token for read-only API access | Secure 32-char hex |
| `PALANTIR_API_ADMIN_TOKEN` | Bearer token for administrator API access | Secure 32-char hex |
| `PALANTIR_API_ENROLL_TOKEN`| Bearer token for automated node enrollment | Secure 32-char hex |
| `AGENT_AUTH_TOKEN` | Shared collector key, only for hosts that have no key of their own | Secure 32-char hex |
| `PALANTIR_LAN_BIND_IP` | Reverse proxy LAN bind address | `127.0.0.1` |
| `PALANTIR_HTTP_PORT` | Caddy HTTP host/container port | `8080` (rootless Docker default) |
| `PALANTIR_HTTPS_PORT` | Caddy HTTPS host/container port | `8443` (rootless Docker default) |
| `ALERT_WEBHOOK_URL` | New alerts, anomalies and server problems are posted here as `{"text": ...}` (Slack, Mattermost, Teams). Empty: no notifications | empty |
| `HEARTBEAT_PING_URL` | A dead-man check outside this server, pinged every minute while all is well. It warns you when PALANTIR stops or stops monitoring | empty |
| `METRICS_RETENTION_HOURS` | Retention window for raw metric snapshots | `24` |
| `LOG_RETENTION_DAYS` | Retention window for security log events | `7` |
| `NODE_REACHABLE_SECONDS` | Timeout before node is marked unreachable | `180` |
| `NODE_STALE_SECONDS` | Timeout before node is marked stale | `900` |
| `PCAP_ALERT_HISTORY_MINUTES` | Packet history an alert capture asks for when the host has no setting of its own | `15` |
| `PCAP_HISTORY_SECONDS` / `PCAP_FULL_SECONDS` / `PCAP_MAX_TOTAL_SIZE_MB` | Host collector defaults for a host not changed in Settings | `900` / `900` / `300` |
| `CATEGORY_REFRESH_SECONDS` | Host collector: how long a reading is reused (must stay below the collection interval) | `5` |

---

## 8. Security & Network Ports

| Port | Service | Access / Boundary |
| :--- | :--- | :--- |
| `3000` | React UI Dashboard | Operator LAN / Localhost |
| `8000` | FastAPI Backend & REST API | Master Server Localhost (`/docs` for OpenAPI Swagger) |
| `20000` | PALANTIR Host Collector | Target Host (Protected by Bearer Token) |
| `5432` | PostgreSQL 16 Database | Master Server Localhost / Docker internal network |
| `6379` | Redis 7 Task Broker & Cache | Master Server Localhost / Docker internal network |
| `8080` | Caddy HTTP redirect | Loopback by default; configurable with `PALANTIR_HTTP_PORT` |
| `8443` | Caddy HTTPS + Authentik SSO | Loopback by default; configurable with `PALANTIR_HTTPS_PORT` |

---

## 9. Platform Rules & REST API Reference

### Host state and reachability
| Field | Meaning | Rule |
| :--- | :--- | :--- |
| `active` | Whether the workers collect this host | `false` = collection is off (a host is deactivated, never deleted) |
| `reachability` | How recently the host answered | `reachable` when it answered within `NODE_REACHABLE_SECONDS` (180 s); `stale` up to `NODE_STALE_SECONDS` (900 s); `unreachable` after that |

Hosts that answered recently are collected every collection interval; hosts that did not are retried once a minute with a short timeout, so one offline host never delays the others. A `reachable` host can still lack a category: each category's freshness is in `GET /api/v1/nodes/{id}/collection-status`.

### What the collector reads, and its limits
- **Eight categories:** `system`, `storage`, `network`, `services`, `processes`, `connections`, `containers`, `vms`. Each is cached for `CATEGORY_REFRESH_SECONDS` (5 s) and each snapshot carries the time its readings were really taken.
- **Processes:** idle daemons with no usage are filtered out; the top CPU and memory users are ranked and stored.
- **Containers:** up to 500 inventory entries, with live statistics for at most 100 running containers. Docker is controlled through its API; Podman, containerd, LXC, LXD and Kubernetes are read-only or report `not_configured`.
- **Sockets and namespaces:** sockets are mapped to processes by PID; where the host denies access the category reports `permission_denied` rather than guessing.
- **Logs:** on first contact the journal is read back only 70 seconds, and watched application log files start from their current end, so a new host never floods the database with history.

### Roles and tokens
| Token | Sent as | Can do |
| :--- | :--- | :--- |
| `read` | `Authorization: Bearer <PALANTIR_API_READ_TOKEN>` | Read nodes, telemetry, alerts, logs, investigations and the analysis of captured evidence |
| `analyst` | `Authorization: Bearer <PALANTIR_API_ANALYST_TOKEN>` (optional) | Everything `read` can, plus downloading evidence: captures, carved files, reassembled streams, exports |
| `operator` | `Authorization: Bearer <PALANTIR_API_OPERATOR_TOKEN>` (optional) | Everything `analyst` can, plus acting on a host: end processes, stop, start or restart containers and VMs, start or stop captures, start analysis, read container logs |
| `admin` | `Authorization: Bearer <PALANTIR_API_ADMIN_TOKEN>` | Everything: register or deactivate hosts, edit thresholds and settings, take snapshots, start analysis, control processes, containers and VMs |
| `enroll` | `Authorization: Bearer <PALANTIR_API_ENROLL_TOKEN>` | Only `POST /api/v1/nodes` (a host registering itself) |

Tokens must be at least 32 characters and different from each other. The UI's proxy adds the token, so the browser never holds one. Actions that change a host are checked on the server, not only in the UI, and `backend/tests/test_route_permissions.py` walks every route to prove each role is refused what it should be. `GET /api/v1/me` tells the caller which role its token has.

### Security operations
- **Audit log** (`audit_log` table, kept `AUDIT_RETENTION_DAYS`, default 365): every change, every refusal (401/403, capped per caller) and every evidence download, with the person's name from the SSO session, the role, the caller's address and the route. No request bodies or tokens are stored. A database trigger refuses edits, and refuses deleting rows younger than 30 days.
- **Rotating a token** without refusing anyone: `scripts/Rotate-Secrets.sh admin` (or `read`, `analyst`, `operator`, `enroll`) makes a new token, keeps the old one working as a previous token, and recreates the running backend, `ui`, `edge` and `caddy` containers so they use it; move every other caller over (a development UI from `npm run dev` needs a restart), then `scripts/Rotate-Secrets.sh --finish`.
- **Secrets from files:** a file named like a setting in `/run/secrets` (Docker secrets) is used for it; an environment variable still wins.
- **Host keys at rest:** the master setup makes `PALANTIR_DATA_KEY` in `.env`; each host's own key is then stored encrypted in the database (existing plain-text keys are encrypted at the next start). Keep a copy of the data key: without it the stored host keys cannot be read. Rotate it by listing the new key first, comma-separated (`NEW,OLD`).
- **Retiring the shared key:** a new install starts with `ALLOW_SHARED_AGENT_TOKEN=false`, since every host that registers itself gets its own key. On an older install, the node list shows `uses_shared_key` for hosts still answering to `AGENT_AUTH_TOKEN`. Run host setup again on each, then set `ALLOW_SHARED_AGENT_TOKEN=false`.
- **Rate limits:** `HEARTBEAT_RATE_LIMIT_PER_MINUTE`, `ENROLL_RATE_LIMIT_PER_MINUTE` and `FAILED_AUTH_LIMIT_PER_MINUTE` (per caller) on top of `API_RATE_LIMIT_PER_MINUTE`.
- **Collector guards:** the collector refuses to end itself, the processes it runs under, `dockerd`, `containerd`, the SSH listener, and containers named `palantir-*`.
- **Not done yet:** the master reaches each collector over plain HTTP with that host's key (a collector behind `https://` works today if its certificate is signed by the CA in `AGENT_CA_FILE`; per-host certificate pinning is not built); evidence files and the database are not encrypted by PALANTIR itself, so put the evidence volume on an encrypted disk; the UI does not yet hide actions a role would be refused.

### REST API (`/api/v1`, interactive docs at `/docs`)
All endpoints except `/healthz` need a token.

- **Hosts:** `GET /nodes`, `GET /nodes/search` (filters `q`, `os_type`, `reachability`), `GET /nodes/{id}`, `POST /nodes`, `POST /nodes/{id}/approve`, `DELETE /nodes/{id}`, `GET /nodes/{id}/collection-status`, `GET /nodes/{id}/capabilities`.
- **Telemetry:** `GET /nodes/{id}/metrics/{category}/series` (`since`, `until`, `limit`, `bucket_seconds`, `kind`; limited to `METRICS_RETENTION_HOURS`), `GET /metrics/schema`.
- **Alerts and anomalies:** `GET /nodes/{id}/alerts/active`, `GET /nodes/{id}/anomalies`, `GET /events` (alerts and anomalies together, cursor paged), `POST /events/acknowledge`, `GET /events/export` (filters `node_id`, `since`, `until`, `limit`; says when the list was cut).
- **Settings:** `GET|POST /settings/thresholds`, `PUT|DELETE /settings/thresholds/{id}`, `GET /settings/metrics`, `GET|PUT /settings/collection` (collection interval), `PUT /nodes/{id}/capture/settings` (a host's packet history).
- **Logs:** `GET /logs` (full-text search across hosts; filters `node_id`, `service`, `pid`, `severity`, time range).
- **Investigations:** `GET /investigations/search`, `GET /investigations/{id}`, `POST /investigations`, `GET /investigations/{id}/export` (JSON or PDF).
- **Network evidence by host:** `GET /nodes/{id}/evidence`, `GET /nodes/{id}/analysis`, `POST /nodes/{id}/evidence/capture`, `GET /nodes/{id}/timeline`. Details of one analysis are under `/investigations/{id}/analysis/{run_id}`.
- **Health:** `GET /healthz` (process only), `GET /health/operations` (PostgreSQL, Redis, workers, queue depth, task failures).

### Automated investigations
When an alert becomes WARNING or CRITICAL, or an anomaly is detected, the master opens an investigation:
1. A Celery job collects the evidence around the trigger: resource snapshots, the top processes, and related warning and error logs.
2. The result is stored with an explicit `root_cause_inferred: false`. PALANTIR reports what it observed and never claims a cause.
3. At the same time the host is asked for a packet snapshot, which is analysed as described in section 10.

---

## 10. Automated PCAP Forensic Pipeline (Phase 2)

PALANTIR integrates automated, alert-triggered packet capture forensics across distributed Linux hosts. When a resource threshold breach or anomaly is detected, the system retroactively retrieves captured network traffic from the agent ring buffer, transfers it to the master server, and runs an automated 8-stage forensic analysis pipeline.

### Architecture & Ring Buffer Specification

```
                 ┌────────────────────────────────────────────────┐
                 │             Target Host (Agent Node)           │
                 │                                                │
                 │  ┌──────────────────────────────────────────┐  │
                 │  │  capture history: 15 min full (default) │  │
                 │  │  /var/lib/palantir-agent/pcap/           │  │
                 │  └────────────────┬─────────────────────────┘  │
                 │                   │ alert threshold trigger     │
                 │  ┌────────────────▼─────────────────────────┐  │
                 │  │     PALANTIR Collector Agent (:20000)    │  │
                 │  │  Snapshot, merge, compress & pin         │  │
                 │  └────────────────┬─────────────────────────┘  │
                 └───────────────────┼────────────────────────────┘
                                     │ compressed upload (REST)
                                     ▼
                 ┌────────────────────────────────────────────────┐
                 │             PALANTIR Master Server             │
                 │                                                │
                 │  Ingestion → Celery Worker                     │
                 │  Pipeline  → 8-Stage Forensic Pipeline         │
                 │  Storage   → PostgreSQL + local disk           │
                 │  UI        → Network Forensic Inspector        │
                 └────────────────────────────────────────────────┘
```

| Parameter | Value | Operational Rationale |
| :--- | :--- | :--- |
| **Engine** | Native `tcpdump` process | Kernel `AF_PACKET` capture. Trimming runs in Python at about 120,000 packets per second per core (measured on one development machine) |
| **Rotation** | Every minute | A 1.5 s overlap keeps packets from falling between files |
| **Retention** | 15 minutes in full detail by default, set per host in Settings | See "Capture history" above; 300 MB limit |
| **Snaplen** | 262144 (full packets, default) | Needed to rebuild HTTP transfers and files; HTTPS stays encrypted |
| **BPF Filter** | `not (port 20000 or the collector's calls to the master)` | Excludes the collector's own traffic; change it with `PCAP_FILTER_EXCLUDE` |
| **Compression** | `zstd` / `gzip` before network upload | 70–80% network transfer reduction on busy links |

Reboot, crash and IP-change behaviour, systemd units, port overrides and the free threat feeds are described in [docs/resilience.md](docs/resilience.md).

### The Forensic Analysis Chain

The engine is the Palantir Native DPI & Deep Stream Reassembly Engine. It does not run Suricata or Zeek. It does read the free Suricata-format [ET Open rules](https://rules.emergingthreats.net/) for domain names, TLS server names and certificates: each installation downloads them daily (`PCAP_DETECTION_RULES_ENABLED=0` turns this off), and rules that need more than names are counted, not run. Each step records its measured duration.

The containers run the code built into the image, so `git pull` alone does not update them. The master setup records the exact backend image it ran (`PALANTIR_BACKEND_IMAGE=<repository>@sha256:...` in `.env`) and the one before it (`PALANTIR_BACKEND_IMAGE_PREVIOUS`), so rerunning setup never upgrades by surprise. To upgrade, name the release: `PALANTIR_BACKEND_IMAGE=abdullahahmadfarooqi/palantir-backend:X.Y.Z bash scripts/Automatic-Master-Server-Setup.sh`. To go back one version: `PALANTIR_BACKEND_IMAGE="$(sed -n 's/^PALANTIR_BACKEND_IMAGE_PREVIOUS=//p' .env)" bash scripts/Automatic-Master-Server-Setup.sh`. Python packages are pinned in `backend/constraints.txt`, so two builds of one commit install the same versions. Developers who want their checkout to run add `COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml` and `PALANTIR_BACKEND_IMAGE=palantir-backend:dev` to `.env`, then `docker compose build` (again whenever `requirements.txt` or `constraints.txt` changes).

1. **Stage 1: Validation**: Checks PCAP/PCAPNG magic bytes, link type and snaplen from the header only (`pcap_analysis_validate`).
2. **Stages 2-4: One pass over the capture** (`pcap_analysis_parse_capture`), reported as three steps:
   - `extract_flows`: bidirectional 5-tuple flows (Ethernet, VLAN, Linux cooked v1/v2, raw IP, IPv4, IPv6 extension headers).
   - `reconstruct_sessions`: bounded TCP reassembly with gap, retransmission and out-of-order metrics. Streams are never spliced across a gap.
   - `carve_artifacts`: every HTTP/1.x transaction on any port (keep-alive, pipelined, chunked, gzip/deflate), carved files with magic-byte type, SHA-256 and MD5, DNS over UDP and TCP, and TLS ClientHello / JA3.
5. **Stage 5: Threat Surface & IOC Extraction**: Identifies external public IPs, suspicious C2 listener ports (e.g., `4444`, `1337`), host domains, URLs, and hashes against internal allowlists (`pcap_analysis_extract_iocs`).
6. **Stage 6: Threat Intel Enrichment**: Checks public IP addresses against offline blocklists and AbuseIPDB (confidence of at least `PCAP_ABUSEIPDB_MIN_CONFIDENCE`), and file hashes against AlienVault OTX, with 24h caching and rate limiting. Domains are not checked (`pcap_analysis_enrich_iocs`).
7. **Stage 7: Passive CVE Signature Matching**: Regex signature engine scanning HTTP headers, URIs, and payloads for known CVE exploits (Log4Shell `CVE-2021-44228`, Apache Path Traversal `CVE-2021-41773`, Shellshock `CVE-2014-6271`, Spring4Shell, Heartbleed) (`pcap_analysis_match_cve`).
8. **Stage 8: Severity Scoring**: Computes multidimensional composite risk scores (CVSS base max + IOC score + network anomaly factors) (`pcap_analysis_score_severity`).

### Collector & Investigation API Reference

- **Host Collector Endpoints (`:20000`)**:
  - `GET /v1/pcap/status`: Returns capture state, interface, disk usage, and the history really held.
  - `POST /v1/pcap/start` & `POST /v1/pcap/stop`: Process lifecycle management.
  - `POST /v1/pcap/snapshot?trigger_type=…&window_seconds=…`: Merges and pins the history (or its most recent part) for transfer.
  - `GET /v1/pcap/snapshots/{id}/download`: Streams compressed PCAP to master.
- **Master Investigation Endpoints (`:8000`)**:
  - `GET /api/v1/investigations/{id}/timeline`: Processes, connections, captured transfers and logs around the alert.
  - `POST /api/v1/investigations/{id}/analysis/trigger?evidence_id={id}&force=true`: Triggers analysis chain.
  - `GET /api/v1/investigations/{id}/analysis/{run_id}`: Retrieves run progress and execution summaries.
  - `GET /api/v1/investigations/{id}/analysis/{run_id}/collections/{collection}`: Paged query for `flows`, `sessions`, `artifacts`, `iocs`, or `cve_matches`.
  - `GET /api/v1/investigations/{id}/analysis/{run_id}/artifacts/{artifact_id}/download`: Streams quarantined extracted file.

---

## 11. Project Directory Structure

```
PALANTIR/
├── agent/                  # Standalone Linux Host Collector daemon (:20000)
│   ├── collector.py        # `uvicorn collector:app` entrypoint (mounts app.py)
│   ├── app.py              # FastAPI app, startup hooks, router mounting
│   ├── agent_config.py     # Environment-driven settings (patch these in tests)
│   ├── collectors/         # One module per telemetry category (system, storage, network, ...)
│   ├── routes/             # HTTP routes: telemetry, capture, actions
│   ├── canonical.py        # Per-category cache/executor behind /api/v1 snapshots
│   ├── Dockerfile          # Agent container definition
│   ├── requirements.txt    # Agent Python dependencies
│   └── tests/              # Collector unit tests
├── backend/                # FastAPI Master Backend & Celery Workers
│   ├── api/v1/             # REST API routers (nodes, metrics, alerts, thresholds)
│   ├── core/               # App configuration, database, Redis & authentication
│   ├── models/             # SQLAlchemy ORM models (Nodes, Snapshots, Alerts)
│   ├── services/           # Metric scrapers, threshold engine, investigations
│   ├── workers/            # Celery background tasks (scrapes, pruning, health)
│   │   └── pcap/           # PCAP pipeline modules; workers/pcap_pipeline.py re-exports them
│   ├── Dockerfile          # Production backend multi-stage Docker build
│   └── pyproject.toml      # Backend dependencies & tools configuration
├── frontend/               # React 18 / Vite Dashboard (:3000)
│   ├── src/                # components (layout, fleet, node, evidence, analysis, settings), lib, hooks, api.js
│   ├── tests/              # UI logic tests (npm test)
│   ├── package.json        # Frontend npm dependencies
│   └── vite.config.js      # Vite build and proxy configuration
├── ml/                     # Offline model training (see ml/README.md); not in any image
├── scripts/                # Deployment and operations automation
│   ├── Automatic-Master-Server-Setup.sh        # One-click Master server deployment
│   ├── Automatic-Host-Setup.sh                 # One-click Target Host deployment
│   ├── Automatic-Build-And-Push-Docker-Image.sh # Automated Docker build & push
│   ├── Automatic-VM-Setup-For-NAT.sh           # Port forwarding for VMs behind NAT
│   ├── Install-Collector-Service.sh            # Native collector: systemd, OpenRC or runit (needs root)
│   ├── Install-Collector.ps1                   # Windows collector service (elevated PowerShell)
│   └── tests/              # Installer tests with every tool stubbed
├── sql/
│   ├── init.sql            # PostgreSQL schema, indexes & time partitions
│   ├── migrate.sh          # Applies init.sql once, then each new migration (the "migrate" service)
│   └── migrations/         # Additive, re-runnable changes for existing databases
├── deploy/                 # Caddyfile for the static UI, systemd units
├── schemas/agent/          # JSON schemas of the collector contract
├── docs/                   # Agent contract, performance and resilience notes
├── Caddyfile               # Production HTTPS reverse proxy configuration
├── docker-compose.yml      # Master stack compose definition (Postgres, Redis, Backend, Workers)
├── .env.example            # Environment variables configuration template
```

---

## 12. Building and Publishing Docker Images

### Automatic publishing (GitHub Actions)

`ci.yml` runs the workflow and script checks, backend, collector and frontend tests, and a Docker Compose smoke test. On a push to `main` or a `v*` tag, it then calls `cd.yml`, which publishes the images that were just tested. Pull requests into `main` are tested but never published.

| Push | Image tags |
|---|---|
| `main` | `main`, `sha-<commit>` (`latest` does not move) |
| Tag `vX.Y.Z` | `X.Y.Z`, `sha-<commit>`, `latest`, plus a GitHub release |
| Tag with a suffix, such as `v1.3.0-rc1` | `1.3.0-rc1`, `sha-<commit>`, plus a pre-release |

`latest` is what every host installs by default, so only a full release tag moves it: tag `vX.Y.Z` when a build should reach hosts.

Images go to GHCR, and also to Docker Hub when the `DOCKERHUB_TOKEN` repository secret is set. To publish again, re-run the CI run in GitHub Actions.

### Manual publishing

To build and push updated production images:

```bash
# Run as your normal user (no sudo); your user must be allowed to use Docker, and `docker login` done
bash scripts/Automatic-Build-And-Push-Docker-Image.sh --build-only          # build, push nothing
bash scripts/Automatic-Build-And-Push-Docker-Image.sh                       # push sha-<commit>
bash scripts/Automatic-Build-And-Push-Docker-Image.sh --tag 1.2.0           # a version, from any branch
```

The script never pushes `latest`, which is what every host installs by default: only a tested `vX.Y.Z` tag in CI moves it. It refuses to push a checkout with uncommitted changes, so every pushed image is a commit.

---

## 13. License

Licensed under the MIT License. See [LICENSE](file:///home/ma542005/PALANTIR/LICENSE) for details.
