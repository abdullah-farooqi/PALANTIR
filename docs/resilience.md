# PALANTIR resilience, deployment and free integrations

## 1. What happens when things fail

| Scenario | Before | Now |
|---|---|---|
| Laptop sleep | Containers and tcpdump freeze, then resume. After waking, timestamps look stale. | Same, and recovery never touches work a live worker still reports as active. Traffic sent while asleep is not captured; connections that span the sleep show gaps. |
| Reboot | Containers returned, but the UI was a foreground `npm run dev`, so setup had to be run again. | With the `ui` service (or the systemd unit) nothing needs rerunning. |
| Worker crash or OOM (exit 137) | The run could stay `running` until someone noticed. | Rolled back after 30 minutes without a heartbeat, then re-run automatically after 60 s and 120 s. After two re-runs it stays rolled back. |
| Interrupted capture transfer | Could stay `uploading`. | Re-queued after the 10 minute lease, with 60/120/240 s backoff, at most 3 times. |
| Investigation interrupted | Stayed `running`. | Marked failed after 15 minutes; a lost queued one is queued again. |
| Redis restart or crash | AOF was already on. | `appendfsync everysec`: at most about one second of queued jobs can be lost. Reconciliation re-queues lost rows. |
| Docker daemon crash | `restart: unless-stopped` restarted containers. | Unchanged. Postgres now gets 60 s to shut down cleanly. |
| Power cut | PostgreSQL write-ahead log on a named volume. | Unchanged: keep `fsync` and `full_page_writes` on (the defaults). This protects against corruption only if the disk honours flushes. It is not a backup. |
| Host changes IP | The master polled the old address. | Optional signed heartbeat updates it, for hosts with a key of their own. A host still on the shared key must run host setup again. |
| Port or container name already in use | Setup scripts could `kill -9` the owner. | They resolve it without asking and never use `kill -9`: PALANTIR containers are removed, other containers and services are stopped, and a port that cannot be freed is replaced. Rules and opt-out (`PALANTIR_FREE_PORTS=0`): README, "Automatic conflict handling". A stopped system service can take its port back at the next boot; rerun the setup script then. |

### Why `unless-stopped`, not `always`
Both restart after a crash or reboot. `always` also revives containers you stopped on purpose once Docker restarts. Note the reverse: after `docker compose stop` (or `docker kill`), `unless-stopped` containers stay down until you start them.

Docker itself must start at boot: `sudo systemctl enable docker.service`. For rootless Docker use `systemctl --user enable docker` and `loginctl enable-linger "$USER"`, otherwise it waits for you to log in.

### Recovery rules (`backend/workers/reconcile.py`, reaper in `maintenance_tasks.py`)
* Runs 30 s after a worker starts and every 5 minutes. A database lock stops two copies running together.
* A `queued` row is only re-queued when every Redis queue is empty; with a backlog it is just waiting.
* A queued analysis run is not reaped while workers are making progress on other runs.
* No automatic re-run if the capture file is gone or a later run already completed.
* Redis redelivers an unacknowledged task after one hour (`visibility_timeout`, longer than every task limit). A redelivered task for a rolled-back run is refused.

### Packet capture across restarts
The collector keeps a rolling history of one-minute segments (see README, "Capture history"). On restart it recovers the segment left open, keeps earlier ones until they age out, and starts a new one. Captures made by an older collector join the history. Time when capture was off is not counted as history. A capture you stopped from the UI starts again after a collector restart when `PCAP_ENABLED=1`.

**Alert evidence.** A failed alert snapshot is retried after 1, 3, 10 and 30 minutes, asking for the same starting point; the host can only supply what it has not yet deleted, so a host that is unreachable for longer than its history loses the oldest part. A failed transfer is retried after 0.5, 2, 10 and 30 minutes. The host keeps pinned evidence for 6 hours, including after the last failed attempt, so **Retry** still works. Alert timelines are saved on the master 11 minutes after the investigation starts, because host samples are deleted after `METRICS_RETENTION_HOURS`.

## 2. Running PALANTIR

### A. Single machine (development or standalone)
```bash
bash scripts/Automatic-Master-Server-Setup.sh                          # development UI; stops with the terminal
PALANTIR_UI_MODE=static bash scripts/Automatic-Master-Server-Setup.sh  # UI survives reboots
```
Manual equivalent of the reboot-safe UI:
```bash
(cd frontend && npm ci && PALANTIR_UI_ROLE=admin npm run build)
PALANTIR_UI_ROLE=admin docker compose --profile ui up -d ui
```
The `ui` proxy adds your API token, so it listens on `127.0.0.1` only and rejects other Host names, other origins and cross-site requests. Anyone with a local account on the machine can still use it. Do not publish it on a network. Build the UI with the same role you run it with.

### B. Dedicated master server (checkout in `/opt/palantir`)
```bash
cd /opt/palantir
(umask 077 && cp -n .env.example .env) && chmod 600 .env   # fill in secrets, or run the setup script once
(cd frontend && npm ci && npm run build)
docker compose --profile ui up -d postgres redis backend celery_worker celery_beat ui
sudo cp deploy/systemd/palantir-master.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now docker.service palantir-master.service
```
If the checkout is elsewhere, edit `WorkingDirectory` first. To include the SSO gateway, set `PALANTIR_SERVICES="postgres redis backend celery_worker celery_beat ui caddy authentik-postgres authentik-server authentik-worker"` in `/etc/palantir/master.env`.

**Nightly backup.** The database holds hosts, their keys, alert history, investigations, evidence rows and the audit log. Install the timer, which runs `deploy/systemd/palantir-backup.sh` and keeps 7 daily dumps in `/var/backups/palantir`, readable only by root:
```bash
sudo cp deploy/systemd/palantir-backup.service deploy/systemd/palantir-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now palantir-backup.timer
sudo systemctl start palantir-backup.service && sudo ls -l /var/backups/palantir   # run once to prove it works
```
Each night it writes `palantir-<date>.dump` and, when the login stack runs, `authentik-<date>.dump`. Metric samples are left out: they are a 24-hour buffer the next polls refill. A failed backup keeps the last good dump, fails the service (`systemctl status palantir-backup`), logs an error and, when `ALERT_WEBHOOK_URL` is set in `.env`, posts `{"text": "..."}` to it. The dumps live on the same machine, so copy them off the host too. Your `.env` is not included: keep a copy of it, above all `PALANTIR_DATA_KEY`, without which the stored host keys cannot be read.

**Restore.** Stop everything that writes, replace each database with an empty one, restore into it, then start the stack; its `migrate` step adds anything newer than the dump. (`pg_restore --clean` cannot restore over the partitioned metrics table, so the database is recreated instead.) On a new server, run `docker compose up -d postgres authentik-postgres` instead of the `stop` line.
```bash
docker compose stop backend celery_worker celery_worker_core celery_worker_transfer celery_worker_metrics celery_beat ui caddy edge authentik-server authentik-worker
for service in postgres authentik-postgres; do
  docker compose exec -T "$service" sh -c 'dropdb -U "$POSTGRES_USER" --force --if-exists "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
done
docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --single-transaction' < /var/backups/palantir/palantir-YYYY-MM-DD.dump
docker compose exec -T authentik-postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --single-transaction' < /var/backups/palantir/authentik-YYYY-MM-DD.dump
docker compose up -d   # or: sudo systemctl start palantir-master
```

Caddy proxies the API, not the web UI. To reach the UI from another computer, use an SSH tunnel: `ssh -L 3000:127.0.0.1:3000 you@master`.

**Upgrades update the schema by themselves.** The one-shot `migrate` service runs `sql/migrate.sh` before the backend and workers start, on every `docker compose up`: `sql/init.sql` once, then each file in `sql/migrations/` not yet listed in `palantir_schema_migrations`. A second start applies nothing. A failed update keeps the backend and workers down; read why with `docker compose logs migrate`. Back up before an upgrade (see the restore steps below).

### C. Monitored host
Native service (starts at boot without a login; no Docker):
```bash
bash scripts/Install-Collector-Service.sh --dry-run
sudo PALANTIR_AGENT_TOKEN='<AGENT_AUTH_TOKEN from the master>' bash scripts/Install-Collector-Service.sh
systemctl status palantir-collector
```
It needs `python3` (3.10 or newer), `python3-venv` and `tcpdump`, and runs as root because it reads other processes and opens capture sockets. Measured memory with capture off: about 71 MB; `tcpdump` adds to that. It does not fit in 25 MB.

Docker alternative: `bash scripts/Automatic-Host-Setup.sh`, without sudo (uses a rootless Docker socket when one exists). Run one or the other, not both.

### Log tampering alerts

The master reads each host's journal and raises an alert, with an investigation and a capture, when a line shows someone covering their tracks through `sudo`: clearing the journal (`journalctl --vacuum-*`, warning), stopping or disabling a logging service such as journald, rsyslog or auditd (critical), or deleting files under `/var/log` (warning). The alert names the ATT&CK technique and clears by itself after an hour without a new match. It only sees what reaches the journal, which is what sudo and systemd log: a root shell that skips sudo leaves no line, and catching that needs auditd on the host. The rules are the `RULES` table in `backend/services/log_rules.py`.

## 3. Changing IP addresses

**Heartbeat (built in).** The collector reports its address every minute.
* Signed with HMAC-SHA256 using the agent token. The token is never sent.
* The master only updates an already enrolled, active host with the same machine ID. It never creates one.
* Reports older than 5 minutes or older than the last accepted one are refused; loopback, link-local and service names are refused. Keep host clocks synchronised.
* A host that registered itself signs with its own key, so no other host can redirect its polling. Hosts still on the shared agent token can redirect each other if they know the machine ID: run their setup again to give them their own key, and protect the shared token.

Setup:
1. Hosts must reach the master. Set `PALANTIR_LAN_BIND_IP` to the master's LAN or VPN address and run the `caddy` service. The backend port stays on loopback.
2. Hosts must resolve `palantir.home.arpa` to the master and trust Caddy's local CA: `docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./palantir-ca.crt`, then copy it to each host.
3. Set on the host (setup script, or `/etc/palantir/collector.env`):
   `PALANTIR_MASTER_URL=https://palantir.home.arpa:8443` and `PALANTIR_MASTER_CA=/etc/palantir/palantir-ca.crt` (in Docker, a path inside the container).
4. If the automatically chosen address is wrong (NAT, port forwarding), set `PALANTIR_ADVERTISE_URL=http://<address>:20000`.

The heartbeat solves a **host** moving. If the **master** moves, hosts need a name that follows it. A mesh VPN is the reliable answer. mDNS (`.local`) works only inside one network segment and would also need the Caddy site name changed.

## 4. Threat intelligence

### Primary: MalwareBazaar and VirusTotal (files)
Both are **off until you add a key** to `.env` (never paste keys into a chat or commit them), then recreate the containers:
```bash
# .env:  MALWAREBAZAAR_API_KEY=...   VIRUSTOTAL_API_KEY=...
docker compose up -d backend celery_worker celery_beat
```
Then re-run the analysis of any capture you want checked.

* **What is sent:** only the SHA-256 of rebuilt files, never the file. Web pages, scripts and API bodies are left out. The service still learns which file you asked about.
* **When:** in a separate background job after the analysis, so the analysis never waits and never fails because of a service. The screen updates by itself.
* **Limits:** at most `PCAP_HASH_LOOKUP_MAX_FILES` (25) files per analysis; answers are cached for 24 hours; VirusTotal calls from all runs share a 4 per minute / 500 per day counter in Redis.
* **Results:** `Match`, `Few detections`, `No detections` (VirusTotal knows the file, no engine flags it), `Not found`, `Not checked` (with the reason) and `Lookup failed` (with the reason). Only real answers are cached. Not found never means safe.
* **Failure:** a rejected key stops that service at once; three errors in a row stop it for that run; a quota wait is retried and then reported.
* **Score:** a MalwareBazaar match, or 10 or more VirusTotal engines, makes the run at least 70/100 (high). 3 to 9 engines count like any other threat-list hit. 1 or 2 engines are shown and add no points. These thresholds are constants in `backend/workers/hash_reputation.py`.

**Terms, as read from the official pages; confirm them before relying on this:**
* VirusTotal's free public API **must not** be used in commercial products or services, **or in business workflows that do not contribute new files**. Hash-only lookups contribute none, so business use needs a paid licence. <https://docs.virustotal.com/reference/public-vs-premium-api>
* MalwareBazaar is free under fair use; commercial use may require a paid abuse.ch subscription. <https://bazaar.abuse.ch/faq/> and <https://abuse.ch/terms-of-use/>

### Backup: offline IP blocklists
These need no key and keep working when the services above are off or failing. They check **IP addresses, not files**, so they do not replace the file check.

**Blocklists.** Downloaded at most once a day, matched on your server; no capture data is sent. They cover IP addresses only, not domains or files. Credit: Spamhaus DROP (c) The Spamhaus Project, free to use with credit, keeping its notice with the data (<https://www.spamhaus.org/drop/terms/>). The raw files, including notices, are kept in `<evidence volume>/.threat-feeds/`. FireHOL combines third-party lists whose licences are not all stated; check them before commercial use. FireHOL includes private ranges, so only public addresses are matched. A listing is a reason to investigate, not proof of compromise. `PCAP_THREAT_FEEDS_ENABLED=0` stops all downloads.

### Your own YARA rules
No YARA rules are shipped. Put your `.yar` or `.yara` files in the `yara` folder inside the evidence store's `.threat-feeds` folder (for example `/var/lib/palantir-evidence/.threat-feeds/yara/`). They are read again whenever a file changes, with no restart. After each analysis the files rebuilt from the capture are scanned, up to 200 files per run and 10 seconds per file. A match becomes a detection named after the rule, shown on the file in the Artifacts tab. Give a rule `meta: severity = "critical"` (or `high`, `medium`, `low`, `info`) to set how it counts; the default is `high`. Add `meta: mitre_technique = "T1059.001"` to name the ATT&CK technique shown on the finding and in the report. A rule file that does not compile is skipped and named in the analysis' threat intelligence sources. `include` lines in a rule are not followed.

### Other free tools
| Tool | State | If it fails or is missing |
|---|---|---|
| Prometheus metrics at `/metrics` | Built in | Nothing depends on being scraped. |
| Tailscale, Headscale or NetBird | Works with no code change | Collectors stay reachable at LAN addresses if you keep them. |
| Suricata with ET Open as a sidecar | Not built | Optional by design; native analysis continues. |

**AbuseIPDB and AlienVault OTX** (optional keys) send indicators to those services. Answers are cached for 24 hours, requests are rate limited, a failed request is skipped, and a "no reports" answer is not counted as a hit. Check each service's current free-tier limits and terms.

**Prometheus** scrape configuration:
```yaml
scrape_configs:
  - job_name: palantir
    authorization: { credentials_file: /etc/prometheus/palantir_read_token }
    static_configs: [{ targets: ["127.0.0.1:8000"] }]
```

**Mesh VPN.** Install it on the master and hosts, then enrol hosts using their mesh name or address (`http://host.tailnet-name.ts.net:20000`), or set `PALANTIR_ADVERTISE_URL` to it. Headscale and self-hosted NetBird avoid a vendor control plane but are one more service for you to run. Check current free-tier limits.

**Suricata.** PALANTIR ships a few built-in regular expressions for known CVEs. These are not an IDS and cannot run ET Open rules faithfully: those rules rely on Suricata's protocol decoding and stream state. To use ET Open, run real Suricata in a separate container that reads finished captures (`suricata -r capture.pcap`) and import its `eve.json`; the `pcap_detections` table reserves a `suricata` source, but no importer exists yet.

**Not recommended now.** Vector or Fluent Bit would add a second shipping path beside the collector without replacing it. MISP warninglists are the opposite of a blocklist (known-benign values) and would be useful later to suppress noise.
