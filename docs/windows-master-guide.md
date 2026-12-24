# Windows hosts: what to do on the Linux master

This is the end-to-end guide for the machine that runs the PALANTIR master: get
the branch, deploy it, check that a Windows host works, debug it when it does
not, and finish the master, UI and protocol work.

The collector side is done on `feat/windows-collector`. It was tried against a
throwaway master over plain http: enrolment, approval, the six working
categories and a test event arrived. **Nothing has been run on Linux**, and the
HTTPS path has never been tried.

Payload shapes: [agent-contract.md](agent-contract.md#windows-hosts).

Each work item says **checked** (confirmed by reading or running the code) or
**reported** (found by an audit pass; confirm it before you change anything).

---

## Part 1. Deploy and test

Run these in the master's checkout.

### 1.1 Record where you are, and back up

```bash
git status --short
git rev-parse --abbrev-ref HEAD; git rev-parse HEAD
grep -E '^(PALANTIR_BACKEND_IMAGE|PALANTIR_EDGE|PALANTIR_EDGE_HOST|PALANTIR_EDGE_PORT)=' .env
docker compose ps
(umask 077; docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > ~/palantir-before-windows.dump)
```

Keep the output for rollback. Deal with local changes before switching.

### 1.2 Get the branch

```bash
git fetch origin
git switch feat/windows-collector
git pull --ff-only
```

If you applied the disk patch by hand earlier, `git stash` first: the branch
already has it.

### 1.3 Fix the HTTPS front door (required, checked)

`deploy/Caddyfile.edge` forwards only enrolment, heartbeat, the CA file and
`/healthz`. Everything else gets 404, so a host that uses
`https://<master>:8444`, as the README says to, registers and then delivers
nothing. Add this above the final `handle {` block:

```
	@stream {
		path /api/v1/stream/hello /api/v1/stream/batch
		method POST
	}
	handle @stream {
		reverse_proxy backend:8000 {
			header_up -Authorization
			header_up -X-Palantir-Actor
		}
	}
```

Update the comment at the top of that file to match, and commit on this branch.

### 1.4 Run the tests on Linux, against throwaway databases

Never point these at the live database. The host needs Python 3.11 or 3.12 and
`tshark`, as in `.github/workflows/ci.yml`.

```bash
docker run -d --rm --name palantir-test-pg -p 127.0.0.1:55432:5432 -e POSTGRES_USER=palantir -e POSTGRES_PASSWORD=palantir -e POSTGRES_DB=palantir postgres:16-alpine
docker run -d --rm --name palantir-test-redis -p 127.0.0.1:56379:6379 redis:7-alpine

python3 -m venv /tmp/pt-backend
/tmp/pt-backend/bin/pip install -r backend/requirements-dev.txt
(cd backend && DATABASE_URL=postgresql+asyncpg://palantir:palantir@127.0.0.1:55432/palantir \
  SYNC_DATABASE_URL=postgresql+psycopg://palantir:palantir@127.0.0.1:55432/palantir \
  REDIS_URL=redis://127.0.0.1:56379/0 /tmp/pt-backend/bin/pytest -v)

python3 -m venv /tmp/pt-agent
/tmp/pt-agent/bin/pip install -r agent/requirements.txt pytest
/tmp/pt-agent/bin/pytest -q agent/tests

docker stop palantir-test-pg palantir-test-redis
```

On Windows the agent tests give 496 passed, 35 skipped. The backend tests added
for the `C:\` disk figure (`test_workers.py`, `test_dashboard_truth.py`) have
never run. Pushing this branch runs no CI: open a pull request to `main` for it.

### 1.5 Build and restart the backend and workers

The published `latest` image does not contain this branch, so build your own and
keep it in `.env`, or a later `up` goes back to the old one.

```bash
sed -i '/^PALANTIR_BACKEND_IMAGE=/d' .env
printf '\nPALANTIR_BACKEND_IMAGE=palantir-backend:windows-collector\n' >> .env
docker compose build backend
docker compose up -d backend celery_worker celery_worker_core celery_worker_transfer celery_worker_metrics celery_beat
docker compose logs migrate | tail -n 5
docker logs --tail 50 palantir-backend
```

The branch adds no database migrations. It changes no frontend code yet; after
Part 3, rebuild the UI the way you normally do.

### 1.6 Start the front door

`.env` needs `PALANTIR_EDGE=1`, `PALANTIR_EDGE_HOST=<address hosts use>` and a
`PALANTIR_API_ENROLL_TOKEN`.

```bash
docker compose --profile edge up -d --no-deps --force-recreate edge
curl -sk https://<master>:8444/healthz
curl -sk -i -X POST https://<master>:8444/api/v1/stream/hello
```

The last command must answer **401** `unauthorized`. A 404 means 1.3 is not in
effect. Allow inbound TCP 8444 (or your `PALANTIR_EDGE_PORT`) in the host's
firewall. Keep 8000 on loopback.

CA fingerprint to compare on the Windows host:

```bash
docker exec palantir-edge cat /data/caddy/pki/authorities/local/root.crt | openssl x509 -noout -fingerprint -sha256
```

### 1.7 Point the Windows host at it

On the Windows machine, in an administrator PowerShell, in an up-to-date checkout
of this branch (README, "Windows hosts"):

```powershell
curl.exe -sk -o palantir-ca.crt https://<master>:8444/palantir-ca.crt
powershell -ExecutionPolicy Bypass -File .\scripts\Install-Collector.ps1 -MasterUrl https://<master>:8444 -MasterCa .\palantir-ca.crt
```

Compare the fingerprint first (`certutil -hashfile` hashes the file, not the
certificate; use `certutil -dump palantir-ca.crt`). Approve the host under
"Waiting for approval" in the fleet view.

A host already registered on a test master must be registered again here: give
the enroll token at the hidden prompt. It keeps its own key.

### 1.8 Check that data arrives (allow three minutes)

```bash
docker exec palantir-postgres psql -U palantir -d palantir -c "SELECT id,hostname,os_type,active,pending_approval,last_seen_at,collector_version FROM monitored_nodes WHERE collector_url LIKE 'stream://%';"
docker exec palantir-postgres psql -U palantir -d palantir -c "SELECT category,count(*),max(collected_at) FROM metric_snapshots WHERE node_id=<id> GROUP BY category;"
docker exec palantir-postgres psql -U palantir -d palantir -c "SELECT category,status,error_code,error_message,last_success_at FROM node_category_collection_status WHERE node_id=<id>;"
docker exec palantir-postgres psql -U palantir -d palantir -c "SELECT source,severity,count(*),max(event_at) FROM log_events WHERE node_id=<id> GROUP BY source,severity ORDER BY 1,2;"
docker logs --since 10m palantir-backend 2>&1 | grep -Ei 'stream|not stored'
```

Change `-U` and `-d` if `.env` overrides them.

Expect:

- six categories (`system`, `storage`, `network`, `services`, `processes`,
  `connections`); containers and virtual machines are reported unsupported;
- `System`, `Application` and `Security` log rows, most of them `info`;
- a Disk figure for drive C: on the fleet card;
- no "completely free" memory row and no "System Idle Process".

### 1.9 Roll back

```bash
git switch main    # commit or restore your Caddyfile.edge change first
# .env: restore the previous PALANTIR_BACKEND_IMAGE line, or delete the new one
docker compose up -d backend celery_worker celery_worker_core celery_worker_transfer celery_worker_metrics celery_beat
docker compose --profile edge up -d --no-deps --force-recreate edge
```

No schema rollback is needed. To restore the database see
[resilience.md](resilience.md).

---

## Part 2. Debugging

**Where to look**

| Side | Log |
|---|---|
| Windows host | `C:\ProgramData\PALANTIR\logs\palantir-collector.out.log` (administrator PowerShell). Lines start `[palantir-collector] stream:` or `event logs:`, written only when the state changes. `.err.log` has crashes, `.wrapper.log` the service wrapper. |
| Master | `docker logs palantir-backend`; a refused host is logged as `Refused stream request from machine '…': <code>: <detail>`. |

**On the Windows host**

```powershell
Get-Service palantir-collector
Get-Content 'C:\ProgramData\PALANTIR\logs\palantir-collector.out.log' -Tail 20
Test-NetConnection <master> -Port 8444
Restart-Service palantir-collector    # skips the 5-minute wait after a refusal
```

| Symptom | Cause | Fix |
|---|---|---|
| Host log `HTTP 404`, master logs nothing | Front door has no stream routes, or wrong URL | 1.3, 1.6 |
| `401 unauthorized` | Unknown machine ID or wrong key | Check `machine_id` and `collector_url` in `monitored_nodes`; register again with the enroll token |
| `401 stale_timestamp` | Host clock over 300 s behind or 30 s ahead | Sync both clocks: `w32tm /resync` on Windows |
| `403 inactive` | Waiting for approval, or deactivated | Approve it |
| `403 wrong_mode` | Registered as a pulled host | Register as `stream://<machine id>` |
| Enrolment `409` | Old record for this machine | An administrator registers it again |
| `409 replayed` | Same signed request twice | Look for two collectors or a retrying proxy |
| `413` | Batch over 2 MiB sent or 8 MiB unpacked | The host halves its log batch and recovers. If it repeats, the snapshots alone are too large: trim them |
| `429` | More than 120 requests a minute from one address | Note that `STREAM_RATE_LIMIT_PER_MINUTE` in `.env` is not passed to the backend by `docker-compose.yml` |
| `503 busy_try_later` | Redis down | `docker compose ps redis` |
| `503 storage_failed`, or `could not store N of M categories` | Database write failed | Read the backend exception; check disk space and `docker compose logs migrate` |
| `<Error> reaching <url>` | Firewall, DNS, master down, or CA not trusted | `Test-NetConnection`; check `-MasterCa`; `PALANTIR_EDGE_HOST` must match the URL |
| `stream: <SomeError>: …; trying again in 300 s` | The sender hit an unexpected error | Read the message; a bad CA file is one cause |
| `event logs: Security: not readable` | The collector is not running as LocalSystem | Check the service account |
| Events arrive, no alerts | No rules for Windows | Part 3, item 1 |
| Disk blank on the card | Old backend image still running | `docker inspect palantir-backend --format '{{.Config.Image}}'`, then 1.5 |
| "Firewall ruleset was in an unexpected form" | UI reads only nftables | Part 3, item 8 |
| CPU graph empty | Per-second samples not stored | Part 3, item 4 |
| End process / diagnostics / capture fails | The master cannot call a streaming host | Expected; Part 3, items 9 and 10 |
| Upgrade on Windows fails | pip needs PyPI; the old version is put back and started | Read the error, run the installer again |

---

## Part 3. Work on the master and UI

In order of what a user loses. Each item is independent.

### 1. Alerts for Windows events (checked)

No rule matches any Windows event: log clearing, failed-logon bursts, new
services and new accounts leave a host looking healthy.

| Rule | Channel and event | ATT&CK |
|---|---|---|
| Event log cleared | Security 1102, System 104 | T1070.001 |
| Repeated failed logons | Security 4625, 10 or more in a time window | T1110 |
| Service installed | System 7045 | T1543.003 |
| Local account created | Security 4720 | T1136.001 |
| Added to a local group | Security 4732 | T1098 |
| Scheduled task created | Security 4698 | T1053.005 |

- Match on `fields.channel` and `fields.event_code` with `parser =
  'windows-eventlog'`, never on the `[Security/1102]` text, which any program
  that can write a log line can imitate.
- `store_log_events` and `_store_log_rows` (`backend/services/metrics.py`)
  return only messages; return fields and parser as well.
- `LogRule` (`backend/services/log_rules.py`) needs a title prefix (every alert
  now says "Log tampering"), a minimum count and a window. Count 4625 with a
  query on `log_events`: a burst is split across batches.
- `_log_alerts` runs only when a batch has logs (`services/stream.py`), so CLEAR
  waits for the next line. Call it on every batch.
- Add the new technique IDs to `attack_reference.py` (its test requires them).
- 4698 is written only with "Other Object Access Events" auditing on; the
  installer prints the command and does not run it.

Tests: each event raises once; 9 failed logons do not and 10 over two batches do;
an Application message containing `[Security/1102]` does not; a quiet hour clears.

### 2. Investigation timeline (checked)

`backend/services/timeline.py` selects only warning and worse, so 7045, 4720,
4732 and 4698 (severity `notice`) never appear. Also select Windows rows by
`(channel, event_code)`.

### 3. Anomaly detection (checked)

Windows has no load average, so both CPU and RAM must be anomalous before
`MIN_CONTEXTS_ANOMALOUS=2` is met. In `backend/services/anomaly.py`, when the
window holds no load values, require one fewer context. This allows some more
false positives.

### 4. CPU graph and sparkline (reported)

Empty for every streaming host. No collector change is needed: each system
snapshot already has `data.cpu_history` (up to 60 values, oldest first) and
`data.cpu_history_interval_seconds`. At ingest, write them as `sample="cpu"`
rows, stamped back from the time of receipt, without repeats.

### 5. Network box names the wrong interface (reported)

`frontend/src/components/node/overview/NetBox.jsx` and `lib/metrics.js` guess
from names, so a disconnected "Ethernet 2" can be shown as the wired link while
Wi-Fi is in use. Use each interface's `kind` and `state`. In
`backend/services/metrics.py`, also leave `kind: loopback` and `lo` out of the
bandwidth and packet alerts (raw streamed payloads have no `is_loopback`).

### 6. Address, OS label and wording (checked in part)

- Streaming hosts show the address "stream:" (`FleetOverviewTab.jsx`,
  `NodeHeaderNav.jsx`, `FleetGridTab.jsx`, `InvestigationsTab.jsx`; also
  `node_ip` in `api/v1/investigations.py`). Say "connects out".
- Windows is labelled Linux: add it to `DISTROS` in `frontend/src/lib/a11y.js`
  (`frontend/public/img/windows.png` exists).
- Linux-only wording: `LogsTab.jsx` (journal, syslog), `Services.jsx` (D-Bus),
  `Capabilities.jsx` (systemd), `Vms.jsx` (libvirt), `SystemTab.jsx` (`/proc`),
  the `AddNodeModal.jsx` default of `http://` and `linux`, and the "polled from
  now on" toast.

### 7. System tab loses processor facts (reported)

Streamed payloads are raw, so `cpu` and `raid_status` are missing and the tab
says "unknown processor". This affects streaming Linux hosts too. At ingest,
derive `cpu` from `cpu_model`, `cpu_count`, `cpu_logical_count`, `cpu_times`,
`cpu_cores_pct` and `load_average`, derive `raid_status` from `raid`, and copy
the batch's `collector_version`.

### 8. Firewall view (checked)

`firewallSummary` in `frontend/src/lib/systemDetails.js` reads only
`ruleset.nftables`. Windows sends the profiles in force:

```json
{"status": "available", "ruleset": {"profiles": [
  {"name": "Domain", "enabled": true, "default_inbound": "block", "default_outbound": "allow"}
]}}
```

Add one row per profile and mark a profile that is off.

### 9. Processes (checked: the flag is sent)

Every Windows row has `protected`. `processSummary` in
`frontend/src/lib/metrics.js` and `top_processes_from_payload` in
`backend/services/metrics.py` drop it. "Terminate" cannot work on any streaming
host, so hide it there, and mark protected processes.

### 10. Controls that call the host (reported)

Diagnostics, packet capture, capture history settings, investigation captures and
fleet refresh all fail or do nothing for a streaming host. Expose
`is_streaming` on the node, skip the calls, and say they are not available.
Making them work needs a command relay, which does not exist.

### 11. Unsupported shown as empty, and zeros that mean "unknown" (reported)

- Containers and VMs say "No containers detected"; say "Not supported on this
  host" when the collection status is `unsupported`. Same for software RAID.
- "0 Failed" services and "OOM kills: 0": omit them for Windows. Services rows
  have `start` (`automatic`, `manual`, `disabled`, `unknown`) and the reply has
  `truncated`. Show automatic-but-stopped, without alerting on it: several stop
  by design.
- `systemDetails.js` shows a disk of unknown type (`rotational: null`) as SSD.

### 12. Use what the collector now sends (checked)

The batch carries two new keys, which an older master ignores:

| Key | Shape | What to do |
|---|---|---|
| `capabilities` | the body of the host's `/v1/capabilities` | Store it in `monitored_nodes.capabilities`, transformed as `capabilities()` in `backend/integrations/agent/client.py` does |
| `logs_status` | `{"status": "...", "reason": "..."}` | Record it, so an unreadable log is visible |

And return `interval_seconds` in the batch reply: the collector applies it at
once. Today a changed collection interval reaches a streaming host only when it
reconnects, though the UI says it applies.

### 13. Make clock and text problems visible (reported)

- A refused timestamp leaves only a backend log line. Record the last refusal and
  the clock offset on the node. Returning `server_time` in the refusal would let
  a later collector correct itself (needs a collector change too).
- The collector now replaces text that is not valid Unicode. The master should
  do the same as it parses a batch, as it already does for NUL characters:
  Postgres refuses such a string and drops the whole category.

### Not collected on Windows

Temperatures, RAID, load average, pressure, file handles, entropy, ICMP
counters, disk busy time, cached and buffered memory, CPU iowait and steal, OOM
counters, free memory, containers, virtual machines and packet capture.

---

## Part 4. Done means

- [ ] 1.3 committed, and the hello probe answers 401 through port 8444
- [ ] backend and agent tests pass on Linux; a pull request has green CI
- [ ] the Windows host is approved and streaming over HTTPS
- [ ] clearing the Application log on a test host, or creating a test user,
      raises an alert and appears on an investigation timeline
- [ ] the CPU graph fills, the firewall view shows three profiles, and the host
      is labelled Windows with no "stream:" address
- [ ] README's Windows section matches what you did
