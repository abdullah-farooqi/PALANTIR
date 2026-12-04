# Session handoff: live capture audit and fixes (2026-12-03)

Branch: `refactoring`. Last pushed commit: `45c4951`. Everything below the "Live re-test" section is pushed;
that section describes work in progress when the session stopped.

---

## 1. What was asked

1. Push the VM read-only change to GitHub.
2. A forensic, end-to-end audit of the PALANTIR capture and investigation pipeline, done live on a test VM.
   Rules agreed up front:
   - Plan first, wait for approval (the user said "go").
   - Floods only inside the lab network, limited in time and rate.
   - Only harmless stand-ins (EICAR test file, a fake `invoice.pdf.exe`), never real malware.
3. Fix every issue the audit found "the best possible way", and stop the alert that fired every minute.
4. Push the fixes.
5. Re-test the agent fixes live on the VM (in progress when the session stopped).

---

## 2. Test setup

| Item | Value |
|---|---|
| Master | this laptop; API on `127.0.0.1:8001`; host-only address `192.168.56.1` |
| Test VM | `192.168.56.102`, user `vboxuser`, SSH key login |
| VM adapters | host-only (`enp0s8`, 192.168.56.102) + NAT (`enp0s3`, 10.0.2.15, NetworkManager connection named `nat`) |
| VM node in DB | id `665`, hostname `PALANTIR-Debian`, collector `http://192.168.56.102:20000` |
| Laptop node in DB | id `344`, `local-host`; its packet capture reports unavailable (`tcpdump exited unexpectedly with status 1`) |
| Tools on VM | curl, tcpdump, dig, wget, hping3 (installed during the session) |

How the VM reaches the Master: a `socat` forward on the laptop,
`socat TCP-LISTEN:8001,bind=192.168.56.1,fork,reuseaddr TCP:127.0.0.1:8001`,
used instead of changing `.env` so the dev dashboard kept working.

How the agent was deployed to the VM:

```bash
docker build -q -t palantir-host-collector:local ./agent
docker save palantir-host-collector:local | gzip -1 | ssh vboxuser@192.168.56.102 'gunzip | sudo docker load'
# tokens come from .env and are never printed
AT=$(grep -E "^AGENT_AUTH_TOKEN=" .env | cut -d= -f2-) ET=$(grep -E "^PALANTIR_API_ENROLL_TOKEN=" .env | cut -d= -f2-)
scp scripts/Automatic-Host-Setup.sh vboxuser@192.168.56.102:/tmp/host-setup.sh
ssh vboxuser@192.168.56.102 "sudo env PALANTIR_AGENT_TOKEN='$AT' PALANTIR_ENROLL_TOKEN='$ET' \
  PALANTIR_MASTER_URL=http://192.168.56.1:8001 COLLECTOR_IMAGE=palantir-host-collector:local bash /tmp/host-setup.sh </dev/null"
```

Collector API calls need the header `X-Palantir-Agent-Token`.

Other Master fixes done during setup: the authentik admin password was out of step with the database and was
reset (SQL piped through stdin with `psql -v pw=`, because `psql -c` does not interpolate variables).
authentik is healthy.

---

## 3. What the live audit did

Each test was bounded in time and stayed on the host-only network.

| Test | How |
|---|---|
| Capture accuracy | a reference `tcpdump` on the VM (`/tmp/ref.pcap`) compared with PALANTIR's capture of the same minutes |
| SYN flood + alert | `sudo timeout 60 hping3 -S -p 9 -i u200 192.168.56.1` from the VM, with 3 CPU busy-loops for 60 s to raise a CPU alert |
| Malware stand-ins | VM downloaded `eicar.com` and `invoice.pdf.exe` from a test server on `192.168.56.1:8088` |
| Fake C2 lookup | `dig c2-beacon.evil-test.example` |
| Threat-list address | dummy interface `pt-dummy0` on the VM routing `1.10.16.10/32` (a Spamhaus DROP address) to nowhere, then `curl http://1.10.16.10/payload.bin`; the traffic never left the VM |
| Agent reinstall mid-history | reinstalled the agent, then took a capture covering before and after |

Useful IDs in the Master DB:

- Flood runs: evidence `495`, run `243b4257f0b6440ca63bd2619da45e42` (52,884 refused SYNs in 42 s).
- Flood + malware runs:
  - evidence `497`, runs `8954cd914875474e851811c23a1aad26` and `309ce742abe04c5d8388ebaf18522952`
  - evidence `498`, run `788c140672b64a059f4503d4d9031b61`
  - evidence `502`, run `7e2374d09ad048f991e97150204001b5`
- Split capture: capture `610`, evidence rows `499`, `500`, `501`.

---

## 4. Problems found

1. **Analysis runs rolled back** on this upgraded database. An older `init.sql` had left auto-named CHECK rules
   (`pcap_artifacts_artifact_type_check`, `pcap_flows_protocol_check`, `tcp_sessions_state_check`,
   `monitored_nodes_os_type_check`) with old value lists.
2. **Duplicate packets every minute.** When the agent rotates its recorder, the old and new tcpdump overlap by
   1.5 s and both record the same packets, stamped 3-8 µs apart. The agent's own dedupe needed identical
   timestamps, so it never matched. Result: 594 duplicate packets and 10.5 MB of fake "retransmissions" in one
   capture.
3. **The collector recorded its own polling traffic** (calls to the Master on port 8001) in captures.
4. **Watch-listed ports were wrong.** A client's random source port (for example 4444) was flagged as
   suspicious. Only the service (destination) port means anything.
5. **Exports and PDFs were wrong.** They used old runs instead of the latest complete run, picked an arbitrary
   severity instead of the worst, and buried threat-list hits.
6. **Floods and scans against closed ports were not detected.** Each refused SYN becomes a `reset` session with
   no handshake; the scoring only counted half-open sessions. The flood scored 0.0.
7. **No alert rule covered network traffic**: packet rate, bandwidth, half-open connections.
8. **Severity was too low.** A Spamhaus DROP hit plus a `.pdf.exe` scored "low 2.4", and disguised executables
   were not flagged.
9. **Domains and file hashes were only checked online**, and every API key was empty, so EICAR was never
   flagged.
10. **One capture came back as 3 files** after an agent reinstall: history recovered after the reinstall had no
    interface recorded, so it was treated as a different interface.
11. **Setup script output was misleading.** It gave a NAT message for a VM with two adapters, and its
    troubleshooting `curl` had no token header, so it always got 403.
12. **Firewall data was missing**: `nsenter: Operation not permitted`.
13. **The `pcap_detections` table was never written.**
14. **An alert fired every minute.** The CPU warning level was 5% (RAM 50%), so values flipped around the line.
    Every flip started a new investigation and a capture, including on the laptop, where capture is off, with
    retries for 30 minutes. The 15-minute cooldown never applied, because it compared with the immediately
    previous event, which was always a CLEAR.

---

## 5. What was changed (all pushed in `45c4951`)

### Capture and analysis

| Fix | Files |
|---|---|
| Migration drops the stale CHECK rules; test proves an upgraded DB ends with the same rules as a fresh install | `sql/migrations/20261203_drop_stale_check_constraints.sql`, `backend/tests/test_schema_upgrade.py` |
| Master removes the recorder-overlap copies (gap under 0.1 ms) but keeps real retransmissions | `backend/workers/pcap/capture.py` (`_CopyFilter.OVERLAP_SECONDS`), `backend/tests/test_pcap_pipeline.py` |
| Agent removes the same copies when it merges segments: matches the same bytes within 100 µs (`_TWIN_SECONDS`), not identical timestamps | `agent/pcap.py` (`_write_bundle`), `agent/tests/test_pcap.py` |
| Agent treats a segment with no recorded interface as its own interface, so recovered history joins the same file | `agent/pcap.py` (`_build_bundles`), `agent/tests/test_pcap.py` |
| Collector builds its own capture filter from the Master URL (leaves out only its own port and its traffic with the Master); the setup script no longer rewrites it | `agent/agent_config.py` (`_default_pcap_exclude`), `scripts/Automatic-Host-Setup.sh`, `scripts/tests/test_port_conflicts.sh`, `agent/tests/test_pcap.py` |
| Watch-listed ports apply to the destination port only | `backend/workers/pcap/detections.py`, `backend/tests/test_pcap_enrich_export.py` |
| Export uses each file's latest complete run and the worst score; IOCs carry `threat_intel_match`; PDF lists threat hits first with their description and skips allowlisted ones | `backend/api/v1/investigations.py`, `backend/services/pcap_report_pdf.py`, `backend/tests/test_api.py` |

### Detections and severity

New module `backend/workers/pcap/heuristics.py`, called from `backend/workers/pcap/scoring.py`. It writes
`pcap_detections` rows (`source='heuristic'`). Reruns replace earlier rows instead of adding more.

| Rule | Condition | Severity |
|---|---|---|
| `syn_flood` | ≥ 500 failed attempts at one address:port at ≥ 100/s (refused, half-open, or unanswered SYNs) | medium; high at ≥ 10,000 attempts or ≥ 1,000/s |
| `port_scan` | one source failed to reach ≥ 20 ports or ≥ 20 hosts | medium; high at ≥ 200 |
| `datagram_flood` | UDP/ICMP to one address: ≥ 5,000 packets at ≥ 500/s, average packet under 300 bytes, replies under 10% (so a QUIC download is not flagged) | medium; high at ≥ 5,000/s |
| `disguised_executable` | a program named as something else (`invoice.pdf` that is an exe), or a double extension (`invoice.pdf.exe`) | high |
| `known_malware` | a file-hash IOC with a strong intel match (MalwareBazaar, VirusTotal with many engines, built-in EICAR) | high |
| `threat_list_contact` | an IP IOC on a local threat list (Spamhaus DROP, FireHOL level1) | medium |

Other changes:

- **Severity floor:** a run's score cannot fall below its worst detection (medium 4.0, high 7.0, critical 9.0).
  The worst detection's risk factor carries the extra points, so the points still add up to the score. The
  old special case for known malware was folded into this.
- **Failed attempts:** `FAILED_ATTEMPT` now also counts refused attempts (reset, SYN seen, no handshake), so
  the "connection attempts that never completed" anomaly sees floods too.
- **EICAR offline:** EICAR is recognised offline with no key. Its SHA-256 values (bare, with `\n`, with
  `\r\n`) are checked in the enrich step as provider "Built-in signatures". Files: `backend/services/threat_feeds.py`
  (`TEST_FILES`, `match_file`), `backend/workers/pcap/detections.py` (`_match_blocklists` now also checks
  `sha256` IOCs, and runs even with no feeds).
- **UI wording:** the intel sentence now says domains and files are not checked "apart from the harmless EICAR
  test file" (`frontend/src/lib/analysis.js`).
- **Tests:** `backend/tests/test_pcap_detections.py` covers the flood, the scan, busy normal traffic (not
  flagged), the UDP flood against a QUIC download, the disguise rules, disguised exe + Spamhaus = high, and
  EICAR with no key.

### Alerts

`backend/services/metrics.py` now has one rule table, `ALERT_RULES`. The settings API (`EVALUATED_THRESHOLDS`)
and the rules list (`/events/rules`) both read from it.

| id | Value | Default warning / critical |
|---|---|---|
| `cpu` | host CPU % | 80 / 95 (was 5 / 80) |
| `ram` | host RAM % | 85 / 95 (was 50 / 85) |
| `disk` | root filesystem % (stored before but never evaluated) | 80 / 90 |
| `packets` | received packets/s on the busiest non-loopback interface | 20,000 / 50,000 |
| `bandwidth` | received Mbit/s on the busiest interface | 400 / 800 |
| `half_open` | TCP sockets in `SYN_RECV` (needs the new agent) | 50 / 100 |

- **Clear margin (hysteresis):** a raised alert clears only once the value is 10% below its level
  (`CLEAR_MARGIN = 0.9`, function `alert_level`).
- **One investigation per episode:** `repeated_alert()` in `backend/services/investigations.py` finds the same
  alert at the same level within `PCAP_ALERT_COOLDOWN_SECONDS` (900 s), ignoring CLEARs in between. A repeat
  joins the open investigation instead of starting a new one, and the capture cooldown uses the same check.
- **No capture where it's off:** if a node's `packet_capture` capability is `unavailable`, no capture is
  requested and nothing is retried. An "unavailable" evidence row says why (`_snapshot_evidence`).
- **Migration:** `sql/migrations/20261203_alert_thresholds.sql` changes CPU/RAM only where the rows still hold
  the old test values, and adds the three network rows. `sql/init.sql` seeds the same values for fresh installs.
- **Settings API:** levels can now go up to 10,000,000 (packets/s); a percentage cannot be above 100.
  The settings toast shows the rule's real units (`frontend/src/components/settings/SettingsTab.jsx`).
- **Tests:** `backend/tests/test_capture_history.py` (no capture when capture is down; a hovering CPU value
  starts one investigation and one capture), `backend/tests/test_workers.py` (network/storage/connection
  values), `backend/tests/test_ui_truth.py` (rules list and threshold limits).

### Agent and host

- **TCP state counts:** the connection collector counts TCP states over every socket, past the 2,000-row limit,
  as `data.states` (for example `{"SYN_RECV": n}`). Files: `agent/collectors/connections.py`,
  `agent/tests/test_collector.py`.
- **Firewall rules:** when the collector already runs in the host network (`--net=host`), it runs `nft -j list
  ruleset` directly instead of through `nsenter`, which needed `CAP_SYS_ADMIN`. Files:
  `agent/collectors/network.py`, `agent/tests/test_collector.py`.
- **Setup script, registration step:** if the route to the Master goes through VirtualBox NAT, the message now
  names the VM's other address (host-only or bridged) instead of only saying "forward a port".
- **Setup script, troubleshooting line:** it now prints a `curl` that sends the token header, reading the token
  from the container so it never lands in terminal history. Verified working on the VM.

---

## 6. Verified results

On the real captures, after re-running the enrich match and scoring with the new code:

| Run | Before | After |
|---|---|---|
| Evidence 495, SYN flood | 0.0 | high 7.0: "SYN flood: 52,884 connection attempts to 192.168.56.1:9 never completed in 42 s (1,251/s)" |
| Evidences 497, 498, 502 | low 2.4 | high 7.0: SYN flood, disguised `invoice.pdf.exe`, EICAR (built-in), threat-list contact 1.10.16.10 |

First-round rerun numbers:

- Duplicate copies removed: 594.
- Retransmitted bytes: 10.5 MB → 616.
- Watch-listed ports: 10 → 0.
- PALANTIR's own calls in a new capture: 0.
- Export IOCs: 44 → 17, with the Spamhaus description included.

Alerts on the live Master, after the migration and a restart:

- Each host that was stuck in WARNING recorded one CLEAR (at 12:28 UTC; CPU 7.8% on `local-host`).
- Then nothing for several cycles.
- No new alert investigations.

Test suites at commit time:

| Suite | Result |
|---|---|
| Backend | 260 passed, 1 skipped |
| Agent | 75 passed |
| Frontend | 37 passed, production build OK |
| Setup script | 6 checks ok |

Every new test was checked to fail without its fix.

How to run them:

```bash
# backend (uses a separate <db>_test database)
docker compose run --rm --no-deps -T backend sh -c 'pip install -q -r requirements-dev.txt >/dev/null 2>&1; pytest -q -p no:cacheprovider tests/'
# agent
docker run --rm -v "$PWD:/repo:ro" python:3.12-slim sh -c 'cp -r /repo/agent /tmp/agent && cd /tmp && pip install -q -r agent/requirements.txt pytest && pytest -q agent/tests'
# setup script
bash scripts/tests/test_port_conflicts.sh
# frontend
cd frontend && npm test && npx vite build
```

---

## 7. Changes made to the live Master (not done by code)

These happened outside the code, so a fresh checkout won't repeat them:

- Both migrations were applied by hand to the running database (`docker exec -i palantir-postgres psql ... < file`):
  `20261203_drop_stale_check_constraints.sql` and `20261203_alert_thresholds.sql`.
  Thresholds are now cpu 80/95, ram 85/95, disk 80/90, packets 20000/50000, bandwidth 400/800, half_open 50/100.
- `backend`, `celery_worker` and `celery_beat` were restarted. `authentik-worker` was restarted by accident (it
  matched "worker"); it came back healthy.
- Runs for evidences 495, 497, 498 and 502 were re-scored, so their `pcap_detections` rows now exist.

---

## 8. Live re-test: in progress when the session stopped

Done:

1. The user re-added passwordless sudo on the VM (`/etc/sudoers.d/palantir-test`).
2. Started on the laptop, still running in the background:
   - the `socat` forward (`192.168.56.1:8001` → `127.0.0.1:8001`)
   - `python3 -m http.server 8088 --bind 192.168.56.1`, serving the scratchpad `www/` folder (`eicar.com`, `invoice.pdf.exe`)
3. Built the new agent image, loaded it on the VM and reran the setup script. It registered as `PALANTIR-Debian`
   at `http://192.168.56.102:20000`.
4. The new troubleshooting `curl` worked on the VM and returned diagnostics.

Found but **not fixed** (the edit was interrupted and not applied):

- The setup summary block (around lines 613-618 of `scripts/Automatic-Host-Setup.sh`) still prints
  "Target Host IP Address: 10.0.2.15" and "Note: This VM is using internal NAT subnet". Both come from the
  default route, even though the host registered with its host-only address.
- Proposed fix:
  - print the address the Master actually uses (`COLLECTOR_URL`);
  - show the NAT note only when that address itself is a NAT address;
  - skip it when the registration step already explained NAT.

Not done yet (the steps the re-test was meant to cover):

- Take a capture spanning the reinstall, and check that it comes back as one file and that the Master's
  `duplicate_copies_removed` is about 0 (the agent now removes them).
- Check that the VM's network payload reports firewall status `available`, and that the connections payload
  has `states`.
- Rerun the SYN flood (shorter, for example `sudo timeout 20 hping3 -S -p 9 -i u500 192.168.56.1`), a port scan
  of the lab address (for example `hping3 --scan 1-200 -S 192.168.56.1`), the EICAR and invoice downloads, and
  the dummy-route Spamhaus address. Then check the detections and severity.
- Start a capture with `POST /api/v1/investigations` `{"node_id": 665}`, then
  `POST /api/v1/investigations/{id}/evidence/capture`.

---

## 9. Cleanup still owed

- **Laptop:** stop the background `socat` and `http.server` processes.
- **VM:**
  - `sudo ip link del pt-dummy0` (if re-created)
  - `rm -f /tmp/host-setup.sh /tmp/eicar.com /tmp/invoice.pdf.exe /tmp/ref.pcap`
  - finally `sudo rm /etc/sudoers.d/palantir-test`
- **Security:** rotate `PALANTIR_API_ENROLL_TOKEN`; it was printed in the chat earlier.

---

## 10. Open items and known limits

- **Offline domain and file-hash lists are not added.** Since 21 October 2026, every abuse.ch export
  (URLhaus, MalwareBazaar, ThreatFox) needs a free Auth-Key from auth.abuse.ch; the old key-free URLs answer
  410. New URL form: `https://<service>-api.abuse.ch/v2/files/exports/<KEY>/recent.csv`. A parser was not
  written for a layout nobody could look at. Until then, domains and hashes are checked online only, when
  `OTX_API_KEY` or `MALWAREBAZAAR_API_KEY` is set.
- **Short floods may not trip the network alerts.** The agent reports packet and byte rates averaged over each
  60-second poll, so a flood of a few seconds can stay under the packets/s level.
- **No Detections tab in the UI.** Findings show as the top risk factors of each run, and in export/PDF through
  the severity factors. The API already serves the `detections` collection if a tab is wanted.
- **The half-open alert needs the new agent**; older collectors don't send `states`, and the rule then simply
  doesn't run.
- **Hostname-based Master URLs:** when the Master URL uses a hostname, the collector's default capture filter
  falls back to the old `port 8000` exclusion (`shortcut:` comment in `agent/agent_config.py`).
- **Only some old runs were re-scored.** Runs other than 495, 497, 498 and 502 keep their old scores until they
  are re-analysed.
- **Scratchpad is temporary.** Helper scripts (`q.sh`, `api.sh`, `watch.py`, `summary.py`) and the test files
  live in the session scratchpad and may be gone after a reboot.
