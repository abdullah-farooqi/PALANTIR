# Windows hosts: what is left for the master server and UI

The Windows collector on `feat/windows-collector` is done for this round. It was
tried end to end against a throwaway master: enrolment, approval, the six
working categories and a test event all arrived. The items below need changes on
the master, in the UI or in the streaming protocol, which that round did not
touch.

The payload shapes are in [agent-contract.md](agent-contract.md#windows-hosts).

## Already changed on the master side: deploy and test

A Windows host's disk figure was blank because the master only looked for `/`.
`backend/core/filesystems.py` now takes `/`, else `C:\`, and the fleet list,
metric alerts and investigations use it.

- Rebuild and restart the backend, then check that the host's Disk figure shows.
- Run the backend tests with a database. Only `test_root_filesystem.py` has been
  run (`pytest --noconftest`); the tests added to `test_workers.py` and
  `test_dashboard_truth.py` have not.
- Run the agent tests on Linux. They have only run on Windows since the
  Windows work started.

## 1. Firewall view

The System view says "The firewall ruleset was in an unexpected form", because
`firewallSummary` in `frontend/src/lib/systemDetails.js` only reads
`ruleset.nftables`. A Windows host sends:

```json
{"status": "available", "ruleset": {"profiles": [
  {"name": "Domain", "enabled": true, "default_inbound": "block", "default_outbound": "allow"}
]}}
```

The actions are `allow`, `block` or `not_configured` (Windows' own default
applies). Show one row per profile and mark a profile that is off. Individual
rules are not sent.

## 2. Protected processes

Every Windows process row (`rows` and `top_by_rss`) now has `protected: true` or
`false`. Linux rows do not have the field.

- `processSummary` in `frontend/src/lib/metrics.js` drops fields it does not
  know, so map `protected` there.
- Mark those processes in `ProcBox.jsx` and do not offer to end them.

The collector refuses to end them whatever the UI offers. `elevated` is null on
Windows, and the signal dialog speaks of `SIGKILL` and root.

## 3. Services

Windows rows have the systemd columns plus `start`: `automatic`, `manual`,
`disabled` or `unknown`. A service with `start: automatic` and `sub: stopped`
should be visible as such. Do not alert on it by itself: several Windows services
start on demand or after a delay and stop again.

## 4. Alerts for Windows events

Events arrive and are stored, but no rule raises an alert from them. The rules in
`backend/services/log_rules.py` are all for the Linux journal.

| Rule | Event | ATT&CK |
|---|---|---|
| Event log cleared | Security 1102, System 104 | T1070.001 |
| Repeated failed logons | Security 4625, at least 10 per poll | T1110 |
| Service installed | System 7045 | T1543.003 |
| Local account created | Security 4720 | T1136.001 |
| Added to a local group | Security 4732 | T1098 |
| Scheduled task created | Security 4698 | T1053.005 |

- Each event carries `fields.channel` and `fields.event_code`, with `parser`
  set to `windows-eventlog`. Match on those, not on the `[Security/1102]` text in
  the message, which any program that can write a log line can imitate.
  `_log_alerts` passes only messages to the rules today, so it needs the fields.
- `LogRule` needs a minimum number of hits for 4625.
- `alert_name` says "Log tampering" for every rule.
- Add the new technique IDs to `attack_reference.py`; its test requires them.
- 4698 is only written when "Other Object Access Events" auditing is on. The
  installer does not change the audit policy.

## 5. Per-second CPU samples from streaming hosts

CPU history stays empty for every streaming host, Linux too: the master only
reads `/api/v1/samples/cpu` from hosts it polls, and `agent/stream.py` sends no
samples. Both sides need a change. The master reads batch keys by name, so a new
key does not break an older master. A Windows host gets a collector change only
when the installer is run again.

## 6. Actions on streaming hosts

Ending a process or restarting a service does not work for any streaming host:
the master cannot call it, and the relay is not built. A Windows host only
streams, so it has no actions until then.

## Not collected on Windows

| What | Why |
|---|---|
| Temperatures, RAID, load average, pressure, file handles, entropy | No reliable source without extra drivers, or Windows has no such figure |
| ICMP counters | Only TCP, UDP and IP are read |
| Containers, virtual machines | Not built. A running HvHost service does not mean there are VMs |
| Packet capture | Left out of this round |
| `free` memory | Windows gives it the same value as `available` |
