# PALANTIR host agent contract

The host agent serves the versioned contract below while retaining `/api/v1/*` for
existing PALANTIR masters. Read-only routes use the configured
`PALANTIR_AGENT_TOKEN` policy. PCAP and action routes keep their stricter controls.

## Snapshot routes

`GET /v1/snapshot` returns the eight categories together. Individual categories are
available at `GET /v1/snapshot/{category}`. The canonical VM category is
`virtual_machines`; legacy storage and backend SQL continue to call it `vms`.

Every category result has `schema_version`, `category`, `collector_version`,
`collected_at`, `status`, and `data`. Timestamps are UTC ISO-8601 strings ending in
`Z`. `status.state` is `available`, `partial`, `stale`, `unsupported`,
`not_configured`, `permission_denied`, or `unavailable`. The status object includes
`reason`, `source`, `last_success`, and `last_attempt`. Missing source values remain
null. A failed refresh returns the most recent successful data with `stale` status.

Category results are refreshed independently. `CATEGORY_REFRESH_SECONDS` defaults
to 60 seconds and `CATEGORY_TIMEOUT_SECONDS` defaults to 4 seconds (bounded to 0.5
through 10 seconds). An aggregate snapshot shares one timeout budget across its
eight category collectors. Data older than three refresh intervals is marked stale.
`/v1/health` reports process uptime, RSS, CPU, and per-category freshness.

Canonical telemetry adds named nested fields while retaining collector-specific
detail fields. Examples include `system_info` and `cpu` under `system`,
`interface_rows` under `network`, `rows` and `truncated` under `processes`, and
`virtual_machines` under that category. The backend retains these values in the
existing JSONB snapshot and adapts fields needed by current screens; no metric
columns are added.

## Capabilities and logs

`GET /v1/capabilities` returns a versioned list with a name, status, reason, and
source for each detected feature and runtime. `GET /v1/logs` accepts `since_cursor`,
`limit`, `service`, `severity`, `contains`, `pid`, `source`, `since`, and `until`.
Its `data` includes normalized `events`, `next_cursor`, `has_more`, `dropped`, and
`redaction_applied`. Journal lines come oldest first from the cursor, and
`has_more` is true when the next read will find more, so a backlog arrives whole
over several reads. Allowlisted files are read from where the last read stopped,
through log rotation, and only once the journal has caught up. Syslog times
without a zone are read in the host's zone (`/etc/localtime`); no event is ever
stamped later than the collector's clock. Log messages and fields remain redacted by default; the
canonical response explicitly reports whether redaction was applied. Setting
`UNREDACTED_LOGS=1` opts the canonical route into raw values. Legacy routes remain
redacted. Paths are never accepted from the request; file collection uses the
configured `APP_LOG_GLOBS` allowlist (default `$HOST_LOG/**/*.log`).

## Actions and packet capture

Canonical action routes are `POST /v1/containers/{id}/action`,
`POST /v1/vms/{id}/action`, and `POST /v1/processes/{pid}/terminate`. Action JSON
uses an allowlisted `action`; VM actions may include boolean `force`, and process
termination may include `signal` and `expected_process_name`, and must include
`expected_start_time` (Unix seconds): a process number alone can already belong to
another process, so a request without it is refused with `missing_start_time` and
one whose start time differs is refused with `process_identity_mismatch`. The old
unchecked `POST /api/v1/processes/{pid}/kill` route is removed. `ACTIONS_ENABLED=0` disables these endpoints. Actions require
the configured token unless the existing explicit anonymous-control setting is
enabled.

`GET /v1/pcap/status` reports capture configuration and retention. Manual and alert
snapshots use `POST /v1/pcap/snapshot?trigger_type=manual|alert|anomaly`, with an
optional `window_seconds` (60 to 604800) to take only the most recent history. Alert
captures run the configured larger-snaplen window. A snapshot merges history segments
into evidence files. Each advertises its interface, snaplen, packet count,
compression, byte counts and SHA-256. A file cut from older history also carries
`trim`: packets and bytes seen and kept, duplicate interface copies removed, the
per-connection limits, and up to 1000 cut connections with their real byte totals.
Files stay pinned until released or until the snapshot expires. `status.history`
reports the seconds and bytes really retained. PCAP access still requires
`PALANTIR_AGENT_TOKEN`.

## Streamed batches

Besides `protocol`, `collector_version`, `snapshots` and `logs`, a batch may carry
`logs_status` (`status` and `reason` of the log read) and `capabilities` (the body of
`/v1/capabilities`). A master that does not know them ignores them. A reply may carry
`interval_seconds`, which the host applies at once. Snapshots are sent once an interval
even while a log backlog is being sent in between.

## Windows hosts

A Windows host serves and streams the same payload shapes, with
`windows-host-collector` as the status source. The differences:

- `containers` and `virtual_machines` report `unsupported` with a reason, and RAID
  is reported as not detected with a reason.
- `services` come from the Service Control Manager (`manager` is `windows-scm`).
  No service is reported as `failed`.
- CPU times hold `user`, `system` and `idle` only, and there is no load average.
  `memory.free_bytes` is null: Windows gives it the same value as available.
  "System Idle Process" is not listed. There are no temperatures.
- `block_devices` are the physical disks. `protocol_counters` hold TCP, UDP and IP
  (not ICMP) under the `/proc/net/snmp` names; they are 32-bit and wrap.
- `firewall.ruleset` holds `profiles` (name, enabled, default actions), not an
  nftables ruleset. The web UI cannot display it yet.
- Process rows add `protected` (true: the collector will not end it). Service
  rows add `start`: `automatic`, `manual`, `disabled` or `unknown`.
- What the master and UI still have to do: [windows-master-guide.md](windows-master-guide.md).
- Event channels are followed by record number; a caller that asks from further back
  than it was last answered starts over from that time.
- Filesystems are drive letters (`C:\`), so nothing has the mount point `/`. The
  master takes `C:\` as the root disk.
- Logs are event logs read through `wevtutil`; no log file is read. The source is
  `System`, `Application`, `Security` or `Sysmon`, and every message starts with
  `[Source/EventID]` in any display language. Read: every level of System and
  Application (`LOG_MIN_PRIORITY` narrows it as on Linux; `4` keeps warnings and
  worse, plus System 104 and 7045), Security 1102, 4625, 4720, 4732 and 4698
  only, and everything from Sysmon where it is already installed. A channel that
  cannot be read is also noted once in the service log.
  4698 is only written when "Other Object Access Events" auditing is on. One read
  takes at most 500 events per channel and 4 MiB in all, and `has_more` says that
  more wait. A message is cut at 16384 characters and an event keeps 40 data
  values of 1024 characters; of an event over 256000 characters only its number and
  time are read. A channel the account may not read is named in `reason`. The
  place in a backlog is kept in memory.
- Windows has no graceful signal: `SIGTERM` and `SIGKILL` both end a process at
  once, and the reply says so in `note`. Protected system processes are refused.
- Packet capture is not available. The installer sets `PCAP_ENABLED=0`.

## Configuration

New settings are optional for existing deployments:

| Setting | Default | Purpose |
| --- | ---: | --- |
| `CATEGORY_REFRESH_SECONDS` | `60` | Per-category cache interval |
| `CATEGORY_TIMEOUT_SECONDS` | `4` | Canonical category wait limit |
| `PROCESS_LIMIT` | `100` | Maximum canonical process rows |
| `SOCKET_LIMIT` | `5000` | Maximum retained socket rows |
| `ACTIONS_ENABLED` | `1` | Canonical action-route gate |
| `UNREDACTED_LOGS` | `0` | Permit raw values on canonical log reads |
| `PCAP_ALERT_SNAPLEN` | `4096` | Snap length during alert capture window |
| `PCAP_ALERT_WINDOW_SECONDS` | `10` | Alert capture duration, from 1 to 30 seconds |
| `PCAP_ROTATION_SECONDS` | `60` | Length of one capture segment, 10 to 3600 |
| `PCAP_HISTORY_SECONDS` | `3600` | How long segments are kept |
| `PCAP_FULL_SECONDS` | `300` | How long segments stay complete before trimming |
| `PCAP_TRIM_ENABLED` | `1` | `0` keeps every packet, so far less history fits |
| `PCAP_MAX_SIZE_MB` | `50` | Size at which tcpdump starts another file inside a segment |
| `PCAP_MAX_TOTAL_SIZE_MB` | `300` | Disk limit for the rolling history and the evidence waiting to be fetched together |
| `PCAP_MAX_PINNED_SIZE_MB` | same as total | Limit for the evidence waiting to be fetched, inside the total |
| `APP_VERSION` | `0.1.0` | Reported as `collector_version`; the image sets it from its build |
| `PCAP_SNAPSHOT_TTL_SECONDS` | `21600` | How long unfetched evidence is kept |
| `PALANTIR_AGENT_TOKEN_FILE` | unset | File whose first line is the host's key, used when `PALANTIR_AGENT_TOKEN` is unset |
| `PALANTIR_STREAM` | unset | `1` sends telemetry and logs to `PALANTIR_MASTER_URL` instead of waiting to be polled |
| `PALANTIR_MASTER_CA` | unset | Certificate authority file for an `https` master |

`PCAP_MAX_FILES` is no longer used. Below 512 MB free on the capture disk, history
is given up oldest first and capture pauses until space returns.

See [the snapshot envelope schema](../schemas/agent/snapshot-envelope.schema.json) and
the related endpoint schemas under `schemas/agent/`.
