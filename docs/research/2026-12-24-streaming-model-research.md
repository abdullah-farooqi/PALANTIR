# Research: moving from "the master pulls" to "the collector streams"

**Date:** 2026-12-24
**Question type:** comparison and decision memo
**Evidence labels:** **[N]** Netdata source, commit `722f99e` (cloned and read 2026-12-22), **[P]** this repo, read 2026-12-24,
**[I]** inference, **[R]** recommendation. Every [N] line was read in `src/streaming/`, not recalled from Netdata's docs.

## 1. Short answer

Moving telemetry to an outbound stream is worth doing, and most of the master's code already allows it **[P]**:
only two calls fetch (`get_metrics`, `get_logs`), and everything after them already works on a payload.

Copying Netdata *exactly* is not: Netdata's parent is a time-series database that stores and replicates every point, and
PALANTIR's master stores state snapshots in Postgres. The part to copy is the **connection discipline** (handshake,
negotiated version, named refusals, jittered reconnect, resume from what the master already has). Leave out the storage
model, hierarchy and replication of every metric.

Streaming does **not** cover commands (kill a process, restart a container, start a capture) or pcap downloads. Those flow
master to host and need a second channel. Netdata has the same split. Your 2026-12-16 relay plan is that channel.

## 2. How Netdata does it [N]

| Topic | What the source shows | File |
|---|---|---|
| Direction | The child opens the connection and sends one `STREAM key=…&hostname=…&machine_guid=…&update_every=…&os=…&hops=…&ver=<capability bits>` request, then the parent answers with a handshake code | `stream-connector.c:217-243` |
| Auth | Two identifiers: an **API key** (a UUID shared by many children) and the child's **machine GUID**. Each must be defined and enabled in the parent's `stream.conf` and each has an `allow from` IP list. Mixing them up is detected and named | `stream-receiver-connection.c:478-612` |
| Refusals | Each failure has a code and a message: no key, no hostname, bad GUID, key not enabled, not allowed from this IP, parent busy (try later), parent initialising, node already connected, parent is localhost | `stream-handshake.h:24-83` |
| Version negotiation | The child sends capability bits (v1/v2/v3+, LZ4, ZSTD, gzip, brotli, replication, functions, node id, paths, ...). The parent answers with the version it accepts, so old and new nodes mix | `stream-capabilities.h` |
| Compression | LZ4, ZSTD, Brotli or gzip, picked from the shared bits. Defaults are tuned by profile (child/parent/iot) | `stream-compression/`, `README.md:219-245` |
| Buffering | A 10 MB circular buffer per child. **When it fills, the connection is dropped on purpose** (`DISCONNECT_BUFFER_OVERFLOW`) and the child reconnects, then fills the gap by replication | `stream-sender-commit.c:195-238` |
| Reconnect | Randomised wait: `randomize_wait_ut(min, max)`, 5 s default, each parent has its own postpone-until time, so a restarted parent is not hit by every child at once | `stream-parents.c:122-158` |
| Several parents | A child lists several destinations and uses **one at a time**, trying the next on failure | `PARENT-CLUSTERS.md` |
| Gap fill | On connect the child announces what it has; the parent checks its own database and **asks** for the missing range, in 10-minute steps, up to 1 day, only for full-resolution data | `PARENT-CLUSTERS.md`, `README.md:245-270` |
| Hierarchy | A parent can itself be a child of a grandparent. Each host stores the chain its data took (`stream.path`). Active-active clusters stream to each other | `PARENT-CLUSTERS.md`, `STREAM_PATH.md` |
| Rate limit | `accept a streaming request every` (off by default) throttles new streaming connections | `web/server/README.md` |
| Liveness | TCP keepalive on the parent, and an application idle timeout of `max(10 min, 2 x the fastest chart cadence)` | `README.md`, "Receiver TCP keepalive" |
| Commands down the same link | `STREAM_CAP_FUNCTIONS`: the parent can call functions on the child over the same connection. Cloud queries use a different outbound link (ACLK, WSS 443) | `stream-capabilities.h`, `aclk/README.md` |
| TLS | `destination = tcp:host:port:SSL`. **`ssl skip certificate verification` defaults to `yes`**, so by default a child accepts any certificate | `README.md:221-232` |

## 3. What PALANTIR does today [P]

**Scheduled pull (the part streaming replaces).** Celery beat fires `collect_all_nodes` every 5 s. Hosts that answered
recently are polled each tick (20 s timeout); hosts that did not are retried once a minute (12 s). Sixteen hosts at a time,
because each in-flight host holds one database connection (`workers/metrics_tasks.py:24-43`). Per host it reads eight
categories, logs (`since_cursor`) and CPU samples (`since`), then evaluates alerts.

**Fetch and store are already separate.** `get_metrics()` / `get_logs()` fetch; `_persist_category(node_id, session,
category, payload, ...)`, the log handling and `_evaluate_alerts` take a payload (`services/metrics.py:422-480`).

**Commands and transfers (the part streaming cannot replace).** The client in `integrations/agent/client.py` has 23 public methods; besides
the reads: pcap status/snapshot/start/stop/filter/history/release, `download_pcap_file`, `kill_process`, container
start/stop/restart/logs, VM start/stop/restart. Callers include `workers/pcap_tasks.py` and `services/investigations.py`:
an alert can start a capture on the host automatically (`_investigate`).

**Already outbound from the collector.** The signed address heartbeat (`agent/heartbeat.py`, HMAC-SHA256 over machine id,
URL and timestamp; the token is never sent) and self-enrolment through the edge on port 8444 with an enrol token.

**Gaps a push model has to close:**
- `metric_snapshots` has **no unique key** on (node, category, collected_at) (`sql/init.sql:26-40`). Retried batches would
  duplicate rows. `log_events` already has `UNIQUE (node_id, event_id)`, so logs are safe to resend.
- Alert evaluation, "last seen", the clock offset (`served_at` against receive time) and the offline lane all hang on the poll.
- The pool is sized for 16 concurrent pulls. Pushes arrive when the hosts choose, so the master needs its own limit.
- The collector keeps 15 minutes of CPU samples in memory and reads logs from the journal by cursor; other gauges are lost
  during an outage (the 2026-12-16 plan accepted this).

## 4. Options

| Option | What changes | Covers commands? | Size | Verdict |
|---|---|---|---|---|
| A. Stay with pull | Nothing | Yes | none | Fine on one LAN or VPN; fails behind NAT or across clouds |
| B. Relay only (2026-12-16 plan) | The collector long-polls; the master's pull code runs unchanged over `relay://` | Yes | Medium | Smallest way to get "no inbound port" |
| **C. Stream telemetry, relay for commands** | Collector pushes batches; the same outbound link family carries master commands | Yes | Large | **Recommended** |
| D. Full Netdata (parent database, replication of every metric, hierarchy) | New storage model | Partly | Very large | Not worth it: Postgres already stores history |

## 5. Inference [I]

- A telemetry **snapshot is state, not a series**. If the link was down, only the newest snapshot matters, so the outbox
  can keep the latest per category instead of every one. That removes Netdata's overflow-disconnect problem; logs and CPU
  samples, which are series, resume from the master's cursor.
- "Resume from what the master has" is Netdata's replication, reduced to two cursors (last log cursor, last CPU sample
  time) returned by the handshake.
- Plain HTTPS POST batches pass through your existing Caddy edge and are easy to retry and test. A WebSocket would be closer
  to Netdata's long-lived link but needs more moving parts in FastAPI and Caddy for no gain at 200 hosts.
- Per-host keys and HMAC with a nonce (already in the heartbeat and relay plan) are stronger than Netdata's shared API key.
  Do not copy `ssl skip certificate verification = yes`.

## 6. Recommendation [R]

Option C in two layers, delivered in this order so each step ships on its own:
1. **Telemetry push** with handshake, cursors, idempotent ingest, backpressure, and a mixed fleet (a host is either pulled or
   streaming, chosen at enrolment, like the relay plan's `relay://` marker).
2. **Command channel** reusing the relay plan (long-poll, local execution, results back, large files to disk).

Leave out: parents-of-parents, `stream.path`, replication of every metric, machine-level API-key sharing, ML model streaming.

Not a monitoring candidate: this is a one-off architecture decision.

## 7. Not verified

- No measurement yet of how many pushes per second the master's ingest path sustains; the plan makes that a gate (Phase 6).
- I did not read Netdata's replication code in depth, only its documented contract and handshake.
- I did not check whether Postgres partitions allow the dedupe index without rewriting existing partitions; Phase 1 checks it first.
