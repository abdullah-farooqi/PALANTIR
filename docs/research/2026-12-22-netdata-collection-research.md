# Research: how Netdata collects telemetry, and what it means for the PALANTIR collector

**Date:** 2026-12-22
**Question:** How does Netdata poll metrics and logs from hosts (OS, cloud, distros), and
where does the PALANTIR collector (`agent/`) fall short of it?
**Source read:** `github.com/netdata/netdata`, default branch, commit `722f99e` (2026-12-22),
sparse clone of `src/` and `packaging/PLATFORM_SUPPORT.md`. I read source and the in-tree
docs. I did not run Netdata.

Labels used below:

- **[N]** sourced from the Netdata tree (path given)
- **[L]** read in this repository (`file:line`)
- **[I]** inference, not verified by running anything
- **[R]** recommendation

Not read, so not described: `ebpf.plugin`, `python.d.plugin`, `charts.d.plugin`,
`systemd-units.plugin`, `perf.plugin`, `statsd.plugin`.

---

## 1. How Netdata is built

### 1.1 Three kinds of collector [N]

`src/collectors/README.md`

| Kind | Where it runs | Examples |
|---|---|---|
| Internal | Threads inside the daemon, C | `proc.plugin`, `diskspace.plugin`, `cgroups.plugin`, `windows.plugin`, `macos.plugin`, `freebsd.plugin` |
| External, one process each | Child process, talks to the daemon over a pipe | `apps.plugin`, `systemd-journal.plugin`, `windows-events.plugin`, `macos-logs.plugin`, `ebpf.plugin`, `freeipmi.plugin` |
| External, many jobs | One process running many modules | `go.d.plugin` (about 130 application collectors), `python.d`, `charts.d` |

The point for PALANTIR: the OS collectors are separate programs per operating system, not
one program with `if windows`. Each reads that OS's own interface.

### 1.2 Scheduling [N]

`src/collectors/proc.plugin/plugin_proc.c`

- One loop per plugin, driven by a heartbeat at `update every` seconds (default 1; the
  allowed range is 1 to 3600, `src/collectors/REFERENCE.md`).
- Every module is a function `func(update_every, dt)`. `dt` is the real time since the last
  tick, so a rate is a counter difference divided by measured time, not by the nominal
  interval.
- Each module has an `enabled` flag from config (`[plugin:proc] /proc/net/dev = yes`).
  The loop does `pm->enabled = !pm->func(...)`: a module that returns non-zero (file
  missing, unsupported kernel) turns itself off until restart. That is how Netdata
  auto-detects what a host has, with no configuration.
- The module table in proc.plugin has about 40 sources, grouped as system, pressure, CPU,
  memory, network, firewall, disk, NFS, ZFS, BTRFS, IPC, power supply and GPU.

### 1.3 The plugin protocol [N]

`src/plugins.d/README.md`

- External plugins write a text protocol to stdout. Communication is one-way so a plugin
  running with extra privilege cannot be driven by the daemon.
- Liveness: the daemon drops a plugin silent for the longer of 2 minutes or twice its
  `update every`. A blank line or `PLUGIN_KEEPALIVE` keeps it alive.
- Restart policy is explicit. Non-zero exit with no useful output: disabled until restart.
  Non-zero exit after useful output: restart after `10 * update_every`, disabled after more
  than 10 consecutive runs without output. Exit 0 after output: restart after
  `update_every`.

### 1.4 Privilege model [N]

`src/collectors/README.md`

Plugins get Linux capabilities (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`, `CAP_NET_RAW`) or
setuid root where capabilities are not available. Privileged commands go through `ndsudo`,
a setuid helper with a hard-coded list of commands it will run. The daemon itself runs as
the `netdata` user.

---

## 2. How each signal is collected

### 2.1 Linux operating system [N]

| Signal | Source | Notes |
|---|---|---|
| CPU | `/proc/stat` | Per core. Also `/proc/schedstat`, cpuidle and cpufreq in sysfs |
| Load, uptime | `/proc/loadavg`, `/proc/uptime` | |
| Memory | `/proc/meminfo`, `/proc/vmstat` | Plus KSM, zram, EDAC (ECC errors), NUMA, pagetypeinfo |
| Pressure (PSI) | `/proc/pressure/*` | CPU, memory, I/O stall time |
| Disk I/O | `/proc/diskstats`, `/proc/mdstat` | |
| Disk space | `/proc/self/mountinfo` + `statvfs` | See 2.2 |
| Network | `/proc/net/dev`, `netstat`, `sockstat`, `softnet_stat`, `snmp`, wireless, SCTP, IPVS, InfiniBand | Interface renames handled in `proc_net_dev_renames.c` |
| Firewall | `/proc/net/stat/conntrack`, `synproxy`; `nfacct.plugin` | |
| File systems | NFS client and server, ZFS ARC, BTRFS, LVM (go.d) | |
| Hardware | `/sys/class/power_supply`, `/sys/class/drm` (GPU), `smartctl`, `nvme`, `nvidia_smi`, `intelgpu`, `freeipmi`, `redfish` | The last group are go.d or separate plugins and run host tools |
| Misc | `/run/reboot_required`, `/proc/sys/fs/file-nr`, entropy, interrupts, softirqs | |
| Processes | `/proc/<pid>/*` scan | `apps.plugin`, see 2.3 |
| Containers and services | cgroupfs | `cgroups.plugin`, see 2.4 |

### 2.2 Hung and slow mounts [N]

`src/collectors/diskspace.plugin/plugin_diskspace.c`

- The mount list is re-read from mountinfo every 15 s (`check_for_new_mountpoints_every`).
- Each mount's `statvfs` is timed. If it takes longer than `MAX_STAT_USEC * update_every`
  the mount is flagged `slow` and handed to a second thread (`diskspace_slow_thread`) with
  a longer interval (`SLOW_UPDATE_EVERY`). The fast loop never waits on it again.
- Exclusion is by pattern lists for paths and file system types (docker overlay, snap,
  `/proc/*`, `*sshfs`, `autofs`, ...), all configurable.
- Bind mounts and BTRFS subvolumes of one device are charted once.

### 2.3 Processes [N]

`src/collectors/apps.plugin/README.md`, `apps_os_{linux,freebsd,macos,windows}.c`

- Scans all processes and aggregates by application (rules in `apps_groups.conf`), by user
  and by group.
- Counts short-lived child processes after they exit.
- Memory uses PSS (kernel 4.14+) by sampling expensive PSS reads and applying a cached
  PSS/RSS ratio each second.
- Has one source file per operating system.

### 2.4 Containers and VMs: cgroups, not runtime APIs [N]

`src/collectors/cgroups.plugin/README.md`

- Reads the cgroup file system (v1 and v2 found from mountinfo), rescanned every 10 s.
- Any process that creates cgroups is monitored, whatever created it. Friendly names are
  resolved for Docker, Podman, Kubernetes, Nomad, ECS, containerd, Proxmox (QEMU and LXC),
  libvirt (QEMU and LXC), LXC/Incus, systemd-nspawn and systemd services.
- Which cgroups are charted is decided by two ordered pattern lists (path, then name).

### 2.5 Application collectors (go.d) [N]

`src/go/plugin/go.d`, `src/go/plugin/framework/collectorapi/collector.go`,
`src/go/plugin/framework/jobruntime/job_common.go`

- A collector implements `Init`, `Check`, `Collect`, `Cleanup`. `Check` proves the target
  answers before any data is trusted.
- A failed `Check` is retried every `autodetection_retry` seconds (default 0: never).
- A job that fails at run time is slowed down: the period grows by
  `retries / 5 * 5 * update_every / 2` seconds, capped at 600 (`penaltyStep = 5`,
  `maxPenalty = 600`), and resets on success.
- Jobs come from config files or from **service discovery** (`src/collectors/SERVICE-DISCOVERY.md`):
  a discoverer (`net_listeners`, `docker`, `http`, `snmp`, `k8s`) emits targets, and rules
  such as "port 3306 and process `mysqld`" render collector jobs. `net_listeners` ships rules
  for many products. Discovered targets cannot resolve secret references unless
  `trust_discovered_targets: yes`.

### 2.6 Windows [N]

`src/collectors/windows.plugin/README.md`, `windows-events.plugin/README.md`

- `windows.plugin` reads Windows Performance Counters through its own `perflib-*.c` files,
  one per counter object (processor, memory, storage, network, processes, Hyper-V, IIS,
  AD, ...). Services come from the service control API (`GetServicesStatus.c`).
  Each thread is a toggle in `[plugin:windows]`.
- CPU percentages are computed as a share of the sum of deltas
  (`RRD_ALGORITHM_PCENT_OVER_DIFF_TOTAL`) and a chart is skipped for a tick when one of its
  counters could not be read, so a missing counter cannot inflate the others.
- `windows-events.plugin` reads event channels through the Windows Event Log API. It does
  not read saved `.evtx` files and does not query other machines. The Security channel
  needs explicit read rights unless the service runs as Local System.

### 2.7 macOS and FreeBSD [N]

`src/collectors/macos.plugin/README.md`, `macos-logs.plugin/README.md`

- macOS: `sysctlbyname` (network, swap, load, boot time), Mach `host_statistics` (CPU,
  memory), IOKit for SMC and HID sensors, NVMe SMART, a long-running `powermetrics`
  child for thermal data. SMC reads default to every 10 s because they generate system log
  traffic.
- `macos-logs.plugin` uses Apple's OSLog framework directly and does not call
  `log show`. It needs root.
- FreeBSD: `sysctl`, `devstat`, `getmntinfo`, `getifaddrs`.

### 2.8 Cloud [N]

Netdata does two separate things.

**Identity of the machine it runs on**: `src/daemon/system-info.sh` (lines 450 to 505,
926 to 965).

1. Virtualization: `systemd-detect-virt`, else `lscpu`, else `dmidecode`, else `sysctl
   kern.vm_guest` on FreeBSD.
2. Only when virtualized and `curl` exists, probe `169.254.169.254` with a 1 s limit.
   If it does not time out, try in order:
   - AWS IMDSv2: `PUT /latest/api/token`, then instance type and region.
   - GCP: `metadata.google.internal` with `Metadata-Flavor: Google`.
   - Azure: `/metadata/instance?api-version=2021-10-01` with `Metadata: true`.
3. Results are three labels: cloud type, instance type, region. Calls use `--noproxy "*"`
   and 1 to 3 s limits.
4. Kubernetes node labels come from `get-kubernetes-labels.sh.in`.

**Metrics of cloud resources, from the provider's API**: go.d `cloudwatch` (EC2, RDS, S3,
Lambda, ECS/EKS, load balancers, SQS and more, multiple accounts by assuming roles,
selection by tag) and `azure_monitor`. `vsphere` and `vcsa` cover VMware. There is no
GCP collector in `src/go/plugin/go.d/collector/` at this commit. These run from an agent
that has credentials; they do not need an agent inside the cloud VM.

### 2.9 Logs [N]

| Platform | Mechanism | Where |
|---|---|---|
| Linux, systemd | Reads journal files in `/var/log/journal` and `/run/log/journal` directly (system, user, namespace and remote journals). `libsystemd` on native packages, Netdata's own reader on static builds and Docker. One handle per file | `systemd-journal.plugin/README.md` |
| Finding files | `inotify` watch on the journal directories plus rescans | `systemd-journal-watcher.c` |
| Querying | On demand, as a Function call, with sampling past 500,000 to 1,000,000 entries. Logs stay on the host and are not shipped | same README |
| Text files | `log2journal` turns JSON, logfmt or regex-parsed lines into journal entries, fed by `tail -F` | `log2journal/README.md` |
| Text files (go.d) | `pkg/logs/reader.go`: glob, open the newest sorted match, **seek to the end**, reopen after 60 EOFs. Source comments: "TODO: handle truncate", "TODO: better reopen algorithm" | `src/go/plugin/go.d/pkg/logs/reader.go` |
| Windows | Event Log API per channel, queried on demand | `windows-events.plugin` |
| macOS | OSLog framework, queried on demand | `macos-logs.plugin` |
| No systemd (Alpine/OpenRC) | The journal plugin and local systemd integrations are unavailable. Documented workaround: forward logs to a remote `systemd-journal-remote` | `packaging/PLATFORM_SUPPORT.md` |

### 2.10 Getting data to a central server [N]

`src/streaming/README.md`

Netdata pushes: a child connects to a parent with an API key and optional TLS
(`destination = tcp:host:20000:SSL`). Default send buffer 10 MB, reconnect after 5 s,
compression on. After a reconnect the child **replicates** missing history in 10-minute
steps, up to 1 day. Several parents can be listed for failover.

### 2.11 Platforms Netdata treats as core [N]

`packaging/PLATFORM_SUPPORT.md`: Alpine 3.22 to 3.25, Alma/Rocky/RHEL 8 to 10, Amazon
Linux 2023, Debian 12 and 13, Fedora 43 to 45, openSUSE Leap and Tumbleweed, Oracle Linux
8 to 10, Ubuntu 22.04 to 26.10, and Docker 19.03 or newer. Core means full CI coverage.

---

## 3. What the PALANTIR collector does today

All [L]. The agent is Python 3.10+, FastAPI, `psutil`, and the master pulls from it.

| Area | Mechanism | Evidence |
|---|---|---|
| Schedule | One cached result per category, refreshed on request after `CATEGORY_REFRESH_SECONDS` (5 s), 8-thread pool, 4 s wait | `canonical.py:51-102`, `agent_config.py:167-170` |
| Rates | CPU sampled at 1 s from `/proc/stat`; process, network and disk rates from counter deltas over measured time every 5 s; counter resets and PID reuse handled | `samplers.py:77-295` |
| System | `/proc` meminfo, vmstat, cpuinfo, loadavg; hwmon temperatures; power supply; os-release; machine id; virtualization from DMI vendor strings and the `hypervisor` CPU flag | `collectors/system.py:154-292` |
| Storage | mounts from `/proc/1/mounts`, `shutil.disk_usage` per mount, `/sys/block`, `mdstat` | `collectors/storage.py:33-118` |
| Network | `/proc/1/net/dev`, `/sys/class/net`, `/proc/net/snmp`, `nft` ruleset (cached 5 min) | `collectors/network.py` |
| Processes | `psutil.process_iter`, top N by RSS and CPU plus ancestors | `collectors/processes.py` |
| Connections | parses `/proc/net/*` and maps inodes to PIDs | `collectors/connections.py` |
| Services | systemd only: `busctl ListUnits` over the host bus, else `systemctl` | `collectors/services.py:67-82` |
| Containers | Docker/Podman API over the socket, LXD/Incus, LXC directory, Kubernetes API | `collectors/containers.py`, `agent_config.py:79-96` |
| VMs | libvirt `virsh`, Proxmox API, QEMU processes, VirtualBox | `collectors/vms.py` |
| Journal logs | `journalctl --output=json --since @epoch`, 8 s kill timer, skips journal files it cannot open | `collectors/logs.py:258-310` |
| File logs | glob allowlist; saved inode + offset; follows rotation and truncation; opens with `O_NOFOLLOW` and checks the real path; starts at end of a new file | `collectors/logs.py:136-231` |
| Status model | `available, partial, stale, unsupported, not_configured, permission_denied, unavailable` per category, with last good data kept | `canonical.py:204-244`, `docs/agent-contract.md` |
| Transport | master pulls; address heartbeat signed with HMAC; outbound relay planned | `heartbeat.py`, `docs/plans/2026-12-16-deployment-outbound-collector.plan.md` |
| Packaging | Docker image on `python:3.12-slim` (Debian) run with `--net=host --pid=host`; native installer needs systemd, `python3 -m venv` and Python 3.10+ | `agent/Dockerfile`, `scripts/Install-Collector-Service.sh:36-39` |
| CI | agent tests on `ubuntu-latest` only | `.github/workflows/ci.yml:134-156` |

---

## 4. Gap analysis

Each row is something Netdata does that the collector does not, or does worse.

| # | Gap | Evidence in this repo | Netdata approach |
|---|---|---|---|
| G1 | **No platform seam.** Everything reads Linux files. The Windows and macOS plans both say whichever goes first creates the split | `docs/plans/2026-12-16-windows-collector-plan.md` ("Design"), `2026-12-19-macos-collector-plan.md` ("Design") | One source file per OS under `apps.plugin`; separate plugin per OS |
| G2 | **No cloud identity at all.** A search of `agent/` for `169.254`, `imds`, `cloud-init`, `ec2`, `azure` finds nothing. `_VIRT_MARKERS` lists vendor names but nothing reads instance type, region or zone | `collectors/system.py:154-176` | IMDS probe for AWS, GCP, Azure after virtualization is detected (2.8) |
| G3 | **A hung mount can freeze the whole storage category.** `shutil.disk_usage` is called per mount with no time limit. `_ensure_category_task` keeps returning the unfinished future, so the category stays `stale: Collection is still in progress` until restart. The legacy `/api/v1/metrics/storage` route calls the collector directly and would hang its request. Found by reading; not reproduced | `collectors/storage.py:92`, `canonical.py:83-102`, `routes/telemetry.py` (`metrics`) | Timed `statvfs`, slow mounts moved to their own thread (2.2) |
| G4 | **Services work only under systemd.** On Alpine/OpenRC, runit, s6 or SysV the category is `unsupported` with no data | `collectors/services.py:80-82`, `capabilities.py:19-25`, `canonical.py:56-60` | Same limit for the journal, documented; other init systems handled by cgroup names and go.d collectors |
| G5 | **The default log allowlist misses the classic syslog files.** `APP_LOG_GLOBS` defaults to `$HOST_LOG/**/*.log`, which does not match `/var/log/syslog`, `messages`, `secure`, `kern`, or `audit/audit.log`. On a host without a readable journal (Alpine, rsyslog-only setups) logs read as `unavailable`. [I] The RHEL family usually keeps a volatile journal in `/run/log/journal`, which the reader does handle | `agent_config.py:44` | journal read directly; text via `log2journal` |
| G6 | **Journal read depends on the image's `journalctl`.** The image installs Debian's `systemd` package. [I] A host on a newer systemd with new journal features could produce files that `journalctl` inside the image cannot open. The reader's `_BAD_JOURNALS` list then skips them, which loses those logs without saying why | `agent/Dockerfile` (apt line), `collectors/logs.py:281-310` | Own reader in Docker builds (2.9) |
| G7 | **No container log sources.** Docker `json-file` logs under `/var/lib/docker/containers/*/*-json.log` and Kubernetes `/var/log/pods` are not in the allowlist, so container output is invisible unless it reaches the journal | `agent_config.py:44` | cgroup-aware naming; logs via journal |
| G8 | **No per-source health or back-off.** Status is per category. A failing source inside a category (for example one of three container runtimes) is retried every refresh, forever, at full cost | `canonical.py:51-102` | Penalty back-off per job and `Check` before trust (2.5) |
| G9 | **Capabilities are recomputed on every call.** `discover_capabilities` runs `_qemu_processes()`, `_discover_k8s_endpoint()`, `_firewall_state()`, globs and socket checks on each `/v1/capabilities` request | `capabilities.py:17-87` | Detection runs once per module and the result gates it (1.2) |
| G10 | **Linux metric breadth.** Missing: PSI, inode usage, conntrack, socket totals, `file-nr`, reboot-required, time sync, NFS, cgroup-based container and service usage without a runtime API, SMART/NVMe health | `collectors/*` (no matches for `pressure`, `smart`, `nvme`, `conntrack`) | proc.plugin module table (1.2), go.d `smartctl`, `nvme`, `chrony`, `ntpd` |
| G11 | **Install is systemd-and-pip only.** The native installer refuses without `systemctl`, Python 3.10 and `venv`. [I] RHEL 8 ships Python 3.6 by default and Alpine uses OpenRC. The Docker route covers them but needs Docker | `scripts/Install-Collector-Service.sh:36-39` | Static builds and native packages per distro |
| G12 | **One CI distro.** Agent tests run on Ubuntu only, so a parser that breaks on Fedora or Alpine output is found on a customer host | `.github/workflows/ci.yml:134-156` | Core tier platforms are in CI (2.11) |

### 4.1 Where the collector already matches or beats Netdata

- **Text-file logs.** Netdata's go.d reader seeks to the end, has no truncation handling and
  its own comments call the reopen logic wrong. The collector keeps inode and offset on
  disk, reads the rotated file to its end before moving on, handles copy-truncate, and
  refuses symlink swaps. Keep it; do not replace it with anything from Netdata.
- **Rates and resets.** Counter deltas over measured time, reset detection and PID-reuse
  tolerance (`samplers.py`) are equivalent to Netdata's `dt` handling.
- **Honest status.** `stale`, `unsupported`, `permission_denied` with a reason, and last good
  data kept, is a clearer contract than a silent gap.
- **Logs reach the master.** Netdata leaves logs on the host and queries them in place
  (and its UI needs a Cloud sign-in). PALANTIR ships them so the master can alert on
  them, which is the point of the product.
- **Signed registration.** The HMAC heartbeat and the planned relay are comparable to
  Netdata's API-key streaming, without a replication step. The gap-fill equivalent is the
  collector's 15 minute CPU ring and journal `since` reads (outbound plan, "Design change").

### 4.2 Netdata ideas to leave out

| Idea | Why not |
|---|---|
| Per-second collection of everything | The master polls every 10 s at the fastest (`agent_config.py:165`). Per-second CPU is already enough |
| 130 application collectors | A different product. Offer a small, deliberate set later, not a port |
| Dashboard Functions on demand | Needs a query path through the relay; PALANTIR already ships logs |
| Own native journal reader | Large, and the reason is a version-skew risk that is not yet shown to happen. Test first (Phase 0) |
| Setuid helper `ndsudo` | Worth copying as a pattern later; today the collector runs as root in a container |
| Cloud API pollers (CloudWatch, Azure Monitor) | Need customer credentials and a different trust model. Separate plan if wanted |

---

## 5. Findings that need checking before code

These are the open facts the plan's Phase 0 settles.

1. Does `journalctl` from the Debian image read journals written by Fedora 44/45, Amazon
   Linux 2023 and Arch? (G6)
2. Does `psutil==7.2.2` install on Alpine without a compiler (musllinux wheel)? Does
   `agent/Dockerfile` run on a musl host? (G11)
3. Which DMI strings do AWS, GCP, Azure, DigitalOcean, Hetzner, Oracle and OpenStack
   really show? The values in the plan come from public convention, not from a host I
   can reach. (G2)
4. How long does `statvfs` on an unreachable NFS mount block? A Python thread cannot be
   killed, so the plan isolates it instead of cancelling it. (G3)
5. Do SELinux (Rocky, Fedora) denials block the container's reads of `/var/log` and
   `/run/log/journal`? The setup script already adds `label=disable` in some cases
   (`scripts/Automatic-Host-Setup.sh:568-570`); whether that is enough is untested.

## 6. Recommendation

Do not copy Netdata's design. Take four of its habits:

1. Detect what exists once, record why something is missing, and retry with back-off.
2. Isolate anything that can block (slow mounts, subprocesses, network calls).
3. Keep one platform file per operating system behind one interface.
4. Name the cloud and the instance, cheaply and safely, and nothing more.

Then widen log sources and Linux metrics where a security reader gets value: auth and
audit logs, container logs, pressure, inodes, conntrack, time sync. The phases are in
`docs/plans/2026-12-22-collector-breadth.plan.md`.
