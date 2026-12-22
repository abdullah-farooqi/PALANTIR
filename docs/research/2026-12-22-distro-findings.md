# Collector on real distros: what was measured (2026-12-22)

Answers the open "Phase 0" questions of `docs/plans/2026-12-22-collector-breadth.plan.md`. Everything below was run on a real
VirtualBox VM, not read from docs. Labels: [M] measured, [I] inference.

Hosts: `rocky-test` (Rocky Linux 9.9, minimal install, SELinux enforcing) and `alpine-test` (Alpine 3.25.1, virt ISO, OpenRC).
Both were checked with the collector code from branch `feat/collector-breadth` (platform seam, hung-mount fix, back-off, capability cache).

## Results

| Check | Rocky 9.9 | Alpine 3.25 |
|---|---|---|
| Agent test suite | [M] 210 passed, 2 skipped | [M] 210 passed, 2 skipped (needs `tzdata`, and a temp dir on disk: its `/tmp` is a 485 MB tmpfs) |
| Default `python3` | [M] 3.9.25, below the agent's 3.10 minimum; `dnf install python3.12` works | [M] 3.14.11 from `apk add python3` |
| `pip install -r requirements.txt` | [M] works in a 3.12 venv | [M] works (psutil has musl wheels) |
| Collector starts, `/healthz` | [M] yes | [M] yes |
| system, storage categories | [M] correct, including the new inode fields | [M] correct |
| services | [M] systemd, 105 units | [M] reported unsupported ("not running systemd"); OpenRC is not read yet |
| Journal | [M] no `/var/log/journal`; volatile `/run/log/journal` is read and returns events | [M] no journald at all |
| Text logs on disk | [M] `messages`, `secure`, `cron`, `maillog`, `audit/` exist and are NOT matched by the default `*.log` glob | [M] `messages` exists and is NOT matched; `apk.log`, `acpid.log` are |
| Firewall | [M] available | [M] unavailable (no nft) |
| Native installer | [M] refuses: looks only at `python3` (3.9) although 3.12 is installed | not tried (needs systemd) |
| Minimal image extras | [M] no `tar` on a minimal install | [M] no `tzdata` |

## What this settles

- **G5 confirmed** (default log glob misses the classic syslog files) on both hosts.
- **G4 confirmed** (services only under systemd): Alpine reports it honestly as unsupported, but has no service data.
- **G11 confirmed and sharper**: the installer should look for `python3.13`, `3.12`, `3.11`, `3.10` before `python3`.
- **G6 (journalctl version skew) stays an inference**: Rocky read its journal natively; the Debian-based collector image against a Rocky host journal was not tested here.
- **SELinux**: the collector ran as root outside a container, so container confinement was not exercised. [I] Still open for the Docker image.
- **Not tested**: a real cloud instance, Windows, macOS, the Docker image on these hosts.

## Test-only findings, not bugs

- Two of my own new tests filled the real firewall cache and leaked a host-dependent answer into an older test on Rocky; fixed by stubbing the probe in `test_backoff.py`.
- Two pcap tests fail on a small tmpfs `/tmp` because they check free disk space; they pass with `--basetemp` on disk.

## Reproduce

The VMs live in `~/vbox-test-vms/vms/` (ISOs in `~/vbox-test-vms/downloads/`, checksums verified). NAT plus host-only `vboxnet0`; log in as root with
the `~/.ssh/id_node2` key. Rocky was installed with a kickstart file (`cdrom`, `autopart`, `selinux --enforcing`, key-only root), Alpine with
`setup-alpine -f` over SSH. Addresses came from the host-only DHCP server: 192.168.56.104 (Rocky) and .103 (Alpine) at the time of the test.

## Amazon Linux 2023 on a real AWS instance (t3.micro, ap-southeast-2)

All [M]: measured on a live instance, 2026-12-22.

| Check | Result |
|---|---|
| OS | Amazon Linux 2023.12, kernel 6.18, SELinux **permissive** (not enforcing as on Rocky) |
| Default `python3` | 3.9.25; `dnf install python3.12` works. The installer now picks 3.12 and the service runs |
| Journal | persistent (`/var/log/journal`); no `messages` or `secure` files; `/var/log/audit` readable by root only |
| Hardware labels | `sys_vendor` = `Amazon EC2`, `product_name` = the instance type (`t3.micro`), `board_asset_tag` = the instance id (`i-...`), `chassis_asset_tag` = `Amazon EC2` |
| IMDSv2 (default: required, hop limit 2) | token PUT 200, identity document 200; field names match the parser. A tokenless read is 401 |
| Container on the default bridge network | token PUT 200 (hop limit 2 on this AMI), tokenless read 401: IMDSv2 works from containers by default |
| A PUT carrying `X-Forwarded-For` | 403: AWS refuses token requests that look proxied |
| Metadata blocked (nft drop on 169.254.169.254) | connect times out; the collector reports `unreachable` and still gives instance id and type from the labels |
| Collector tests | 249 passed |
| Docker image (`--net=host --pid=host`, host mounted at /host) | cloud identity, storage, 135 systemd services, logs all work |
| Native installer | works with the newest-Python selection (service active, answers on 20000) |

### The three metadata settings, measured from the collector's own image

| Setting | Container network | Result |
|---|---|---|
| IMDSv2 required, hop limit 2 (AMI default) | bridge or host | full answer via the token (region, zone, type, id) |
| IMDSv2 optional, hop limit 1 | bridge | token reply is dropped (ReadTimeout), the tokenless read works: full answer, `metadata_source` = `metadata_service`, probe 2.1 s |
| IMDSv2 required, hop limit 1 | bridge | both reads fail: status `unreachable`, instance id and type from the hardware labels (`dmi_labels`), no region or zone |
| IMDSv2 required, hop limit 1 | host (how the collector normally runs) | full answer: the hop limit only affects containers behind a bridge |

Not yet measured: IPv6-only metadata (`fd00:ec2::254`), Ubuntu and Debian on AWS, Google Cloud, Azure.

## Kernel readers and service managers (Phases 5 and 7), measured 2026-12-22

| Host | Result |
|---|---|
| Ubuntu 24.04 laptop | all readers available; service list identical to the old collector (224 rows) |
| Rocky 9.9 | `/proc/pressure` does not exist (PSI is off on RHEL kernels), so pressure is `unsupported` with a reason; open files, entropy, conntrack (module loaded) and socket totals work; `timedatectl` reports the clock as not synchronised |
| Alpine 3.25 (OpenRC) | 25 services read from `/run/openrc`, a stopped service shows as stopped; `package_manager` = `apk`, `reboot_required` = unknown |

Not measured on a real host: runit and SysV init (fixtures only), the cgroup-based per-container fallback (not built).

> The Rocky 9.9 and Alpine 3.25 test VMs and their ISOs were deleted on 2026-12-22 at the user's request. To reproduce these results, rebuild them as described under "Reproduce" above.
