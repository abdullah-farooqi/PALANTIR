# Windows phase 11: timings and what breaks today

**Date:** 2026-12-24
**Host:** one physical Windows 11 laptop, 24H2 (build 26100), Python 3.12.10, the pinned `agent/requirements.txt`.
**Elevation:** none for the route calls. The measurements were then repeated as administrator (section 2 and the
elevated rows).
**Method:** the collector bound to 127.0.0.1 with a throwaway key, every route called; read-only measurements.
Process termination was tried only on processes the probe started itself. No protected process was signalled.

## 1. Timings

| Measurement | Result |
|---|---|
| `wevtutil qe System`, XPath filter, 7 days, `/c:500` | 220 ms first, then 117 to 118 ms; 122 events, 150 KB |
| `wevtutil qe Application`, same kind of filter | 70 to 257 ms; 40 events |
| `wevtutil qe Security` | Access denied (exit 5) without elevation. Elevated: 43 to 77 ms; 22 events, 96 KB |
| Sysmon channel | Not installed (exit 15007) |
| `psutil.net_connections("inet")` | about 1 ms; 133 rows, 67 without a PID |
| `Get-CimInstance Win32_SystemEnclosure` (with PowerShell start) | 872 to 1201 ms |
| `Get-NetFirewallProfile` (with PowerShell start) | 1744 to 2642 ms |
| `w32tm /query /status` | 35 ms, works without elevation |
| `psutil.win_service_iter` | 299 services; all `status()` 26 ms; all `as_dict()` 319 ms with one `FileNotFoundError` |
| `psutil.process_iter`, the Linux attribute set without `uids` | 2208 ms for 265 processes. **Elevated: 4901 ms for 285, over the 4 s category limit** |
| `psutil.disk_usage`, local NTFS | under 1 ms |
| `psutil.disk_usage`, UNC path to an unreachable address | **blocks 21 s**, then `FileNotFoundError` |
| `psutil.disk_usage`, UNC path to an unknown host name | 1.3 s |

Cost of one process attribute over all processes: `name` 11 ms, `username` 12, `cmdline` 19, `exe` 8,
`memory_info` 516, `create_time` 551, `cpu_times` 564, `io_counters` 554, `num_threads` 945, `status` 950,
`ppid` 1574. The category limit is 4 s.

**A mapped drive whose server is gone was not tested.** The laptop has no mapped drive, and making one needs a
share and elevation. The UNC result stands in for it and already shows that the stat pool is required.

### `CTRL_BREAK_EVENT` (decides phase 19)

| Parent process | Child with no handler | Child with a `SIGBREAK` handler |
|---|---|---|
| Own console | stops (`0xC000013A`) | runs its handler, exits |
| Hidden console | stops | runs its handler, exits |
| **No console** | send fails (`WinError 6`), child keeps running | same |

**A real Windows service was not tested** (registering one was not yet approved). The result says a service must
own a console, hidden or not, before it can stop a child this way. Capture is out of scope this round.

## 2. What breaks today

**The collector does not start.** `collectors/storage.py:33` reads `os.statvfs` at import time.
To see what breaks next, the probe replaced that one function in its own process.

| Area | Result on Windows |
|---|---|
| Processes | Whole category `unavailable`: `invalid attr name 'uids'` |
| Terminate with `SIGKILL` | HTTP 500, `signal` has no `SIGKILL` (`routes/actions.py:441`) |
| Terminate with `SIGTERM` | Works, also for a process tree. It is a hard kill on Windows |
| `POST /api/v1/capture/settings` | HTTP 500, `os` has no `fchmod`; leaves a 0-byte settings file behind |
| Connections | `partial` with **0 sockets and no reason**, while `psutil` sees 133 |
| Storage | `partial`, no filesystems, no block devices |
| Services | `unsupported` |
| System | CPU and memory work. CPU model, kernel, uptime, `os_release`, virtualization are null or empty |
| Network | Interfaces and totals work; no per-second rates; firewall `unavailable` |
| Logs | `unavailable` |
| Machine id | Falls back to the MAC address, which changes with adapters |
| Capture start | `503`, `tcpdump` is not installed (expected) |
| Containers, virtual machines | `not_configured` (expected on this host) |

### Kill protection

- The protected list names no Windows process.
- `_own_ancestors` reads `/proc`, so it sees only the parent (1 of 6 ancestors here).
- Without elevation, `smss`, `csrss`, `wininit`, `services`, `lsass`, `winlogon` and `svchost` were refused
  **only by accident**: their command line could not be read.
- **Elevated, every one of them passes every guard** (checked by calling the guard functions; no terminate
  request was sent). The service runs as LocalSystem, so a Windows collector that starts without a new protected
  list could be asked to end `lsass` or `csrss` and would try.

### Default paths

`HOST_ROOT`, `HOST_PROC`, `LOG_STATE` and `PCAP_STORAGE_DIR` are Unix paths, which Windows resolves on the
current drive (`C:\var\lib\palantir-agent`, `C:\host`). By code reading, not tested: a normal user can create
folders in the drive root, so a LocalSystem service must not read or trust these defaults.

## 3. What this changes in the plan

| Phase | Correction |
|---|---|
| 12 | Guard `os.statvfs` first: it stops the start, not only storage |
| 12 | Protected list must be matched by name before anything that needs access rights |
| 13 | Firewall through PowerShell takes up to 2.6 s of the 4 s limit: read it less often and cache it |
| 13 | Collect process attributes selectively; `ppid`, `status` and `num_threads` are the slow ones |
| 13 | `ProductName` in the registry says "Windows 10" on this Windows 11 host: name the release from the build |
| 13 | `username` and `cmdline` were null for 154 of 265 processes without elevation: null, never a guess |
| 13 | `PendingFileRenameOperations` and `RebootPending` are both set here; report which sources fired |
| 15 | Run `wevtutil` with `/uni:true /e:Events`: the default output is not UTF-8, and without a root element it is not one XML document |
| 15 | `wevtutil` is fast enough; `pywin32` is not needed (decision B7) |

## 4. Measured later, on the installed service

The service runs as LocalSystem. One `/v1/snapshot` took 2.3 s with `system`, `storage`, `network`, `services`,
`processes` and `connections` all `available`, so process collection fits the category limit. The log capability
listed Security, System and Application as readable.

## 5. Not measured

A real service's `CTRL_BREAK_EVENT`, a mapped drive with a dead
server, BIOS labels on an AWS or Azure Windows VM, Windows Server, and reboot behaviour.
