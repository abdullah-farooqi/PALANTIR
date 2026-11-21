# PALANTIR: UI/UX audit and information architecture blueprint

Audited on branch `telemetery_immproved_ui` against the running stack, before any UI change in this round. Sources: reading the code, and a read-only browser audit (10 screens at 1920×1080, 1440×900, 768×1024 and 390×844) that blocked every non-GET request.

## 1. Claims in the brief, checked

| Claim | Result |
| --- | --- |
| "Suricata 7.0 / Zeek 6.0" labels in `InvestigationAnalysis.jsx` | **Not present.** The UI names the native engine. Removed earlier on this branch. |
| Synthetic pipeline step durations | **Not present.** Steps show measured durations. |
| Hardcoded C2 beaconing strings | **Present**, in the backend: `api/v1/events.py` `DETECTION_RULES` (F-01). |
| `PcapTab` shows investigations without evidence | **Handled** earlier: it lists investigations with captures, and search covers all of them. |
| Suricata mentioned elsewhere | Only in the docs and a database column name, as not implemented. |

## 2. Misleading or fabricated content

| ID | Sev | Finding | Where |
| --- | --- | --- | --- |
| F-01 | Critical | The rule list is hardcoded: 8 invented rules ("eBPF drop burst", "C2 egress", "OOM kill"), all reported enabled. None is evaluated this way. | `api/v1/events.py` `DETECTION_RULES` |
| F-02 | Critical | The button reads "Rule Matrix (312)" and the dialog "312 Rules Loaded". | `AlertsTab.jsx`, `RuleMatrixModal.jsx` |
| F-03 | Critical | **Acknowledge does nothing.** The server returns "acknowledged" and stores nothing. | `api/v1/events.py` `acknowledge_events` |
| F-04 | High | Event checkboxes key on the numeric id alone, so selecting anomaly 5 also selects alert 5, and "acknowledge" would act on the wrong record. | `AlertsTab.jsx` |
| F-05 | High | The disk threshold is editable under "LIVE EVALUATION", but only CPU and memory are evaluated. | `SettingsTab.jsx`, `services/metrics.py` |
| F-06 | Medium | "Telemetry refresh" says it sets how often central workers collect. It only sets how often this browser reloads. | `SettingsTab.jsx` |
| F-07 | Critical | When the connection drops, the header keeps saying **SYSTEMS NORMAL** and "dependency checks healthy", over old numbers. | `Layout.jsx` |
| F-08 | Critical | The restart dialog invents data when it is missing: image `nginx:latest`, memory "214 MB", runtime "docker", "SYNCED 2s AGO", and connection-draining behaviour. | `ContainerRestartModal.jsx` |
| F-09 | Critical | The VM stop dialog invents memory "8,192 MB (64%)", hypervisor "QEMU/KVM", state "healthy", "ACTIVE", and a 30 s forced power-off. The collector sends a normal shutdown request and never forces it. | `VmStopModal.jsx` |
| F-10 | Critical | The delete dialog reads a field that does not exist, so it always asks the user to type **`web-01`** and names the wrong host. It also describes "forensic replay workers" and "zeroization". | `DeleteInvestigationModal.jsx` |
| F-11 | High | After a container or VM action the table is overwritten with an assumed state ("Up (just restarted)", "shut off"), although a VM shutdown is only a request. | `InventoryTab.jsx` |
| F-12 | High | The Query Console shows `SYS_OK` when there is no data at all. | `api/v1/copilot.py` |
| F-13 | High | Asked about a host that does not exist, the Query Console silently answers about a different host. A question it cannot match gets a reply that sounds like an answer. | `api/v1/copilot.py` |
| F-14 | Medium | Design-tool text in the product: "Execution Confirmation · Frame 01". | `ReRunAnalysisModal.jsx` |
| F-15 | Medium | The "STIX 2.1" export is not valid STIX 2.1: ids are not UUIDs and required `created`/`modified` are missing. | `api/v1/events.py` `export_events_feed` |

## 3. Broken or missing functions

| ID | Sev | Finding |
| --- | --- | --- |
| M-01 | High | IOC allowlist: three routes, no UI. Analysis says "Allowlist rules managed on server". |
| M-02 | Medium | Investigation JSON export has no button. |
| M-03 | High | VM **force stop** is unreachable: the checkbox is in a dialog that stop never opens. |
| M-04 | High | **Any read-only user can change alert thresholds** (`PUT /settings/thresholds/{id}` needs only `read`), which changes when alerts, investigations and captures happen. The server also accepts a warning level above the critical level. |

## 4. Measured accessibility (before)

| ID | Measure | Result | WCAG 2.2 |
| --- | --- | --- | --- |
| A-01 | Text below 4.5:1 contrast, summed over 40 screen/size runs | **952** items (150 on one Host Overview run) | 1.4.3 |
| A-02 | Text below 11 px (same runs) | **3,605** items | readability (1.4.4 related) |
| A-03 | Controls without an accessible name | **200** (8 per screen on phone from icon-only navigation; unlabelled filter and threshold inputs) | 4.1.2, 1.3.1 |
| A-04 | Click handlers on non-focusable elements (table rows and cells) | **1,204** | 2.1.1 |
| A-05 | Dialogs: focus can leave the open dialog; focus is not returned; several have no accessible name; not all close on Esc | command palette fails the focus test; same pattern in the other dialogs | 2.4.3, 2.1.2, 4.1.2 |
| A-06 | `Alt+1..9` shortcuts | **do not exist** (only 1–4 without Alt); `Alt+1..4` is taken by Query Console presets | – |
| A-07 | Screens without an `h1` | Alerts, Logs, Investigations, Settings, Host Overview, Inventory | 1.3.1, 2.4.6 |
| A-08 | Targets under 24×24 px (checkboxes excluded) | **747** | 2.5.8 |
| ok | Visible focus on tab stops | 112 of 112 sampled | 2.4.7 |
| ok | Horizontal page scroll | none at any size | 1.4.10 |
| ok | React warnings and console errors | none while browsing | – |

The contrast check blends text and background colours from computed styles. It does not read gradients or images, so treat it as a close estimate.

## 5. System status and efficiency

| ID | Finding |
| --- | --- |
| S-01 | Lost connection: no banner, no "data from" time, no retry (see F-07). A first load while offline does show a clear error. |
| S-02 | Polling continues while the browser tab is hidden. Screens that are not shown are unmounted, so they do not poll. |

## 6. Nielsen's 10 heuristics

| Heuristic | Verdict | Findings |
| --- | --- | --- |
| 1 Visibility of system status | Fails when offline and after actions | F-07, F-11, S-01 |
| 2 Match with the real world | Invented behaviour and jargon in dialogs | F-08, F-09, F-10, F-14 |
| 3 User control and freedom | Esc and focus return inconsistent | A-05 |
| 4 Consistency and standards | Many one-off colours and sizes; three dialog styles | A-01, A-02, A-05 |
| 5 Error prevention | Wrong confirmation target; colliding selection | F-04, F-10, M-04 |
| 6 Recognition over recall | Shortcuts not discoverable | A-06 |
| 7 Flexibility and efficiency | No keyboard access to rows | A-04, A-06 |
| 8 Minimalist design | Decorative badges ("GLOBAL ENGINE", "PROTECTED WORKFLOW", "LIVE EVALUATION") | F-05 |
| 9 Help users recover from errors | No retry after losing the connection | S-01 |
| 10 Help and documentation | Disk threshold and refresh explanations are wrong | F-05, F-06 |

## 7. Information architecture blueprint

```
PALANTIR
├─ Fleet Overview            Alt+1   what needs attention now
├─ Hosts                     Alt+2
│   └─ <host>  breadcrumb: Operations / Hosts / <host> / <screen>
│       ├─ Host Overview             metrics, processes (terminate: admin)
│       └─ Host Inventory            services, containers, VMs (actions: admin), sockets, storage, capabilities
├─ Alerts & Events           Alt+3   events, acknowledge (admin), rules, JSON/STIX export
├─ Logs                      Alt+4
├─ Investigations            Alt+5   incident summary, delete (admin)
├─ Network Evidence          Alt+6   the forensic chain, top to bottom:
│       1 alert timeline  →  2 captures and transfers  →  3 analysis
│       (HTTP & files, connections, sessions)  →  4 IOCs and intel  →  5 PDF/JSON export
├─ Query Console             Alt+7
└─ Settings                  Alt+8   thresholds (admin), IOC allowlist (admin), refresh, health
Everywhere: Ctrl+K or "/" command palette · Esc closes the top dialog or drawer · Alt+9 opens the palette
```

The structure already exists and is kept. The changes are the numbered shortcuts, the allowlist home (Settings), one connection banner, and one dialog behaviour. Splitting Network Evidence or merging it into Investigations was rejected: it would move controls people know without fixing a finding.

**Not planned:** table virtualisation. Large lists here are already paged by cursor or limit (events 100, logs 200, analysis collections by page), so the browser does not hold thousands of rows at once.

## 8. Fix plan (order of work)

1. Truthfulness: F-01 to F-15, S-01.
2. Safety: F-04, F-10, M-03, M-04.
3. Missing UI: M-01, M-02.
4. Accessibility: A-01 to A-08.
5. Efficiency: S-02.

## 9. After the fixes

All findings F-01 to F-15, M-01 to M-04, A-01 to A-08, S-01 and S-02 were addressed; see `UI_UX_FIXES_LOG.md` for how, and `UI_UX_TEST_REPORT.md` for results and limits. Sections 1 to 8 describe the state **before** the changes.

Found while fixing, and also fixed: the allowlist list route could never be reached (422); table rows were announced as buttons with buttons inside them; form field borders were too faint.

Found in a later pass (they were missed by this audit), and fixed: **F-16** the Hosts page guessed the Linux distribution from the hostname; **F-17** an invented count of failing health checks; **F-18** made-up fallbacks for OS, user, file name and file source; **A-10** an unnamed search box and status filter, a faint separator and a dialog cut off on phones.

