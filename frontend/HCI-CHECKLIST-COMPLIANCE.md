# PALANTIR UI redesign: HCI checklist compliance (all screens)

Audited and fixed against the HCI requirements checklist (CS3014 Applied HCI). 2026-12-04.
Scope: the app shell (`src/components/layout/Layout.jsx`) and the Fleet Overview screen (`src/components/fleet/FleetOverviewTab.jsx`), plus their CSS in `src/index.css`.
Tracked in git: the baseline commit `572a2b1` is the original UI; see `git diff 572a2b1`.

> **What was verified, and how:** 40 unit tests and a production build, scripted Playwright walkthroughs at 1440px and 375px, a keyboard-only pass (skip link, tab order, mobile drawer focus and Escape), a simulated backend outage (API returning 503), and contrast measured with `contrast.py`.
> **Not verified:** no real users, no real screen reader, no independent heuristic evaluators. The fleet had **0 registered hosts**, so rows with live data (host list, events, CPU list, investigations) were checked by reading the code, not in the browser. See [Still to do](#still-to-do-needs-people-not-code).

## Run it
```bash
# backend (once): from PALANTIR_03
./scripts/Automatic-Master-Server-Setup.sh
# redesign UI
cd PALANTIR_UI_REDESIGN && PALANTIR_UI_ROLE=admin npm run dev -- --port 3001
npm test && npm run build
```

## Assumed users, tasks and context
These are assumptions inferred from the README, the UI copy and the feature set. They are not research findings.
- **Users:** SOC analysts, Linux admins and FYP evaluators watching a small fleet of Linux hosts and VMs.
- **Main tasks:** see at a glance whether the fleet and the pipeline are healthy, find the hosts that need attention, jump to alerts or investigations, and register a new host.
- **Context:** a desktop monitor most of the time, sometimes a phone for a quick check. Keyboard-heavy expert use is likely.

## Findings (audit)
| # | Sev | Where | Checklist / Nielsen | Evidence | Fix | Status |
|---|---|---|---|---|---|---|
| 0 | 3 | Sidebar collapse, `index.css:954` (reported by the user) | 6, 7.2 / #3 | After "Collapse sidebar", the CSS hid the toggle itself (`.is-collapsed .shell-collapse-button { display: none }`). There was no way back to the full sidebar. | Keep the toggle visible in the collapsed rail, stacked under the brand mark, with the name "Expand sidebar". | Fixed |
| 1 | 3 | Mobile drawer, `Layout.jsx` | 14.4 / #3 | At 375px, opening the menu left focus on the menu button. Escape did not close it. 12 buttons behind the drawer stayed tabbable. | Move focus to the Close button, close on Escape, return focus to the menu button, make the background `inert`, add `aria-expanded`. | Fixed |
| 2 | 3 | Top bar search, `Layout.jsx` | 6 feedback, 5 / #1, #4 | "Filter hosts…" was shown on every screen but only filters Fleet Overview and Hosts. On Logs, Alerts and other screens, typing did nothing and gave no feedback. | Show the host filter only where it works. Elsewhere, the box becomes "Jump to a page, host or action… Ctrl+K", which opens the command palette. | Fixed |
| 3 | 2 | Shell | 14.4, 8.1 | 14 tab stops before any page content, and no skip link. | A "Skip to main content" link that is visible on focus and moves focus to `<main>`. It does not touch the URL hash, which the app uses for routing. | Fixed |
| 4 | 2 | Shell | 12, 14.5 / #1 | The tab title was always "PALANTIR — Fleet Monitoring Console". | The title follows the view, for example "Logs · PALANTIR". | Fixed |
| 5 | 2 | Stat cards, `FleetOverviewTab.jsx` | 6 signifiers, 14.5 / #4 | Four cards are buttons and one is not, but all looked the same. The screen-reader name was run together: "Reachable0Reporting within…". | Clickable cards show an arrow that turns lime on hover or focus. Each has a proper name, for example "Reachable: 0. Reporting within the reachability window. Show reachable hosts", and a tooltip. | Fixed |
| 6 | 2 | "Needs attention" empty state | 15, 4.2 / #9, #4 | With 0 hosts it said "No hosts are registered in this fleet." with no next step, next to a lime "OK" icon. A first fix added a second "Register host" button in the panel. The user found two identical buttons on one screen confusing. | The text points to the single header action: "Use Register host at the top right to add one." Read-only users are told to ask an administrator. The OK icon only shows when hosts exist and none need attention. | Fixed (revised after user review) |
| 7 | 2 | Shell + Fleet CSS | 4.1, 13.3 | 36 visible text elements were 11px. | 31 shell and fleet rules raised to 12px. | Fixed |
| 8 | 2 | Top bar at 375px | 11.1 / #1 | All system status was hidden on phones. | The health pill stays visible. Only the clock and the freshness label drop out. | Fixed |
| 9 | 2 | Touch targets at 375px | 8.1, 11.2 | Menu button 28×28, Refresh 32×24, text links 24px tall. | Menu 40×40, Refresh and interval select 34px, text links 36px on mobile and 28px on desktop. | Fixed |
| 10 | 2 | Recent events rows | 13.3, 14.2 | Alert severity was shown only by dot colour. The meta line said only "alert". | The meta line names the severity: "host · critical", "host · warning" or "anomaly". | Fixed (code-verified, no events to display) |
| 11 | 2 | Health pill | 14.5 / #1 | Changes such as "Systems normal" to "Check pipeline" were not announced. | `role="status"` on the pill. | Fixed (not tested with a screen reader) |
| 12 | 1 | "Reachable" card | 4.2 salience | "0" was drawn in success lime even with no hosts. | Lime only when the reachable count is above 0. | Fixed |
| 13 | 1 | Breadcrumb | 12, 14.5 | Plain `div`. The "/" separators were read aloud. No current-page marker. | `<nav aria-label="Breadcrumb">`, separators `aria-hidden`, last item `aria-current="page"`. | Fixed |
| 14 | 1 | Fleet heading | #8 | "Where am I" was said three times: breadcrumb, toolbar "Fleet operations workspace", and the "Operations — Live fleet state" eyebrow. | Removed the eyebrow from Fleet Overview. The toolbar stays because it shows host context on host screens. | Fixed (partly) |
| 15 | 1 | Freshness label | 4.4 | "No data yet" appeared beside "Updated just now", which reads as a contradiction. | "No metrics collected yet" / "Latest metric 2m ago". | Fixed |
| 16 | 1 | Icons | 14.2 | Decorative SVG icons inside labelled controls were exposed to assistive tech. | `aria-hidden="true"` on decorative icons in both files. | Fixed |

## Changes made
| # | Change | Checklist part | Evidence it works |
|---|---|---|---|
| 1 | Mobile drawer focus, Escape, inert, `aria-expanded` | 14.4 | At 375px: after open, focus is on "Close navigation", `inert` is true and `aria-expanded` is true. After Escape, the drawer is closed and focus is back on "Open navigation". |
| 2 | Host filter only on Fleet Overview and Hosts; elsewhere a wide palette button | 6, 5 | On Logs, the filter input is gone and the button reads "Jump to a page, host or action… Ctrl+K". |
| 3 | Skip link | 14.4 | First Tab shows it. Enter moves focus to `main#main-content`, the hash stays empty, and the next Tab goes to "Register host". |
| 4 | `document.title` per view | 12 | "Fleet Overview · PALANTIR", "Logs · PALANTIR". |
| 5 | Stat card signifier and accessible name | 6, 14.5 | Arrow rendered on the 4 clickable cards only. `aria-label` = "Reachable: 0. Reporting within the reachability window. Show reachable hosts". |
| 0 | Expand toggle stays in the collapsed rail | 6, 7.2 | At 1440px: collapsing gives a 56px rail with "Expand sidebar" visible at 28×28. Pressing Enter on it gives a 224px sidebar, with focus on "Collapse sidebar". No overflow. |
| 6 | Empty-state next step | 15, 13.1 | Exactly 1 "Register host" button on the screen. The empty text names where it is. |
| 7 | 11px → 12px | 4.1 | Build OK. No horizontal overflow at 1440px or 375px. |
| 8–9 | Mobile status and targets | 11, 8.1 | Pill "Systems normal" visible at x=236–365. Targets measured: 40×40, 34px, 36px. |
| 10–16 | Severity words, `role=status`, tones, breadcrumb nav, copy, `aria-hidden` | 13.3, 14.5, 12 | Code review, plus DOM checks in the browser where data existed. |

A change was tried and then reverted. A new "server unreachable" banner duplicated the error screen and checklist that `App.jsx` already shows when the backend is down. This was confirmed by simulating a 503 response, so only the existing "connection lost" banner remains.

Measured contrast for new or changed colours:
- lime on panel: 15.16:1
- palette text #8b93a0 on #0b0d0f: 6.28:1
- skip link #0a0b0d on lime: 16.60:1
- stat arrow #737c87 on #14171b: 4.25:1 (non-text, needs 3:1)

The other greys in scope were measured between 4.53:1 and 6.8:1.

## Checklist mapping
| Checklist part | How the UI meets it |
|---|---|
| 1 Mindset | Fixes target observed failures. Existing behaviour and stack are kept, and the data layer is untouched. |
| 3 Four lenses | Utility unchanged. Usability and accessibility are improved. Measured with browser checks, not user tests yet. |
| 4 Human factors | 12px minimum text, salience matches meaning, empty states state the next action. |
| 5 Conceptual model | The search box now does what it says on every screen. |
| 6 Norman | Signifiers on clickable cards. No silent no-op controls. |
| 7 Errors | Existing offline handling kept: "connection lost" banner with Retry, plus App's backend checklist. |
| 8 Fitts / Hick | Mobile targets 34–40px. Skip link removes 14 stops. Command palette for experts. |
| 9 Interaction style | Visible nav for novices. Ctrl+K and Alt+1–8 for experts. |
| 10 Forms | Host filter has a persistent `aria-label`. No forms in scope. |
| 11 Platform | Status kept on mobile. Drawer behaves like a modal. |
| 12 IA & navigation | Breadcrumb nav with `aria-current`. Page title per view. Active nav uses `aria-current`. |
| 13 Visual structure | One primary action per screen. Status in words, not only colour. |
| 14 Accessibility | Skip link, focus-visible ring, inert background, `role=status`, decorative icons hidden. |
| 15 States | Loading, empty (with action), error (inline) and offline states present. |
| 16 Nielsen 1–10 | #1 status (title, pill, mobile), #3 Escape, #4 consistency, #8 less duplicate chrome, #9 next steps. |
| 17 Ethics & trust | Read/admin role shown in the sidebar. No data collected by the UI. |

## Hosts screen pass (2026-12-04)
Scope: `src/components/fleet/FleetGridTab.jsx`, new pure helpers in `src/components/fleet/hostList.js` (tested in `tests/hostList.test.js`), the Hosts CSS block at the end of `src/index.css`. The user reported the screen as "too much cluttered".

**Verified:** 44 unit tests (4 new) and a build. Playwright at 1440px and 375px with 5 mocked hosts (online, alerting, stale with a long hostname, offline). Also checked with the user's real host `ali-laptop`. Contrast measured with `contrast.py`.

### Findings
| # | Where | Checklist / Nielsen | Sev | Evidence | Fix |
|---|---|---|---|---|---|
| H1 | Card grid | 9 Visual hierarchy, 11 Gestalt; N8 minimalist | 3 | Each card was 378px tall, with 3 nested box levels (card > metric box > tag box). It also had a decorative sparkline plus a separate CPU bar, and only 3 hosts fit on a 900px screen. Offline cards showed 4 empty boxes full of "—". | The card is now flat: a header (OS, name, address, status), a 2x2 metric grid with no inner boxes, and a footer (alerts, Deactivate). Silent hosts show one sentence instead of empty boxes. Cards are now 203px. |
| H2 | Card header `X` | 4 Norman mapping, 15 Error prevention; N5 | 3 | Deactivate was a round `X`. That reads as "close" or "dismiss", not "stop monitoring this host". | A labelled "Deactivate" text button in the card footer. It is muted, turns red on hover or focus, and still opens the confirmation dialog. Focus returns to it on Escape. |
| H3 | "Add Host" tile and the empty state's "+ Add Host" | 7 Consistency; N4, N8 | 2 | There were three register actions with two names ("Register host", "Add Host"). This is the same problem the user reported on Fleet Overview. | Removed both. The empty-state text points to the single Register host button. The `a` shortcut and the command palette are unchanged. |
| H4 | Filter pills | 6 Hick-Hyman, 16 Accessibility; N8 | 2 | There were 5 overlapping filters ("Needs attention" already includes "Alerts" and "Stale/offline"). There was no `aria-pressed`, so the active filter was shown by colour only. | 4 filters: All, Needs attention, Online, Offline or stale. They have `aria-pressed`, and the active one is also bold. The "Status online first/offline first" sort became "Needs attention first" (offline, then stale, then most alerts). |
| H5 | Card and table row | 16 Accessibility (4.1.2); N4 | 3 | A `role=button` div contained a real `<button>` (nested interactive, 5 instances). Screen readers announced the whole card text as a single button name. | Stretched-target pattern: the host name is the one real button, and its `::after` makes the whole card or row clickable. The card shows a focus ring through `:has(:focus-visible)`. Nested interactives: 0. |
| H6 | Table view | 7 Consistency; N2, N4 | 2 | The table showed raw API words (`reachable`, `unreachable`) while cards said Online/Offline. "Last contact" in one place, "Last seen" in another. 11px text, and the alerts "—" was #6c747e at 3.80:1. | One vocabulary from `hostState()` for both views. "Last reading" with 12px text. "None" instead of "—", at 8.47:1. |
| H7 | Silent hosts | 12 Feedback & states; N1, N9 | 2 | Offline and stale cards gave no reason ("No telemetry signal"). Online hosts with no data yet looked identical to failures. | Specific sentences: "Collector not reachable. Last reading 2h ago." / "Readings are late…" / "Loading latest reading…" / "Could not load the latest reading. Retrying automatically." |
| H8 | Filtered empty state | 15 Recovery; N9 | 2 | "No hosts match your search or active filter" did not say which search or filter. | "No hosts match "zzz" in Offline or stale." plus a Clear filters button. A polite `role=status` line also announces the result count. |
| H9 | 375px | 18 Responsive | 2 | Filters, sort and view toggle took about 180px before the first host. A long hostname widened the grid past the screen, causing horizontal scroll. | The toolbar stacks compactly. The grid uses `minmax(min(300px,100%),1fr)`, and names truncate with a `title`. Targets are at least 32px (36px on mobile). Measured: no horizontal overflow. |
| H10 | Heading | N8 | 1 | The eyebrow "Inventory —— 5 ACTIVE HOSTS" repeated the count shown on the All pill. | Removed it. The description now tells users how to open a host. |

### Changes, in one line each
- `FleetGridTab.jsx` was rewritten around `HostCard`, `HostRow`, `StatusPill` and `AlertSummary`. Polling is unchanged and still lazy per card. Offline hosts no longer poll, because their metrics were never shown.
- The CSS dropped about 420 lines of dead `cyber-*`, `filter-pill-*` and `fleet-host-table-*` rules, including the `!important` overrides. A single "Hosts screen (HCI pass)" block replaces them.

### Contrast (on card #14171b)
| Pair | Ratio |
|---|---|
| Muted text #8b93a0 | 5.80 |
| Secondary #aab3bd | 8.47 |
| Alerts #ff9a9d | 8.87 |
| Stale #f5b041 | 9.56 |
| Online lime | 15.16 |

All of these pass. The coloured pill borders are decorative, because the text and icon carry the meaning.

### Not fixed
- The sparkline (CPU trend) was removed from the cards. It duplicated the CPU value, and Host Overview has the full chart. Bring it back if testers miss the trend.
- An offline host shows the generic OS icon, because its last snapshot is no longer fetched.
- In the mobile table, the Deactivate column is hidden (as before). Deactivate is available in card view.

### Suggested user-test tasks (Hosts)
| Task | Target |
|---|---|
| "Which hosts need attention, and why?" | ≥ 90% correct within 15 s |
| "Stop monitoring backup-nas." | ≥ 90% find it; 0 accidental deactivations |
| "Open db-primary's telemetry." | ≥ 90% first click correct |

## Host Overview pass (2026-12-04)
Scope:
- `src/components/node/OverviewTab.jsx`
- `overview/CpuBox|MemBox|DisksBox|NetBox|ProcBox.jsx`
- `src/components/layout/NodeHeaderNav.jsx`, which is shared by every host screen
- `Chips` and `Box` in `src/components/ui/ui.jsx`
- the "Host Overview (HCI pass)" CSS block

The user reported the screen as cluttered.

**Verified:** 44 unit tests and a build. Playwright at 1440px and 375px against the real host `ali-laptop`. It also covered the process filter, Tree and List modes, and the Terminate dialog: focus starts on Cancel, Escape closes it and focus returns to the button.

### Findings
| # | Where | Checklist / Nielsen | Sev | Evidence | Fix |
|---|---|---|---|---|---|
| O1 | CPU graph, `CpuBox.jsx` | 17 Ethics & trust, 12 Feedback; N1 | 3 | The graph and legend showed a usr/sys/iowait split. `seriesToPoints` returns total `cpu_pct` only, so the code set "sys" to 25% of the total and "iowait" to 0. The legend colours also did not match the drawing (sys was drawn cyan, but the legend showed white). | One honest series with no invented breakdown, plus a text alternative (`role=img`, "CPU use over the last 10m: now 34%, average 13%, peak 62%"). |
| O2 | Page layout | 9 Hierarchy, 11 Gestalt, 18 Responsive | 3 | Memory and Disks were squeezed into half of a 5/11 column. This clipped values ("4.88 GI", "752 MI"), wrapped "/boot/efi 21.1 MB / 628", jammed "Used:Avail:" together, and cut off the process table's Command and Action columns. There was a large empty gap under Network. | Three rows: CPU full width, then Memory, Disks and Network side by side, then Processes full width. Checked: 0 clipped text nodes and 0 horizontal scroll in the process table at 1440px. |
| O3 | Inner boxes and repeated values | N8 minimalist | 2 | There were boxes inside boxes (cores, top apps, network stats). Values appeared twice: memory % on both the header and the bar, disk "Total" twice, and network peak on both the axis and the stats. | Flat columns separated by rules. Each value appears once: "10.3 GB of 16.5 GB used · 6.21 GB available"; "130 GB of 509 GB used · 377 GB free". |
| O4 | Panel numbers 1–5 | 4 Signifiers; N2 | 2 | The btop-style superscript numbers looked like shortcuts, but pressing 1–4 leaves the screen (global view keys). | Removed on this screen. Box corner glyphs are `aria-hidden`. |
| O5 | Host header and toolbar | 7 Consistency; N4 | 2 | The host name appeared 3 times (breadcrumb, toolbar, header). The status was the raw API word `reachable`. The Back button had no accessible name, because it was an SVG with only a `title`. The screen links used `role=tab` without tab panels. | The toolbar reads "Host workspace". The status uses the same Online/Stale/Offline pill as Hosts. The Back button has `aria-label="Back"`. Screen links are a `nav` with `aria-current="page"`. This applies to all 5 host screens. |
| O6 | Network | 6 Hick-Hyman, 18 Responsive | 2 | There were 7+ interface chips, including docker0, veth… and the strip overflowed ("veth3" was cut off). "Interface: wlp0s20f3" was shown even while "all" was selected. | One "Network interface" select listing physical interfaces only. The caption says what is being measured ("All physical interfaces" or "wlp0s20f3 (Wi-Fi)"). The graph has a text alternative. |
| O7 | Colour meaning | 13 Colour; N4 | 2 | Amber was used for "Max", disk Write and iowait, and lime was used for every disk, with no consistent meaning. Axis 0% and max labels were extra bold and lime. | Values are neutral. Colour is kept for usage meters (green→red) and for alerts. Axis labels are uniform. |
| O8 | Process table | 8 Language; N2, N8 | 2 | The labels were jargon: "tree/host" mode, "Tasks: 141/523" (shown or total?), and an "OOM Kills: 0" badge that was always on. The filter used a placeholder as its label ("filter..."). A bordered Terminate button on every row added noise. | "Tree / List" with titles. "532 processes". Out-of-memory kills are shown only when there is at least one, in red with an explanation. A labelled search field. Terminate is quiet until hover or focus, and it still confirms. |
| O9 | Range and mode chips (shared `Chips`) | 16 Accessibility (4.1.2) | 2 | The selected chip was shown by colour only, with no `aria-pressed`. | `aria-pressed` on every chip. |
| O10 | 375px breadcrumb | 18 Responsive | 2 | On host screens the trail "Operations / Hosts / ali-lap… / Host Overv…" ran under the search icon. | On phones the trail shows "Hosts / <page>"; the host name is in the header just below. |
| O11 | Wording | 8 Language | 1 | Mixed casing ("CORES (8)", "I/O ACTIVITY", "Iops") and generic "No data available" everywhere. | Sentence case ("Per core", "Disk activity", "Operations"). Each empty state says what is missing ("Bandwidth needs two readings; it appears after the next refresh."). |

### Not fixed
- **Network graph scale:** the graph has no y-axis scale. Peak values are given as text above it.
- **Process table on phones:** the table still scrolls sideways inside its own frame.
- **Peaks stored in the browser:** disk I/O "peak" is kept in localStorage for each browser, which is the original behaviour. A tooltip now says so. A server-side peak would be more honest.
- **`root` user highlight:** most rows show `root` in amber, so the highlight carries little signal. Changing it is a security product decision.

## All remaining screens pass (2026-12-04/05)
**Scope:** every screen and sub-screen not covered above:
- Host Inventory: six sections and the logs, container-restart and VM-stop dialogs
- Alerts & Events: fleet scope and host scope, with the Detection rules dialog
- Logs: fleet scope and host scope
- Investigations: list, detail, the delete dialog and the pivot lookup drawer
- Network Evidence:
  - the list
  - the seven stage screens
  - the result tabs (flows, connections, sessions, HTTP & files, artifacts, indicators, CVE matches)
  - the attention panel, run summary and snaplen note
  - the re-run and quarantine dialogs
- Settings
- Query Console
- Command palette
- Register host dialog

**Verified:**
- `npm test` (44 pass) and `npm run build` after every screen.
- Playwright against the live backend and the real host `ali-laptop`, at 1440px and 375px.
- Page overflow is 0 px at 375px on every screen listed.

What each flow was checked for:

| Flow | Checked |
|---|---|
| Dialogs: delete investigation, delete threshold, re-run analysis, restart container, register host, detection rules, quarantine, pivot drawer | Where focus starts, that Escape closes the dialog, and that focus returns to the control that opened it |
| Logs | Keyboard expand of a log line |
| Investigations | Keyboard row selection |
| Pivot drawer | Drill-down and "Back to …", using mocked pivot data |
| Query Console | Error path with a mocked HTTP 500 |
| Register host | Empty submit and an invalid name |

Commits:
- `b0cee13` Inventory
- `b4db3f6` Alerts
- `20acdd4` Logs
- `4c3a7e2` Investigations
- `4737f6d` Network Evidence
- `5cfc313` Settings
- `cfc7703` Query Console
- `099faa4` dialogs

### Findings and fixes
| # | Where | Checklist / Nielsen | Sev | Evidence | Fix |
|---|---|---|---|---|---|
| R1 | Network Evidence → Indicators (`IocsTab.jsx`) | 17 Trust, 13 Colour; N1, N2 | 3 | Every indicator without a threat match carried a red "OPEN" badge. The filter labelled "Threats (0)" actually sends `is_allowlisted=false`, so it listed 217 rows. | Result column: Allowlisted / threat-list match (red) / "No match" (neutral). The filters say exactly what the server filters: All, Not allowlisted, Allowlisted, each with a count. Duplicate summary pills and the duplicate "Pivot" column removed. The indicator itself is a real button. |
| R2 | Settings → thresholds (`SettingsTab.jsx`) | 15 Errors, 14.3 Destructive actions; N3, N5 | 3 | Delete ran at once, although it also clears any alert the threshold is raising. | ConfirmDialog with metric and levels, and focus on Cancel. Unsaved edits get Save and Undo, and the row is marked as changed. |
| R3 | Pivot drawer (`PivotForensicDrawer.jsx`) | 15 Errors, 16 Accessibility; N9 | 3 | A failed lookup showed "No direct flows recorded", which is a false negative. `select-none` on the whole drawer blocked copying values. Flows, CVEs and hosts were clickable divs. The close button had no name. Threat level was shown twice, plus a "DEPTH: 1" counter. | Error state with Try again. Text can be selected. Real buttons with "Look up <ip>". The close button is labelled. One plain threat label mapped from the server rules (High risk, Suspicious, Expected, No threat found). "Back to <previous value>". |
| R4 | Register host (`AddNodeModal.jsx`) | 7 Forms, 15 Errors; N9 | 3 | The browser's native "Please fill out this field" bubble was the only validation. A wrong host name pattern gave no reason. | `noValidate`. Inline errors under each field, with `aria-invalid` and `aria-describedby`. Focus goes to the first wrong field. Errors re-check as you type after the first submit. The server error is shown in the dialog. Plain labels ("Host name", "Collector address"). |
| R5 | Alerts & Events (`AlertsTab.jsx`) | 9 Hierarchy, 6 Fitts; N8 | 2 | Filters, scope, Detection rules, STIX, JSON and Acknowledge were all crammed into one box header. Acknowledge appeared far from the checkboxes. | A filter row and a separate actions row. "Host: <name> / All hosts" group. When rows are selected, a bar above the table offers "Acknowledge N" and "Clear selection". Severity in sentence case. The Type column was dropped (the badge already says Anomaly). "Investigation #N" instead of "inv #N". |
| R6 | Host context in the shell (`Layout.jsx`, `App.jsx`) | 10 Navigation; N1 | 2 | Opening Alerts, Logs or Investigations from a host header still showed "Fleet operations workspace" and highlighted the fleet sidebar item. | In host scope the breadcrumb reads "Hosts / ali-laptop / <page>", the toolbar reads "Host workspace", and the Hosts nav item is active. |
| R7 | Logs (`LogsTab.jsx`) | 7 Forms, 9 Hierarchy | 2 | Filter controls overlapped the box title. The inputs used placeholder-only labels. An expanded line still cut the message off with an ellipsis. | Labelled filter row with equal 30px controls and "Reset filters". Pause/Resume next to the live count. The expanded row shows the full message. The `.log-fields` click handler was removed (the row ignores clicks inside the details). |
| R8 | Investigations (`InvestigationsTab.jsx`) | 9 Hierarchy, 8 Language | 2 | The detail opened with 8 fact boxes and a stepper. The summary sat below them. Headings were in capitals ("CONCURRENT ACTIVE ALERTS"). The host was a clickable div. Host names were read from `fleet.nodes`, which does not exist. | Order: summary, result, facts, network evidence, telemetry, other alerts, anomalies, raw JSON, delete. Sentence case. A real host button. `fleet.data.nodes`. Rows set `aria-current`. Table scrolls sideways on phones. |
| R9 | Network Evidence header and list | 10 Navigation, 16 (2.4.6) | 2 | The pipeline page had no h1. The breadcrumb read "INV #3 · Node #1" (no host name). Cards used 11px text and lowercase status. | h1 "Investigation #3 · ali-laptop" with a back link. Host names looked up from the fleet. Cards say "Investigation #N", the host, the trigger and the capture count. |
| R10 | Settings structure | 10 IA, 11 Gestalt | 2 | "Screen refresh" also held the server collection interval and the shortcut switch. "Reload now" duplicated the toolbar Refresh. A giant lime back button. "WARN ≥ / CRIT ≥". The add form used placeholders as labels. | Sections by concern (Alert thresholds, Host collection, Allowlist, Collector status, Server health, This browser) with jump links that move focus. "Warning at / Critical at". A labelled add form. Status words in sentence case. |
| R11 | Query Console (`AgentChatbotTab.jsx`) | 6 Fitts, 15 Errors | 2 | The input sat under a growing list of answers. Errors went to a toast only, and the question was lost from view. | Question first, suggestions under it ("Try"), newest answer on top, and "Clear". Inline `role=alert` error that names the question. The question stays in the box. |
| R12 | Detection rules dialog (`RuleMatrixModal.jsx`) | N8 minimalist, 8 Language | 2 | The same two-sentence description was repeated on all 20 rows. Categories and severities were in capitals. The category filters had no pressed state. | Shared descriptions are shown once above the table. Sentence case, `aria-pressed` and "Fires when". |
| R13 | Command palette (`CommandPalette.jsx`) | 7 Consistency; N4 | 2 | The entries used different names from the sidebar ("Hosts Fleet Grid / Table", "Live Fleet Logs", "Security Investigations", "System Settings"). The placeholder was cut off. "Trigger Telemetry Ingest" was jargon. | Same names as the sidebar. "Type a page, host or action". "Collect all hosts now", with a toast saying when readings appear. |
| R14 | Re-run and quarantine dialogs | 8 Language | 2 | The dialogs used jargon: "Pipeline Baseline: Supersedes…", "#INV-3", an engine marketing name, "Hazard Artifact Quarantine · Frame 02" and "COPY HASH". | The re-run dialog uses the shared ConfirmDialog, styled as non-destructive because earlier runs are kept: "Analyse this capture again?". It lists the capture, investigation and current run. The quarantine dialog reads "Possibly unsafe file", "Handle with care" and "Copy hash". |
| R15 | Form control borders (new classes) | 16 Accessibility (1.4.11) | 2 | Measured: the input border `#30363d` is 1.54:1 on `#101215`. | `#5f6873` (3.32:1, and 3.18:1 on `#14171b`). Invalid fields use `#d0484d` (4.21:1). |
| R16 | Small text | 16 Accessibility | 1 | 11px text in the palette, rule matrix, metric chart, capture stage, analysis select and compact stepper. | Raised to 12px. *Correction (2026-12-05): this check only covered `src/components`; 27 rules in `src/index.css` (the Network Evidence tables, result tabs, search box and record detail) were still 11–11.5px. They were fixed in the test pass below.* |
| R17 | Inventory | see the Inventory notes in the summary | 2 | Mixed state vocabulary. Capabilities listed in a flat grid. Container actions were cut off. | One state vocabulary. Capabilities grouped by "Not available" first. Keyboard-sortable headers (`aria-sort`). Logs dialog with Close focus and pressed states. |

### Static scan after the pass
`ui_scan.py src` reports 3 candidates. All 3 are confirmed false positives:
- **Backdrop `onClick` in the pivot drawer.** This is mouse-only; it is `aria-hidden`, and Escape and the labelled Close button are the keyboard paths.
- **`'Error'` in LogsTab.** This is the label of a severity option.
- **`alert(` in AlertsTab.** The match came from the text "alert(s)", which now reads "alert"/"alerts".

### Not fixed
- **Flows, Sessions, HTTP and Connections tables** keep their existing dense layout. They were already labelled and keyboard-reachable in an earlier pass, and splitting them needs real analysts' task data.
- **Allowlist table on a 375px phone** scrolls sideways inside its own container. The page itself does not overflow.
- **VM stop dialog** was not opened live, because `ali-laptop`'s VM is read-only to the collector. It uses the same ConfirmDialog verified above.

### Suggested user-test tasks
1. "An alert fired on ali-laptop an hour ago. Find what the capture showed and whether any indicator matched a threat list."
   - Target: under 2 minutes.
   - Watch whether the participant reads "No match" as safe.
2. "Raise the CPU warning to 85% without changing the critical level, then undo it."
   - Target: no wrong threshold saved.
3. "Register a new host at 10.0.0.9 behind NAT port 20001."
   - Target: first try. Count validation errors seen.

## Alert thresholds redesign (2026-12-05)
The user reported that the threshold inputs were misaligned ("one box ahead, one behind").

| # | Where | Checklist / Nielsen | Sev | Evidence | Fix |
|---|---|---|---|---|---|
| T1 | Settings → Alert thresholds (`SettingsTab.jsx`) | 11 Gestalt (alignment, common region), 9 Hierarchy; N8 | 2 | Each row was its own CSS grid with `auto` columns. The input positions therefore depended on that row's unit text ("%" vs "connections" vs "packets/s"), so the Warning and Critical boxes started at different x positions on every row. "Warning at" and "Critical at" were also repeated as labels on all 6 rows. | One `<table>` with fixed columns: Threshold, Warning at, Critical at, Unit, actions. The headers appear once. Numbers are right-aligned with tabular figures. The add form is the table's last row, so its fields line up under the same columns (inputs use `form="th-add-form"`). On phones each row stacks, with a fixed 84px unit column. |
| T2 | Add threshold | 15 Errors; N9 | 2 | Validation went to a toast only. On phones the toast covered the rows. | An inline `role=alert` line under the add row names exactly what is missing ("give it a name and a metric") or what is wrong (warning above critical). Server errors use the same line. |

**Verified in Playwright:**
- At 1440px, every row (6 thresholds and the add row) has its Warning input at x=860 and its Critical input at x=980.
- At 375px, every row has its inputs at x=29 and x=140, each 102px wide, with page overflow 0.
- Editing a value shows "Not saved yet" with Save and Undo, and Undo restores the value.
- Tab order is warning, critical, then the row action.
- Both inline errors were triggered: missing fields, and warning above critical.
- Inputs keep the 3:1 border (`#5f6873`).

## Test pass: whole UI (2026-12-05)
**What was run:**
- **Unit tests:** `npm test`. 48 pass, including 4 new tests in `tests/thresholdRules.test.js`.
- **Build:** `npm run build`.
- **Static scan of all 79 source files with `@babel/parser`.** It looked for names used without a declaration (runtime `ReferenceError`), imports never used, and hooks called after an early return or inside a condition.
- **Playwright sweep against the live backend.** It covered every sidebar screen, the five host screens, all six Inventory sections, and Investigations detail. For Network Evidence it covered 2 investigations × 7 stages, every result tab, and all 13 "View" links. It also tried hand-typed bad evidence routes and the command palette. Console errors, page errors and 4xx/5xx API responses were recorded: there were **0**.

**Results of the static scan:**
- No undefined names. The single hit, `__PALANTIR_UI_ROLE__`, is injected by `vite.config.js`.
- No hook-order problems. The 2 hits are `return usePolling(…)`.
- 11 unused imports, removed.

| # | Where | Problem found | Fix | Verified |
|---|---|---|---|---|
| X1 | Settings → Add a threshold | Inputs carry `min={0}` and the form had no `noValidate`. A negative level was stopped by the browser's own popup, so the inline message never appeared. Names the server rejects (under 3 characters, or a leading `_`) only failed at the server, which then showed its regex text. | `noValidate`. A shared pure function, `newThresholdProblem` / `levelProblem` in `settings/thresholdRules.js`, mirrors `ThresholdCreateRequest` (name length and pattern, 0 to 10,000,000, warning ≤ critical). Saving an edited row uses the same function. | Unit tests. In the browser, "-5" shows "Levels cannot be negative." and 9 above 2 shows the order message. 0 write requests were sent. |
| X2 | Settings → collection interval | Same native popup for values outside 10–120, which bypassed the app's own message. | `noValidate`. The existing check shows its message. | Entering "5" shows "…from 10 to 120 seconds". |
| X3 | Every toast (`ui.jsx` `Toast`) | The toast had no live region and unmounted when empty, so screen readers announced no toast message (saved, deleted, errors). | An always-mounted `role=status aria-live=polite` wrapper. | DOM check. No screen reader was used. |
| X4 | Network Evidence result tabs (`ResultStage.jsx`) | `role=tablist`/`role=tab` without tab panels, `aria-controls` or arrow-key support: an incomplete ARIA pattern. | A labelled group of toggle buttons with `aria-pressed`, the same as the other chip groups. | `aria-pressed` follows the selection, and switching still works. |
| X5 | Network Evidence tables, tabs and search (`index.css`) | 27 rules were still 11–11.5px. | 12px. | Computed font size is 12px. Overflow at 375px is 0. |

**Not fixed:**
- **Hand-typed route `#/evidence/3/36/rebuild/<anything>`** opens the list page instead of the investigation. The app never builds such a link, and the parser lives in `src/lib/analysis.js`, which is out of scope for the redesign.
- **A route to a capture that does not exist** shows the capture chooser without saying the capture was missing.

## Not fixed (and why)
- **Populated states not walked in the browser.** The fleet had 0 hosts, and registering one would change the user's database. Recheck after registering the local collector (`http://127.0.0.1:20000`). Watch in particular whether the focus ring on host, event and CPU rows is clipped by `.fleet-panel { overflow: hidden }`.
- **Event rows open the whole feed, not the clicked event.** This needs a per-event route, which is a product decision.
- **Clock ticks every second in the top bar.** It is low value and re-renders the shell each second. Whether to keep it is a product decision.
- **Out of scope, found on the way:**
  - ~~Hosts screen: `.fleet-host-table-alerts` contrast 3.80:1.~~ Fixed in the Hosts pass below.
  - Logs screen: the filter controls overlap the "System logs" title at 1440px.
- **Between 641px and 900px the sidebar is always icon-only, with no expand toggle.** This is a responsive rule, not the user's choice. Labels are available through tooltips and `aria-label`. Revisit if testers on tablets miss the labels.
- **Alt+1–8 shortcuts are only discoverable through hover tooltips.** The command palette (Ctrl+K, shown in the top bar) covers the same jumps.

## Still to do (needs people, not code)
1. **Formative user test** with 5–7 representative users (classmates acting as SOC analysts), using think-aloud. Suggested tasks:
   - "Is the monitoring pipeline healthy right now?"
   - "Which host uses the most CPU?"
   - "Register a new host."
   - "Open the newest critical alert."
   - "On a phone, find out if any host is unreachable."
2. **Heuristic evaluation** by 3–5 evaluators (Nielsen's 10, severity 1–4).
3. **Real screen-reader pass** (NVDA or Orca on Linux), logged as Location / Method / Effect / Action / Status. Check especially the health pill announcement and the stat card names.
4. **Measurable requirements:**
   - ≥ 90% answer "is the pipeline healthy?" correctly within 10 s
   - ≥ 90% register a host unassisted
   - mean post-task rating ≥ 4/5
   - 0 keyboard traps
5. **A second evidence-based iteration** based on 1–3.
