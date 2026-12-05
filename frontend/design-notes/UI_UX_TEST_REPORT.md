# PALANTIR: UI test report

Run against the local stack on branch `telemetery_immproved_ui`, with live data, after the last change.

## 1. Command results

| Check | Result |
|---|---|
| `cd frontend && npm test` | exit 0, 35 passed, 0 failed (rerun after the host-icon and card network-speed fixes; the output below is from the earlier 33-test run) |
| `cd frontend && npm run build` | exit 0, no warnings (output below) |
| Backend `pytest` (separate test database) | 199 passed, 1 skipped |
| Collector `pytest` | 59 passed (7 library deprecation warnings) |
| Shell syntax, port-safety script, `docker compose config`, `git diff --check` | passed |

## 2. Screen sizes (automated, read-only)

Every request other than GET was blocked; the run recorded 0 attempts. "Before" is the same method before this round's changes.

| Measure (10 screens) | 1920×1080 before → after | 1440×900 before → after | 768×1024 before → after | 390×844 before → after |
|---|---|---|---|---|
| Text below 4.5:1 contrast | 256 → 0 | 258 → 0 | 218 → 0 | 220 → 0 |
| Text below 11px | 935 → 0 | 935 → 0 | 875 → 0 | 860 → 0 |
| Controls without a name | 10 → 0 | 10 → 0 | 90 → 0 | 90 → 0 |
| Targets under 24×24px | 189 → 0 | 189 → 0 | 189 → 0 | 180 → 0 |
| Clicks the keyboard cannot reach | 301 → 0 | 301 → 0 | 301 → 0 | 301 → 0 |
| Page scrolls sideways (px) | 0 → 0 | 0 → 0 | 0 → 0 | 0 → 0 |
| Console errors and React warnings, failed API calls | 0 → 0 | 0 → 0 | 0 → 0 | 0 → 0 |

Two further checks were added after screenshots showed layout damage that the first measures missed. Final result: **0 clipped controls and 0 pieces of text cut off at the right edge** in all 40 runs. They have no "before" figure.

At **320px** wide (WCAG 1.4.10), all 10 screens had no page scroll, no cut-off text and no clipped control. All 21 visible form fields had borders of at least 3:1 (1.4.11, form fields only).

Screenshots were reviewed at all four sizes. Defects found that way and fixed: squashed Network Evidence rows and crowded host tabs (both caused by this round), a Host Overview wider than the phone, clipped inventory tabs, panel toolbars covering tables (present before), and no way to open the command palette on a phone (caused by this round).

## 3. Keyboard

Tab stops with a visible focus indicator, first 25 per screen:

| Screen | Visible focus |
|---|---|
| fleet-overview | 25 of 25 |
| fleet | 25 of 25 |
| events | 25 of 25 |
| logs | 25 of 25 |
| investigations | 25 of 25 |
| pcap | 25 of 25 |
| agent | 24 of 24 |
| settings | 25 of 25 |
| overview | 25 of 25 |
| inventory | 25 of 25 |

## 4. Flows driven in the browser

Write requests were intercepted. The allowlist add and remove were answered inside the browser, so they check the UI only; the server side is covered by backend tests. The one query-console question was allowed through because that route only reads.

```
PASS rules: real count, no invented rules 12
PASS rules: Tab stays inside 
PASS rules: Esc closes and focus returns 
PASS events: no checkbox on anomaly rows 
PASS delete: asks for the real host, not web-01 Arch
PASS delete: disabled until typed 
PASS delete: wrong name stays disabled 
PASS delete: right name enables 
PASS delete: Tab stays inside 
PASS delete: Esc cancels 
PASS terminate: names process and PID, Cancel focused first 
PASS terminate: nothing sent on cancel 
PASS restart: no invented values Restart container palantir-backend? Host My-System Container palantir-backend ID b2a622c168eb Runtime docker State runni
SKIP vm stop: no running VM on this host
PASS settings: disk threshold locked and explained 
PASS settings: CPU threshold editable for admin 
PASS settings: allowlist loads 
PASS allowlist: entry appears after adding 
PASS allowlist: removal needs a second step 
PASS allowlist: entry removed 
PASS online: no banner 
PASS offline: header says OFFLINE, never SYSTEMS NORMAL LATEST DATA 19s ago OFFLINE 04:28:22 • Tue 01/12
PASS offline: sidebar does not claim healthy 
PASS retry: banner clears when the server answers 
PASS Alt+1..8 open the screens in order Fleet Overview|Hosts|Alerts & Events|Logs|Investigations|Network Evidence|Query Console|Settings
PASS palette: Tab stays inside 
PASS "/" opens the palette 
PASS host filter box can be typed in 
PASS log row opens from the keyboard 
PASS investigation JSON export downloads 
PASS console: an unmatched question says so 
PASS phone: search button opens the command palette 
PASS phone: navigation buttons have names 
write requests intercepted: []
page errors: []
TOTAL 32 passed, 0 failed
```

## 5. Zoom, text spacing, dialogs and a second browser

| Check | Chromium | Firefox |
|---|---|---|
| Ten screens, four sizes: contrast, text size, names, targets, keyboard-only clicks | all 0 | all 0 |
| Browser flows in section 4 | 32 of 32 | 32 of 32 |
| 200% zoom (720×450 CSS pixels): page scroll, cut-off text, clipped controls, contrast, text size, targets | all 0 | all 0 |
| WCAG 1.4.12 text spacing: page scroll, cut-off text, clipped controls | all 0 | all 0 |
| 12 dialogs and drawers, at laptop and phone size: contrast, text size, names, targets, fits the screen, focus inside, Esc closes | 24 of 24 | 24 of 24 |

The dialogs: rules, command palette, register host, deactivate host, delete investigation, terminate process, restart container, stop container, container logs, indicator drawer, re-run analysis, file download warning. They were opened and cancelled; no write request was attempted.

Found by these checks and fixed: the command palette's search box had no name, a faint separator in the drawer, cut-off text in the re-run dialog on a phone, and an unnamed status filter on Investigations. The first audit had missed that filter because it counted a list's options as its name.

## 5b. VM dialogs with a stand-in VM

The VM existed only in the browser, and every action request was recorded and aborted, so no hypervisor was contacted. In Chromium and Firefox, at 1440×900 and 390×844 (4 runs), both stop and restart: showed only reported values ("Memory in use: not reported"), described the normal request as not forced, kept Tab inside, sent nothing on Esc, warned about the forced option, and on confirmation sent the expected request with `force=true`. No page errors. The normal (unforced) confirmation was not clicked.

## 5a. Not tested

- **Screen readers** (NVDA, Orca, VoiceOver): none was used. This needs a person. Names, roles and focus order were checked automatically only.
- **Safari / WebKit:** it could not start because system libraries are missing on this machine.
- **VM stop and restart on a real VM:** this host has none. The dialogs were tested separately (section 5b).
- **Real destructive actions:** no process, container, VM or investigation was changed from the browser.
- **Contrast** is computed from CSS colours; gradients, images and chart (SVG) text are not read. Non-text contrast was checked for form fields only, not button outlines, icons, charts or status dots. Decorative panel borders are below 3:1.
- **Many WCAG 2.2 AA criteria need human judgement** (for example meaningful link text, error wording, focus order making sense). **Full WCAG 2.2 AA conformance is therefore not claimed.**

## 6. `npm test` output

```
npm notice run palantir-frontend@0.2.0 test
npm notice run node --test
✔ Tab wraps inside a dialog and otherwise moves normally (6.69646ms)
✔ Alt plus a number opens a screen, and nothing else does (0.425804ms)
✔ old data after a failed refresh is reported as a lost connection (0.233621ms)
✔ confirmation dialogs never fill in values the host did not report (1.182849ms)
✔ deleting asks for the real host name, or the investigation number (0.243052ms)
✔ only unacknowledged alerts can be selected, never anomalies with the same id (0.244951ms)
✔ thresholds are locked when unused or when the role cannot change them (0.295249ms)
✔ missing or unknown console results are never shown as healthy (0.203059ms)
✔ keyboard activation ignores keys pressed on controls inside the element (0.392362ms)
✔ the operating system comes only from what the host reported (0.673237ms)
✔ pickInvestigation prefers capture evidence and keeps a valid selection (1.812783ms)
✔ pipeline steps only report measured durations (0.465827ms)
✔ a rolled back run marks the failing step (1.10278ms)
✔ artifact labels and status describe the stored record (0.341624ms)
✔ capped results are spelled out and complete results say nothing (0.26253ms)
✔ investigations are found by number or host (0.483866ms)
✔ a cut capture is explained first with how to fix it, and files are not claimed (21.044853ms)
✔ old runs ask for a re-run and unfinished runs report nothing (0.420557ms)
✔ short durations stay readable and ports get a hint (0.486116ms)
✔ unchecked indicators are never reported as clean (0.941297ms)
✔ the risk reason only cites factors that scored, and sessions list every state (0.664109ms)
✔ file check results never present an unchecked file as clean (1.336113ms)
✔ a trimmed capture says what was cut and a complete one says nothing (0.599048ms)
✔ host history reports what is really kept and warns when space cut it short (0.604133ms)
✔ timeline offsets read as before, after or at the alert (0.288226ms)
✔ system summary reads typed collector fields and leaves absent metrics unavailable (1.947068ms)
✔ network history derives physical-interface bandwidth from full snapshots (2.957941ms)
✔ getSeries calls the telemetry series route with source, kind, time window, and limit (61.390088ms)
✔ active alerts use the node alert endpoint and preserve its array response (1.327905ms)
✔ fleet and operational summaries use their existing backend routes (1.296111ms)
✔ manual telemetry ingest queues the admin fleet refresh endpoint (2.347908ms)
✔ fleet telemetry and investigation analysis use their persisted API routes (2.277693ms)
✔ PCAP status, manual snapshots, retries, and downloads use authorized API routes (2.247234ms)
ℹ tests 33
ℹ suites 0
ℹ pass 33
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 220.131957
```

## 7. `npm run build` output

```
vite v5.4.21 building for production...
transforming...
✓ 1621 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   1.09 kB │ gzip:  0.56 kB
dist/assets/index-BJLV_MCN.css   84.58 kB │ gzip: 17.08 kB
dist/assets/charts-nf7bT_Uh.js  140.87 kB │ gzip: 45.24 kB
dist/assets/index-DOWpfLAi.js   351.86 kB │ gzip: 91.74 kB
✓ built in 9.71s
```
