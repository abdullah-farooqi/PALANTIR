# PALANTIR: UI/UX fixes log

One row per finding in `UI_UX_AUDIT.md`. Line numbers point at the finished code. "flow" and "audit" refer to the browser runs in `UI_UX_TEST_REPORT.md`; `test_ui_truth` is `backend/tests/test_ui_truth.py`; unit tests are `frontend/tests/a11y.test.js`.

| ID | Defect | Principle | Where | What changed | Verified by |
|---|---|---|---|---|---|
| F-01 | Invented detection rules | 2 Match the real world | `backend/api/v1/events.py:162` | Rules come from stored thresholds, anomaly measures and built-in signatures | test_ui_truth: rules follow thresholds; flow: rules |
| F-02 | "312 rules loaded" | 1 Visibility of status | `frontend/src/components/RuleMatrixModal.jsx:65`<br>`frontend/src/components/AlertsTab.jsx:286` | Count comes from the response | flow: rules |
| F-03 | Acknowledge stored nothing | 1 Visibility of status | `backend/api/v1/events.py:216`<br>`sql/migrations/20261201_add_alert_acknowledged.sql:2` | Stored, returned in the feed, counts real alerts only | test_ui_truth: acknowledge |
| F-04 | Selection mixed alert and anomaly ids | 5 Error prevention | `frontend/src/lib/a11y.js:57`<br>`frontend/src/components/AlertsTab.jsx:421` | Only unacknowledged alerts can be selected | unit test; flow: no anomaly checkbox |
| F-05 | Unused disk threshold presented as live | 2 Match the real world | `backend/api/v1/settings.py:29`<br>`frontend/src/lib/a11y.js:62` | Locked with the reason. Disk alerting itself is not implemented | test; flow: disk locked |
| F-06 | Wrong refresh explanation | 10 Help | `frontend/src/components/SettingsTab.jsx:344` | Text states what the setting does | screenshot |
| F-07 / S-01 | "Systems normal" while offline | 1 Visibility of status; 9 Recovery | `frontend/src/lib/a11y.js:20`<br>`frontend/src/components/Layout.jsx:174` | OFFLINE state, banner with data time and retry | flows: offline, retry; offline pass on 9 screens |
| F-08 | Restart dialog invented data | 2 Match the real world; 5 Error prevention | `frontend/src/components/ContainerRestartModal.jsx:3`<br>`frontend/src/lib/a11y.js:29` | Only reported fields; others say "not reported" | unit test; flow: restart |
| F-09 | VM stop dialog invented data and behaviour | 2; 5 | `frontend/src/components/VmStopModal.jsx:30` | Describes the shutdown request the collector sends | unit test; stand-in VM dialog runs (report 5b) |
| F-10 | Delete asked for `web-01` for every host | 5 Error prevention | `frontend/src/components/DeleteInvestigationModal.jsx:11`<br>`frontend/src/components/InvestigationsTab.jsx:583` | Asks for the real host, or "delete <id>" | unit test; 6 delete flows |
| F-11 | Assumed states after actions, killed processes hidden | 1 Visibility of status | `frontend/src/components/InventoryTab.jsx:999`<br>`frontend/src/components/OverviewTab.jsx:1191` | Table shows only collected data; messages say what was accepted | build; code search shows no override state |
| F-12 / F-13 | Console showed OK with no data; answered for another host | 1; 9 | `backend/api/v1/copilot.py:142`<br>`frontend/src/lib/a11y.js:77` | NO_DATA, NO_HITS, NOT_ANSWERED; unknown host is a 404 | test_ui_truth: console; flow |
| F-14 | "Execution Confirmation · Frame 01" | 8 Minimalist design | `frontend/src/components/analysis/ReRunAnalysisModal.jsx:66` | Removed | build |
| F-15 | Invalid STIX 2.1 | 4 Standards | `backend/api/v1/events.py:236` | UUID ids, created/modified, object_refs | test_ui_truth: STIX object rules (not run through an official STIX validator) |
| M-01 | Allowlist had no UI, and its list route returned 422 | 7 Flexibility | `frontend/src/components/AllowlistPanel.jsx:19`<br>`backend/api/v1/investigations.py:1399` | Settings panel; route order fixed | test_ui_truth: allowlist; flows |
| M-02 | No JSON export | 7 | `frontend/src/components/InvestigationAnalysis.jsx:425` | Button added | flow: download |
| M-03 | VM force stop unreachable | 3 User control | `frontend/src/components/VmStopModal.jsx:31` | Option in the stop dialog with its consequence | stand-in VM dialog runs (report 5b) |
| M-04 | Read role could change thresholds; inverted levels accepted | 5 Error prevention | `backend/api/v1/settings.py:66` | Admin only; 422 if warning > critical | test_ui_truth: thresholds |
| A-01 | Low contrast text | WCAG 1.4.3 | `frontend/src/index.css:19` | Faint text colours replaced | audit: 0 |
| A-02 | Text below 11px | Readability | `frontend/src/index.css:1026` | 11px minimum | audit: 0 |
| A-03 | Unnamed controls | WCAG 4.1.2 | `frontend/src/components/Layout.jsx:107` | Names on navigation, filters, thresholds | audit: 0 |
| A-04 | Keyboard could not reach rows and values | WCAG 2.1.1 | `frontend/src/lib/a11y.js:90`<br>`frontend/src/components/ui.jsx:299` | Focusable controls; rows keep table meaning | audit: 0; flows: log row, terminate |
| A-05 | Dialogs lost focus | WCAG 2.4.3, 2.1.2 | `frontend/src/hooks/useDialog.js:12`<br>`frontend/src/components/ConfirmDialog.jsx:6` | One behaviour on every dialog and drawer | unit test; flows: trap, Esc, return |
| A-06 | No Alt+1..9; single-key shortcuts could not be switched off; search box could not be typed in | WCAG 2.1.4; 7 | `frontend/src/lib/a11y.js:13`<br>`frontend/src/components/SettingsTab.jsx:389` | Shortcuts, off switch, plain filter box | unit test; flows: keyboard |
| A-07 | Screens without a heading | WCAG 1.3.1 | `frontend/src/components/Layout.jsx:172` | One h1 per screen | audit |
| A-08 | Small targets | WCAG 2.5.8 | `frontend/src/index.css:1337` | 24px minimum for small control types | audit: 0 |
| A-09 | Form field edges hard to see (found while testing) | WCAG 1.4.11 | `frontend/src/index.css:1376` | Field borders at least 3:1 | 320px/edge check: 0 of 21 below |
| R-01 | Phone: toolbars covered tables; panels wider than the screen | WCAG 1.4.10 | `frontend/src/index.css:1361` | Toolbars and long titles wrap | clipped 0, cut off 0; screenshots; 320px |
| F-16 | Hosts page guessed the Linux distribution from the hostname (`search-01` shown as Arch) | 2 Match the real world | `frontend/src/lib/a11y.js:108` | The reported os-release, otherwise the OS type saved at registration, otherwise "Linux OS"; never the hostname. The first version of this fix also dropped the saved type and showed default icons on every host: the card summary had never passed os-release through. Both corrected; all 7 icons checked in the browser | unit test |
| F-17 | "1 health check needs attention" when none had failed | 1 Visibility of status | `frontend/src/components/Layout.jsx:69` | Counts only real failures | build |
| F-18 | Made-up fallbacks: OS "linux", user "user", file "capture.pcap", source "HTTP stream extraction" | 2 Match the real world | `frontend/src/components/CommandPalette.jsx:60`<br>`frontend/src/components/analysis/ArtifactQuarantineModal.jsx:27` | Say that the value was not reported or recorded | code search; build |
| A-10 | Unnamed search box and status filter; faint drawer separator; re-run dialog cut off on phones | WCAG 4.1.2, 1.4.3, 1.4.10 | `frontend/src/components/CommandPalette.jsx:110`<br>`frontend/src/components/InvestigationsTab.jsx:348` | Names added; dialog wraps and scrolls | dialog checks 24 of 24; audit: 0 |
| S-02 | Polling in hidden tabs | Efficiency | `frontend/src/hooks/usePolling.js:48` | Pauses and catches up (shared polling hook only) | build; not measured in a browser |

## Components named in the brief

| Component | State |
|---|---|
| `PcapTab.jsx` | Already listed only investigations with captures and searched all of them (earlier work on this branch). Rechecked; its phone layout was verified. |
| `InvestigationAnalysis.jsx` | The Suricata/Zeek labels and synthetic durations were already gone. Added JSON export, keyboard access and the allowlist pointer. Artifact downloads were already linked. |
| `NetworkEvidence.jsx` | Shows queued, uploading, retry and failed states from the server. **No byte-level progress bar:** the server does not report transfer progress, and a simulated bar would break the no-fake-data rule. |
| `AgentChatbotTab.jsx` | Had no simulated delays. Added honest result badges; removed the `Alt+1..4` handler that clashed with navigation. |

## Open items

1. **Test leftovers in the live allowlist:** 43 entries described "Verified partner organization", created by backend tests before they got their own database. Allowlisted indicators do not count toward risk. They were **not deleted**; remove them in Settings if you agree.
2. **Disk alerts** are not implemented; the threshold is shown as not checked.
3. **Security, still open:** a holder of the shared agent token can redirect a host's collector address through the heartbeat and receive the token.
4. On tablets, long log messages wrap into a narrow column (present before).
5. Most components still style themselves with inline values; moving them to the tokens is not done.
6. `AnomaliesTab.jsx` is not imported anywhere.

## Fixed after the audit rounds

- **Card and chart network speed came and went** (present before this work): the server often stores one cached collector reading twice (45 of 119 consecutive pairs in two hours), and two identical readings give no speed. `frontend/src/lib/metrics.js` now ignores repeats and the Hosts cards fetch 5 samples. Verified: unit test; 32 of 32 online-card readings showed a speed over 3 minutes.
