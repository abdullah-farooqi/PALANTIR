# Design evidence

Working material for the Network Evidence redesign. The images in this folder are git-ignored and live only on this machine; only this README is tracked. Product truth is in `PRODUCT.md` and the visual system in `DESIGN.md`, both at the repo root. This folder holds only images and notes; nothing under `frontend/` imports from it.

## before/

Screenshots of the UI as it was before the redesign (live data, Vite dev server, 2026-12-11). Kept so every critique finding can be checked against a picture.

| File | What it shows |
|---|---|
| `fleet-overview-1440.png` | Fleet overview, 1440 wide |
| `evidence-overview-1440.png`, `evidence-overview-390.png` | Network Evidence Overview at desktop and phone width |
| `evidence-captures.png` | Captures tab: collector card and pipeline tracker |
| `evidence-traffic.png`, `evidence-artifacts.png` | Traffic and the 15-chip artifact filter |
| `evidence-detections.png`, `evidence-timeline.png` | Detections (worst last, dead rows) and Timeline |
| `evidence-unreachable-captures.png` | Unreachable host: "checking" forever, green ticks under "Failed" |

## references/

Real-world products studied for patterns. Third-party screenshots, kept for internal design reference only, not shipped.

### Security Onion (PCAP viewer)
Source: https://docs.securityonion.net/en/2.4/pcap.html (images `62_pcap.png`, `65_pcap_details.png`).
Files: `securityonion-pcap.png`, `securityonion-pcap-details.png`.

Patterns taken:
- **Stream context header.** One strip names what you are looking at (stream id, sensor, `src:port`, `dst:port`) above every view of it. It answers "which conversation is this?" before any data.
- **One toolbar, three views of the same data.** Packet list, HEX and ASCII are toggles on one record, not separate pages.
- **TCP flag chips** (SYN, SYN ACK, PSH ACK) in the packet table; flag state is scannable without reading text.
- **Reassembled stream with direction.** Client-to-server and server-to-client payload are visually distinct blocks (blue and red edge), with the HTTP headers readable at the top. Addresses critique finding F17 (sessions are metadata only today).
- **Download in the toolbar** for the raw capture of that stream.

Not taken: the icon-only toolbar (labels are required here), the wide-open table padding (we are denser), and pagination by page number (we keep cursor paging with a total).

### Reviewed and not usable
- **Arkime demo** (demo.arkime.com): requires sign-in, so it was not used.
- **Grafana Play** (play.grafana.org): dashboards failed to load reliably during the session.

## after/

Screenshots taken from the live dev server after the changes (host 3 has rich data; host 5 is unreachable on purpose).

| File | What it shows |
|---|---|
| `strip-overview-1440.png`, `strip-captures-1440.png` | The analysis pipeline strip, pinned under the host header on every tab |
| `captures-instruments-1440.png` | Rolling buffer instrument row: interface, filter, window, disk, files, dropped, clock, snapshots |
| `captures-unreachable-1440.png` | Unreachable host: says so, instead of "checking" forever |
| `web-protocols-1440.png` | Web & files split into five views; DNS, TLS & SSH with its own four filters |
| `detections-1440.png` | Detections: worst first, count in the tab, detail panel on select |
| `iocs-allowlist-1440.png`, `iocs-threats-default-1440.png` | Indicators opening on Threats; per-row allowlist with a confirmation naming the target |
| `session-stream-1440.png` | Reassembled stream: Client sent / Server sent, Text and Hex |
| `filter-confirm.png` | Capture filter: confirmation names the host and the filter |
| `captures-820.png`, `captures-390.png` | Tablet and phone widths: no sideways page scroll, top bar keeps status visible |

## What the pass did not do

- **Per-step retry.** A failed run is rolled back and its partial rows are deleted (`rollback_run`), so there is nothing to resume from. The strip now says so and offers a retry from the first step.
- **Nested cards.** The rendered-page detector still reports three "card inside card" cases on the Captures tab; I could not tie them to specific elements, so they remain.
- **Not redesigned from scratch.** The other screens were corrected, not re-laid-out: Inventory, System, the per-host Alerts tab, the Pivot drawer, the Add-host modal and the command palette only got the shared fixes (12px text, status colours, panel titles, top bar). The Logs and Events tables still use fixed-height scroll panels.

## Capture filter

The Captures tab can set a BPF filter on a host. The collector checks it with tcpdump, saves it (`pcap-settings.json`), and applies it from the next segment, combined with PALANTIR's own exclusion. A collector that predates the route answers "too old to change the capture filter" and nothing is changed. Collectors must be updated and restarted before the control works.

## Other screens (second pass)

`before/` and `after/` hold matching shots of Fleet Overview, Hosts, Alerts & Events, Logs, Investigations, Query Console and Settings.

- **Panel titles** are a real row (title, filters, status) instead of text laid over the border, which hid "System logs" and the live counter. The decorative panel numbers are gone.
- **Lime is for brand and action only.** `--green` stays lime; healthy, complete and recovered states use `--ok` (#4CC38A).
- **Honesty fixes:** Investigations showed "#3" instead of the host name (it read the wrong field); the Query Console silently answered about the first host and labelled it, now it says "all hosts" unless one is named and states risk as "79 of 100".
- **Settings:** deleting a threshold now asks first and says it clears the alerts it raised.
- **Query Console:** question box and presets sit above the results; newest answer first.
- **Hosts:** an unreachable host shows one line ("No telemetry. Last seen 2d ago") instead of an empty graph and four dash tiles.
