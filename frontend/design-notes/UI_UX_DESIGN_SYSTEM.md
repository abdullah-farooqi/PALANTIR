# PALANTIR: UI design system

A dark instrument panel for people triaging incidents, often at night. The brief fixes the palette, and the product already had these tokens in `frontend/tailwind.config.js` and `src/index.css`, so this document keeps them and states the rules the screens must follow. One lime accent marks what you can act on. Colour otherwise means status, and is never the only signal: status always has a word as well.

## Colour

| Token | Value | Use | Contrast on `#14171B` |
| --- | --- | --- | --- |
| canvas `--color-ink` | `#0A0B0D` | page | – |
| surface `--color-surface` | `#14171B` | panels, dialogs | – |
| raised `--color-surface-raised` | `#1B1F24` | headers, hover | – |
| border `--color-border` | `#262B32` | hairlines (decoration only) | 1.3:1, never the only mark of a control's state |
| text `--color-text-primary` | `#E8EAED` | body | 14.9:1 |
| muted `--color-text-muted` | `#8B93A0` | secondary text, **the dimmest text colour allowed** | 5.8:1 |
| accent `--color-lime` | `#C6FF00` | primary action, selection, focus ring | 15.2:1 |
| ok | `#39E569` | healthy, complete | 10.8:1 |
| warning | `#FBBF24` | warning, stale, partial | 10.8:1 |
| critical text | `#F87171` | errors, critical, destructive text | 6.5:1 |
| critical fill | `#E5484D` | destructive button fill with `#0A0B0D` text | 5.0:1 |
| info | `#60A5FA` | links, network | 7.1:1 |

Retired as text colours because they fail 4.5:1 or sit at the limit on the raised surfaces: `#656C77`, `#6B7A6F`, `#728C78`, `#68846E`, `#556C5A`, `#527A5A`, `#64748B`, `#475569`. They are replaced by `#8B93A0`.

## Type

The brief asks for Inter or another sans-serif for labels. The product already loads **Space Grotesk**, so it stays; JetBrains Mono carries addresses, ports, hashes, PIDs, commands and times.

| Step | Size | Use |
| --- | --- | --- |
| meta | 11px | smallest text allowed anywhere: table meta, badges |
| body | 12–13px | tables, controls, help text |
| section | 14px, 600–700 | panel titles |
| page | 18–24px, 700 | one `h1` per screen |

Numbers use tabular figures (the mono family). Sentence case for new labels. No text below 11px, including chart labels set in CSS.

## Spacing and shape

4px grid; 8px inside a group, 14px between panels; 12–16px panel padding. Radius 4px for controls (`rounded-instrument`), up to 8px for panels. No new shadows or gradients.

## Components

| Component | Rules |
| --- | --- |
| Button | at least 24×24px (36px high for primary row actions). Destructive: critical fill or critical outline, and the verb names the action ("Delete investigation"). |
| Dialog | uses `hooks/useDialog.js`: focus moves in, Tab stays inside, Esc closes, focus returns to the opener. `role="dialog"`, `aria-modal`, an accessible name. Clicking outside never confirms. |
| Destructive confirmation | two steps; names the exact target and host; states only what the server and collector really do; shows only data the host reported ("not reported" otherwise). Admin role required by the server. |
| Status | a word plus a colour. Unknown is its own state and is never shown as healthy or zero. |
| Loading / empty / error / offline | spinner with a sentence; empty states say what produces data; errors say what failed and offer retry. Offline keeps the last data, labelled with its age, under a banner. |
| Table | real `<table>`; row actions are buttons inside a cell, so the keyboard reaches them; long values wrap or clamp with the full value in `title`. |
| Badge | 11px minimum, meaning in text. No decorative badges. |

## Keyboard

`Alt+1`…`Alt+8` open the screens in sidebar order, `Alt+9` and `Ctrl+K` open the command palette, `/` focuses search, `Esc` closes the top dialog or drawer. Focus ring: 2px lime outline with `:focus-visible`.

## Motion

Only in response to an action or while something is really loading. `prefers-reduced-motion` turns it off (already in `index.css`).

## Design tools

Figma and Google Stitch were requested. Neither was connected in this session (Figma needs sign-in; no Stitch server or project is configured), so nothing was created in or uploaded to either. Uploading the screens would also send real host names, process command lines and addresses to an outside service, which needs your explicit approval. These tokens live in the repository, which stays the source of truth. The React Native conversion does not apply: this is a web app.
