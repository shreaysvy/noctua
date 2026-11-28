---
name: "NOCTUA â€” Night-Watch SRE Design System"
description: "Calm, high-rigor dark-first design system for Noctua, an autonomous Kubernetes incident-response agent built around safe autonomy."
---

## Overview

Noctua ("the on-call agent you can walk away from") is an autonomous Kubernetes incident-response platform built for senior SREs, platform engineers, and technical judges who have been paged at 3 a.m. They distrust flashy AI interfaces and value clarity, information density, calm authority, and deterministic rigor.

The aesthetic embodies a **night-watch owl**: calm, vigilant, quiet, and precise. Inspired by the craft of Linear, Vercel, Grafana, and Stripe Dashboard, the system uses a **dark-first** Ink and Deep Navy palette punctuated by a single warm Amber owl-eye accent, paired with **Source Serif 4** for authoritative display headings, **Inter** for clean UI hierarchy, and **JetBrains Mono** with tabular numerals for telemetry, PromQL labels, commands, and SHA-256 audit hashes.

## Colors

The palette is strictly anchored to seven exact brand and semantic hexes. Color is never decorative: every hue carries operational meaning.

- **Ink (`#0B1220`):** Primary dark-mode canvas background. Deep, calm, and free of halation.
- **Deep Navy (`#1B2A41`):** Elevated card, panel, and console surfaces in dark mode.
- **Steel (`#3F6A8A`):** Informational and secondary structural accents (read-only tools, R0/R1 states, secondary actions).
- **Mist (`#E8EDF3`):** Primary crisp text on dark surfaces, and primary page ground in the light theme variant.
- **Amber (`#F2B441`):** The owl-eye accent. Reserved strictly for the active investigation/execution state, primary CTAs, and "agent is working" indicators.
- **Signal Red (`#B7403A`):** Reserved strictly for policy `DENY`, automatic rollback, and the emergency Kill Switch. Never used for generic warnings or decoration.
- **Moss Green (`#3E8E6B`):** Reserved strictly for `VERIFIED` / `HEALTHY` SLO states and `ALLOW` / `PASS` confirmations.

```yaml
colors:
  ink: "#0B1220"
  deep-navy: "#1B2A41"
  steel: "#3F6A8A"
  mist: "#E8EDF3"
  amber: "#F2B441"
  signal-red: "#B7403A"
  moss-green: "#3E8E6B"
  amber-tint: "#281900"
  steel-tint: "#001E30"
  red-tint: "#410003"
  green-tint: "#002114"
  moss-green-text: "#6BBB95"
  moss-green-text-light: "#136B4B"
  dark:
    surface: "#0B1220"
    on-surface: "#E8EDF3"
    surface-container-low: "#121D30"
    surface-container: "#1B2A41"
    on-surface-container: "#E8EDF3"
    surface-container-high: "#223148"
    on-surface-muted: "#9DACC8"
    outline: "#394760"
    outline-subtle: "#223148"
    primary: "#F2B441"
    on-primary: "#0B1220"
    secondary: "#3F6A8A"
    on-secondary: "#FFFFFF"
    error: "#B7403A"
    on-error: "#FFFFFF"
    success: "#3E8E6B"
    on-success: "#0B1220"
  light:
    surface: "#E8EDF3"
    on-surface: "#0B1220"
    surface-container-low: "#DEE3E9"
    surface-container: "#FBFCFF"
    on-surface-container: "#0B1220"
    surface-container-high: "#FFFFFF"
    on-surface-muted: "#42474C"
    outline: "#C2C7CD"
    outline-subtle: "#DEE3E9"
    primary: "#F2B441"
    on-primary: "#0B1220"
    secondary: "#3F6A8A"
    on-secondary: "#FFFFFF"
    error: "#B7403A"
    on-error: "#FFFFFF"
    success: "#3E8E6B"
    on-success: "#0B1220"
```

## Typography

Noctua pairs editorial authority with technical precision across three Google Fonts families:

- **Source Serif 4 (`headline`):** Used for top-level incident titles, page headings, and report headers to establish calm, editorial clarity.
- **Inter (`body` / `label`):** Used for all UI controls, navigation, timeline descriptions, and status labels.
- **JetBrains Mono (`mono`):** Used for Kubernetes resource names, PromQL labels, timestamps, SHA-256 audit hashes, CLI commands, and numeric telemetry. All numeric readouts carry `tabular-nums`.

```yaml
typography:
  display-lg:
    fontFamily: "Source Serif 4"
    fontSize: 36px
    fontWeight: 600
    lineHeight: 42px
    letterSpacing: -0.5px
  display-lg-mobile:
    fontFamily: "Source Serif 4"
    fontSize: 28px
    fontWeight: 600
    lineHeight: 34px
    letterSpacing: -0.25px
  headline-lg:
    fontFamily: "Source Serif 4"
    fontSize: 26px
    fontWeight: 600
    lineHeight: 32px
    letterSpacing: -0.3px
  headline-md:
    fontFamily: "Source Serif 4"
    fontSize: 20px
    fontWeight: 600
    lineHeight: 26px
    letterSpacing: -0.2px
  title-lg:
    fontFamily: "Inter"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 22px
    letterSpacing: -0.1px
  title-md:
    fontFamily: "Inter"
    fontSize: 14px
    fontWeight: 600
    lineHeight: 20px
    letterSpacing: 0px
  title-sm:
    fontFamily: "Inter"
    fontSize: 13px
    fontWeight: 600
    lineHeight: 18px
    letterSpacing: 0px
  body-lg:
    fontFamily: "Inter"
    fontSize: 15px
    fontWeight: 400
    lineHeight: 22px
    letterSpacing: 0px
  body-md:
    fontFamily: "Inter"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  body-sm:
    fontFamily: "Inter"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 18px
    letterSpacing: 0px
  label-lg:
    fontFamily: "Inter"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
    letterSpacing: 0.1px
  label-md:
    fontFamily: "Inter"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.2px
  label-sm:
    fontFamily: "Inter"
    fontSize: 11px
    fontWeight: 600
    lineHeight: 14px
    letterSpacing: 0.4px
  mono-lg:
    fontFamily: "JetBrains Mono"
    fontSize: 18px
    fontWeight: 600
    lineHeight: 24px
    letterSpacing: -0.2px
  mono-md:
    fontFamily: "JetBrains Mono"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
    letterSpacing: 0px
  mono-sm:
    fontFamily: "JetBrains Mono"
    fontSize: 11px
    fontWeight: 400
    lineHeight: 16px
    letterSpacing: 0px
```

## Layout & Spacing

The application is built on a **12-column grid** tuned for 1440px desktop consoles with a strict **8px base spacing scale** (plus a 4px half-step for dense badge and telemetry padding). Information density is high and scannable, with clear separation between the persistent navigation rail, the primary incident timeline/evidence canvas, and the right-hand safety envelope & telemetry rail.

```yaml
spacing:
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 24px
  2xl: 32px
  3xl: 48px
```

## Elevation & Depth

Hierarchy is established through tonal surface stepping (`#0B1220` Ink -> `#121D30` -> `#1B2A41` Deep Navy -> `#223148`) and **1px hairline borders** (`outline` and `outline-subtle`). Shadows are kept very subtle (`0 1px 2px rgba(0, 0, 0, 0.25)`) and used only on floating overlays, modals, and tooltips. No glassmorphism, no backdrop blurs, and no neon glow blobs.

## Shapes

Containers use disciplined **10pxâ€“12px** radii for cards, panels, and modals, with **8px** for buttons and inputs, and **4px** for compact code snippets, reversibility badges (`R0`â€“`R3`), and policy verdict tags.

```yaml
rounded:
  sm: 4px
  DEFAULT: 8px
  md: 10px
  lg: 12px
  full: 9999px
```

## Motion & Micro-interaction

Motion is restrained and purposeful, reinforcing system state without distraction:
- **Timeline entry:** New investigation and execution steps slide in smoothly (`220ms`, `cubic-bezier(0.2, 0, 0, 1)`).
- **Active agent pulse:** A subtle, slow amber pulse on the active step indicator and owl-eye status dot while Noctua is investigating or verifying.
- **SLO recovery:** Chart lines transition smoothly as error rate drops below the SLO threshold.
- **Kill switch:** Uses a deliberate press-and-hold interaction (`800ms` fill progression) to prevent accidental termination while remaining immediate under pressure.

```yaml
motion:
  state-change:
    duration: 120ms
    delay: 0ms
    timingFunction: ease-out
  timeline-enter:
    duration: 220ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
  hold-confirm:
    duration: 800ms
    delay: 0ms
    timingFunction: linear
```

## Voice & Content Strategy

- **Tone:** Calm, factual, deterministic, and concise. Sound like a seasoned staff SRE handing over a clean incident log, never like a conversational chatbot.
- **Capitalisation:** Sentence case for headings, buttons, and timeline events; uppercase monospace for policy verdicts (`ALLOW`, `DENY`), reversibility classes (`R0`â€“`R3`), and incident states (`INVESTIGATING`, `VERIFYING`, `RESOLVED`, `ESCALATED`).
- **Terminology:** Use exact Kubernetes and Noctua domain terms (`namespace`, `revision`, `blast-radius budget`, `quarantine reader`, `SLO hold window`, `hash-chained audit`).
- **Data realism:** Use realistic services (`frontend`, `checkout`, `payments`), namespace `shop-prod-sim`, revisions (`rev 6`, `rev 7`), PromQL-style labels, ISO/UTC timestamps, and real incident IDs (`INC-0042`).

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Badge** â†’ `@components/badge.html` â€” `badge-numeric`, `badge-dot`
- **Button** â†’ `@components/button.html` â€” `button-primary`, `button-icon`, `button-with-icon`
- **Card** â†’ `@components/card.html` â€” `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Modal** â†’ `@components/modal.html` â€” `modal-standard`, `modal-alert`, `modal-drawer`
- **Table** â†’ `@components/table.html` â€” `table-standard`, `table-interactive`, `table-selectable`

## Do's and Don'ts

- **Do** use the minimal geometric owl-eye logomark (two concentric circles with an amber pupil) as an inline SVG.
- **Do** enforce WCAG AA contrast and visible focus rings (`focus-visible:ring-2 focus-visible:ring-amber`) on all interactive controls.
- **Do** apply `tabular-nums` on every metric, timestamp, budget counter, and hash index.
- **Don't** use purple or pink gradients, glassmorphism (`backdrop-blur`), emoji, stock illustrations, or `Lorem ipsum`.
- **Don't** use Signal Red (`#B7403A`) for anything other than `DENY`, rollback, or the Kill Switch.
- **Don't** use Moss Green (`#3E8E6B`) for anything other than `VERIFIED` / `HEALTHY` / `ALLOW` states.
- **Don't** style the interface like a chat window or AI prompt box; Noctua is an autonomous control plane.

