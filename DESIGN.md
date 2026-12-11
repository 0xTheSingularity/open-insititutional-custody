---
name: OIC console
description: Calm, dark operator console for test-network custody, built on shadcn preset b6nq9FmNO4
colors:
  background: "oklch(0.153 0.006 107.1)"
  foreground: "oklch(0.988 0.003 106.5)"
  card: "oklch(0.228 0.013 107.4)"
  muted: "oklch(0.286 0.016 107.4)"
  muted-foreground: "oklch(0.737 0.021 106.9)"
  primary: "oklch(0.432 0.095 166.913)"
  primary-foreground: "oklch(0.979 0.021 166.113)"
  destructive: "oklch(0.704 0.191 22.216)"
  success: "#8bcead"
  success-surface: "#15211b"
  success-border: "#3b6650"
  warning: "#edbb87"
  warning-surface: "#29241d"
  warning-border: "#796249"
  border: "oklch(1 0 0 / 10%)"
typography:
  display:
    fontFamily: "Montserrat, sans-serif"
    fontSize: "2.25rem"
    fontWeight: 400
    lineHeight: 1.25
    letterSpacing: "-0.02em"
  heading:
    fontFamily: "Montserrat, sans-serif"
    fontSize: "1.25rem"
    fontWeight: 400
  body:
    fontFamily: "IBM Plex Sans, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.6
  data:
    fontFamily: "ui-monospace, monospace"
    fontSize: "0.75rem"
rounded:
  md: "0.417rem"
  lg: "0.625rem"
  2xl: "1.125rem"
  pill: "9999px"
spacing:
  sm: "8px"
  md: "16px"
  lg: "24px"
  xl: "32px"
  page: "48px"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.primary-foreground}"
    rounded: "{rounded.pill}"
    height: "36px"
  card:
    backgroundColor: "{colors.card}"
    rounded: "{rounded.2xl}"
    padding: "24px"
  audit-notice:
    backgroundColor: "{colors.warning-surface}"
    textColor: "{colors.warning}"
    rounded: "{rounded.2xl}"
    padding: "10px 16px"
---

# Design System: OIC console

## Overview

**Creative North Star: "The quiet control room"**

An operator console people keep open all day while money moves on test networks. It is dark by default, olive-tinted and low-contrast in its chrome, so the few things that carry meaning stand out: the network, the audit notice, state colours and the one primary action on each screen. Density is moderate; cards hold one job each.

Tokens come from shadcn preset `b6nq9FmNO4` (style radix-rhea, olive base, hugeicons) as applied in `apps/console/src/app/globals.css`. The frontmatter records the dark set; the light set in `:root` is the same system.

**Key Characteristics:**
- Dark by default; light is a toggle, not a second design.
- Few borders: cards separate by surface colour, not outlines.
- One type scale: Montserrat for headings at weight 400, IBM Plex Sans for everything else, monospace only for addresses, hashes and amounts.
- Pill-shaped buttons and inputs; softly rounded cards.

## Colors

### Primary
The deep green primary marks the one action a screen exists for, such as "Create local intent". It is never decoration.

### Neutral
Background, card and muted are three olive-tinted steps of the same hue. The sidebar and top bar use the card step.

### Named Rules
**The Meaning-Only Colour Rule.** Success, warning and destructive appear only where they carry state: a matched checkpoint, the audit notice and stale evidence, a mainnet badge or a failed action.
**The Loud Mainnet Rule.** Only a mainnet badge uses the destructive fill. Testnet and simulator badges are outlined.

## Typography

### Hierarchy
- **Page title** (display): one per screen, at the top of the main column.
- **Card title** (heading): names the card's job.
- **Body** (body): descriptions, table cells, form labels.
- **Data** (data): addresses, transaction hashes, intent IDs, amounts with their symbol.

### Named Rules
**The No-Display-In-Data Rule.** Montserrat never appears in tables, buttons or labels.

## Layout

A fixed 256 px sidebar with Operations and Workspace groups, a 56 px top bar (breadcrumb, network badge, search, person, theme, sign out) and a main column up to 1280 px wide with 48 px padding. Below 1024 px the sidebar becomes a sheet and tables scroll inside a labelled region.

Every custody screen, top to bottom: the audit notice strip, the page title and description, then content.

## Elevation & Depth

Flat. Cards sit on surface colour with no shadow; overlays (sheets, dialogs, popovers) use the popover surface and a scrim.

## Shapes

Cards 2xl (about 18 px), controls fully rounded pills, badges pills, inline code square.

## Components

### Buttons
Primary pill for the screen's main action, outline pill for secondary actions, ghost for navigation. A disabled button always has a visible reason next to it or in its description.

### Cards / Containers
One job per card. No nested cards. Empty states say what will appear and how to make it appear.

### Inputs / Fields
Pill inputs with a label above; errors name the problem and the fix.

### Navigation
Sidebar links show the current page with the secondary surface. Pages without a nav entry, such as search, highlight nothing.

### Audit notice strip
`AuditNotice` inside a warning-surface strip at the top of the main column on every console screen, with a short qualifier: "Test networks and simulators only." or "Sample data only."

### Network badge
`NetworkBadge` in the top bar and in every card that shows balances, addresses or a transfer.

## Do's and Don'ts

### Do:
- Show the reason next to every disabled action.
- Label stale evidence stale, with its age and threshold.
- Link transaction hashes to the network's explorer.

### Don't:
- Don't add a second accent colour.
- Don't sum amounts across networks.
- Don't put the audit notice only in a footer.
