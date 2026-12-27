---
name: OIC console
description: The Singularity Markets identity on a wallet laid out like Uniswap; green-black ground, square corners, one obvious action
colors:
  background: "#111615"
  card: "#161d1c"
  raised: "#222827"
  border: "#343c3a"
  input: "#66726e"
  foreground: "#f4f8f7"
  muted-foreground: "#aab4b2"
  brand: "#6dc3a9"
  deep: "#1c4436"
  primary: "#f4f8f7"
  primary-foreground: "#111615"
  destructive: "#ff8f85"
  success: "#85e5b5"
  warning: "#e8c382"
typography:
  display:
    fontFamily: "Geist, sans-serif"
    fontSize: "2rem"
    fontWeight: 500
    letterSpacing: "-0.03em"
  heading:
    fontFamily: "Geist, sans-serif"
    fontSize: "1rem"
    fontWeight: 500
  body:
    fontFamily: "Geist, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
  data:
    fontFamily: "Geist Mono, ui-monospace, monospace"
    fontSize: "0.875rem"
rounded:
  none: "0px"
spacing:
  sm: "8px"
  md: "16px"
  lg: "24px"
  page: "40px"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.primary-foreground}"
    rounded: "{rounded.none}"
    height: "56px"
  card:
    backgroundColor: "{colors.card}"
    rounded: "{rounded.none}"
    padding: "0px"
---

# Design System: OIC console

## Overview

The console is the Singularity Markets website used as a wallet. The look is ours: green-black ground, square corners, Geist, near-ink buttons, deep green for the active thing, the mark and the dashed ridge. The layout is Uniswap's: a slim top bar, one job per screen, big amounts, coin logos, stacked panels and one full-width button.

Tokens live in `apps/console/src/app/globals.css`. The frontmatter records the dark set, which is the default. The light set in `:root` is the same system on a cool paper ground with a darker brand green (`#0d6848`).

The approver page (`apps/approval-web/web/style.css`) is one 480 px column in the same look and copies the dark tokens by hand. It is dark only.

## Colors

- **Primary** is near-ink (near-white in dark, near-black in light): the one action a screen exists for.
- **Brand teal** marks focus rings, tile icons, the current menu entry and the current step number.
- **Deep green** fills the action tiles, the current transfer step and the next-step panel.
- **Success, warning, destructive** appear only where they carry state. Only a mainnet badge uses the destructive fill.

## Typography

Geist for everything, amounts included, with tabular numerals. Geist Mono for addresses, hashes and IDs. Both are self-hosted from `src/app/fonts` under the SIL Open Font License. The approver page serves its own copies.

The amount is the largest text on Portfolio, Send and a transfer. Screen titles are 36 px, section titles 24 px.

## Layout

A 64 px top bar holds Portfolio, Send, Receive, Transfers and Approvals. More lists every screen in four groups (`src/lib/navigation.ts`). Below 1024 px the same list is a sheet. The main column is up to 1200 px.

- **Portfolio:** main balance, four action tiles, transfers in progress, then every coin. On a phone the tiles come before the coins.
- **Send and Receive:** one centred 480 px column.
- **A transfer:** the 480 px panel with its actions on the left, what happens next and the record on the right.

Sign-in is two panes: the name and one plain sentence on the left, the form on the right. They stack below 1024 px.

## Elevation & Depth

Flat. A panel is either a hairline outline (what you are acting on) or a raised fill (supporting facts). Only overlays have a shadow.

## Shapes

Every corner is square (`--radius: 0px`). Only coin and network logos are round.

## Components

- **Buttons:** square. The main one is full width in a 480 px column. Forward actions end in an arrow; one that leaves the console ends in an up-right arrow. A disabled button has a visible reason.
- **Sections (`Card`):** no box, only a heading and space. Do not put boxes back around them.
- **Coins:** `TokenIcon` always, with the network's mark on tokens. The network name is printed beside it.
- **Tables:** muted header on a raised row, no lines between rows, a fill on hover, amounts right-aligned.
- **Transfer steps:** four cells with numerals 1 to 4. The current cell is deep green.
- **Ridge:** the website's dashed line art (`public/art/ridge.svg`). Decoration on sign-in, the guide header and under the main balance only.

## Do's and Don'ts

- Do show the reason next to every disabled action.
- Do label stale evidence stale, with its age and threshold.
- Do link transaction hashes to the network's explorer.
- Don't sum amounts across networks.
- Don't round corners, add a second accent colour, or repeat one box down a page.
- Don't claim the wallet is audited, secure or production-ready.
