---
id: design-system
title: Design system
description: "BomLens Portal design system: tokens (colour, spacing, radius, shadow, motion, typography), component conventions, micro-interactions, accessibility, and the W11 visual-identity refresh."
sidebar_label: Design system
---

# Design system

The portal frontend follows a design system with a light and a dark theme, inspired by **Vercel** (light base: surfaces, dense rows, sidebar tint) and **Linear** (typography hierarchy, motion, focus polish). See [Dark theme](#dark-theme-w18).

:::note Audience
Frontend contributors, designers, and reviewers. The tokens here are the canonical reference - components should never hard-code hex values or magic spacing.
:::

This page is the single source of truth for visual decisions. The implementation lives in:

- `apps/frontend/src/index.css` - CSS custom properties (`--background`, `--ring`, `--risk-critical`, …)
- `apps/frontend/tailwind.config.ts` - Tailwind tokens derived from the CSS variables
- `apps/frontend/src/components/primer/`: the shared components, built on Primer React and wired to the tokens

## Philosophy

BomLens Portal is a **risk-first, information-dense, modern enterprise SCA** tool. The visual identity must:

1. **Communicate severity at a glance.** Risk colours (Critical / High / Medium / Low / Info) appear next to a textual label and a shape (see [Severity shapes](#severity-shapes)). Colour is never the sole signal.
2. **Pack data without feeling cramped.** Compact 40 px table rows; 256 px sidebar; 56 px global bar; 16 / 20 / 24 px card padding scale.
3. **Read as a modern enterprise product.** Warm near-black (`#18181b`) text and global bar; a navy accent (`#1d4ed8`) shared by the primary button, the focus ring and active marks; a white canvas and card shared with BomLens, the card marked by a hairline border and a subtle shadow; semibold headings; visible focus rings.
4. **Move only as much as needed.** Motion is short and ease-out - 150 ms for hover / focus, 200 ms for drawer slide, 250 ms for page-level chrome. No bounce, no fade-in delays.

<span id="w11-2026-05-27--visual-refresh"></span>

### W11 (2026-05-27) - visual refresh

The W11 milestone replaced the previous "enterprise-style 2015" aesthetic with the current Vercel+Linear blend. The structural decisions (sidebar nav, 40 px row, drawer-for-detail, risk semantics) carry over unchanged. What changed:

| Surface | Before | After |
|---|---|---|
| Primary CTA | `#0f172a` cool navy | `#18181b` warm near-black |
| Page background | `#ffffff` pure white | `#fafafa` off-white canvas |
| Card surface | grey-tinted | `#ffffff` pure white (lifts off the canvas) |
| Border | `slate-200` | `#e5e5ea` neutral hairline |
| Radius | 8 px uniform | hierarchy - sm 4 / md 6 / lg 8 / xl 12 |
| Shadow | none / default | sm (card) / md (popover) / lg (drawer · dialog) |
| Motion | default browser | 150 / 200 / 250 ms ease-out |
| Heading weight | bold | semibold + tracking-tight |
| Focus ring | shadcn default | 2 px outline + 2 px offset (a11y) |
| Detail surface | drawer-only | dual surface - drawer (quick check) + page nav (deep work) |

W11 left the risk colour palette (Critical / High / Medium / Low / Info) as it was. Where the raw severity hex fails WCAG AA as body text on a light tint, the badge text shade is darkened within the same hue family (see [Severity colour accessibility](#severity-colour-accessibility) below). The 2026-11 change to Low is recorded in the [change history](#change-history).

## Colour tokens

All colour decisions reference the CSS custom properties declared in `index.css`. Components should never reference hex values directly - use the Tailwind utility (`bg-background`, `text-foreground`, `bg-risk-critical/10`) or the CSS variable.

### Neutral palette (Vercel base)

| Token | Hex | HSL | Use |
|---|---|---|---|
| `--background` | `#ffffff` | `0 0% 100%` | Page canvas. The same white as the card; the card edge is the border and `--shadow-sm`. |
| `--card` | `#ffffff` | `0 0% 100%` | Elevated surfaces - cards, popovers, drawer body, tooltip. |
| `--foreground` | `#18181b` | `240 6% 10%` | Body text. Warm near-black, not navy. |
| `--muted` | `#f5f7fa` | `210 29% 97%` | Subtle fills: table headers, sidebar tint, placeholder backgrounds, disabled inputs. |
| `--muted-foreground` | `#6c6c75` | `240 4% 44%` | Secondary text, captions, table column headers. |
| `--border` | `#e7e7e9` | `240 5% 91%` | Hairline borders. Decorative separator only - never the sole means of identifying a UI region. |
| `--input` | `#85858e` | `240 4% 54%` | Control boundary: input and button outline, the switch off track. 3:1 or more on `--card` and `--background` (WCAG 1.4.11). |
| `--primary` | `#1d4ed8` | `224.3 76.3% 48%` | Primary CTA, "the important action on the page". A navy fill, the accent's hue, in both themes. |
| `--primary-foreground` | `#ffffff` | `0 0% 100%` | Text on primary, 6.70:1. |
| `--destructive` | `#dc2626` | `0 72% 50.6%` | Destructive CTA. Aligned with `--risk-critical` so destructive buttons share severity-badge visual language. The decimal is load-bearing - `51%` renders `#dc2828`, which is not that hex. |
| `--destructive-foreground` | `#fafafa` | `0 0% 98%` | Text on destructive. |
| `--ring` | `#1d4ed8` | `224.3 76.3% 48%` | Focus ring. The same navy as the primary fill, so the outline reads as "the same action this is". 6.70:1 on `--background`. |
| `--overlay` | `#18181b` | `240 6% 10%` | Scrim behind a dialog or drawer, used at 40 %. Its own token rather than `--foreground`, because a scrim is darker than what it covers in both themes and text is not. |

### Risk severity (domain semantics)

| Token | Hex | Use |
|---|---|---|
| `--risk-critical` | `#dc2626` | Critical CVE, forbidden license, build-blocking finding. |
| `--risk-high` | `#ea580c` | High-severity CVE, conditional license at risk. |
| `--risk-medium` | `#ca8a04` | Medium CVE, conditional license awaiting review. |
| `--risk-low` | `#0891b2` | Low CVE. |
| `--risk-info` | `#71717a` | Neutral informational state. |

The severity hexes are the same in both themes and change only by a recorded decision; the last one moved Low from blue `#2563eb` to cyan `#0891b2` (2026-11), so Low no longer shares a hue with the navy accent. Severity tokens are for severity only: a category, a link or an in-progress state takes the accent or a status token instead. They appear in:

- Chart fills and chart legends (raw hex via the `--risk-X` variable).
- `bg-risk-X/N` tints on badges, callouts and grid cells.
- Border accents (`border-risk-high/40` on buttons and alerts).

The tint scale has exactly three steps, and a surface should use no other:

| Step | Use |
|---|---|
| `/10` | The tinted surface - the default for any callout, badge or cell. |
| `/20` | The same surface emphasised: a hover state, or a chip nested on `/10`. |
| `/40` | The border on either. |

The opacity modifier works because `tailwind.config.ts` wraps each severity token in a `color-mix()` carrying Tailwind's `<alpha-value>`. A bare `var()` does not work - Tailwind cannot split it into channels, and rather than degrading it emits no rule at all, so the element renders transparent. Every `bg-risk-X/N` in the app painted nothing until G0-7 repaired the mechanism. `apps/frontend/tests/unit/design/riskTintOpacity.test.ts` compiles the config and fails if any step stops emitting a rule.

#### Risk tint foregrounds

Severity fills are chart colours; text sitting **on** a severity tint needs its own darker shade. Each severity therefore ships a `-foreground` companion. Use it - do not reach for a Tailwind palette class, which is how the same state ended up rendered as `text-yellow-800` in one file and `text-amber-900` in the next.

Contrast is quoted against the worst case a foreground has to survive: the densest tint (`/20`) composited over the page ground (`--background`, which since 2026-12 is the same white as the card). On the ordinary `/10` step each figure is roughly 1 point higher.

| Token | Hex | Contrast on `bg-risk-X/20` |
|---|---|---|
| `--risk-critical-foreground` | `#b91c1c` | 4.73:1 |
| `--risk-high-foreground` | `#9a3412` | 5.72:1 |
| `--risk-medium-foreground` | `#854d0e` | 5.63:1 |
| `--risk-low-foreground` | `#155e75` | 5.72:1 |
| `--risk-info-foreground` | `#52525b` | 6.03:1 |

```tsx
// Do
<Badge className="bg-risk-medium/10 text-risk-medium-foreground">KEV</Badge>
// Don't - the severity hex is not readable on its own tint (3.05:1 for high)
<Badge className="bg-risk-medium/10 text-risk-medium">KEV</Badge>
// Don't - shade drifts per file, and nothing checks its contrast
<Badge className="bg-risk-medium/10 text-yellow-800">KEV</Badge>
```

`statusTokenContrast.test.ts` asserts both halves: that each foreground clears AA on its densest tint, and that the severity token itself does **not** - so "why not just use `text-risk-high`?" answers itself with a red test.

See [Severity colour accessibility](#severity-colour-accessibility).

### Brand accent (W14)

W14 gave the interface an accent, applied to a **whitelist** rather than everywhere: active tab underline, progress indicator, empty states, and the login gateway. The active sidebar row took a navy tint and a left bar until 2026-12; it now uses the neutral selected fill (`--accent`) and semibold text, as selection is neutral (principle 6). It was the mark's teal until 2026-11, when the accent moved to navy; teal now appears only in the logo. Links and the `accent` badge tone (categories and decorative labels such as a license id or a report type) also take `--brand`.

| Token | Hex | Use | Contrast |
|---|---|---|---|
| `--brand` | `#1d4ed8` | Indicators, progress, active marks, links, `accent` badge text | 6.70:1 on `--card`, 6.16:1 on `--brand-subtle` |
| `--brand-subtle` | `#eff6ff` | Tinted ground for the `accent` badge | body text 16.28:1 on it |
| `--brand-on-ink` | `#2dd4bf` | The logo's teal, **ink surfaces only**: the global bar and the gateway's brand panel | 9.52:1 on `--topbar`, 2.49:1 on white |

Two tokens, because one colour cannot do both jobs: the navy accent disappears on the ink bar (2.64:1), and the logo's teal is too light for white surfaces.

`--brand-strong` (teal-700, accent as text) was declared in W14 and removed again: nothing painted with it, and `tokenConsumers.test.ts` fails on a token no call site uses - an unused colour is vocabulary whose contrast has never been checked against a real surface. Declare it again when a call site needs it, and measure it then.

#### Shared with BomLens {#shared-with-bomlens}

The neutral surfaces in both themes (`--background`, `--foreground`, `--card`, `--popover`, `--muted`, `--muted-foreground`, `--border`, `--secondary`, `--accent` and their foregrounds) and `--ring` hold the values BomLens publishes in `docker/shared/bomlens-tokens.css`. The portal keeps a byte-identical copy of that file in `apps/frontend/design-tokens/bomlens-tokens.css`, pinned to an upstream commit by the sidecar `bomlens-tokens.provenance.json` (repository, path, commit, sha256). The copy is not loaded by the app: it declares some of the same names with other meanings (BomLens's `--primary` is a near-black fill), so `index.css` keeps its own declarations and `tests/unit/design/bomlensTokenParity.test.ts` holds them to the copy.

That test lists every token the two files share, either as agreeing or as a recorded gap with both values pinned. The portal keeps its own value for `--primary` and `--primary-foreground` (the navy CTA), `--input` (the 3:1 control boundary), `--destructive` (exactly `--risk-critical` in light, lightened in dark), and the severity colours listed under [Risk severity](#risk-severity-domain-semantics). To take a newer upstream version, see [Shared design tokens](./coding-standards.md#shared-design-tokens) in the coding standards.

**Never accented**: the risk scale and `--destructive`. Severity is domain meaning; tinting it with the accent would blur the signal. The primary CTA and the focus ring share the accent's hue by design (2026-11). And in every case above the accent is a *second* marker (the active row keeps an ink label, the active tab keeps an ink title), so state never depends on colour alone.

### Global bar (W14)

The shell's top edge spans the full width, above both the sidebar and the content. Since the 2026-11 redesign it sits on the card plane with a bottom border in light, so the chrome and the page share one surface family; dark puts it on the popover plane. The bar has its own `--bar-*` scale, resolved per theme.

| Token | Light | Use |
|---|---|---|
| `--bar` | `#ffffff` | Bar background (the card plane). |
| `--bar-foreground` | `#18181b` | Primary text and icons: 17.72:1 |
| `--bar-muted-foreground` | `#52525b` | Secondary text: 7.73:1 |
| `--bar-border` | `#e7e7e9` | Bottom edge, control outlines |
| `--bar-accent` | `#f5f7fa` | Hover and chip grounds on the bar |

The `--topbar-*` family stays as the ink scale for the gateway's brand panel only:

| Token | Hex | Use |
|---|---|---|
| `--topbar` | `#18181b` | Ink background of the gateway brand panel. The W11 near-black ink; it matched `--primary` until the primary fill became navy in 2026-11. |
| `--topbar-foreground` | `#fafafa` | Primary text and icons - 16.97:1 |
| `--topbar-muted-foreground` | `#a1a1aa` | Secondary text - 6.91:1 |

The brand mark shows its slate tile on the light bar and drops the tile on the dark one.

### Status surfaces (operation / entity state)

Distinct from severity: a scan is *running*, a gate *passed*, a credential is *present*. These are lifecycle states, not finding severities, and they get their own family so callouts and pills never reach for a raw palette class.

Every status exposes four tokens:

| Suffix | Contract |
|---|---|
| `--status-X` | Solid fill for **non-text** marks (dots, bars) - WCAG 1.4.11, ≥ 3:1 on `--background`. |
| `--status-X-subtle` | Tinted surface background. |
| `--status-X-border` | Border on that tint. Decorative - the tint plus foreground already carry the meaning, so it is deliberately not contrast-gated. |
| `--status-X-foreground` | Text on that tint - WCAG AA, ≥ 4.5:1. |

| Status | Solid | Subtle | Border | Foreground | Text contrast |
|---|---|---|---|---|---|
| `success` | `#059669` | `#ecfdf5` | `#6ee7b7` | `#047857` | 5.21:1 |
| `warning` | - | `#fffbeb` | `#fcd34d` | `#92400e` | 6.84:1 |
| `danger` | `#dc2626` | `#fef2f2` | `#fca5a5` | `#b91c1c` | 5.91:1 |
| `info` | `#1d4ed8` | `#eff6ff` | `#93c5fd` | `#1d4ed8` | 6.16:1 |

A solid is declared only where something paints a non-text mark with it: the finished-scan progress bar for `success`, the dashboard trend's "new findings" bars for `danger`, the running-scan dot for `info`. `info` is the in-progress state (a running scan, a review under way) and shares the accent's blue by design; badges take it through the `progress` tone. `tokenConsumers.test.ts` fails on a declared token nothing consumes, because a colour nobody paints with is a contrast promise nobody has checked against a real surface. When a warning dot appears, declare that solid then and measure it then; amber-600 will not do, having measured 3.19:1 against the white canvas, a knife-edge over the 3:1 floor.

`--status-danger` deliberately equals `--risk-critical` and the destructive hex. The vocabularies stay separate in *name* because they answer different questions - a finding's severity versus an operation's state - but a red meaning "this went badly" should not be a second, slightly different red.

```tsx
<Badge
  variant="outline"
  className="border-status-success-border bg-status-success-subtle text-status-success-foreground"
>
  Succeeded
</Badge>
```

:::note Enforced at PR time
`npm run token:lint` fails on any new raw hex or Tailwind palette class under `src/`, and the recorded baseline can only shrink. Contrast for every token above is asserted in `tests/unit/design/statusTokenContrast.test.ts`, so retuning a token without re-checking it fails the build. Definition files (`index.css`), brand marks and vendor icons are exempt.
:::

## Dark theme (W18)

The neutral surfaces are BomLens's dark palette (2026-12), held to the same pinned copy as the light ones (see [Shared with BomLens](#shared-with-bomlens)). They replaced a slate palette of the portal's own (canvas `#080c16`, card `#11192d`), so the two products read as one family. What stays the portal's own in dark is the accent, the primary fill, the control boundary and the destructive red.

Selected with the `.dark` class on `<html>`. The preference is resolved by an inline script in `index.html` before the bundle loads, because resolving it in React means the first painted frame is light and the app flashes white on every reload. Three states - light, dark, and follow-the-system - cycled from the global bar.

### What the theme does not change

- **The five severity hexes.** They are domain semantics, not decoration. On the dark canvas and card they still clear the 3:1 that WCAG 1.4.11 asks of a non-text mark; the tightest are `--risk-critical` and `--risk-info` at 3.92:1.
- **Layout, radius and motion tokens.** A theme has no opinion about geometry or timing.

### What a light theme gets for free

Two things carry over silently in light and have to be earned in dark.

A **shadow** lifts a card off the canvas in light. On a dark ground it is a dark smudge and does nothing, and the dark card is the canvas colour, so `--border` carries the card edge alone: 1.70:1 against `--card` here, against 1.23:1 in light. The border is doing a job it only decorated before.

**Text on a tint** flips direction. Light darkens the severity hue; dark has to lighten it, so the `-foreground` shades are the 400-level ones. Worst case across both grounds and both tint steps is 5.94:1.

### Neutral palette

| Token | Dark | HSL | Note |
|---|---|---|---|
| `--background` | `#0d1117` | `216 28% 7%` | Canvas. |
| `--foreground` | `#fafafa` | `0 0% 98%` | Body text, 18.13:1 on the canvas. |
| `--card` | `#0d1117` | `216 28% 7%` | The canvas colour; the border marks the card. |
| `--card-foreground` | `#fafafa` | `0 0% 98%` | |
| `--popover` | `#151b23` | `214 25% 11%` | One step above the card, so a dialog over the page still reads as a layer. |
| `--popover-foreground` | `#fafafa` | `0 0% 98%` | |
| `--muted` | `#151b23` | `214 25% 11%` | Table headers, sidebar tint, disabled inputs. |
| `--muted-foreground` | `#a1a1aa` | `240 5% 65%` | 7.38:1 on the canvas and a card, 6.76:1 on `--muted`, the surface the light theme was caught out on. |
| `--border` | `#3b3b40` | `240 4% 24%` | Carries the card edge. |
| `--input` | `#566b8f` | `218 25% 45%` | Control boundary, 3.51:1 on `--card` and `--background`. Not BomLens's value, which is the divider colour and under 3:1. |
| `--primary` | `#1d4ed8` | `224.3 76.3% 48%` | Not inverted: the same navy fill and white label as light, 6.70:1. Accent text on a dark ground uses `--brand`, because navy text on a card measures 2.61:1. |
| `--primary-foreground` | `#ffffff` | `0 0% 100%` | |
| `--secondary` | `#1b2027` | `215 18% 13%` | |
| `--secondary-foreground` | `#fafafa` | `0 0% 98%` | |
| `--accent` | `#1b2027` | `215 18% 13%` | |
| `--accent-foreground` | `#fafafa` | `0 0% 98%` | |
| `--destructive` | `#f87171` | `0 90.6% 70.8%` | Inverted. See below. |
| `--destructive-foreground` | `#0d1117` | `216 28% 7%` | The card colour. |
| `--ring` | `#60a5fa` | `213.1 93.9% 67.8%` | The dark accent rather than `--primary`: 7.44:1 on a card, where the navy fill would measure 2.61:1. A 2 px outline nobody can see is not a focus indicator. |
| `--overlay` | `#000000` | `0 0% 0%` | Pure black, not the canvas: the canvas is already dark, so a 40 % scrim made of it would barely register. |

`--destructive` is two things at once: the fill of a destructive button and, through shadcn's `text-destructive`, the colour of an error sentence. `#dc2626` does both in light; on a dark card it measures 3.92:1 as text. Lightening it fixes the text and keeps the fill idiomatic, and the alignment survives: light pairs it with `--risk-critical`, dark with `--risk-critical-foreground`, the same red at the lightness dark text needs.

### Risk tint foregrounds

The severity fills are unchanged; only the text shade inverts.

| Token | Dark | Worst measured |
|---|---|---|
| `--risk-critical-foreground` | `#f87171` | 5.94:1 |
| `--risk-high-foreground` | `#fb923c` | 6.72:1 |
| `--risk-medium-foreground` | `#facc15` | 9.35:1 |
| `--risk-low-foreground` | `#22d3ee` | 8.22:1 |
| `--risk-info-foreground` | `#a1a1aa` | 6.06:1 |

Worst measured is across both dark grounds and both tint steps that carry text (`/10`, `/20`).

:::note Icons keep the severity hex
If it draws letters it takes the `-foreground`; if it is an icon or a decorative `aria-hidden` symbol it keeps the severity hex. Text owes AA on whatever it sits on - `text-risk-medium` measures 2.86:1 on a white card, so some of those call sites were under AA in light before dark existed. A mark owes 3:1, clears it on every surface in both themes, and being recognisable is the point of it.
:::

### Status surfaces

| Status | Solid | Subtle | Border | Foreground | Text contrast |
|---|---|---|---|---|---|
| `success` | `#059669` | `#052e22` | `#15803d` | `#4ade80` | 8.48:1 |
| `warning` | - | `#2e2205` | `#a16207` | `#facc15` | 10.18:1 |
| `danger` | `#dc2626` | `#3a0d0d` | `#b91c1c` | `#f87171` | 6.11:1 |
| `info` | `#60a5fa` | `#0a1a2e` | `#1d4ed8` | `#60a5fa` | 6.88:1 |

The success and danger solids do not move and still clear 3:1 as non-text marks (success 5.02:1, danger 3.92:1). The info solid lightens with the accent, 7.44:1 on the canvas. Borders stay decorative and ungated, as in light.

### Brand accent and the global bar

| Token | Dark | Note |
|---|---|---|
| `--brand` | `#60a5fa` | The navy lightens to blue-400: 7.44:1 on a card, where light's `#1d4ed8` measures 2.61:1. |
| `--brand-subtle` | `#0a1a2e` | `accent` badge ground. Body text 16.76:1, accent 6.88:1. |
| `--brand-on-ink` | `#2dd4bf` | The logo's teal, unchanged from light. |
| `--topbar` | `#151b23` | On the popover plane. `#18181b` measured 1.06:1 against the earlier canvas and the bar vanished. |
| `--topbar-foreground` | `#fafafa` | |
| `--topbar-muted-foreground` | `#a1a1aa` | |
| `--bar` | `#151b23` | The global bar, same plane as `--topbar` in dark. Its lift over the canvas is slight (1.09:1), so the bottom border (1.70:1 on the canvas) marks the edge. |
| `--bar-foreground` | `#fafafa` | |
| `--bar-muted-foreground` | `#a1a1aa` | |
| `--bar-border` | `#3b3b40` | |
| `--bar-accent` | `#1b2027` | Hover ground inside the bar (`--accent`). |

The names still hold: `--brand` is "the accent, whatever the theme decides that is", and `--brand-on-ink` is "the teal on the bar".

### Mirroring scope

BomLens Portal and BomLens share a lineage and are reviewed against each other. That review has a boundary, and it runs here:

- **Neutral tokens are shared.** Canvas, card, popover, border, muted and their text colours, in both themes, are BomLens's values and are tested against its published token file ([Shared with BomLens](#shared-with-bomlens)). The dark palette was the portal's own slate until 2026-12; it now follows BomLens as well.
- **The accent and the shell skeleton are product identity.** The navy accent and primary fill with the teal logo, the sidebar grouping. These are deliberately not mirrored in either direction, and a parity review that proposes converging them is proposing to delete the difference the product is being built to have.

:::note Enforced at PR time
`tests/unit/design/tokenDocParity.test.ts` compares every table above against the `.dark` block in `index.css` - in both directions, and against the Korean mirror. `tokenFormatContract.test.ts` checks that each token is written in the format `tailwind.config.ts` reads it in: a hex where the config says `hsl(var(--x))` produces `hsl(#f87171)`, which is not a colour, and the element renders with no fill at all. Both gates were written after that exact defect nearly shipped.
:::

## Spacing

| Token | Value | Use |
|---|---|---|
| `--layout-sidebar` | 256 px | Expanded sidebar width (default). |
| `--layout-topbar` | 56 px | Global bar height - the shell's top edge, full width above the sidebar. |
| `--layout-sidebar-collapsed` | 64 px | Icon-only rail width when the user collapses the sidebar (≥`lg`). |
| `--layout-header` | 48 px | Allowance for the page header in full-height list sizes (`calc(100vh - var(--layout-header) - …)`). The header itself has no fixed height since DA-1. Not the shell's top edge; that is `--layout-topbar`. |
| `--table-row` | 40 px | Compact table row height. |

**Sidebar behaviour.** The left sidebar is **user-collapsible and viewport-responsive**:

- **≥ `lg` (1024 px):** fixed sidebar. A toggle at the bottom of the rail collapses it from 256 px to a 64 px icon-only rail; collapsed labels move to `aria-label` + native hover tooltip. The choice persists across reloads (`uiStore` → `localStorage` key `trustedoss-ui`). Width animates over `--duration-base`. With no stored choice, viewports narrower than 1280 px default to the 64 px rail (a 256 px sidebar leaves too little body width at 1024 px) and 1280 px and wider default to expanded, following window resizes. Once the user toggles the sidebar, that choice wins at every width.
- **< `lg`:** the fixed sidebar is hidden and a header hamburger opens an overlay drawer (left-side `Sheet`) carrying the full-label nav. The drawer closes on navigate, overlay click, or ESC.

**Card padding** standardises to **16 / 20 / 24 px** (Tailwind `p-4` / `p-5` / `p-6`):

- `p-4`: compact boxes (summary boxes, filter bars, drawer sections).
- `p-5` - standard cards (project list rows, drawer sections).
- `p-6` - primary content cards (page-level wrappers, dialogs).

## Radius hierarchy

Different affordances use different radii so depth reads at a glance.

| Token | Value | Affordance |
|---|---|---|
| `--radius-sm` | 4 px | Small inputs, badges, chips. |
| `--radius` | 6 px | **Default** - buttons, cards, table chrome. |
| `--radius-lg` | 8 px | Drawer, large surfaces. |
| `--radius-xl` | 12 px | Modals, dialogs. |

The Tailwind config derives `rounded-sm`, `rounded-md`, `rounded-lg`, `rounded-xl` from these tokens via `calc()`.

## Shadow scale

Vercel-style subtle elevation. Light shadows only - no glow.

| Token | Value | Use |
|---|---|---|
| `--shadow-sm` | `0 1px 2px 0 rgb(0 0 0 / 0.04)` | Kept for the `Card` primitive while screens move to bordered boxes. New boxes take a border and no shadow ([Surfaces](#surfaces)). |
| `--shadow-md` | `0 2px 8px -2px rgb(0 0 0 / 0.08), 0 1px 2px 0 rgb(0 0 0 / 0.04)` | Dropdown, popover, tooltip. |
| `--shadow-lg` | `0 10px 28px -8px rgb(0 0 0 / 0.12), 0 3px 8px -3px rgb(0 0 0 / 0.06)` | Drawer, dialog. |

## Motion

Short, ease-out - Linear polish. Three steps cover the majority of UI animation.

| Token | Value | Use |
|---|---|---|
| `--duration-fast` | 150 ms | Hover state, focus ring fade-in, badge tint shift, button colour transition. |
| `--duration-base` | 200 ms | Drawer slide, popover open, dropdown reveal. |
| `--duration-slow` | 250 ms | Page-level chrome transitions, route change entrance. |
| `--ease-out` | `cubic-bezier(0.16, 1, 0.3, 1)` | Single easing curve used everywhere. Snappy in, gentle out. |

**Loading states are skeletons**, not spinners. Long async work (scans, exports) shows a labelled progress bar - never a bare spinner.

## Typography

| Element | Family | Size / Weight | Notes |
|---|---|---|---|
| Body | Inter | 14 px / regular | `letter-spacing: −0.005em` (Linear tighter body). |
| Heading 1 / 2 / 3 / 4 | Inter | 18 ~ 24 px / semibold | `tracking-tight`. Never bold - semibold reads more "modern enterprise". |
| Mono | JetBrains Mono | 13 px | Code, hashes, CVE IDs, PURLs, JSON snippets. `letter-spacing: 0` - mono does not inherit body tightening. |
| Korean | Pretendard Variable | same as the Latin text it sits in | Named right after Inter in the sans stack (Primer `--fontStack-sansSerif` and Tailwind `font-sans`), so Hangul, which Inter does not cover, gets Pretendard instead of the operating system's face. Loaded from the `pretendard` npm package as a dynamic subset: the browser fetches only the unicode ranges a screen shows, from the portal's own origin. |

OpenType features `rlig` and `calt` are enabled on `body` for proper Inter rendering.

**Use the typography primitives, not raw utilities.** `apps/frontend/src/components/primer/typography.tsx` exposes the scale as named components so a given role is identical on every screen instead of drifting (`text-lg` here, `text-base` there):

| Component | Element | Role |
|---|---|---|
| `PageTitle` | `h1` | The single page title - 18 px semibold tracking-tight. |
| `SectionTitle` | `h2` | Section / sub-area heading - 16 px semibold. |
| `Subtitle` | `p` | Muted line beneath a page title - 14 px. |
| `Body` | `p` | Body copy - 14 px (`muted` prop for secondary copy). |
| `Caption` | `span` | Dense meta (timestamps, counts) - 12 px muted. |
| `Eyebrow` | `span` | Overline, column header, metric row label or meta label. 12 px semibold muted, sentence case. |

Reach for a raw `text-*` utility only for one-off inline spans that no primitive covers; never hand-roll a page title.

**12 px is the floor, and labels are sentence case.** No text is smaller than `text-xs` (12 px), badges included; a badge keeps its height by trimming vertical padding, not by shrinking the text. Overlines, table headers, metric row labels and meta labels use `text-xs font-semibold text-muted-foreground` with no `uppercase` and no wide tracking. Korean has no case, so an uppercase label gave English and Korean different hierarchies. Text that is capitals because it is data (CVE ids, SPDX ids such as `MIT`, the `VEX` marker) is written that way in the data or the translation. `tests/unit/design/typeFloor.test.ts` fails on any size under 12 px and on the `uppercase` utility in `src/`.

## Focus ring

Every interactive element shows a visible focus ring on keyboard navigation:

```css
focus-visible:outline-none
focus-visible:ring-2
focus-visible:ring-ring
focus-visible:ring-offset-2
```

`--ring` is the accent navy, the same hue as the primary fill (in dark it is the lighter `#60a5fa`, because the fill itself measures 2.61:1 on a card). `ring-offset-2` adds a 2 px breathing gap so the ring is legible against tinted backgrounds (severity badges, alert cards).

**Never disable the focus ring.** The 2 px outline is the keyboard user's primary affordance - removing it makes the UI unreachable.

## Composition principles {#composition-principles}

Tokens say which colour and size exist; these rules say how a screen uses them. They follow BomLens, the scanner the portal shares its tokens with, except where marked as portal-specific because the portal also summarises a portfolio of projects.

### Counts and numbers {#counts-and-numbers}

1. **No number cards.** A number card is a bordered box whose main content is one large number. Counts go where the reader already looks: a Counter next to a sidebar item, tab or segment, the meta line under the page title, the subtitle of a summary box, a filter chip with its count, and chart legends.
2. **A count is a link to the rows it counts.** Selecting it opens that exact row set: the list it came from, filtered the same way. If no such list exists, build the list or do not show the count. A zero is shown muted and is not a link.
3. **Derived metrics are not counts** (portal-specific). A score, ratio, average, change, age, MTTR or SLA attainment appears as a metric row in a summary box: label, value, change, sparkline, and one line naming the source and the time window. It links to the screen that explains it, not to a filtered list.
4. **One place per number** (portal-specific). A screen shows a given number large in one place only. A navigation Counter repeating the header meta line is allowed; BomLens does the same.

### Summary boxes and distribution bars {#summary-boxes-and-distribution-bars}

5. **Summaries are list boxes stacked vertically.** A summary box has a muted head (14 px semibold title, optional subtitle, optional link or hint on the right) and compact rows below it. A count row is an icon, a two-line label, a Counter and a chevron; a metric row is described above. A distribution is an 8 px segmented bar with rounded ends and a legend of shape, number and label per segment; a zero segment is muted. Rows stay compact so screens keep their information density.

### Accent and red {#accent-and-red}

6. **The navy accent marks action and choice, not data.** It is used for the primary button, links, the focus ring, the logo, the active tab underline and checked controls (checkbox, radio, toggle, a selected tile). A selected segment or filter chip is drawn in neutral near-black, not navy, and the active sidebar item takes the neutral selected fill with semibold text. Badges, chart fills, data bars and decoration never use the accent.
7. **Red means Critical, an error or a failure, and nothing else.** No surface is filled with a meaning colour: a risk score, a gate result or a queue is shown with a shape, a word or a bordered label, not a red or amber panel. An error or critical notice keeps the page's surface and border, with red on its icon only. No thick left accent bar on a box, row or menu item, whether drawn as a border or as a narrow `before:` or `after:` element; a 1 px divider is fine.

### Severity shapes {#severity-shapes}

8. **Severity and grades are a shape and a word, plus the number when there is one**: Critical ◆, High ▲, Medium ●, Low ■, Info ○, Unknown –. The shape carries the order in greyscale and the word carries the meaning. Info's ○ is portal-specific. This replaces the earlier "colour, label and dot" rule.

### Surfaces {#surfaces}

9. **Borders, not shadows.** Boxes have a 1 px border and a 6 px radius on the same surface as the canvas. Shadows are for popovers, menus and tooltips (and the drawer and dialog panels). No card inside a card.

### Type weights and sizes {#type-weights-and-sizes}

10. **Two weights and named sizes.** Text uses weight 400 or 600 only. Sizes come from named roles (page title, section title, heading, body, small body, label, mono), never from a pixel value typed at the call site; the portal keeps its 12 px floor, so it has no role below 12 px. Numbers use `tabular-nums`; identifiers (hashes, PURLs, CVE ids) are mono at 12 px; a version sits next to its name in muted text. The logo lockup (`BrandLockup`) is exempt. The weight rule is portal-specific.

### Page header {#page-header-pattern}

11. **One header pattern.** An `h1`, one meta line below it with items separated by a middle dot (·), and secondary buttons on the right. A screen has at most one primary button.

### Filter bar and tables {#filter-bar-and-tables}

12. **One filter row above the table**: search, dropdown filters, a View menu (density and columns) and Export on the right. Applied filters show as removable chips. No filter dialogs. Tables keep the header row and the first column fixed while scrolling, can expand a row in place, and offer 32 or 40 px row density, remembered per user. Row actions are icon buttons that appear on hover and on focus, not outlined buttons in every row.

### Microcopy {#microcopy}

13. **Short plain sentences.** Say where a number comes from and what it does not cover, next to the number. Describe, do not judge ("3 components have no license" rather than "License coverage is poor"). The same concept has the same name everywhere, and the same name BomLens uses for it.

### Motion and shortcuts {#motion-and-shortcuts}

14. **Motion stays near 150 ms**, hover changes the background colour only, and `prefers-reduced-motion` removes animation (see [Micro-interaction guide](#micro-interaction-guide)). Keyboard shortcuts are shown as key caps next to the action they trigger.

### How the rules are checked {#how-the-rules-are-checked}

- `tests/unit/design/numberCards.test.ts` parses every component and fails on a number card, reported as `file:line` with the component name. It defines a card by structure (a bordered box whose main content is one number), not by component name. The allowlist in `numberCardAllowlist.ts` is empty and the test asserts it stays empty, so a new card cannot be let in by listing it.
- `npm run token:lint` applies the design rules in `scripts/design-lint-rules.mjs`: no arbitrary font size, weights 400 and 600 only, the brand accent only in its allowed uses, no bare risk colour as text, no thick left border, no padded box filled with a severity or danger tint, no arbitrary shadow or radius. Each rule is marked as shared with BomLens or portal-specific. Existing violations are budgeted per file and rule in `scripts/design-lint-baseline.json`, which can only go down. The rules read one line at a time, so a class list split over several lines can slip past them.
- `tests/unit/design/colorAlphaModifier.test.ts` compiles every slashed theme colour class in `src/` (`bg-brand/40`) and fails on one that produces no rule, which is how a colour that cannot take an opacity used to render as nothing.
- The shared components carry their own part of the rules in their unit tests: a zero count row is dimmed and opens nothing, a distribution segment of zero is muted, every severity has its shape.

Some principles have no automated check and are held in review: a count opening exactly the rows it counts (2), derived metrics shown as metric rows (3), one place per number (4), red for Critical, errors and failures only (7, beyond the tint rule), no card inside a card (9), `tabular-nums` on numbers and mono identifiers (10), one primary button per screen (11), the filter row and row actions on each list (12), wording and terms (13, apart from the Korean style lint) and motion (14).

## Component conventions

Every screen builds on `@primer/react` through the shared components in `apps/frontend/src/components/primer/`. A shared component keeps the vocabulary the screens already use (`Button` takes `variant` and `size`, a dialog takes `open` and `onOpenChange`) and maps it to Primer, so a screen imports from one place and never reaches into Primer's styles. Colour comes only from the tokens above; `src/primer.css` connects Primer's variables to them.

### Page header

`apps/frontend/src/components/PageHeader.tsx`

Every route renders its header through `PageHeader`, which has one pattern ([principle 11](#page-header-pattern)): an `h1`, an optional sentence under it (`description`), one meta line, and secondary actions on the right (`actions`). Chrome is `bg-background` + `border-b`.

- `meta` is the meta line: muted small text with tabular numbers. Pass an array and the entries are joined with a middle dot (`Projects 42 · Updated 2 min ago`); empty entries drop out with their dot. Put each number in its own node so the narrow-screen gate can widen it. The header root's test id gives the line `<id>-meta`.
- The `actions` slot is caller-owned markup, so harness `data-testid`s on buttons and meta survive. A screen has at most one primary button.
- The 48 px `bar` variant is gone (DA-1). Dashboard, Projects, Groups, Search and Inventory render the same pattern; the Dashboard's "last updated" stamp moved from the right slot to the meta line.

Do not hand-roll a `<header><h1>` block; extend `PageHeader` if a new layout is genuinely needed. **Exception:** the detail pages (Project detail, Component / Vulnerability detail, Compare, Scan detail) use a *breadcrumb header*, a `<nav>` breadcrumb plus a contextual title, which `PageHeader` does not model yet. Those pages keep their hand-rolled header but draw type from the same scale.

### Summary box {#summary-box}

`apps/frontend/src/components/primer/SummaryBox.tsx` · `SummaryCountRow.tsx` · `SummaryMetricRow.tsx`

The list box of [principle 5](#summary-boxes-and-distribution-bars). A section with a 1 px border, `rounded-md` and no shadow; a muted head with a 14 px semibold title, an optional `subtitle` sentence (where counts go, each in its own `tabular-nums` node) and an optional `end` hint or link; then rows. `layout="body"` pads free content instead, such as a distribution bar, and `layout="flush"` adds no padding, for a table whose rows run to the border.

Below the body, `source` and `limit` add a footnote (DA-4). `source` is one sentence starting "Source:" that says where the numbers come from, and every summary box sets it, including its loading and error states. `limit` names a known limit of the numbers in one plain sentence (a time window, a cap on rows, archived projects left out) and is set only when there is one. Take a window or cap from the response rather than writing the number into the copy.

- **Count row** (`SummaryCountRow`): a 16 px icon, two lines of text (what is counted, then its source), a Counter and a chevron. The whole row opens the rows it counts (`to`, `href`, or `onSelect` for a filter on the same screen). A zero is dimmed and opens nothing. A count with no list holding exactly its rows is given no target: it is shown without a chevron and opens nothing.
- **Metric row** (`SummaryMetricRow`): label, value, change (`delta` with an arrow and a good, bad or neutral tone, never red), optional 64 x 16 sparkline, and a muted line with the source and the time window. It links to the screen that explains the figure. The row has no frame of its own, so the number card check does not treat it as a card (`numberCards.test.ts` holds a fixture for it).
- Test ids: the box's id, then `-head`, `-subtitle`, `-end`, `-rows` or `-body`; a row's id, then `-link`, `-count`, `-value`, `-delta`, `-sparkline`, `-source`.

### Distribution bar {#distribution-bar}

`apps/frontend/src/components/primer/DistributionBar.tsx` · `distributionSegments.ts`

An 8 px bar with rounded ends and a 2 px gap between segments, one segment per non-zero class, sized by its count. The bar is one image with a text alternative. Under it, the legend: `legend="cells"` is the severity grid (shape and number over the label), `legend="chips"` the row of outlined license chips. A legend entry with a count is a link (`to`) or a filter button (`onSelect`, with `aria-pressed` when `selected` is set); a zero entry is dimmed and inert. A selected chip is neutral near-black, never the accent. `severitySegments` and `licenseClassSegments` build the segments with the right shapes and colours.

### Severity and license class labels {#severity-and-licence-class-labels}

`apps/frontend/src/components/primer/SeverityLabel.tsx` · `LicenseClassLabel.tsx` · `Marker.tsx`

An outlined pill with a 10 px shape, the word and an optional count in its own `tabular-nums` node. Severity: Critical ◆, High ▲, Medium ●, Low ■, Info ○, None and Unknown –. The outline takes the grade colour, the word its `-foreground` shade and the shape the grade colour itself; the fill is the surface. `quiet` keeps a neutral outline for dense lists, except on Critical. `plain` is for a table column of grades: no outline, the word in muted text and the colour on the shape only, with Critical (and a forbidden license) keeping its word in body text. The Components table draws its Policy and Severity columns this way. License classes have their own shapes, apart from the severity set: forbidden a plus, conditional a hexagon, allowed an open ring ○, unknown a dash –, coloured with the status tokens (forbidden is the danger status, not the Critical grade). `SeverityBadge` and `LicenseCategoryBadge` render through these and keep their test ids (`severity-badge-<grade>`, `license-category-badge-<class>`).

### Filter bar {#filter-bar}

`apps/frontend/src/components/primer/FilterBar.tsx` · `ViewMenu.tsx` · `AppliedFilterChips.tsx` · `FilterField.tsx` · `DateRangeFilter.tsx` · `ListPagination.tsx`

One row above the table ([principle 12](#filter-bar-and-tables)): the search (`search`), the screen's dropdown filters (`filters`), and on the right the View menu and the export control (`exportAction`). Applied filters (`applied`) show below as removable chips, with "Clear all" when there are two or more; the chip row is absent when nothing is filtered. The View menu sets the row height and, when the table passes `columns`, toggles columns; required columns cannot be hidden.

- **Labels.** Each dropdown sits in a `FilterField`, which puts a visible `<label>` to its left on the same line, so every control in the row shares one baseline and none goes unnamed. Dropdowns and the search are the small (28 px) size.
- **Dates.** A date range is a `DateRangeFilter`: a dropdown of common ranges and a custom range typed as two ISO dates (`YYYY-MM-DD`), applied once each is a real date. The browser's own date input is not used, because it draws its calendar in the operating system's language.
- **Quiet actions.** A refresh is an invisible icon button with a name, at the right end with Export.
- **Paging.** A paged list puts `ListPagination` directly under its table: the position on the left, Previous and Next on the right, nothing pinned to the bottom of the window. On the first and last page the button with nowhere to go is `aria-disabled` rather than `disabled`, so it keeps the keyboard focus. Keep the pager on screen while the next page loads, for the same reason: give the query `placeholderData`.

### Counter and counted filter chips {#counter-and-counted-filter-chips}

`apps/frontend/src/components/primer/Counter.tsx` · `FilterChips.tsx`

`Counter` is the small rounded count that replaces a number card: next to a word in a summary sentence, in a chip, beside a tab. The number is its own `tabular-nums` node and a zero is muted. `FilterChips` is a single-choice filter whose chips carry the count of rows each keeps (BomLens "All 2 · Fix available 2 · No fix yet 0"); choosing one filters the table under it. The chosen chip is neutral near-black, and a chip with a zero count is dimmed and cannot be chosen.

### Table density, fixed parts and row actions {#table-density-fixed-parts-and-row-actions}

`apps/frontend/src/hooks/useTableDensity.ts` · `lib/tableDensity.ts` · `components/primer/TableFrame.tsx` · `RowActions.tsx`

- **Density.** Two steps, compact 32 px and comfortable 40 px (the default), one choice for every table, kept in browser storage under `table-density`. The app shell writes it on the root element and `index.css` turns it into `--table-row`, so every row drawn at `height: var(--table-row)` follows without further code; cells of a plain `<table>` lose half their vertical padding in the compact step. A virtual list reads `rowHeight` from `useTableDensity()`.
- **Fixed parts.** `.table-sticky-head` keeps the header row at the top of the scrolling area; `.table-sticky-first` keeps the first column at the left, with opaque cells that follow row hover. `TableFrame` draws the bordered frame and applies them (`stickyHeader` on by default, `stickyFirstColumn`, `maxHeight`). The frame is always its own sideways scroll area, so a table wider than a phone scrolls inside it instead of being cut off; give it a `maxHeight` so the header row also stays in view while the rows scroll down.
- **Row actions.** Put `ROW_ACTIONS_ROW_CLASS` on the row and the icon buttons (`IconButton variant="invisible" size="small"`) in `RowActions`. They are faded until the row is hovered or something in it has focus, stay in the tab order, and are always shown on a device without hover.

### Component map {#component-map}

The building blocks a screen is made of and the component that draws each, all under `apps/frontend/src/components/`. The blocks follow the ones BomLens uses, so a screen reads the same in both products; the metric row is portal-specific. Use the component rather than rebuilding the block in a screen.

| Building block | Component | File | What it does |
|---|---|---|---|
| Global bar and sidebar | `AppShell` | `AppShell.tsx` | Global bar, collapsible sidebar, the Counter badges beside sidebar items |
| Command palette | `CommandMenu` on `CommandPalette` | `CommandMenu.tsx`, `primer/CommandPalette.tsx` | Search and navigation behind ⌘K |
| Page header | `PageHeader` | `PageHeader.tsx` | `h1`, one meta line joined by middle dots, secondary actions on the right |
| Summary box | `SummaryBox` | `primer/SummaryBox.tsx` | Muted head with title and subtitle, rows or a body, source and limit footnote |
| Count row | `SummaryCountRow`, `SummaryRowLink` | `primer/SummaryCountRow.tsx`, `primer/SummaryRowLink.tsx` | Icon, two lines, Counter, chevron; opens the rows it counts, a zero is inert |
| Metric row (portal-specific) | `SummaryMetricRow` | `primer/SummaryMetricRow.tsx` | Label, value, change, sparkline, source and time window |
| Distribution bar and legend | `DistributionBar` | `primer/DistributionBar.tsx`, `primer/distributionSegments.ts` | 8 px segmented bar; severity cells or license chips as the legend |
| Severity label | `SeverityLabel` (through `SeverityBadge`) | `primer/SeverityLabel.tsx` | Outlined pill with shape, word and count |
| License class label | `LicenseClassLabel` (through `LicenseCategoryBadge`) | `primer/LicenseClassLabel.tsx` | The license class shapes, coloured with the status tokens |
| Shape marker | `Marker` | `primer/Marker.tsx` | The bare 10 px shape for legends and dense cells |
| Counter | `Counter` | `primer/Counter.tsx` | Small rounded count in a sentence, chip or tab; a zero is muted |
| Counted filter chips | `FilterChips` | `primer/FilterChips.tsx` | Single-choice filter whose chips carry their row counts |
| Filter bar | `FilterBar`, `FilterField`, `DateRangeFilter` | `primer/FilterBar.tsx`, `primer/FilterField.tsx`, `primer/DateRangeFilter.tsx` | Search, labelled dropdowns, date range, View menu and Export in one row |
| Applied filter chips | `AppliedFilterChips` | `primer/AppliedFilterChips.tsx` | Removable chips for the filters in force, with "Clear all" |
| View menu and density | `ViewMenu`, `useTableDensity` | `primer/ViewMenu.tsx`, `../hooks/useTableDensity.ts`, `../lib/tableDensity.ts` | Row height 32 or 40 px, remembered; column toggles |
| Table frame | `TableFrame` | `primer/TableFrame.tsx`, `../index.css` | Bordered frame, own sideways scroll, sticky header row and first column |
| Sortable column header | `SortableColumnHeader` | `primer/sortable-column-header.tsx` | Header button with the sort arrow and `aria-sort` |
| Virtual table body | `VIRTUOSO` parts | `primer/virtuoso-table-body.tsx` | Table parts for `react-virtuoso` lists of many rows |
| Row actions | `RowActions`, `IconButton` | `primer/RowActions.tsx`, `primer/IconButton.tsx` | Icon buttons shown on row hover and focus |
| Pagination | `ListPagination` | `primer/ListPagination.tsx` | Position on the left, Previous and Next on the right, under the table |
| Banner | `Banner`, `BannerItem` | `primer/Banner.tsx` | Notice above the content; several of one kind merge into one banner |
| Inline notice | `Notice` | `primer/Notice.tsx` | Short message inside a form or panel |
| Empty state | `EmptyState` | `EmptyState.tsx` | Icon, title and an optional action when a list has no rows |
| Loading | `Skeleton`, `TableRowsSkeleton`, `Spinner` | `primer/Skeleton.tsx`, `primer/skeletons.tsx`, `primer/Spinner.tsx` | Skeletons for content; the spinner only inside a button |
| Progress | `Progress` | `primer/progress.tsx` | Bar for long work; the screen puts a stage label next to it |
| Drawer | `PrimerDialog` with `position="right"` | `primer/PrimerDialog.tsx` | Detail that slides in from the right, its state kept in the URL |
| Dialog | `PrimerDialog` | `primer/PrimerDialog.tsx` | Confirmation and short forms |
| Tabs | `Tabs` | `primer/tabs.tsx` | Tab row with the navy underline on the active tab |
| Segmented control | `SegmentedControl` | `primer/SegmentedControl.tsx` | Single choice between views; the selected segment is neutral |
| Buttons | `Button`, `IconButton`, `CopyButton` | `primer/Button.tsx`, `primer/IconButton.tsx`, `primer/copy-button.tsx` | One primary button per screen; the rest outline or invisible |
| Form controls | `Input`, `Textarea`, `Checkbox`, `Switch`, `ComboboxPopover` | `primer/Input.tsx`, `primer/Textarea.tsx`, `primer/Checkbox.tsx`, `primer/switch.tsx`, `primer/ComboboxPopover.tsx` | Labelled controls with inline errors |
| Toast | `ToastProvider`, `useToast` | `primer/toast.tsx` | Short confirmation of a finished action |
| Keyboard shortcuts | `ShortcutHelpDialog` | `ShortcutHelpDialog.tsx` | The shortcut list, shown as key caps |
| Theme and language | `ThemeToggle`, `LanguageToggle` | `ThemeToggle.tsx`, `LanguageToggle.tsx` | Light, dark or system; English or Korean |

### Button

`apps/frontend/src/components/primer/Button.tsx`

- Default variant is Primer's primary button, a solid navy fill from `--primary`.
- `outline` is the outlined default button, for secondary actions.
- `ghost` is the invisible button, hover tint only, for nav items and toolbar actions.
- `destructive` is the danger button, Critical-aligned red, reserved for irreversible actions (delete, revoke, reject).
- An icon and its label sit on one row; `size="icon"` is a square button and needs an `aria-label`.
- Hover and focus transitions use `transition-colors duration-fast ease-out` (150 ms).
- All variants include the focus ring.

### Input / Select / Checkbox

- Border colour `--input`, focus ring `--ring`.
- Disabled state uses `bg-muted text-muted-foreground`.
- Error state uses `border-destructive` plus an `aria-live="polite"` message under the field.

### Card

- A box is a 1 px `border` on the same surface as the canvas, `rounded-md` (6 px), and no shadow. Elevation (`shadow-md`) belongs to popovers, menus and tooltips; drawers and dialogs take `shadow-lg`.
- No card inside a card, and no card whose main content is one number. Summaries are [summary boxes](#summary-boxes-and-distribution-bars) stacked vertically.
- The `Card` primitive still draws `rounded-lg` with `shadow-sm`. Existing screens move off it as their summaries become summary boxes.

### Table

- Row height 40 px by default, 32 px when the reader picks the compact density ([Table density](#table-density-fixed-parts-and-row-actions)); header tint `bg-muted`.
- Sortable column headers show a 12 px chevron next to the label.
- Row hover uses `bg-muted/50` with a 150 ms transition.
- For 1 k+ rows use virtual scrolling (`react-virtuoso`).
- Severity columns always pair the colour with the word and the shape; see [Severity and license class labels](#severity-and-licence-class-labels).
- Row actions are icon buttons in `RowActions`, not outlined buttons in every row.

### Drawer (`PrimerDialog`, `position="right"`)

- Right-side slide-in, **width 480 ~ 640 px** depending on content density.
- `shadow-lg` for the drawer panel.
- 200 ms `ease-out` slide.
- Drawer state is **URL-encoded** (`?drawer=component:abc123`) so it survives reload.
- Use the drawer for **quick checks** - a tabular row's full payload, a CVE's CVSS breakdown, a component's license chain. Use page navigation for **deep work** - bulk edit, multi-step approval, scan configuration.

### Dialog (`PrimerDialog`)

- One wrapper for every modal and drawer. It supplies a translated close button, because Primer's own close label is fixed English. A dialog that must be answered, such as an API key shown once, sets `dismissible={false}`: no close button, and Escape and the backdrop do nothing.
- Modal centred over a backdrop scrim drawn with the `--overlay` token.
- `rounded-xl` (12 px), `shadow-lg`.
- Reserved for **destructive confirmations** (delete project, revoke API key) and **inline create flows** (new project, new team).

### EmptyState

`apps/frontend/src/components/EmptyState.tsx`

- Centre-aligned, max-width 420 px.
- Layered icon medallion (W12-D) - two soft concentric muted rings behind a raised white inner disc holding the icon - then title (semibold), description (muted), single primary CTA. Pass `illustration` to swap the medallion for a richer inline SVG (inline only, no new asset).
- Used for: empty list, empty search result, empty drawer tab, first-time onboarding card.

### Skeleton

`apps/frontend/src/components/primer/Skeleton.tsx` · `skeletons.tsx`

- `Skeleton` is the base bar (`animate-pulse`, `rounded-sm`). Prefer composite skeletons that mirror the final layout over a single full-width bar so content settles in without reflow.
- `TableRowsSkeleton` renders per-column cells (one width per column) for loading tables. The table keeps `aria-busy`; skeleton rows are `aria-hidden`.

### Badge

`apps/frontend/src/components/primer/badge.tsx`

Risk-tinted variants pair a status word with the design-system colour. Background uses `bg-risk-X/10` so the chip reads as a coloured tint. Text uses the severity's `-foreground` token so the rendered contrast clears WCAG AA 4.5:1 - see [Severity colour accessibility](#severity-colour-accessibility).

Risk tones are for severity only. Two non-severity tones sit beside them: `accent` (`bg-brand-subtle text-brand`) for categories and decorative labels, and `progress` (`bg-status-info-subtle text-status-info-foreground`) for something under way, such as a running scan or a review. Both are contrast-checked in light and dark by `statusTokenContrast.test.ts`.

### Toast

`apps/frontend/src/components/primer/toast.tsx`

A single `<ToastProvider>` (mounted in `AppProviders`) renders one stacked, bottom-right region; `useToast().toast(text, opts)` pushes from anywhere. Toasts queue and announce through an `aria-live` region. Success toasts auto-dismiss after 4 s; error toasts stay until the reader closes them and use `role="alert"`, and a repeated error with the same key replaces the earlier one. Every toast has a close button; closing one moves focus to the next toast or back to where it was. Errors render outside the polite live region so screen readers announce them once, and they are cleared when the signed-in user changes.

- **Feedback rule.** Success / non-blocking notices use a toast. Form-validation errors stay **inline** next to the field (RFC 7807 `detail`), never a toast the user might miss.
- **Test-id contract.** `testId` defaults to `"admin-toast"`, and the toast carries `data-tone` + `data-toast-key`, mirroring the markup every e2e harness selects (`[data-testid="admin-toast"][data-tone][data-toast-key]`). Pass a `tone` (`success` / `error`) and a locale-independent `key`; ScanCancelButton overrides `testId: "scan-cancel-toast"`.
- **Exceptions.** Two surfaces keep a bespoke local toast: the Scan-detail download notice (neutral `data-toast-variant`, not a success / error tone) and the Settings tab's inline `settings-toast` save confirmation. Both have their own tested contracts and do not fit the success / error model.

## Component foundation

New components are built on the `@primer/react` package, with `@primer/primitives` for design tokens and `@primer/octicons-react` for icons. The three are pinned to exact versions. Every screen uses them; `components/ui` is gone.

- **Colour mode.** Primer reads its theme from three attributes on `<html>`: `data-color-mode`, `data-light-theme` and `data-dark-theme`. They are written next to the `dark` class, in the first-paint script in `index.html` and in `applyTheme`, so the two systems never disagree and there is no flash. `data-color-mode` always holds the resolved mode (`light` or `dark`), never `auto`. `themeGuard.test.ts` checks that class and attributes agree for light, dark and system on each OS preference.
- **Provider.** `PrimerRoot` wraps the app in a context-only `ThemeProvider`; its colour mode follows the `dark` class on `<html>` through a `MutationObserver`, because the theme state is a module variable and not React state.
- **Overrides file.** `src/primer.css` is loaded after the primitives theme files and maps Primer's variables (font stacks, accent, focus outline, primary button, checked controls, underline-navigation marker) onto the tokens in `index.css`. It contains no colour literal. Its selector carries all three colour-mode attributes, because the primitives theme files already match two and an override with two attributes does not win. Tests check the selector, that every value points at an existing token in the right spelling, and that every overridden variable exists in the installed primitives.
- **No `BaseStyles`.** Primer's global stylesheet changes focus, link and font rules for the whole document, which would alter the screens that do not use Primer. It is not used. Fonts and colours reach Primer components through `src/primer.css` only.
- **No left accent bars.** Primer draws a decorative bar down the left edge of the current item in navigation lists, filtered lists and tree views. This design does not use thick left bars, so `src/primer.css` hides them. A test reads the installed Primer stylesheets, finds every rule that draws such a bar, and requires a hiding rule for each.
- **No trademark icons.** `@primer/octicons-react` includes logos and product mascots. An ESLint `no-restricted-imports` rule blocks them, together with the deep import paths that would bypass the rule. A single file, `src/features/integrations/GitHubMark.tsx`, is named as the exception.
- **Colour paths.** `npm run token:lint` also flags Primer's `sx` colour keys and direct reads of `var(--fgColor-*)`, `var(--bgColor-*)` and `var(--borderColor-*)` outside `src/primer.css`. These bypass the risk and status tokens.
- **Shared parts.** `Button`, `Input`, `Textarea`, `Label`, `Banner`, `Notice` and `alert` (messages), `PrimerDialog`, `ComboboxPopover` (searchable picker), `multi-select`, `tabs`, `switch`, `progress`, `Skeleton` and `skeletons`, `toast`, `CommandPalette`, `sortable-column-header`, `copy-button`, `badge`, `card`, `typography`. Where Primer has no equivalent, the part keeps a headless library for behaviour (`cmdk` for the palette and picker lists, Radix for tabs, progress and the filter menus, `react-virtuoso` for long tables) and takes its look from the tokens.
- **Banners.** A notice above a screen's content is a `Banner` (Primer's Banner): a title line, a short description, and long text folded behind **Details**. Several notices of one kind are one banner with a line each (`BannerItem`), not a stack of boxes. A critical banner has the page's surface and border and a red icon; warning, info and success banners have a light tint of their status colour in the light theme and the card surface in the dark theme. `Notice` and `alert` follow the same colours for messages inside a form or a box.
- **Budgets and notices.** `npm run bundle:budget` limits the total gzip size of the CSS to 76 KB in addition to the 390 KB entry chunk. `npm run build` also writes `dist/licenses/frontend-third-party.txt`, the license text of every production dependency, which the web build serves and the image carries at `/licenses/`.

## Micro-interaction guide

The W11-F polish phase standardised the timing and easing of every interactive transition. Components should pick their motion from the tokens, not hand-roll new values.

| Interaction | Duration | Easing | Property |
|---|---|---|---|
| Button / link hover | 150 ms (`--duration-fast`) | `--ease-out` | `background-color`, `color`, `border-color` |
| Badge tint shift on hover | 150 ms | `--ease-out` | `background-color` |
| Focus ring fade-in | 150 ms | `--ease-out` | `box-shadow`, `outline` |
| Dropdown / popover open | 200 ms (`--duration-base`) | `--ease-out` | `opacity`, `transform: translateY` |
| Drawer slide | 200 ms | `--ease-out` | `transform: translateX` |
| Dialog open | 200 ms | `--ease-out` | `opacity` (backdrop), `transform: scale` (panel) |
| Tab indicator shift | 200 ms | `--ease-out` | `transform: translateX` |
| Page chrome - sidebar collapse | 250 ms (`--duration-slow`) | `--ease-out` | `width` |
| Route change entrance | 250 ms (`--duration-slow`) | `--ease-out` | `opacity` (`<main>` keyed on pathname) |
| Skeleton pulse | 2000 ms loop (`animate-pulse`) | `ease-in-out` | `opacity` |

**Never use the default browser easing.** Always reference `--ease-out` so motion reads as a single continuous language across the product.

**Reduced motion.** A global `@media (prefers-reduced-motion: reduce)` guard in `index.css` collapses every animation and transition above to ~0 (and disables smooth scrolling), so users who request reduced motion get instant state changes - see [Accessibility](#accessibility).

## Accessibility

The portal targets **WCAG 2.1 Level AA**. Three policies make this concrete.

<span id="contrast--body-text-451-ui-31"></span>

### Contrast - body text 4.5:1, UI 3:1

| Pair | Ratio | Note |
|---|---|---|
| `--foreground` on `--background` | 17.72:1 | Body text. AAA. |
| `--foreground` on `--card` | 17.72:1 | Body text on card. AAA. |
| `--muted-foreground` on `--background` | 5.20:1 | Captions, secondary text. AA. |
| `--muted-foreground` on `--card` | 5.20:1 | Captions on card. AA. |
| `--primary-foreground` on `--primary` | 6.70:1 | Primary button label. AA. |
| `--destructive-foreground` on `--destructive` | 4.63:1 | Destructive button label. AA. |
| `--ring` on `--background` | 6.70:1 | Focus ring. |

Decorative borders (`--border` on `--background`, 1.23:1) are **intentionally low-contrast**. They are visual separators, not informative UI elements, and WCAG 1.4.11 exempts them.

### Severity colour accessibility

Severity hex values (`#dc2626` / `#ea580c` / `#ca8a04` / `#0891b2` / `#71717a`) are fill colours. Used as **body text** on a light tint they measure as low as 2.5:1, which fails AA. The fix is structural, not chromatic: when the severity tone is used as text, the rendered colour is the severity's `-foreground` token, a deeper shade of the same hue:

| Tone | Tint background | Text colour | Contrast on a card |
|---|---|---|---|
| `critical` | `bg-risk-critical/10` | `text-risk-critical-foreground` (`#b91c1c`) | 5.54:1 |
| `high` | `bg-risk-high/10` | `text-risk-high-foreground` (`#9a3412`) | 6.46:1 |
| `medium` | `bg-risk-medium/10` | `text-risk-medium-foreground` (`#854d0e`) | 6.21:1 |
| `low` | `bg-risk-low/10` | `text-risk-low-foreground` (`#155e75`) | 6.45:1 |
| `info` | `bg-risk-info/10` | `text-risk-info-foreground` (`#52525b`) | 6.85:1 |

Until G0-7 these were spelled as raw Tailwind palette classes (`text-red-700`) with the measurements written in a code comment. They are tokens now, so the same pairing is reused everywhere and the numbers come from a test rather than a comment.

The **shape glyphs** (in `SeverityLabel`, chart legends and distribution bar legends, see [Severity shapes](#severity-shapes)) take the raw `--risk-X` colour, because a glyph is not body text; only the text shade is darkened. Screens that still draw a dot are moving to the shapes. The reference implementation is `apps/frontend/src/components/primer/SeverityLabel.tsx`; the tinted risk tones of `badge.tsx` follow the table above.

One consequence worth stating plainly: `--muted-foreground` has a small margin on the page ground (5.20:1), so it does **not** clear AA on a risk tint (3.80:1 on the critical `/20` tint). Secondary text inside a tinted callout takes `text-foreground` and relies on size and weight for hierarchy.

### Colour is not the only signal

Every place severity is shown, colour is paired with the severity word and its shape (◆ Critical, ▲ High, ● Medium, ■ Low, ○ Info, – Unknown), and with the number when there is one. The portal must remain usable in greyscale.

### Keyboard navigation

All interactive elements are reachable by `Tab` and operable by `Enter` / `Space`. The portal does not trap focus except inside an open `Dialog` (where the focus-trap is intentional).

- Sidebar links: `Tab` cycles through the visible items.
- Skip link: the first tabstop on every authenticated screen. `sr-only` until focused, then visible; `Enter` moves focus to `<main id="main-content" tabindex="-1">` so the next `Tab` continues inside the content rather than restarting at the top.
- Global bar, in DOM order: menu (below `lg`), brand, team switcher, search trigger, notifications, account menu. All of them are `Tab`-reachable. The account menu holds the profile link, the documentation link, the shortcut sheet, the theme and locale toggles, and sign-out; `Esc` closes it. The team switcher is a `menuitemradio` group, so the current team is announced rather than left to a decorative check mark.
- Table rows: each row that opens a drawer is rendered as a `<button>` or `<a>`; row activation is `Enter`.
- Drawer: `Esc` closes; first tabstop is the close `X`; `Tab` cycles inside the drawer panel while it's open.
- Dialog: same pattern as drawer plus a focus-trap. `Esc` cancels.
- Active filter chips: each chip's `×` is a `<button>`; `Tab`-reachable.
- Combo boxes (`Select`, search): `↑ ↓` to navigate options, `Enter` to commit, `Esc` to dismiss.

### Forms

- Every `<input>` has an associated `<label>` - either visually or via `aria-label`.
- Error messages live in `<p role="alert" aria-live="polite">` next to the field.
- Required fields show a `*` adjacent to the label and `aria-required="true"`.
- Validation runs on blur and on submit - not on every keystroke (which causes screen-reader chatter).

### Live regions

- Toast notifications use `aria-live="polite"`.
- Scan progress bars use `aria-live="polite"` and update their label as the stage changes ("Detecting components" → "Matching CVEs" → "Generating report").
- Long-running CI build-gate output uses `aria-live="polite"` so screen readers announce stage transitions.

## Change history

| Wave | Date | Change |
|---|---|---|
| W11-A | 2026-05-27 | Token redefinition - Vercel base + Linear polish. Primary `#0f172a` → `#18181b`; background `#ffffff` → `#fafafa`; new radius / shadow / motion / focus-ring tokens. |
| W11-B | 2026-05-27 | Foundation re-skin - Button / Input / Select / Card / Badge against new tokens; Project list as the first prototype screen. |
| W11-C | 2026-05-27 | Table / Drawer / Dialog re-skin (PR #244). |
| W11-D | 2026-05-27 | Chart re-skin: grid / axis / tooltip tokens (PR #245). |
| W11-E | 2026-05-27 | 8 EN + 3 KO before-after PNG comparison (PR #246). |
| W11-F | 2026-05-27 | Micro-interaction polish - hover / focus / motion (PR #247). |
| W11-G | 2026-05-27 | Empty state illustrations (PR #248). |
| W11-H | 2026-05-27 | **A11y sweep + design system docs.** Severity badge text colours darkened to clear WCAG AA on light tints (no token change). This page added. |
| W12-A | 2026-06-11 | **Craft elevation - typography & page-header system.** Added typography primitives (`PageTitle` / `SectionTitle` / `Subtitle` / `Body` / `Caption` / `Eyebrow`) and a shared `PageHeader` (stacked / bar). Unifies the page-title scale (was `text-lg` vs `text-base`) and header chrome (`bg-card` vs `bg-background`) that had drifted across screens. |
| W12-B | 2026-06-11 | **Craft elevation - global toast.** Added a `ToastProvider` + `useToast()` (queue, auto-dismiss, `aria-live`), migrating 11 hand-rolled per-page toasts onto it while preserving the `admin-toast` / `data-toast-key` e2e contract. Scan-detail download notice + Settings inline confirmation kept as documented exceptions. |
| W12-C | 2026-06-11 | **Craft elevation - motion (CSS-only).** Route-change entrance fade (`<main>` keyed on pathname, 250 ms), sidebar collapse aligned to 250 ms, and a global `prefers-reduced-motion` guard. No new dependency (tailwindcss-animate only). Skeleton doc corrected to the real 2000 ms `animate-pulse`. |
| W12-D | 2026-06-12 | **Craft elevation - empty / loading polish.** EmptyState gains a layered icon medallion + optional `illustration` slot; new `TableRowsSkeleton` renders per-column loading cells (replacing single full-width bars) on the Scans and Admin Users tables. |
| W12-E/F | 2026-06-12 | **Craft elevation - guardrails + docs.** Grew `/dev/design-preview` into a living component reference (typography, badges, empty / loading, feedback) and added a "Frontend UI" section to the contributor coding standards. Visual-regression baseline expansion (4 → ~15) is a CI / operator follow-up - correct linux baselines cannot be generated from a darwin dev box. |
| Primer | 2026-11 | **Primer component move.** Every screen now uses Primer React through the shared components in `components/primer`; the shadcn primitives under `components/ui` and the lucide icons are removed in favour of Octicons. Drawers and dialogs share one `PrimerDialog`; selects, menus and the picker use Primer's select, action menu and anchored overlay. Raw palette tints in the project, scan, admin and policy views moved to status and risk tokens, so dark mode follows them. |
| Accent | 2026-11 | **Navy accent and cyan Low.** `--brand`, `--primary` and `--ring` move to navy `#1d4ed8` (dark `--brand`/`--ring` `#60a5fa`); teal stays only in the logo (`--brand-on-ink`). `--risk-low` moves from `#2563eb` to `#0891b2` so Low no longer shares the accent's hue; its foregrounds become `#155e75` / `#22d3ee`. Non-severity call sites that borrowed the Low colour move to the new `accent` and `progress` badge tones, `--brand`, or the status tokens. |
| Shared tokens | 2026-12 | **Neutral palette shared with BomLens.** The neutral surfaces in both themes move to the values in BomLens's `bomlens-tokens.css`, pinned as a byte-identical copy and checked by `bomlensTokenParity.test.ts`. Light: `--background` `#fafafa` → `#ffffff`, `--muted`/`--secondary`/`--accent` `#f4f4f5` → `#f5f7fa`. Dark: canvas `#080c16` → `#0d1117`, card `#11192d` → `#0d1117`, popover `#17213a` → `#151b23`, foreground `#f1f5f9` → `#fafafa`, border `#2d3b53` → `#3b3b40`, muted-foreground `#94a3b8` → `#a1a1aa`; the global bar follows. Accent, primary, `--input`, destructive and the severity colours are unchanged. |
| DA-1 | 2026-12 | **Shared components for the composition rules.** `SummaryBox` with count and metric rows, `DistributionBar`, `SeverityLabel` and `LicenseClassLabel` with shapes (behind `SeverityBadge` and `LicenseCategoryBadge`), one `PageHeader` pattern (the `bar` variant removed), `FilterBar` with a View menu, a shared 32 or 40 px table density, `RowActions`, and sticky table helpers. Screens move onto them in DA-2 and DA-3. |
| DA-2 | 2026-12 | **No number cards.** The dashboard, the project page and the remaining screens replace their number cards with count rows, metric rows, Counters, counted filter chips, legends and the header meta line. The number card allowlist is empty, and its test keeps it empty. |

The previous "enterprise-style 2015" aesthetic (`#0f172a` navy, pure white canvas, uniform 8 px radius, no shadow, default browser easing) is fully retired by W11.

## See also

- [Architecture](../reference/architecture.md) - backend / frontend / scan pipeline overview.
- [Coding standards](./coding-standards.md) - formatting, linting, commit conventions.
- The design decisions summarised here are maintained alongside the project's internal planning notes, which are not published with this site. This page is the public source of truth for the token contract.
