---
id: components-and-licenses
title: Components & licenses
description: Browse the components a scan discovered, inspect declared and concluded licenses, and act on the allowed / conditional / forbidden classification.
sidebar_label: Components & licenses
---

# Components & licenses

After a scan completes, the project's **Components** tab lists every package the pipeline discovered, along with the licenses the scan attached to each one. This page covers reading the table, the license-classification model, the difference between **declared** and **detected** licenses, and the obligations the portal tracks.

:::note Audience
Engineers triaging the state of their dependencies; legal / compliance reviewers reading licenses. Read access requires team membership. Adding a license exception needs a team admin or a super admin. Manual override of the concluded license is not available; to change how a license is judged, edit the [license policy](../reference/license-policies.md).
:::

## The components table

![Project detail — Components tab with virtualized rows, severity filter, and license category badges](/img/screenshots/user-components-list.png)

Columns:

- **Component** — package name (e.g. `lodash`, `org.springframework:spring-web`).
- **Type** — **Direct** / **Transitive** / `—`. A coloured badge that summarises the dependency graph depth: `Direct` (depth 1, you declared it) vs. `Transitive` (depth 2+, pulled in by another package); `—` for older scans that pre-date this collection or ecosystems whose graph the scanner could not record. See [Direct vs. transitive](#dependency-depth).
- **Version** — pinned version found in the manifest or lockfile.
- **License** — the license attached to the component. For a dependency this is the **declared** license `cdxgen` read from package metadata; see [Declared vs. detected](#declared-vs-detected) for how detected and concluded licenses relate. This is the value used by the build gate.
- **Usage** — **Required** / **Optional** / `—`. The dependency scope `cdxgen` recorded along the *shortest* path to this component (when the same component is reachable via several paths the highest-scope path wins, i.e. `Required` > `Optional`). `—` means the scanner did not emit a scope for this component. Optional dependencies often carry the same legal obligations as required ones, but the **Required** / **Optional** distinction maps to license-compliance burden — an unused `Optional` extra is cheaper to remove than a deeply-required transitive dependency.
- **Malicious** — a red **MALICIOUS** badge when the component is a known-malicious package; blank otherwise. Blank does not mean safe — see [Known-malicious packages](#known-malicious-packages).
- **EOL** — an **EOL** badge when the component's release cycle is past its published end-of-life; blank otherwise. See [End-of-life flagging](#end-of-life-flagging).
- **Currency** — an **Outdated** badge when a newer patch of the component's (still-supported) release line has been published; blank otherwise. See [Version currency](#version-currency).
- **Severity** — the highest severity across this component's open CVEs (carries the license-classification color via the legend).
- **CVEs** — count of open vulnerabilities for this component (clickable; jumps to the Vulnerabilities tab pre-filtered).

The table is virtualized — projects with thousands of components scroll smoothly.

**Malicious**, **EOL** and **Currency** are hidden by default. Switch them on in the **View** menu's **Columns** list; an empty or missing column therefore does not mean there is no malicious package, so check the **Known-malicious** filter. A **Policy** column is also available. **Type** and **Usage** are hidden while no loaded row has a value for them (for example, a scan that captured no dependency graph). They appear as soon as a row has one. A column you switch on in the **View** menu's **Columns** list always stays.

### Filters

The filter bar above the table has a label to the left of every control, **View** (row height and columns), **Export CSV** and the Table / Graph switch at the right, and the filters in force as chips under it; remove a chip to drop that filter, or **Clear all** to drop them together. It supports:

- **Search** - substring match against the component name or its `purl`.
- **Dependency type** — a three-state segmented control (`Any` / `Direct only` / `Transitive only`). The Direct-only segment maps to `?direct=true` on the API; Transitive-only maps to `?direct=false`.
- **Usage** - multi-select (`Required` / `Optional` / **Unspecified**). Selecting both is equivalent to no filter; selecting only an unknown value drops to an empty page rather than 422-rejecting (consistent with severity / license-category filter semantics).
- **Severity** — multi-select badges (Critical / High / Medium / Low / Info).
- **License category** — multi-select (`Allowed` / `Conditional` / `Forbidden` / `Unknown`).
- **Show only**: a menu of three on/off filters. The button says **All** or how many are on, for example **2 selected**, and the menu stays open while you tick several. Each keeps its own URL parameter, so links from the Overview banners land already filtered.
  - **Known-malicious** narrows the table to known-malicious packages (`?malicious=true`). See [Known-malicious packages](#known-malicious-packages).
  - **Past end of life** narrows it to components past their end-of-life (`?eol=true`).
  - **Behind latest patch** narrows it to components behind the latest patch of their release line (`?outdated=true`). See [Version currency](#version-currency).
- **Sort** - click a column header to sort by it and click again to reverse.

Filters compose. The URL updates (`?direct=…`, `?dependency_scope=…`, …) so you can share a filtered view.

### Excluded components {#excluded-scope}

A CycloneDX SBOM can mark a component `scope: excluded`. BomLens 1.15.14 and later does this for Go modules that only another platform's build compiles in. By default the portal does not read the value: the component shows no **Usage** and is judged like any other.

With `DEPENDENCY_SCOPE_EXCLUDED_ENABLED=true` on the server, **Usage** shows **Excluded** for every such component, the filter gains an **Excluded** choice, and the table export and component drawer carry the same value. A component is shown as excluded only when every dependency path to it in the scan is marked `excluded`.

The [build gate](./triage.md#gate-reach) leaves a component out only when all of these also hold:

- The scan was run by the BomLens engine. An uploaded SBOM and a scan run by the built-in cdxgen pipeline are judged as before, whatever their `scope` says.
- The component is a Go module (`pkg:golang/`).
- The scan was stored by a portal version that has this setting. Earlier scans may have merged a required and an excluded entry into one, so scan the project again. Scans stored since then are covered as soon as you turn the setting on, including those stored while it was off.

The engine decides `excluded` for the platform it built for, which is the `GOOS`/`GOARCH` of the BomLens runtime. If your project ships binaries for other platforms, leave the setting off: modules only those builds use would stop blocking.

For such a component the gate does not count critical CVEs, EPSS or KEV matches, or a forbidden license. The same applies to the per-gate SCA check, including a lower `block_severity` and its excepted counts, and to the dashboard list of blocked builds. When something was left out, the gate result says how many components in `excluded_component_count` and in its reason, which the PR comment shows, even when the gate passes.

The per-gate SCA result counts separately, because its `block_severity` and exceptions can differ. When the exclusion took something from it that would have counted, the gate's `reason_codes` hold `scope_excluded` and `excluded_component_count` says how many components were left out. The stored [gate verdict](../reference/gate-verdicts-api.md) keeps both, whether that gate passes or fails. The commit status names the number only when the SCA gate passes, and leaves it out when the host's length limit has no room for it.

For an excluded Go module, the component drawer and the full component page also show under **Usage** the platforms BomLens names for it (the `bomlens:go-build-platforms` property, for example `windows/amd64`).

The components and their findings stay listed. Component counts, the risk score, the NOTICE file, SARIF output and PR comment totals do not change. Known-malicious packages and end-of-life components still count.

The component drawer and the full component page show the values of the project and the scan the list shows. When you view an older snapshot, they show that snapshot's values, and the address of the full page keeps the scan (`?scan=`). A link that names no scan reads the project's current scan. If that scan no longer has the component, the drawer and the page show the project's newest scan that does, with a banner naming the snapshot.

### Runtime-scope filtering {#runtime-scope-filtering}

This filtering applies to the **in-process** scan engine only. The default BomLens engine leaves out test, example and benchmark folders before it generates the SBOM and does not run the later removal of Maven test-scope and npm dev dependencies, so those dependencies can appear in the list and in the gate. See [Which engine runs the scan](./scans.md#scan-engine).

The table shows the **deployable runtime set**, not everything the build
resolved. cdxgen records every resolved node — including the test/dev
toolchain (`junit`, `lombok`, `jest`, `eslint`, …) that never ships with the
artifact — so by default the scanner drops those before the SBOM is persisted,
signed and matched against the vulnerability DB:

- **Maven** — components cdxgen tagged `optional` (Maven `test` scope) or
  `excluded` (`provided`/`system` scope) are removed. The filter only runs
  when the SBOM actually carries scope tags; an SBOM without them is kept
  whole, so recall never regresses.
- **npm** — packages the project's `package-lock.json` classifies as
  `dev` are removed. A package the lockfile does not cover is always kept
  (nested manifests in a monorepo are not covered by the root lockfile), so
  the filter only removes components with positive dev-dependency evidence.
  A lockfile over 64 MiB, 8 million JSON separators or 200,000 packages is not
  read, or read only in part, and the scan's **Overview** says so.
- **Test, example and benchmark directories** (all ecosystems) - a component
  is removed when every manifest cdxgen read it from sits under a directory
  named `test`, `tests`, `__tests__`, `testdata`, `fixtures`, `e2e`,
  `example(s)`, `sample(s)`, `demo(s)`, `benchmark(s)` or `bench`. Names are
  matched as whole path segments, ignoring case and the path separator, so
  `Tests/` and `src/test/` match while `contest/` and `lint-examples/` do
  not. A component that is also declared in any other manifest is kept, and
  so is one whose manifest path cannot be read as a plain relative path. The
  rule does nothing when every manifest in the repository is under such a
  directory (a repository made only of examples). It is counted under
  `non_deployable_path`, and the removed package URLs are listed in
  `scan_metadata.scope_filter.dropped_refs`.

The number of excluded components is recorded on the scan, and the SBOM's
`metadata.properties` carries a `bomlens-portal:scope_filter` entry with per-ecosystem
counts, so a filtered document self-documents what was removed. SBOMs uploaded
through the ingest API are **never** filtered — an uploaded SBOM is the
supplier's declared truth.

Three things worth knowing:

- cdxgen tags Maven `<optional>true</optional>` dependencies the same way as
  `test` scope, so a rare *runtime* optional dependency is dropped with them.
  Set `SCAN_SCOPE_FILTER_MAVEN_ENABLED=false` for such projects.
- Turning the filter off (`SCAN_SCOPE_FILTER_ENABLED=false`) restores the full
  resolved graph on the next scan. See
  [Environment variables](../reference/env-variables.md) for all four toggles.
- A repository that ships code from one of the directory names above (for
  example an SDK whose `examples/` are part of the product) should set
  `SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED=false`.

### Known-malicious packages {#known-malicious-packages}

A CVE says an honest package has a flaw you can patch. A **malicious package**
was published to attack whoever installs it — a typosquat of a popular name, a
hijacked maintainer account, an install-time payload. The response is
different, so the signal is kept separate from the severity table: you remove
the package and rotate every credential the build could reach. Upgrading to a
later version does not help, because there is no honest version to upgrade to.

Every scanned component is matched against a snapshot of the `MAL-` advisories
published through [OSV](https://osv.dev) by the OpenSSF Package Analysis
project. The snapshot ships **with the release**, so scans make no network
calls and this works air-gapped.

Matching is by package identifier (purl) only, never by name. That is
deliberate: malicious packages are named to resemble real ones, so a name
match is exactly the wrong tool.

How to read the surfaces:

- **Malicious column / badge** — the red **MALICIOUS** badge appears only for
  a flagged component. The drawer adds the advisory id and the snapshot the
  verdict came from.
- **Overview notice**: a flagged component puts a notice at the top of the
  Overview tab, ahead of every other notice. A CVE is a defect to schedule
  a fix for; this is an attack already running inside the build. See
  [Notices on the Overview tab](./projects.md#overview-notices).
- **Filter**: **Show only → Known-malicious** narrows the table
  (`?malicious=true`).
- **This is not a vulnerability** — no finding is created and the count never
  enters severity totals or the risk score.

**Blank does not mean safe.** A blank cell means one of two things: the
snapshot was consulted and did not list the package, or the package was never
assessed (no snapshot, or `MALICIOUS_ENABLED=false`). Every verdict carries
its snapshot date for the same reason — the claim is "not in this snapshot",
never "safe today".

**If a flag is wrong**, the correction belongs upstream: challenge the
advisory at [ossf/malicious-packages](https://github.com/ossf/malicious-packages).
A retracted advisory is dropped from the next snapshot and the flag clears on
its own.

The snapshot ships with each release, so an install that never reaches the
internet still flags packages — it just works from the data current at
release time. A weekly job re-checks every component already in the catalog
against that snapshot, which is how a package that turned out to be malicious
*after* your last scan gets found: nobody re-scans an old release, so without
that pass it would wait for the next build that happens to touch it. When it
finds one, the owning team gets a notification.

Setting `MALICIOUS_REFRESH_ENABLED=true` additionally lets that job rebuild
the snapshot from the upstream archives each week (~274 MB). It is off by
default; the re-check runs either way. Admins can see the snapshot's age and
the last run's results under **Admin → Health**.

Set `MALICIOUS_ENABLED=false` to turn the flagging off — see
[Environment variables](../reference/env-variables.md).

### End-of-life flagging {#end-of-life-flagging}

A runtime or framework past its published **end-of-life (EOL)** receives no
upstream fixes — a Critical CVE found tomorrow will have no patch. That is a
supply-chain risk distinct from today's CVE count, so the scanner flags it
separately: every scanned component is matched against a curated whitelist of
products tracked by [endoflife.date](https://endoflife.date) (Spring Boot,
Spring Framework, Express, Next.js, Angular, Vue, Django, Rails, Symfony,
Laravel), its release cycle is derived from the version (`3.2.0` → cycle
`3.2`), and the cycle's published EOL is read from a snapshot **bundled with
the release** — scans make zero network calls, so this works air-gapped.

How to read the surfaces:

- **EOL column / badge** — the amber **EOL** badge appears only when the
  cycle is *past* end-of-life. The published date rides the badge tooltip.
- **Blank vs. unknown** — a blank cell means the component is **not a
  tracked product** (the whitelist is deliberately closed: long-tail
  libraries are absent and the scanner never guesses). The drawer's
  End-of-life row distinguishes further: `—` with a tooltip saying either
  "not tracked" or "tracked, but the release cycle could not be determined".
- **Overview notice**: when the anchored scan contains EOL components the
  Overview tab shows a count with a one-click jump to the filtered list.
- The verdict is stored on the shared component catalog and re-evaluated
  when a newer snapshot arrives (release upgrades), so older projects pick
  up newly-published EOL dates without a re-scan.

Set `EOL_ENABLED=false` to turn the flagging off, or point
`EOL_SNAPSHOT_PATH` at a fresher snapshot file on air-gapped installs — see
[Environment variables](../reference/env-variables.md).

### Version currency — behind the latest patch {#version-currency}

A sibling of the [EOL flag](#end-of-life-flagging) that answers a different
question. EOL asks *"is this release line dead?"*; version currency asks *"is
this version behind the newest patch of its — still supported — release
line?"*. A component can be perfectly alive on the `3.2` line and still sit
three patches behind `3.2.7`, quietly missing fixes that already shipped.

The signal is derived from the same vendored endoflife.date snapshot as the
EOL flag (each tracked release cycle carries its latest patch version), so it
is equally offline — zero network at scan time, air-gap safe — and the same
closed whitelist of tracked products applies: a component outside the
whitelist simply shows no currency data, never a guess.

![Components tab with Show only set to Behind latest patch, and the Currency column badge](/img/screenshots/user-components-outdated.png)

How to read the surfaces:

- **Currency column / badge** — an **Outdated** badge, deliberately a step
  below the EOL tone: staleness is a hygiene signal, not a risk verdict. The
  tooltip carries the latest patch version (and its release date when the
  snapshot records one).
- **Drawer row** — the drawer's **Version currency** row distinguishes four
  states: on the latest patch, behind it, tracked-but-undetermined (the
  release cycle's latest patch could not be parsed), and no release-line data
  for this component.
- **Overview notice**: when the anchored scan contains outdated components the
  Overview tab shows an "N component(s) behind latest patch" notice with a
  one-click jump to the pre-filtered list.
- **Filter**: **Show only → Behind latest patch** narrows the table to
  outdated rows (`?outdated=true`).

Two boundaries worth knowing:

- The signal is **release-line** currency — "behind the latest patch of
  *your* line", not "behind the newest version across all lines". Moving to a
  newer major or minor line is an upgrade decision with breaking-change
  implications; this badge only points at the low-risk patch bump.
- Being outdated is **not** a vulnerability verdict — the CVE columns speak
  for themselves. An outdated component with zero findings is merely cheap to
  freshen; an outdated component *with* findings often has its fix inside
  that same patch bump (see the
  [upgrade recommendation](./fixing-vulnerabilities.md#upgrade-recommendation-recommended-version)).

<!-- docs-uat: id=components-outdated-filter-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/components?outdated=true expect=status:200 tier=nightly -->
On the API, `GET /v1/projects/{id}/components?outdated=true` returns only the
outdated rows, and every component carries `currency_state`
(`current` / `outdated` / `unknown`, `null` for untracked components),
`currency_latest`, and `currency_latest_release_date`.

The signal rides the EOL pipeline: `EOL_ENABLED=false` turns both flags off,
and `EOL_SNAPSHOT_PATH` supplies a fresher snapshot on air-gapped installs —
see [Environment variables](../reference/env-variables.md).

## Table view vs. graph view

The Components tab has a **Table / Graph** toggle at the right end of the filter bar, next to **View** and **Export CSV**. Hover or focus a button to see its name. **Table** is the default virtualized list above. **Graph** renders the scan's resolved **dependency graph** (every *parent → child* edge the scanner recorded) as an interactive node-link diagram (left-to-right layout), so you can see *how* a package is pulled in rather than just *that* it is present. Each node is coloured by its highest-severity finding (colour is never the only signal: the detail panel and the tree fallback show a severity label too), and a search box highlights matching packages. Clicking a node opens its details beside the canvas.

The choice is mirrored into `?view=graph` so a reload or shared link keeps the graph open; the graph is scoped to the currently pinned `?scan=` snapshot like every other tab.

Two fallbacks keep the view usable at scale:

- A scan whose graph exceeds the server node cap (`DEPENDENCY_GRAPH_MAX_NODES`, default 5000) is **not** materialised — the view shows a banner pointing you back to the table.
- A graph with no recorded edges (a flat component list) or one past the client render cap falls back to a collapsible **dependency tree**.

## The drawer — component detail

Click any row to open a right-side drawer with:

- **Identity** - the license name with its classification, the `purl` (Package URL), and the component's **Type** (Direct / Transitive / a dash) and **Usage** (Required / Optional / a dash) badges, the same values the row shows.
- **Malicious**, **End-of-life** and **Version currency** - the same signals as the table columns.
- **Vulnerabilities** - open and resolved findings, deep-linked to the vulnerability detail.
- **Obligations** — list of obligations triggered by the component's license (see [Obligations](#obligations)).
- **Show raw data** (button) - the component record as the scan stored it.

The declared and detected licenses and the `source_path` of a detected finding are not in this drawer. Open the license on the **Compliance** tab to see them (see [Declared vs. detected](#declared-vs-detected)).

Closing the drawer keeps you in place on the table — no full-page navigation.

For the approval state of a conditional-license component, switch to the project-level [Approvals](./approvals.md) page (the drawer does not surface approval state in this release). Manual override of the concluded license is not available.

## Direct vs. transitive (dependency depth) {#dependency-depth}

The pipeline collects the **dependency graph** that `cdxgen` records (which package depends on which) and computes, for each component, its **depth**: the shortest distance from a graph root:

| Depth | Meaning | Label |
|---|---|---|
| `1` | A **direct** dependency — your project declares it in its manifest / lockfile. | **Direct** |
| `2` and up | A **transitive** dependency — pulled in only because a direct dependency (or one of *its* dependencies) requires it. | **Transitive** |
| *(empty)* | No depth was computed for this scan - older scans that pre-date this collection, or ecosystems where the scan produced a flat component list with no graph. | - |

The drawer shows the component's depth and a **Direct** / **Transitive** label; the component list surfaces the same values so you can tell at a glance which findings you own directly.

:::note Why depth matters
A vulnerability in a **direct** dependency is usually yours to fix — bump the version you declared. A vulnerability in a **transitive** dependency is the responsibility of whichever direct dependency pulls it in; the fix is often "upgrade the direct parent until it stops requiring the vulnerable version." Depth therefore drives remediation prioritisation — shallow, directly-depended components are the cheapest to fix. The upgrade-recommendation feature builds on this signal.
:::

:::info Shallowest path wins
A component can be reached by several paths at once (a "diamond" — two of your dependencies both pull in the same package). The portal reports the **shallowest** path: if `lodash` is both a direct dependency *and* a transitive one, it is shown as **Direct** (depth `1`). The dependency graph itself (every parent → child edge) is stored per scan so future tooling can show the full path.
:::

## License classification

The **Compliance** tab on a project lists the licenses of the scan, one row per SPDX identifier. The columns are the license, its classification, an **Outbound conflict** mark (when you set an **Outbound license** for the project), the affected components, obligations, the NOTICE file, overrides and exceptions. The filters are search, classification, has obligations, outbound conflict, and sort. The `Has obligations` toggle flips the same surface into the obligations view (see [Obligations](#obligations)). The distribution charts are on the **Overview** tab and the project list, not here.

![Project detail: Compliance tab with one row per license](/img/screenshots/user-licenses-list.png)

Every license is classified into one of four tiers. The **code value** column
shows the value used in API responses, audit logs, and the build gate;
the **UI label** column is what appears in tables and badges.

| Tier (code value) | UI label | Build-gate effect | Examples |
|---|---|---|---|
| `allowed` | **Allowed** | No build-gate effect. | MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, CC0-1.0, Unlicense |
| `conditional` | **Conditional** | Triggers the [approval workflow](./approvals.md). Build proceeds — including after a **Rejected** verdict; see the [approvals caveat](./approvals.md#rejected-verdict). | LGPL-2.x, LGPL-3.x, MPL-2.0, EPL-1.x, EPL-2.0, CDDL-1.0, CC-BY-SA-4.0, CC-BY-ND-4.0 |
| `forbidden` | **Forbidden** | Build gate exits 1 in CI. | AGPL-3.0, GPL-2.0, GPL-3.0, SSPL-1.0, BUSL-1.1, CC-BY-NC-4.0 and its ShareAlike / NoDerivatives variants |
| `unknown` | **Unknown** | Surfaced for review; no automatic block. Always needs human review. | License could not be parsed; SPDX ID not matched by the classifier — see [below](#why-so-many-unknown). |

:::warning Classification source
The legal-tier classification (`forbidden` / `conditional` / `allowed` / `unknown`) starts from a built-in SPDX-to-tier catalog. To change a tier for your organization or team, override it in the [license policies](../reference/license-policies.md). Editing the catalog itself does not last: an upgrade replaces it.
:::

### Why so many `unknown`? {#why-so-many-unknown}

:::info
A free-form license name (for example `The MIT License`) is normalized to an SPDX id first. An SPDX id must then match the catalog exactly: suffix-less variants (`LGPL-3.0` instead of `LGPL-3.0-or-later`, or `GPL-3.0+`) fall through to `unknown`. If a component shows `unknown` despite a well-known license, the source probably emitted a deprecated alias. You can set its tier in the [license policies](../reference/license-policies.md).

A free-form name can hold several licenses, separated by a comma, a semicolon, a slash, a line break, ` + ` or ` & ` (for example `GPL-2.0-only, MIT` or `MIT/GPL`). Each of them is recorded and all of them count, because the name does not say whether you can choose one: the strictest decides the tier. Three spellings mean a choice: `or` in the name or a name that starts with `Dual`, a slash in a Cargo package, and Mozilla's `MPL 1.1/GPL 2.0/LGPL 2.1`. A GNU license without a version in a list counts as "or later". If a component has other license entries too, reading a list never makes it less strict than before: when it would, every license is recorded on its own.

If a license in the list cannot be recognized, the conditional and forbidden ones are still recorded. When there are none, the component stays `unknown`.

The BomLens engine can write one license for such a name in its own SBOM file. That file is kept as the engine wrote it, so it can name one license where the portal records each.

When no license can be read from the scan result, the portal asks the package registry (unless `LICENSE_FETCH_ENABLED=false`). For a list with an unrecognized license, it uses the registry's answer only when that is conditional or forbidden.
:::

A separate, common cause is a manifest that names dependencies without their
licenses — a bare `requirements.txt` or `go.mod` lists packages but carries no
license metadata, so the scanner has nothing to classify. To fill that gap the
pipeline looks the license up in the component's public registry (PyPI, Maven
Central, crates.io, pkg.go.dev, RubyGems, NuGet) by package coordinate and records it as a
*concluded* finding. This is on by default; an **air-gapped** deployment turns
it off with `LICENSE_FETCH_ENABLED=false` (see
[Environment variables](../reference/env-variables.md)), and then such
components stay `unknown` because the registry is unreachable.

### Adding a license exception for one component {#license-waiver}

A **Forbidden** row on the **Compliance** tab has an **Add exception…** button
in its **Exception** column. An exception lets one component past the build
gate despite that license. It is kept in the team's
[license policy](../reference/license-policies.md), or with the team when it has
no policy of its own; [the policy above the team](../reference/license-policies.md#group-exceptions)
stays in effect.

1. Click **Add exception…** on the forbidden row. The dialog lists every
   component under that license that has a package URL.
2. Choose the component. A component that already has an exception shows an
   **Exception** badge with its reason on hover, and a **Remove exception**
   button that puts it back under the build gate. An exception set above the team
   has no such button: it is removed where it was added.
   When the license is an expression such as `GPL-2.0-only AND AGPL-3.0-only`, choose
   the license first: an exception covers one license. The dialog marks each license
   whose exception is enough on its own, and says when two or more are needed.
   A row marked **No exception possible** is blocked and has a name that cannot be read,
   such as `GPL-2.0-only, MIT`. Neither an exception nor a category override reaches it.
   Change **Uncataloged license posture** in the license policy, which applies to every
   uncataloged license (create a policy first if there is none), or correct the license name in the package and scan again.
3. Enter a **Reason**, which is kept as the audit record, and an **Expires**
   date. A forbidden license can only get a temporary exception, so the expiry
   is required and capped by `LICENSE_WAIVE_MAX_DAYS` (90 days by default).
4. Click **Add exception**. The row then shows a count such as
   **Exceptions: 1**; hover it to see each component and its reason.

Only team admins and super admins can add an exception. Other members see the
button disabled with the reason on hover, and so does anyone viewing a pinned
historical scan.

## AI license review flags {#ai-license-review-flags}

Some licenses restrict *how* you may use a component in ways the four-tier legal classification above does not capture, and that standard open-source compliance tooling often misses. BomLens Portal marks two such restriction classes with a review flag, shown as a badge in the license drawer.

The flag is deliberately narrow. It marks only AI-relevant restrictions the tier model (`allowed` / `conditional` / `forbidden` / `unknown`) does not already express. Ordinary open-source licenses - MIT, Apache-2.0, the BSD family, GPL / LGPL - never carry it.

| Flag (code value) | UI label | What it marks | Example licenses |
|---|---|---|---|
| `behavioral_use` | **Behavioral-use restriction** | The license forbids specific *uses* of the software or model — for example military, surveillance, or discriminatory applications — rather than restricting redistribution. | RAIL (Responsible AI License) and OpenRAIL variants; the Llama, Gemma, and Falcon community model licenses. |
| `non_commercial` | **Non-commercial only** | The license permits research or personal use but forbids commercial use. | CC-BY-NC (Creative Commons Attribution-NonCommercial) and its ShareAlike / NoDerivatives variants; other non-commercial source-available terms. |

:::note The flag reports existence, not applicability
A review flag tells you a restriction of that class exists in the license, not that your particular use violates it. Whether a behavioral-use clause or a non-commercial clause actually applies to how your project uses the component is a legal and business judgment a person makes, not the scanner. BomLens Portal follows the principle behind the BomLens `license-flags.jq` rules and the OpenChain AI SBOM guidance: the tool flags the *class* of restriction; a human decides whether it applies.
:::

Behavioral-use and non-commercial restrictions travel with AI models and datasets far more than with conventional code, and they sit outside the redistribution-centric logic of the SPDX legal tiers — so a permissive-looking tier alone can hide them. The flag makes the restriction visible without adjudicating it.

### Reading the flag

- Open a flagged license on the **Compliance** tab and its drawer shows the badge (**Behavioral-use** or **Non-commercial**). The table has no filter for it; over the API, `review_flag` on the licenses endpoint narrows the list.
- The flag is advisory: it never blocks a build and never changes the legal tier. A component can be tier `allowed` and still carry a review flag.
- Flagged licenses also appear in a dedicated "License review needed" section of the generated NOTICE document — see [SBOM → NOTICE file](./sbom.md#notice-file).

## Outbound license conflicts {#outbound-license-conflicts}

The tier model answers "may we use this license here". A different question
decides most real compliance work: *we distribute this project under Apache-2.0
— can it carry this dependency?* The same LGPL-2.1 dependency is unremarkable
in an internal service and a problem in a permissively-licensed library, and no
tier can express that difference, because a conflict exists only relative to
what you ship.

Declare what you ship in the project's **Settings** tab, in the **Outbound license** field ([Projects](./projects.md#anatomy-of-a-project)), as an SPDX
identifier or expression (`Apache-2.0`, `MIT OR Apache-2.0`). The Compliance
tab then judges every license in the scan against it and shows a verdict column
plus a **Outbound conflict** filter.

| Verdict (code value) | UI label | What it means |
|---|---|---|
| `incompatible` | **Incompatible** | The dependency's terms cannot be met while distributing under the license you declared. |
| `conditional` | **Conditional** | Permitted, but the combination carries obligations that depend on how you distribute or link. A person has to check. |
| `unknown` | **Unknown** | Not enough information — the dependency's license was not recognised, or the one you declared was not. |
| `compatible` | **Compatible** | No conflict between this dependency and the declared outbound license. |

Every verdict arrives with the sentence that justifies it, shown in the row's
tooltip and in full in the license drawer, together with the copyleft strength
the license was classified as (permissive, weak / strong / network copyleft, or
unclassified). The reasoning is meant to be argued with, not taken on trust.

:::note Advisory, and never a legal determination
This compares license terms as a documentation aid. `conditional` is used
generously and `incompatible` is reserved for combinations that are
uncontroversial; whether any combination is permissible in your case is a human
and legal judgment. The verdict never blocks a build and never changes a
license's tier.
:::

:::warning No declaration means nothing was assessed
A project with no outbound license declared shows no verdict column at all, and
the tab says so. An empty column is not a clean result — it means the question
was never asked. Clear the field to go back to that state.
:::

Compound expressions follow their operators. A dependency licensed
`MIT OR GPL-3.0-only` is clean against a permissive outbound license, because a
consumer may take the MIT side; `MIT AND GPL-3.0-only` is not, because both
apply at once. A `WITH` exception clause caps a verdict at `conditional` rather
than `incompatible` — such a clause exists precisely to permit the combination
the base license would forbid, so what remains is confirming that it covers
your use.

The outbound side reads the other way round. Declaring `MIT OR Apache-2.0`
means a consumer may end up relying on either branch, so the declaration is
honoured only if *every* license it names can carry the dependency — the
strictest branch decides. That is why an AGPL dependency is `incompatible`
against `MIT OR GPL-3.0-only` even though the GPL branch alone would allow it.

## Declared vs. detected {#declared-vs-detected}

Each license finding has a **kind** that tells you where the license came from. The kind shows as a badge in the license drawer. The tables have no filter for it.

| Kind | Source | What it tells you |
|---|---|---|
| **Declared** | `cdxgen` — read from a dependency's published package metadata (`package.json`, `pom.xml`, `setup.py`, …). | The license the dependency's author *says* it ships under. This is the value the build gate evaluates. Most dependency findings are declared. |
| **Detected** | scancode — scans your project's **first-party** source files directly. Each detected finding carries a `source_path` (the file the license text was found in). | The license actually present in **your own code**. This catches cases the metadata misses — for example a dependency declared `MIT` but with `GPL-3.0`-licensed code copied into your tree. |
| **Concluded** | The multi-ecosystem registry fetcher (Maven Central / PyPI / crates.io / pkg.go.dev / RubyGems / NuGet), used when `cdxgen` produced no SPDX id for a dependency, and to re-check one that would block the build (a package offering a choice of licenses is often recorded with only one of them). | A registry-derived license for a dependency whose own metadata was silent. It is *not* the result of reconciling declared and detected - the portal does not reconcile declared and detected licenses automatically. |

:::note "Detected" means first-party, not dependency source
scancode runs over your **own** source tree only. Third-party dependency sources are deliberately **not** downloaded — that keeps per-scan runtime within budget. So a dependency's license is **declared** (or **concluded** via the registry fallback), never **detected**; **detected** licenses always describe code in your repository.
:::

:::caution Declared and detected can disagree
A component can carry both a **declared** finding (e.g. `MIT` from metadata) and a **detected** finding (e.g. `GPL-3.0` from a source file). The portal shows both side by side and does **not** auto-reconcile them into a single verdict - review the conflict yourself. A `GPL-3.0` detected inside a project you ship as `MIT` is exactly the kind of contamination the detected scan exists to surface.
:::

### When detected licenses are missing

scancode is **best-effort**. Detected licenses can be absent — which is normal and non-fatal; the scan still succeeds with declared licenses — when:

- scancode is not installed in the worker image.
- The first-party tree exceeds the `SCANCODE_MAX_FILES` ceiling, scancode timed out, or its result was too large.
- The relevant code lives inside an **excluded** directory. To stay within the resource budget, scancode skips directories named `node_modules`, `vendor`, `bower_components`, `.venv`, `venv`, `virtualenv`, `site-packages`, `dist`, `build`, `target`, `out`, `.next`, `.nuxt`, `__pycache__`, `.gradle`, `.git`, `.hg`, `.svn`, `.tox`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.idea`, and `.vscode` — at any depth. Code committed under one of these names will not produce a detected license.

## Vendored-OSS identification (SCANOSS) {#vendored-oss}

Some projects — C / C++ and embedded trees especially — carry open source **copied straight into the source tree** with no package manifest (a `liblzma`, `openssl`, or `zlib` folder committed under `src/`). `cdxgen` sees only unnamed `pkg:generic` files there and the real OSS goes unrecorded. **SCANOSS** closes that gap: it fingerprints the source files and matches them against a knowledge base of known OSS releases, so a copied file is recorded as a proper component (name + version + purl) with its detected license.

BomLens Portal treats only **full-file matches** as components. A snippet match (a few lines copied from elsewhere) is noisy and is skipped, so the components that feed the build gate and NOTICE stay clean. Matched components appear on the Components tab tagged as coming from SCANOSS, and their licenses are **Detected** findings, exactly like scancode's.

### How many files backed a match {#vendored-match-coverage}

All the files that matched one component are collapsed into a single entry, and the entry records how many there were in `raw_data.matched_files`. The number is the strength of the claim: a dozen files agreeing on `openssl` is a vendored copy of OpenSSL, while one file agreeing on it may be a widely-copied helper that several projects carry.

A single-file match is still reported. Single-file libraries (`stb_image.h`, `linenoise.c`, and the rest of the header-only family) are among the most commonly vendored code there is, and dropping matches below a file-count threshold removes them along with the noise. An inventory that omits a component looks exactly like a tree that does not contain one, so BomLens Portal reports the count and leaves the judgement to you.

When the matching files disagree about the version — which happens, since a library's files are not all touched in every release — the entry carries the version most of them claimed, and `raw_data.version_candidates` lists the alternatives. Previously each version became its own entry, so one vendored library was inventoried as several.

### When the package manager already found the library {#vendored-declared-merge}

A library can be reported twice: the package manager lists it by its registry name, and the fingerprint match names it by its source repository. When both describe the same library, BomLens Portal keeps one row, the package manager's, and records the fingerprint match on it as `raw_data.fingerprint_match` (the identity the match reported, its version, how many files backed it, and the licenses it saw). Nothing is discarded, and the extra evidence sits on the row where you can read it.

Two things have to hold for the rows to be merged. The fingerprint service lists several identities for one library (its repository, distribution packages, the Go module), and one of them must be the identity the package manager recorded. The versions must also agree; a leading `v` is ignored. A shared name alone never merges rows, and neither does the same identity at a different version, because that means the tree holds a second copy of the library, which is worth seeing as a second entry.

:::warning Off by default — sends fingerprints to an external service
SCANOSS is **disabled unless an operator sets `SCANOSS_ENABLED=true`**. When enabled, it sends file **fingerprints** (hashes, never your source code) to `SCANOSS_API_URL` — the free `api.osskb.org` by default. Because a self-hosted portal shouldn't quietly egress data about your code, this is opt-in: turn it on only if that external match is acceptable, or point `SCANOSS_API_URL` at a **self-hosted SCANOSS** instance to keep everything inside your network. See [Environment variables → Scan pipeline](../reference/env-variables.md#scan-pipeline).
:::

Like scancode, the stage is **best-effort**: if SCANOSS is off, the tool is missing, the endpoint is unreachable, or nothing matches, the scan simply continues without vendored-OSS results — it never fails because of this stage.

## Copied open source (source matching) {#source-match}

On the BomLens engine, a super admin can register a match service that recognizes
open-source files copied into a repository. A group administrator turns it on in the
project's **Settings**, unless the service is registered for every project with a default
branch ([what is sent and how to set it up](../admin-guide/source-matching.md)).

- The libraries it finds are on the **Components** tab with the others, and their
  licenses count for the build gate.
- The **Compliance** tab, the license drawer and the NOTICE file mark a license that only
  the match gives as identified by source matching, and say whether somebody
  [reviewed](#source-match-decide) the library. Until then it is the service's estimate, so
  check it before you publish the NOTICE.
- The vulnerabilities of most of them are not checked. The **Vulnerabilities** tab says so.
- The **Identification** tab says whether the match of a scan is **Verified**: the service
  answered, and its result could be read. If it is not, the scan is judged on what the last
  verified match found, and the tab lists it.
- The same tab lists the matches somebody can decide about, for developers of the project's
  group and group administrators. With a lower role the list is not there.

**Libraries of earlier matches** on that tab lists what the build gate still judges from an earlier
match. For a library that a decision took out, the gate judges only the licenses and
vulnerabilities that the decision did not take out. A library whose version a decision corrected
is listed under its new version among the components; the old version stays in this list only
when it still counts, for example because the approval no longer holds.

If an earlier match blocks a build, see
[how to resolve it](./merge-gates.md#source-match).

### Decide about a match {#source-match-decide}

A match is the service's estimate. A developer of the project's group says under
**Matches to decide about** what it really is:

| Decision | Offered for | Meaning | Needs |
|---|---|---|---|
| **This library** | The files of one library | The match is right | A reason |
| **This library in another version** | The files of one library | The library is right and its version is not | The version |
| **Copied from one library** | A file that several libraries claim | It came from one of them | The library and a reason |
| **Our own code** | Both | Your project wrote these files | A reason |
| **Coincidental match** | Both | The files are alike by chance | A reason |
| **A package we already declare** | The files of one library | They belong to a package the SBOM has under another name | The name of that package |
| **Take the decision back** | A match with a decision | The match waits for a decision again | - |

- **The first three say what is in your product.** The library stays in the SBOM, or joins it,
  counts for the gate like the others and is marked as reviewed. From then on it also counts
  when it is [past end of life](#end-of-life-flagging), if the gate looks at that. If the project
  declares a package of the same name, that package stays as it is and the preview says so. The
  preview does not count the end of life of declared packages, which no decision changes.
- **A file of several libraries counts only for the one you choose.** A library that has no
  other file leaves the SBOM. The form and the preview say when another candidate has stricter
  license terms, by the portal's own classes of licenses and not by your license policy, and when
  the terms of a candidate are not known.
- **Our own code, a coincidental match and a declared package** take the library out of the
  SBOM. A declared package stays as it is declared, and the preview does not list it as leaving.
- The reason can be in the SBOM file that the scan keeps, which the
  [signature bundle](./sbom.md) contains. An SBOM you export on demand does not have it. Write
  nothing there that must stay inside.

An entry of the list is either the files that match one library, or one file that several
libraries claim. Its state says what to do:

| State | Meaning |
|---|---|
| **To decide** | A person should look at it: its license is copyleft or not known, several libraries claim the file, no single version has all of its files, a larger part of a file matches, or whole files match and the library is not in the SBOM |
| **Check again** | An earlier decision is not used any more, because what it was made about changed |
| **Decided** | A decision is saved. It counts once it is confirmed and the branch is scanned again |
| **Added** | Whole files match, the library is in the SBOM (a declared package of the same name counts) and nothing above applies. No decision was needed to put it there, and you can still decide about it |
| **For reference** | Some files match only in small parts, and nothing above applies. No decision is needed |

The matching engine adds a library to the SBOM when at least two files match it (its default,
`SCANOSS_MIN_FILES`). A library that matches a single file is therefore not in the SBOM unless
somebody decides **This library**, or the project declares a package of that name.

The **Decision** column and the opened match show a decision saved on this scan. Otherwise they
show the confirmed decision that the next scan takes and where it was confirmed: on this branch
or ref, for uploaded source, or on the default branch. When this scan does not have it, they say
**Not used in this scan**, with the reason where it is known: the decisions were held back or
[could not be applied](#source-match-not-used), or the decision was confirmed after the scan.
Scan again once the cause is resolved. When the reason is that the evidence changed, another
scan of the same source ends the same way: decide again.

1. Open a match, choose what it is and **Save the decision**. The names of its files help to
   tell; the portal never shows what is in them.
2. Choose **Preview**. It works out all decisions of the branch together and lists the
   libraries that leave the SBOM, join it or get another version, the problems that go away and
   the new ones. Problems are what the build gate and the SCA (software composition analysis)
   check look at, components that need approval, and open vulnerabilities. Nothing has changed
   yet.
3. **Confirm** the preview within seven days, or **Ask for approval** when the organization
   wants a [second person](./approvals.md#change-requests). The preview shows the day. After
   it, ask for a new one: the saved decisions are kept.
4. Scan the branch again. The **Scan** button in **Projects** scans the default branch. Scan
   another one [from your pipeline or the API](./scans.md#start-from-the-api). Decisions are used
   from the next scan on; a finished scan and its build gate stay as they are. For an uploaded
   project, upload the same files again.

The vulnerabilities of a library with a new package URL are looked up during the preview, and
the [license exceptions](#license-waiver) of your policy are judged for its new package URL. Most
libraries named after a source repository (`pkg:github/…`) cannot be looked up. The preview lists
them apart. That does not mean that they have no vulnerabilities, so such a library counts like a
problem that goes away: it needs approval where your organization asks for one.

- **Each branch on its own.** A branch with confirmed decisions of its own uses only those.
  The scans of any other branch use the confirmed decisions of the default branch that fit what
  was matched there, except:
  - one that would make a problem go away there
  - one that brings in a library whose vulnerabilities cannot be looked up, unless an
    administrator approved the decisions on the default branch. Where your organization does not
    ask for approvals, nothing is approved, so confirm such a library on each branch
  - any that is linked to one of these
  - all of them, where your organization asks for an approval of all changes

  A decision left out this way shows as **Suggested** and fills in the form there. It counts on
  that branch once it is confirmed there.
- **A decision ends with what it was made about.** When the files, the possible libraries or
  the declared package change, the match moves to **Check again**, and the earlier decision is
  not used until somebody repeats it.
- **A decision does not allow a license.** If the library is allowed here, add a
  [license exception](#license-waiver): an exception applies at once, a decision from
  the next scan. When a library of an earlier match blocks the build, see
  [how to resolve it](./merge-gates.md#source-match).
- Some matches cannot be decided, for example one with a file over 16 MB or one where only
  part of a file is alike. The tab says why. If such a library blocks the build, add a license
  exception, or take the files out of the repository and scan again.
- While source matching is off for the project, the matches and the decisions are kept but
  not shown, and nothing can be decided.
- A very large result has [limits](../admin-guide/source-matching.md#review-limits).

### When decisions are not used {#source-match-not-used}

A preview can fail, and a scan can end without the decisions you confirmed. The **Identification**
tab says what became of them in the scan: they **were used**, they **were not used** because they
would do something that was not confirmed, or they **could not be worked out**. In the last two
cases the scan is judged without them. They stay confirmed, and the next scan tries again.

| What the tab says | What to do |
|---|---|
| The vulnerabilities of the changed libraries could not be looked up | Ask for the preview again, or scan again. If it happens again, tell an administrator ([what to check](../admin-guide/source-matching.md#vulnerability-lookup)) |
| More would go away than was confirmed | Something changed since the preview, for example a policy or the vulnerability data. Preview and confirm again, then scan |
| The approval of a second person is needed now | Preview again, ask for approval, and scan once it is given |
| A package URL that was not in the preview | Preview and confirm again, then scan |
| The decisions changed while the scan ran | Scan again |

## Obligations

Each license carries **obligations**: duties you must honor when redistributing the component. The portal records the kinds below (see the [glossary](../reference/glossary.md)):

- **Attribution** — preserve the upstream copyright notice.
- **NOTICE preservation** — carry the upstream `NOTICE` file (Apache-2.0 §4(d)).
- **Source disclosure** — make the corresponding source available on demand.
- **Copyleft** — release derivative works under the same license terms.
- **Modifications** — state changes prominently in modified files.
- **Dynamic linking** — LGPL-style: end-users must be able to relink against a modified library.
- **Patent** - what the license says about patents, such as a grant and what ends it (for example Apache-2.0 §3, MPL-2.0 §2.1 and §5.2).

`no-endorsement` (do not use the project name to endorse derivatives) is a known kind that the catalog does not produce today.

The **Compliance** tab with the **Has obligations** toggle on lists the licenses that carry obligations, one row per license with its obligation chips. The **NOTICE file** group at the right end of the toolbar exports it: pick a format (**Text** or **HTML**) and click **Download** to save a NOTICE document summarizing every attribution and license. The endpoint also serves a `markdown` variant via the API. The document carries a copyright line per component (falling back to the component's registry URL when the SBOM recorded no holder) and closes with a **License Texts** section embedding the full text of every license in the project, so the `license_text_inclusion_required` obligation is satisfied by the NOTICE itself. See [SBOM → NOTICE file](./sbom.md#notice-file) for the format / MIME / extension table and the section-by-section contents.

![Project detail: Compliance tab with the Has obligations toggle on, one row per license with its obligations](/img/screenshots/user-obligations-distribution.png)

### Recording that an obligation was met {#fulfilment}

Knowing what a license asks is half the job. Click any obligation chip in the
grid to open the obligation, and record what your project actually did about
it:

- **Status**: *Not started*, *In progress*, *Done*, or *Does not apply*. An
  obligation nobody has touched shows **Not recorded**, which is deliberately
  different from *Not started*: one means nobody has looked, the other means
  somebody looked and has not begun.
- **Needed by**: the date the work is due.
- **What was done**: a note in the words of whoever did it.
- **Where to look**: a link to the release page, the file in the repository,
  or the ticket. A link rather than an upload, so the portal does not become a
  second place the evidence can be out of date.
- **Assign this to me**: takes ownership. A record already assigned to
  somebody else on the team is not reassigned by editing it.

<!-- docs-uat: id=obligation-fulfilments-list-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/obligation-fulfilments expect=status:200 tier=nightly -->
On the API, `GET /v1/projects/{id}/obligation-fulfilments` returns everything
the project has recorded, and `PUT` / `DELETE` on
`/v1/projects/{id}/obligations/{obligation_id}/fulfilment` write and remove one
record. The `PUT` accepts an `If-Match` header carrying the version you read,
and answers 412 when somebody else has changed the record since.

Marking an obligation *Done* stamps who did it and when. Reopening it clears
that stamp, so a record never reads "not done, finished on Tuesday".

A `developer` or higher in the project's group can record fulfilment, not only
a team administrator. From 0.31.1 a role held in a group above it counts too: the person who ships the release is usually the person who added
the attribution. A viewer may read the record but not write it.

:::note The record does not change the NOTICE
The generated NOTICE states what the licenses ask of you. Nothing recorded on
this panel edits it. A fulfilment that could change a compliance document
would be a way to make that document say what somebody wished were true.
:::

:::note Obligation kinds in this release
The obligations catalog covers the kinds listed above. The network-use condition of AGPL and SSPL (§13) is part of the source-disclosure obligation of those licenses. Trademark restrictions (Apache-2.0 §6, BSD-4-clause) and field-of-use restrictions (BUSL-1.1) are not modeled as discrete kinds; read the license text for them.
:::

## Korean license content {#korean-license-content}

When the interface language is Korean, the license **summary** (the
plain-language "what does this license ask of me?" line in the license drawer)
and the **obligation text** are shown in Korean for every license in the
classification catalog. Licenses outside the catalog (`LicenseRef-*`, compound
expressions the catalog does not fully cover) fall back to English.

:::note The English text is authoritative
The Korean rendering is an advisory reading aid, **not** a legal instrument.
Each translated summary and obligation exposes a **Show the original English**
disclosure so you can read the authoritative wording, and the canonical
license text — the full SPDX text bundled in the NOTICE file's *License Texts*
section — is never translated. Rely on the English text for legal review.
:::

## SPDX expressions

Licenses are identified by [SPDX identifiers](https://spdx.org/licenses/). Compound licenses use the SPDX expression syntax:

- `(MIT OR Apache-2.0)` — dual-licensed; either is acceptable.
- `GPL-2.0-or-later WITH Classpath-exception-2.0` - GPL with an exception. The exception is not a license of its own, so the base license decides the tier (here `forbidden`).
- `LicenseRef-proprietary` — non-SPDX license, parsed but not classified.

Hovering an expression in the UI shows the SPDX URL for each component license.

How a compound expression is classified: `OR` takes the less restrictive side (a recognized alternative beats an unknown one), `AND` and `WITH` take the more restrictive side of the parts the catalog knows. Each SPDX id in the expression must match exactly; `GPL-2.0+` is not a catalog id, so it is `unknown`.

## Verify it worked

After a successful scan:

<!-- docs-uat: id=components-count-nonzero kind=ui harness=componentsHaveData(portal-web) tier=nightly -->
1. Component count matches your expectation (close to the count of pinned dependencies in your lockfile).
<!-- docs-uat: id=components-classification-sums kind=manual tier=manual -->
2. The classification distribution chart on the Overview tab counts every component once, so its counts add up to the component total.
<!-- docs-uat: id=licenses-forbidden-highlighted kind=ui harness=licensesGridPopulated(portal-web) tier=nightly -->
3. Forbidden-license components, if any, are highlighted in red and offer **Add exception…** (see [License exceptions](#license-waiver)).

## Troubleshooting

### Many components show `Unknown` license

The license could not be parsed, or the SPDX ID was not in the classifier's exact-match dictionary (see [Why so many `unknown`?](#why-so-many-unknown)). Common causes:

- The package has no `LICENSE` file and no metadata declaration (rare in well-maintained ecosystems).
- A custom license string the classifier does not recognize. The component drawer surfaces the raw string for legal review.
- The source emitted a deprecated SPDX alias (e.g. `LGPL-3.0` instead of `LGPL-3.0-or-later`); an SPDX id must match the catalog exactly. Free-form names are normalized.
- Metadata fetch failed for that ecosystem. Check the log of the worker that ran the scan (`worker-engine` on the default BomLens engine, `worker-scan` on the `inprocess` engine) for `cdxgen` per-ecosystem warnings. See [Which worker runs what](../admin-guide/scan-engine.md#engine-workers).

### Classification looks wrong

Classification starts from the built-in SPDX-to-tier catalog (see [Classification source](#license-classification) above) and the [license policies](../reference/license-policies.md) of your organization and team can override it. If the catalog entry is correct but a detected license disagrees with the declared one, review both findings in the license drawer (see [Declared vs. detected](#declared-vs-detected)).

### Lockfile not detected

`cdxgen` supports 30+ ecosystems but new ones land regularly. `cdxgen` searches subfolders (it runs with its recursive option). Confirm the lockfile is committed to the repository and is not in a folder the scan leaves out (tests, examples, benchmarks). If the ecosystem is unsupported, file an issue with the pipeline output.

## Roadmap

Items the manual previously promised that are not in this release; tracked for later releases.

- Standalone **Type** (ecosystem) and **Classification** columns on the components table - today the type is encoded inside the `purl` shown in the drawer's Identity row, and the classification surfaces via the **Severity** color legend.
- Exact-SPDX **License** filter and **Has open CVE** toggle — planned; the current **License category** multi-select and the search box cover most workflows.
- **Approval status** row inside the component drawer — planned; the project-level [Approvals](./approvals.md) page is the source of truth today.
- Manual **Override concluded license** action in the drawer (Team Admin): planned.

## See also

- [Vulnerabilities](./vulnerabilities.md)
- [Approvals](./approvals.md)
- [SBOM](./sbom.md) — including the [Compliance evidence trail](./sbom.md#compliance-evidence-trail)
