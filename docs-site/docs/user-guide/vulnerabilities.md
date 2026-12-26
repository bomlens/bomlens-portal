---
id: vulnerabilities
title: Vulnerabilities
description: "Triage CVEs in BomLens Portal: VEX state machine, severity model, remediation-SLA tracking, suppression flow, and re-detection."
sidebar_label: Vulnerabilities
sidebar_position: 4
---

# Vulnerabilities

The **Vulnerabilities** tab lists every open CVE (Common Vulnerabilities and Exposures) the scan pipeline correlated against the project's components. Findings persist across scans — once a CVE is found, it stays in the project's history with its status and triage notes until the underlying component is removed or upgraded.

![Project detail — Vulnerabilities tab with severity filter and per-row CVE links](/img/screenshots/user-vulns-list.png)

:::note Audience
Engineers triaging individual findings; security leads tracking SLA. Mutating the VEX status requires `developer` or higher; bulk suppression requires Team Admin.
:::

## When the list shows zero findings {#vuln-data-unavailable-banner}

Zero findings can mean the project has no vulnerabilities, or that the portal had no vulnerability data when it scanned, typically because the local Trivy DB had not finished downloading on a fresh deployment or the download failed. The screen does not tell the two apart: in both cases the tab shows **No vulnerabilities found**. Do not read an empty list as clean on a new installation. Ask an administrator to check the Trivy DB row of the **Data feeds** box on `/admin/health`, and see [Vulnerability data: Verify it worked](../admin-guide/vulnerability-data.md#verify-it-worked) for the command that checks the DB on disk.

Once the Trivy DB is in place, the automatic re-match beat fills in the findings of source scans and uploaded SBOMs within a few hours, with no action from you. [Container scans](#re-detection) need a new scan.

## Severity model

| Severity | Color token | CVSS v3 (typical) | Build gate |
|---|---|---|---|
| **Critical** | `#dc2626` | 9.0–10.0 | Exits 1 (default) |
| **High** | `#ea580c` | 7.0–8.9 | Not blocked by the default exit code gate |
| **Medium** | `#ca8a04` | 4.0–6.9 | No effect |
| **Low** | `#0891b2` | 0.1–3.9 | No effect |
| **Info** | `#71717a` | — | No effect |

The exit code gate counts open `Critical` findings only; the severity cannot be lowered there. To block High or lower severities, turn on the EPSS condition, or use commit status mode and set the blocking severity of the gate under [Policy of each gate](./merge-gates.md#policies). Which conditions the gate counts is described in [What the build gate counts](./merge-gates.md#gate-conditions).

## VEX state machine

Findings follow the [CycloneDX VEX (Vulnerability Exploitability eXchange)](https://cyclonedx.org/capabilities/vex/) seven-state model. Each finding starts in **New** and transitions as analysts triage it.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> New
  New --> Analyzing: Mark in triage
  New --> Suppressed: Mark suppressed
  Analyzing --> Exploitable: Mark exploitable
  Analyzing --> Not_affected: Mark not affected
  Analyzing --> False_positive: Mark false positive
  Analyzing --> Fixed: Mark fixed
  Analyzing --> Suppressed: Mark suppressed
  Exploitable --> Analyzing: Reopen
  Not_affected --> Analyzing: Reopen
  False_positive --> Analyzing: Reopen
  Fixed --> Analyzing: Reopen
  Suppressed --> Analyzing: Reopen
```

| State | Definition | Build gate |
|---|---|---|
| **New** | Just discovered; not triaged. | Counts. |
| **Analyzing** | Triage in progress. | Counts. |
| **Exploitable** | Confirmed exploitable in this project's context. | Counts. |
| **Not affected** | Component is present but the vulnerable code path is unreachable. | Excluded. |
| **False positive** | Detection is wrong (e.g., wrong purl). | Excluded. |
| **Suppressed** | Silenced by a Team Admin; the finding is still open work. | Counts. |
| **Fixed** | Resolved (component upgraded or patch applied). | Excluded. |

Transitions are logged in the audit log with actor, previous status, new status, and the required justification message.

### Required justification

A move to `Exploitable`, `Not affected` or `False positive` requires a free-text justification of at least 10 characters. `Fixed` and `Suppressed` do not require one, but a short note helps the next reader. The portal stores the justification verbatim, so keep it factual ("upgraded lodash to 4.17.21", "vulnerable code path is in `dev_only` module"). The text appears in CycloneDX VEX exports.

### When a status needs a second person {#transition-approvals}

By default any analyst with the right role closes a finding on their own. An
organization can decide that some outcomes are not one person's to reach:
closing a finding as **Suppressed** or **Not affected** ends the obligation
without the vulnerability being fixed, and some teams want someone else to
approve that before it takes effect.

An administrator turns this on per status in **Policies → Build gate →
"Statuses that need a second person"**. Nothing is selected by default, and
with nothing selected every transition stays a single action.

Unlike the thresholds on the same screen, this setting is a union rather than
an override: a team's list is added to whatever its organization requires. A
team can ask for a second person on more statuses than the organization did,
never on fewer. That is deliberate. The role that can reach a gated status is
the same role that edits the team policy, so a team-level override would put
the control in the hands of the people it applies to.

Once a status is listed:

1. The ordinary transition is refused with `409` and the reason. The finding
   does not move. The same applies to the bulk transition and to VEX import, so
   neither a batch nor an uploaded document is a way around it. An import
   reports those statements as skipped with reason `approval_required` and
   applies the rest of the document normally.
2. Write the justification and choose **Request approval**. This records a
   request and leaves the finding where it is.
3. The request appears on the **Approvals** page for everyone in the team who
   administers it. The person who asked sees their own request listed as
   waiting, without buttons.
4. Another team administrator approves or rejects it. On approval the finding
   moves and the change is audited exactly like a direct transition; on a
   rejection the finding stays where it was and the rejection is kept as part of
   the record.

Two constraints are worth knowing before turning this on:

- **The requester cannot be the approver.** This is enforced on the person, not
  the role, so a team with a single administrator cannot complete any request.
  Give the team a second administrator first.
- **One open request per finding.** A second request while one is waiting is
  refused, so an approver is never deciding one of two conflicting proposals.

If the finding moves while a request is waiting (someone reopens it, say),
approving the stale request fails with `422` and the request stays open
rather than recording an approval of something that never happened.

A request, waiting or decided, belongs to its finding (the package and
vulnerability across every scan of the project) and stays with it through the
automatic re-match, a retried run of the same scan and a later scan. A later
match that no longer reports the finding (the package was upgraded, or the
advisory withdrawn) removes that scan's row, not the request; the finding
keeps it, and it applies again if the finding comes back.

A request follows its finding's project. If the project moves to another
group, the requests waiting on it move to that group's **Approvals** page and
its administrators decide them; the group a request shows (`team_id` in the
API) is always the project's current group. Each request the API returns names
what it is about in `subject_kind`. A vulnerability request is
`security_finding`, with the finding in `security_finding_id` and
`finding_id` null. The request itself may still name a scan's row in
`finding_id`; it is stored on the finding that row belongs to. Before 0.31.0
a project whose verdicts were still kept on each scan stored `sca_finding`
requests on the scan's row; the 0.31.0 upgrade requires none of those to be
left (see [Upgrading](../installation/upgrade.md#sca-verdict-contract)).

Asking for an approval and deciding one wait while a scan of the same project
and kind is being saved, up to 10 seconds, like a direct status change. If the
save takes longer, the request answers `503` with a `Retry-After` header and
nothing is recorded; retry after that many seconds. The approver needs the
team administrator role on the finding's own project group, or on a group
above it; the same role held in another group does not count.

## The findings table

Columns:

- **CVE** — the CVE-YYYY-NNNN identifier (plain text; click-through to NVD is on the roadmap).
- **Severity** — color-coded badge.
- **CVSS**: numeric CVSS v3 base score from the scanner's ratings: NVD's when NVD has rated the CVE, otherwise the rating from the source the severity came from, otherwise the first other rating source by name. CVEs rated only in CVSS v2 or v4.0 show a dash. The score is shared by every project with the CVE: the first scan that rates it sets it, and later scans only fill it while it is empty.
- **EPSS** — the EPSS probability rendered as a percentage (for example `97.3%`). CVEs without an EPSS value show `—`. See [EPSS — exploitation probability](#epss--exploitation-probability).
- **KEV** — a badge shown when the CVE is listed in the CISA KEV (Known Exploited Vulnerabilities) catalog, together with the catalog's remediation due date. See [KEV — known exploited vulnerabilities](#kev).
- **Title** — short summary from the advisory.
- **Affected** — the affected component (`name@version`).
- **Status** — current VEX status.
- **SLA due** - the remediation-SLA due date, graded **Overdue** / **Due soon** / **On track**; a dash when there is no deadline: none applies to the finding, or it has not been calculated yet. See [Remediation SLA and aging](#sla).
- **Discovered** — when *this* scan recorded the finding. A re-scan resets it; the SLA clock uses **First detected** instead — see [First detected vs. Discovered](#first-detected-vs-discovered).

Title, Owner and Discovered start hidden so the default columns fit a 1440 px screen with the sidebar open. Turn them on from the **View** menu's **Columns** list; the table widens and scrolls sideways when they do not fit, and your choice is remembered in this browser. The header row stays at the top while you scroll down, and the select box and CVE column stay at the left while you scroll sideways. The same menu sets the row height (compact 32 px or comfortable 40 px) for every table. Hovering a row, or moving focus into it, shows a button that copies its CVE id.

The **Reachability** column is hidden while no loaded finding has a reachability verdict. It appears as soon as one does, and a column you switch on in the menu always stays.

### Filtering the table {#filter-bar}

Above the table, a row of chips splits the findings into **All**, **Fix available** (a fixed version is known), **No fix yet**, **Known exploited** (listed in CISA KEV) and **Critical and High**. Each chip shows how many findings choosing it keeps, with the other filters applied, and choosing it shows exactly those rows (`?segment=fix_available`, `no_fix`, `kev` or `critical_high`). A chip with no findings cannot be chosen. While the **VEX-suppressed only** filter is on, the chips show no counts, because that filter narrows the rows in the browser.

Under the chips is the filter bar: a **search** box (free text against CVE ID / title / component), then **Status**, **Severity** and **Sort**. **Add filter** adds **Reachability**, **Owner**, **SLA** (`sla`), an **EPSS threshold** (`min_epss`), **VEX-suppressed only** and **License category**. At the right end are **View**, **Export CSV** and **VEX**. Every filter in force shows as a chip under the bar; select a chip's **×** to remove that filter, or **Clear all** to remove them together.

The default sort is **Priority**: KEV-listed findings first, then severity, then EPSS; see [Priority sort](#priority-sort). The sort control also includes **EPSS** (`sort=epss`) and **SLA due** (`sort=sla_due`); rows without a value for the chosen key sort last.

The **KEV deadlines** count on the Overview tab opens this table filtered to the same findings: open KEV findings past CISA's due date or due within a week (`?kev_due=1`). The filter shows as the **KEV deadline** chip.

<!-- docs-uat: id=vulns-list-segment-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities?segment=critical_high expect=status:200 tier=nightly -->
<!-- docs-uat: id=vulns-list-kev-due-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities?kev_due=true expect=status:200 tier=nightly -->

The **Group by** control at the right of the chips swaps the flat findings table for the upgrade-centric remediation worklist; see [Group by upgrade](#group-by-upgrade).

## The drawer — finding detail

Click any row to open:

- **Summary**: title, description, CWE, CVSS vector, and the **EPSS score and percentile** when the daily EPSS sync has scored the CVE (otherwise a dash). See [EPSS: exploitation probability](#epss--exploitation-probability). A finding whose CVE is in the CISA KEV catalog also shows the **KEV badge** and the remediation due date here; see [KEV: known exploited vulnerabilities](#kev). The summary also carries the **SLA chip** (due date plus the Overdue / Due soon / On track state) and a **First detected** row, the start of the SLA clock; see [Remediation SLA and aging](#sla).
- **References** — vendor advisories, fix commits, exploit databases.
- **Why this match**: which advisory feed reported this package as affected: GitHub Security Advisory for language ecosystems, the distribution's own tracker (Alpine Secdb, Debian Security Tracker, Rocky Linux updateinfo) for OS packages. This is who is making the claim, which is what a developer disputing a finding is arguing with. The link opens that feed's advisory listing, not this CVE; the per-advisory links are under **References** above. Some scans report no feed at all, and the section says so rather than sitting empty.
- **Affected**: the project's component and the version it has, plus the **fixed version**, the version that remediates this CVE *for this component*, when the scan pipeline could determine one. See [Fixed version](#fixed-version--the-version-that-remediates-the-cve). The affected component also carries its **dependency depth**: whether it is a **direct** dependency you declared (depth `1`) or a **transitive** one pulled in by another package (depth `2+`). A CVE in a direct dependency is usually yours to fix by bumping the declared version; a CVE in a transitive dependency is fixed by upgrading the direct parent that requires it. See [Direct vs. transitive (dependency depth)](./components-and-licenses.md#dependency-depth).
- **Analysis** — VEX status action buttons. **The buttons you see depend on the finding's _current_ state.** Every terminal decision is routed through the `analyzing` state, so a brand-new finding cannot jump straight to a verdict:
  - **`new`** (just discovered) → **Mark in triage** (`analyzing`) or **Mark suppressed** (`suppressed`). You **cannot** go directly to "not affected" / "exploitable" / "false positive" / "fixed" — triage first.
  - **`analyzing`** (working state) → the five verdicts: **Mark exploitable**, **Mark not affected**, **Mark false positive**, **Mark fixed**, **Mark suppressed**.
  - any **terminal** state (`exploitable` / `not_affected` / `false_positive` / `fixed` / `suppressed`) → **Reopen** back to `analyzing` to re-triage.

  Click a button to open the justification dialog and submit. Moving **into** `suppressed` requires Team Admin or higher (suppression is gated to keep the audit trail clean); every other transition is `developer` or higher.
- **History** — VEX status-transition timeline (who changed the status, when, with what justification).

![Vulnerability drawer — Analysis section with VEX action buttons and justification textarea](/img/screenshots/user-vulns-drawer-vex.png)

## Resolved automatically, and back again {#finding-lifecycle}

Once the portal has moved a project's vulnerability verdicts to the finding
layer (your administrator sees this on **/admin/health**), each finding has
two states:

- the **status** of the finding, which the scans of the
  [default branch](./projects.md) move: a finding the latest default branch
  scan no longer reports is **resolved automatically** (`fixed`), and it
  opens again when a later scan reports it again;
- the **verdict a person gave** (`exploitable`, `not_affected` and so on),
  which only a person changes.

On the project's current scan the **Status** column shows the status. When
the verdict a person gave says something else (the default branch resolved a
finding a person had called exploitable), a person icon follows the badge,
and its tooltip names the verdict. A history icon means the finding came
back after it was resolved; its tooltip says how often. The drawer lists the
same under the status badges: **Resolved** (when), **Came back** (how
often) and **Person's verdict**.

<!-- docs-uat: id=vulns-list-lifecycle-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities expect=status:200 tier=nightly -->
The list and the drawer carry the two states as `status` and
`verdict_status`, with `resolved_at`, `reopened_count` and
`verdict_cut_over` (whether the project's verdicts were moved). The drawer
also carries `pinned_status`, the status as the finding's own scan reads it.

A **past scan** (opened from **Scans** or the release switcher) shows the
verdict a person gave, never the automatic resolution: the build gate, the
pull request comment and the exports of that scan read it the same way. A
person's `fixed` reads `new` on a scan that is not of the default branch,
because fixing the package on the default branch says nothing about a branch
that still has the old version. The drawer of a past scan says so in one
line instead of listing the resolution time.

One finding has one verdict. Before the move each scan kept its own copy,
and a new scan took over the latest one. After it, a verdict given in the
drawer of any scan, current or past, applies to that package and
vulnerability in every scan of the project and check. A past scan therefore
shows the verdict as it is now, not as it was when the scan ran: change a
verdict today and last month's release scan, its build gate and its exports
show the change. Only the automatic resolution never reaches a past scan: a
package upgraded on the default branch later still reads open in the release
scan that shipped the old version.

When the verdicts move, the move takes the latest verdict from each
finding's scans, and the current default branch scan gives every finding
its first status: a finding it still reports is open, one it no longer
reports is resolved. A `fixed` a person gave to a finding that scan still
reports is opened again, since the scan shows the package is still there.
Your administrator sees these counts in the preview before the move.

Findings exceptions apply as well. Where the portal's own scan is the
check's [baseline source](../admin-guide/security-check-uploads.md#baseline-source),
the project's vulnerabilities also appear in the
[DevSecOps findings](./devsecops-findings.md) list, and a
[finding exception](./devsecops-findings.md#exceptions) can cover them. An
exception with a paused SLA stops the deadline shown here. Ask for one from the
**Exception** section of the drawer or the CVE page. The exit code mode's `gate`
field does not read exceptions: an excepted finding counts as its status says.
The merge gates of [commit status mode](merge-gates.md#released) do read them.

### Set the default branch {#default-branch-hint}

<!-- docs-uat: id=project-verdict-cutover-api kind=api auth=admin url=/v1/projects/${PROJECT_ID} expect=status:200 tier=nightly -->
A project's findings are resolved automatically only by scans of its
default branch. When no scan of the default branch exists (the main line is
`master` while the default branch is left at `main`, and only CI scans it),
the verdicts stay on each scan and nothing is resolved automatically. The
**Overview** then shows **Set the default branch**, with a link to
**Settings**, where the same note sits under the **Default branch** field.
Set it to the branch your scans use; the next scan of that branch lets the
verdicts move. The project API reports this per check as
`verdict_cutover[].needs_default_branch`.

## Bulk-transition findings {#bulk-transition}

When several findings share the same disposition — for example, ten findings all on the same library that you've just upgraded — the toolbar's **Bulk action bar** lets you transition them in one shot instead of opening each drawer.

![Bulk action bar — selected-count + Set status to + Apply / Clear, shown after ticking two rows](/img/screenshots/user-vulns-bulk-bar.png)

1. Tick the row-level checkboxes (or the header tri-state checkbox to select every row on the current page — selection clears automatically when you change filter or page so a stale selection cannot leak across views).
2. The action bar at the top of the table shows the selected count and the available verdicts for the *common* current state of the selected rows. If the selection mixes states whose legal next-state intersection is empty, the verdict buttons are disabled with a tooltip explaining why.
3. Pick a verdict and choose **Apply**. The bulk action bar has no justification field, so move a finding that needs a justification (`Exploitable`, `Not affected`, `False positive`) from its drawer, one at a time.

The response is **per-row**: every selected finding gets an outcome in the result alert. Each row carries `success`, an HTTP-style `status_code`, and a machine-readable `error` code. The codes are:

- **transitioned** — `success: true`, `status_code: 200`, `error: null`. The status actually flipped.
- **already_at_target** — `success: true`, `status_code: 200`, `error: "already_at_target"`. The row was already in the requested status; an idempotent no-op is a success, not a failure (it just writes no audit row).
- **invalid_transition** — `success: false`, `status_code: 422`. The move is not allowed by the workflow matrix; the row carries `allowed_to` listing the legal next states.
- **forbidden** — `success: false`, `status_code: 403`. The actor's role is insufficient (e.g. a `developer` moving a row to `Suppressed`).
- **not_found** — `success: false`, `status_code: 404`. The id is not a finding in this project.

The envelope's `succeeded` / `failed` counts sum these (`already_at_target` counts as succeeded). The page reloads the table once the alert closes so the new states are reflected.

Server-side the request is a single `POST /v1/projects/{id}/vulnerabilities:bulk-transition` call with the selected finding ids and a target status. The endpoint runs the same state-machine guard as the per-row endpoint and emits one audit-log row per actually-transitioned finding. The cap is **200 ids per call**. For larger selections, page through and submit in chunks.

:::caution Suppressed transitions still require Team Admin
The bulk endpoint does **not** widen the permissions of the per-row endpoint. Moving *any* selected finding into `Suppressed` still requires Team Admin (or higher) on the project's team. A `developer` submitting a bulk request that includes a `→ Suppressed` transition will see those rows reported as `forbidden` (`status_code: 403`) while the other rows in the same submission complete normally.
:::

### When a change has to wait {#change-busy}

A status change (single or bulk), an assignment change and a ticket status refresh wait while a scan of the same project and kind is being saved, up to 10 seconds. If the save takes longer, the request answers `503` with a `Retry-After` header and nothing is changed; retry after that many seconds. Because each change can wait like this, the status and assignment changes share a per-user budget with the security finding changes (`SECURITY_FINDING_MUTATION_RATE_LIMIT`, default `30/minute`); a request over it answers `429`. The ticket status refresh keeps its own budget (`TICKET_STATUS_REFRESH_RATE_LIMIT`). Your role is checked before the wait, and again only if the project moved to another group meanwhile, so a role lowered during those few seconds does not stop that one change.

## EPSS — exploitation probability

The portal surfaces the [EPSS (Exploit Prediction Scoring System)](https://www.first.org/epss/) score next to CVSS so you can tell *severe* CVEs apart from *likely-to-be-attacked* CVEs.

### EPSS vs. CVSS — what each one answers

- **CVSS** measures **severity** — the theoretical impact if a CVE is exploited. It does not say whether anyone is, or will, exploit it.
- **EPSS** measures the **probability of real-world exploitation** in the next 30 days, as a number from `0` to `1`.

The two are complementary. It is common to find a CVE with CVSS `9.8` (Critical) and an EPSS of `0.01` — severe on paper, but with a low predicted chance of being attacked. Sorting and filtering by EPSS lets you concentrate on the small set of findings that are *actually* dangerous and cut the noise.

:::caution EPSS is best-effort
EPSS data comes from FIRST's daily feed, not from the scanner, and the sync that fetches it (`EPSS_REFRESH_ENABLED`) is **off by default**; see [Data sources](../reference/data-sources.md). It is present **only for CVEs the feed has scored**. Findings without an EPSS value show a dash in the UI and `null` in the API. Treat a missing EPSS as "unknown", not "low". EPSS never replaces CVSS or your VEX triage; it is one more signal.
:::

### How the portal displays EPSS

- **Score** — rendered as a percentage. An EPSS of `0.973` shows as `97.3%`.
- **Percentile** — rendered as "top N%". A finding in the 99th percentile shows as roughly "top 1%", meaning its score is higher than ~99% of all scored CVEs.
- **Missing** — `—` (the Trivy DB has no EPSS value for this CVE).

The score and percentile appear in the findings table's **EPSS** column and in the drawer's **Summary** section.

### Sort and filter by EPSS

- **Sort** — pick **EPSS** in the toolbar's sort control (descending puts the most-likely-exploited findings on top). Findings without an EPSS value always sort last (`NULLS LAST`), regardless of order.
- **Filter** — set the **EPSS threshold** (`min_epss`, a value from `0` to `1`) to show only findings with `epss_score >= min_epss`. For example, `min_epss=0.5` hides everything the model predicts has under a 50% chance of exploitation. Findings with no EPSS value are excluded by the threshold filter (a missing score cannot satisfy `>=`).

### Read EPSS from the API

`GET /v1/projects/{id}/vulnerabilities` returns `epss_score` and `epss_percentile` on every finding (both `null` when the Trivy DB supplied no value). The same fields appear on the finding detail (`GET /v1/vulnerability_findings/{finding_id}`) and on the nested `VulnerabilityRef`.

<!-- docs-uat: id=vulns-list-epss-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities?sort=epss&order=desc expect=status:200 tier=nightly -->
Sort by EPSS, highest first:

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

<!-- docs-uat: id=vulns-api-list-epss kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://trustedoss.example.com/v1/projects/${PROJECT_ID}/vulnerabilities?sort=epss&order=desc"
```

Return only findings the model predicts have at least a 50% exploitation probability:

<!-- docs-uat: id=vulns-api-list-min-epss kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://trustedoss.example.com/v1/projects/${PROJECT_ID}/vulnerabilities?min_epss=0.5"
```

A finding in the response looks like this (other fields omitted):

```json
{
  "cve_id": "CVE-2021-44228",
  "severity": "critical",
  "cvss_score": 10.0,
  "epss_score": 0.974,
  "epss_percentile": 0.999,
  "status": "new"
}
```

:::tip Gate the build on EPSS
EPSS can also drive the CI build gate, so a high-probability CVE fails the build even when it is not Critical. See [Gate the build on EPSS](../ci-integration/github-actions.md#gate-the-build-on-epss-optional).
:::

## KEV — known exploited vulnerabilities {#kev}

The portal flags every finding whose CVE is listed in the [CISA KEV (Known Exploited Vulnerabilities) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — the list of roughly 1,600 CVEs the U.S. Cybersecurity and Infrastructure Security Agency (CISA) has confirmed are exploited in the wild.

### KEV vs. EPSS vs. CVSS

- **CVSS** measures theoretical **severity**.
- **EPSS** predicts the **probability** of exploitation.
- **KEV** records a **confirmed fact** — someone is already exploiting this CVE. A KEV listing outranks any prediction; treat KEV-listed findings as the front of the remediation queue.

### How the portal displays KEV

- **Badge** — a **KEV** badge appears next to the CVE in the findings table and in the drawer's **Summary** section. As with severity, the signal is the label, not color alone.
- **Due date** — the drawer also shows the entry's remediation due date (`kev_due_date`), the deadline CISA assigns to each catalog entry. The deadline binds U.S. federal agencies, not your deployment — read it as an urgency signal. The badge grades that deadline into a three-state day count — see [Due-date status](#kev-due-date-status).
- A finding without the badge is merely **not in the catalog** — absence is not a verdict of safety.

### Due-date status {#kev-due-date-status}

The KEV badge grades the CISA remediation due date so you can read the time pressure without doing calendar math. The findings table and the drawer show the same three states:

| State | When | Display |
|---|---|---|
| **Overdue** | The due date has passed | Red, `D+n` — days past the deadline |
| **Imminent** | Due within the next 7 days | Amber, `D-n` — days remaining |
| **On track** | Due more than 7 days out | Neutral, `D-n` |

As everywhere in the portal, color is never the only signal — the state is carried by the `D-n` / `D+n` day-count label itself, not by the tint alone. And as with the raw due date, the deadline binds U.S. federal agencies, not your deployment: read **Overdue** as the strongest urgency signal CISA publishes, not as a compliance breach on your side.

### Priority sort {#priority-sort}

**Priority** is the findings table's **default sort**. It orders rows by:

1. **KEV** — catalog-listed findings first,
2. **severity** — Critical → Info,
3. **EPSS** — highest exploitation probability first (missing values last).

The top of the table is therefore always the confirmed-exploited, most severe, most-likely-attacked slice of the backlog. Pick any other option in the sort control to override it — the single-key sorts (severity, EPSS, discovered) are unchanged.

With `PRIORITY_STORAGE_ENABLED` on, each row of the API answer also carries the stored [priority tier](./devsecops-findings.md#priority) of its finding: `priority_tier`, `priority_reasons`, `priority_model` and `priority_computed_at`, null until the portal first computes it. The tier does not change this sort's order. The table shows it in a [Priority column](./devsecops-findings.md#priority-screens) with its reasons.

### Where the data comes from

A daily Celery beat task (`trustedoss.kev_catalog_refresh`) downloads the CISA KEV feed and syncs it into the portal's vulnerability catalog. Delisting is synced too: a CVE CISA removes from the catalog loses its badge on the same run. No re-scan is needed — the listing is stored on the CVE itself, so existing findings reflect it immediately.

Three env keys tune the refresh: `KEV_FEED_URL`, `KEV_REFRESH_ENABLED`, and `KEV_REFRESH_TIMEOUT_SECONDS`. See [Environment variables: KEV catalog](../reference/env-variables.md#kev-catalog). Operators can audit the sync (last run, listed / delisted counts, skip reasons) on the admin health page; see [KEV feed row](../admin-guide/vulnerability-data.md#kev-feed-panel).

:::note Air-gapped deployments
A deployment that cannot reach the CISA feed should set `KEV_REFRESH_ENABLED=false`. With the refresh disabled, no KEV data is loaded — **no KEV badges or due dates appear**, and the Priority sort effectively degrades to severity → EPSS.
:::

## Remediation SLA and aging {#sla}

The portal tracks how long every finding has been open against a **per-severity remediation window**, so a policy like "fix Critical CVEs within a week" becomes a filterable, sortable state on the findings table instead of a spreadsheet you keep elsewhere.

### First detected vs. Discovered {#first-detected-vs-discovered}

Two timestamps look similar but answer different questions:

- **Discovered** — when *this* scan recorded the finding row. A re-scan resets it.
- **First detected** — when this (project × component × CVE) combination was first seen in the project. It is carried forward across re-scans, automatic re-matches, and container re-scans, and it is the **start of the SLA clock**. The drawer shows it as the **First detected** row.

The SLA due date is always computed from the first detection, never from the latest scan — re-scanning a project does not reset any deadline. Findings recorded by a release that predates SLA tracking have no stored first-detection time; they fall back to the row's creation time.

### Owning a finding: assignee, deadline and ticket {#assignment}

A finding can carry who is fixing it, by when, and where the work is tracked:

- **Assignee**: anyone active on the project's team. Assigning somebody
  outside the team is refused, because a name that cannot act makes a finding
  look owned while nobody has been asked.
- **Deadline** (`due_on`): a calendar date you set yourself.
- **Ticket**: a link and an identifier in your own tracker. Only `http://` and
  `https://` addresses are accepted.

#### When your date and the policy disagree {#due-date-precedence}

Both deadlines can exist at once, and **the earlier of the two wins**. You can
commit to a date sooner than the policy; you cannot push the policy out.

- Set a date **before** the policy's and it becomes the deadline: the finding
  goes overdue on your date.
- Set a date **after** it and the policy's date still governs. The date you set
  is kept and shown, and the portal tells you at the moment you save it that it
  is not the one in force, so you are not left believing a deadline moved.
- Set a date on a finding whose severity has **no** SLA window (`info`,
  `unknown`) and it becomes that finding's only deadline. Before this, such a
  finding could never be overdue no matter what you wrote on it.

If you need a deadline genuinely relaxed, that is a policy question: change the
severity window, or record the decision as a status change. A due date is a
plan, not an exemption.

The **Overdue / Due soon / On track** state, the `sla` filter, and `sort=sla_due`
all judge whichever deadline is in force. `sla_status` is therefore empty only
when a finding has no deadline **of either kind**, which is narrower than it
used to be.

:::note Deadlines are read in UTC
`due_on` is a date, and it expires at the **end of that day UTC**. If you are
west of UTC, a finding due "the 7th" flips to overdue during your afternoon of
the 7th; east of UTC you get the extra hours. There is no per-organization
timezone setting yet, so pick dates with that in mind.
:::

#### When the assignee can no longer act

Eligibility is checked when you assign, and not again afterwards. If the person
is later deactivated or leaves the team, **the assignment stays**, because deleting it
silently would hide the work. The finding reports whether its assignee is still
active, so "assigned to somebody who cannot act" is visible rather than reading
as ordinary progress.

Deleting a user is the one case that clears the field: their findings become
unassigned rather than blocking the deletion.

#### What the screen shows, and how to take work over {#assignment-on-screen}

The **Owner** column in the list and the **Assignment** block in the drawer
report one of three states, and it is worth knowing which of them is a problem:

| On screen | What it means | Can it be worked on? |
|---|---|---|
| **Unassigned** | Nobody has been asked yet. | Yes, once somebody takes it. |
| **Assigned** (**Assigned to you** when it is yours) | Assigned to somebody active on the team. | Yes, by them. |
| **Owner cannot act** | Assigned, but that person has been deactivated or has left the team. | Not by them. Somebody has to take it over. |

The third state is the one people mistake for a fault in the portal. It is a
state, not an error, and it arises the ordinary way: eligibility is checked when
you assign and not again afterwards, so a finding assigned in March to somebody
who left in June still carries their name. Nothing went wrong at the time. What
would be wrong is clearing the name quietly, because then the work would look
untouched instead of stalled, and nobody would know it had been dropped.

So the portal keeps the name and marks it. That marking is your cue to take the
finding over:

- **A finding nobody owns** offers **Assign to me**, to anyone on the team.
- **A finding whose owner cannot act** offers **Take over from the deactivated
  owner**. Same control, and deliberately different wording, because the two are
  not the same act: one picks up unowned work, the other displaces a name
  already on the row.
- **A finding an active person owns** offers no control at all. If it belongs
  with somebody else, ask them to release it. Quietly taking somebody's work is
  worse than not offering it.
- **A finding you own yourself** can be released back to unassigned, or handed
  to another team member through the **Hand to** list. That list holds everyone
  active on the project's team, and shows a person's name where they have one
  and their id where they do not - a name is optional at registration, and
  somebody without one is still assignable. It never shows email addresses: a
  list for naming colleagues is not a place to read addresses out of.

  The same list appears on an unassigned finding and on one whose owner cannot
  act, which is how work gets distributed rather than only picked up. It does
  not appear while an active person owns the finding; ask them to release it.

Taking a finding over puts your name on it immediately, and it is only ever
your own name: the control assigns to you, so nobody can be volunteered.

#### Finding your own work {#assignment-filter}

The **Owner** filter offers **Anyone**, **Mine**, **Unassigned** and
**Inactive assignee**, and the choice stays in the URL (`?assignee=me`,
`?assignee=unassigned`, `?assignee=inactive`), so a filtered list can be shared
or bookmarked. It also carries into the CSV export, where **Mine** resolves to
whoever exports the file rather than to whoever built the link.

**Unassigned** means the field is genuinely empty, and that is narrower than it
sounds. A finding whose owner cannot act still has an owner, so it is not
unassigned and will not appear there.

**Inactive assignee** is that other group: work assigned to somebody whose
account has been deactivated. An assignment is not removed when an account
closes, because dropping it would hide the fact that somebody had picked the
work up. What it leaves behind is a row that looks owned and cannot move, and
this is how you find those. The list is the sweep worth running after somebody
leaves the team, and [what the screen offers](#assignment-on-screen) is what to
do with each row it returns.

#### Reading a ticket's status back {#ticket-status}

A ticket link tells you where the work is tracked, but the portal does not
watch it. If the ticket closes in your tracker, the finding still shows
whatever it showed before, until you ask it to check.

The **Refresh ticket status** control in the drawer makes ONE call to the
tracker named in the finding's ticket link and records the answer:
`ticket_status` (the tracker's own status name, shown verbatim), whether the
portal reads that as resolved, and when the check last ran. There is no
background poller: nothing checks a ticket unless somebody clicks the
button, and the answer only ever reflects that one click.

A failed check is not an error; it is an answer that says why it could not
find out: no tracker credential configured for that host, the link's host
failed the outbound-request safety check, the tracker rejected the stored
credential, or the ticket does not exist there. The LAST successful answer
stays on the finding until a later check replaces it; a failed check never
clears a status that was already known. If somebody changes the ticket link
while the check is running, the answer is about the old ticket and is not
recorded: the request answers `409`, and a new check asks about the new one.

**Jira Cloud only, today.** The ticket link's host has to match a tracker
credential a super-admin has stored for your organization (see below); other
trackers have no adapter yet and read as "no credential configured"
regardless of what you paste as a link.

##### Storing a Jira credential (admin) {#ticket-status-credential}

A super-admin stores one login per Jira Cloud site per organization: the
account's email and an
[API token](https://id.atlassian.com/manage-profile/security/api-tokens),
not a password:

<!-- docs-uat: id=vuln-ticket-credential-put kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-token -->
```bash
curl -X PUT \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"host":"mycompany.atlassian.net","username":"bot@example.com","api_token":"'"$JIRA_API_TOKEN"'"}' \
  "https://trustedoss.example.com/v1/admin/organizations/$ORG_ID/ticket-credentials"
```

`host` is the tracker's host exactly as it appears in a pasted ticket link
(`mycompany.atlassian.net`); a pasted `https://mycompany.atlassian.net/` is
normalised for you. The token is write-only: it is stored encrypted and
never returned by any endpoint, including the one that created it, so `GET`
shows the host and username and nothing else.

One credential is shared by every team in the organization that pastes a
link to the same Jira site, the same shape as the
[container registry credentials](./scans.md#private-registries) above, and
for the same reason: a Jira site is organization infrastructure, not a
per-team secret. Anyone who can set a ticket link on a finding they can edit
can trigger a check against the issue that link names; the portal always
reads the issue key from the link itself, so a check can never be pointed at
an unrelated issue on the shared site. Jira's own per-issue permissions on
the account behind the stored token still apply, the same as they would for
anyone else using that account.

### Per-severity windows

The due date is *first detected + the severity's window*:

| Severity | Default window | Env key |
|---|---|---|
| Critical | 7 days | `VULN_SLA_DAYS_CRITICAL` |
| High | 30 days | `VULN_SLA_DAYS_HIGH` |
| Medium | 90 days | `VULN_SLA_DAYS_MEDIUM` |
| Low | 180 days | `VULN_SLA_DAYS_LOW` |

`Info` and `Unknown` severities carry **no SLA** — informational findings are not remediation work, and an unknown severity must not be silently assigned a deadline. Their **SLA due** cell shows `—` and they never match any SLA filter. Operators tune the windows per deployment — see [Environment variables — Vulnerability SLA](../reference/env-variables.md#vuln-sla); a non-numeric or non-positive override falls back to the default rather than disabling the clock.

### The three states

The **SLA due** column and the drawer's SLA chip grade the due date into three states:

| State | When | Display |
|---|---|---|
| **Overdue** | The due date has passed | Red alert icon, the word in bold, with the due date |
| **Due soon** | Due within the next 7 days | Amber clock icon, with the due date |
| **On track** | Due more than 7 days out | Grey check icon, with the due date |

The 7-day "due soon" window is fixed, the same grading the [KEV due-date status](#kev-due-date-status) uses. As everywhere in the portal, the state is carried by the label, not by color alone; only the icon is coloured, so the column does not fill the table with colour.

### When the deadline is a person's {#person-deadline}

When the deadline in force is the date a person set under
[Owning a finding](#assignment) rather than the policy's, a person icon
follows the date in the **SLA due** column and in the drawer, and the
tooltip says the date was set by a person.

Once a project's verdicts are on the finding layer, the deadline is the
finding layer's: the last day of the window in UTC, paused while an
exception with a paused SLA covers the finding, and the person's date when
it is earlier. The column, the drawer, the CSV export and the overdue alert
all use this one date, so they never name different days. A finding only a
pull request scan has seen has no deadline until a default branch scan
reports it.

A date you save takes effect at once. The save's response and the next time
the list or the drawer loads show the deadline it gives, without waiting for
the hourly refresh of the finding layer.

Some findings have no SLA deadline: one no default branch scan has given a
status yet (only pull request scans reported it, or its project's verdicts
moved and no default branch scan has run since), one only the secondary
source reported, and one an exception with a paused SLA covers. A date a
person sets on such a finding is still shown, with a person icon and the
label **Set by a person, not an SLA**, in the drawer and in the **SLA due**
column of the default branch list. It is not a deadline: it has no SLA
state, never turns overdue, is not matched by the SLA filter or counted as
overdue, sends no breach alert, and the build gate does not read it. The API
returns it as `manual_due_on`, which is `null` whenever an SLA deadline
applies (the person's date then takes part in that deadline).

A package finding with no status never holds an SLA deadline, whatever date a
person set on it:

<!-- docs-uat: id=vulns-person-date-not-a-deadline kind=sql ctx=postgres expect=rows:0 tier=nightly -->
```sql
-- 0 means none holds a deadline; -1 means there is no such finding to look at
SELECT CASE WHEN count(*) = 0 THEN -1
            ELSE count(*) FILTER (WHERE due_on IS NOT NULL) END
  FROM security_findings
 WHERE check_type IN ('sca', 'container')
   AND status IS NULL;
```

What changes at the move: before it, a finding's deadline was its first
detection, in any scan, plus the window, to the minute. After it, the window
counts whole UTC days from the first time a default branch scan reported the
finding. A deadline can therefore move by up to a day, or later when only
other branches had reported the finding until then. A finding already past
its old deadline at the move keeps getting its overdue alert from the
vulnerability check described under [Breach alerts](#breach-alerts); the
others are alerted by the finding layer's, so each finding gets its alerts
from one of the two. A past scan's list keeps the deadline it had (the
drawer always shows the finding layer's).

### Filter and sort by SLA

- **Filter** - the toolbar's **SLA** control narrows the table to one state (`sla=overdue`, `sla=imminent`, or `sla=ok`). Findings without a deadline (none applies to the finding, or it has not been calculated yet) never match any of these.
- **Sort** — pick **SLA due** in the sort control (`sort=sla_due`). Ascending puts the most urgent finding on top; findings without an SLA always sort last (`NULLS LAST`), regardless of order.

Only **open** work ages against the clock in practice: a finding you disposition (`Not affected`, `False positive`, `Fixed`) keeps its computed dates in the API, but it is out of the build gate and out of the breach sweep below.

### Breach alerts {#breach-alerts}

A daily Celery beat task (`trustedoss.vuln_sla_sweep`, 02:45 UTC) walks every project's **latest succeeded scan** and notifies the owning team when open findings have just crossed their due date:

- Each run alerts on findings that crossed the deadline **since the previous successful run**. Runs normally cover adjacent spans, so a breach is normally announced once.
- A missed run is caught up. If a daily run does not happen (beat or worker down, or the run failed), the next run covers the whole gap in one alert per project, reaching back at most **7 days**. Breaches older than that, and aged breaches in general, live on the `?sla=overdue` view, not in your inbox.
- Delivery is at least once. A run that stops after sending its alerts but before it is recorded as finished, or two runs that overlap in time (for example, a manual run while the scheduled one is still going), can announce the same breach twice.
- Where each run stopped is read from the background task history in the database. The first run after an install or upgrade, or after that history has aged out under `TASK_RUN_RETENTION_DAYS`, covers the last 24 hours.
- Archived projects are skipped. Deactivated accounts and service accounts are not notified.
- Only **open** findings count — the same closed set the build gate uses (`not_affected`, `fixed`, `false_positive` are excluded; `suppressed` still counts as open work).
- The alert is **one aggregated in-app notification per project** for each member of the owning team (kind `vuln_sla_breach`), carrying the crossed-finding count, a severity breakdown, and a link to the Vulnerabilities tab pre-filtered to `?sla=overdue`. It is delivered in-app only, and your per-user in-app preference is respected.

Operators can mute the sweep deployment-wide with `VULN_SLA_ALERTS_ENABLED=false` — see [Environment variables — Vulnerability SLA](../reference/env-variables.md#vuln-sla).

### Read it from the API

`GET /v1/projects/{id}/vulnerabilities` returns `first_detected_at`, `sla_due_date`, and `sla_status` (`overdue` / `imminent` / `ok`, all three fields `null`-capable) on every finding; the finding detail (`GET /v1/vulnerability_findings/{finding_id}`) carries the same fields.

<!-- docs-uat: id=vulns-list-sla-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities?sla=overdue expect=status:200 tier=nightly -->
List only the findings that are past their deadline:

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

<!-- docs-uat: id=vulns-api-list-sla-overdue kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://trustedoss.example.com/v1/projects/${PROJECT_ID}/vulnerabilities?sla=overdue"
```

Order the whole backlog by deadline, most urgent first:

<!-- docs-uat: id=vulns-api-list-sla-sort kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://trustedoss.example.com/v1/projects/${PROJECT_ID}/vulnerabilities?sort=sla_due&order=asc"
```

A finding in the response looks like this (other fields omitted):

```json
{
  "cve_id": "CVE-2021-44228",
  "severity": "critical",
  "status": "new",
  "discovered_at": "2026-07-20T08:12:03Z",
  "first_detected_at": "2026-07-01T02:30:44Z",
  "sla_due_date": "2026-07-08T02:30:44Z",
  "sla_status": "overdue"
}
```

:::note CRA — "without undue delay"
The EU Cyber Resilience Act expects vulnerabilities to be remediated "without undue delay" (Annex I Part II §2); SLA tracking gives you the finding-age evidence and deadlines for that obligation, but it does not by itself make a product compliant. See [CRA compliance mapping](../reference/cra-compliance.md).
:::

## Fixed version — the version that remediates the CVE

The finding drawer's **Affected** section shows a **fixed version** next to each affected component: the version you can upgrade *that component* to so it no longer carries *that CVE*. It answers the first question every triager asks — "what do I bump it to?".

### It is per-(component × CVE), not per-CVE

A single CVE is often patched at **different versions across different packages**, and a single package can be patched at **different versions for different CVEs**. So the fixed version is stored on the individual finding (the `(component, CVE)` pairing), not on the CVE globally. Two components affected by the same CVE can legitimately show two different fixed versions — that is expected, not a bug.

### Where the value comes from

The scan pipeline collects the fixed version from the **Trivy DB findings** for your scan, in priority order:

1. **Structured patched-version lists** Trivy attaches to the finding (the lowest patched version wins).
2. **CycloneDX VEX `affects[].versions[]`** entries marked `status: fixed`.
3. The advisory's free-text **recommendation** ("Upgrade to 2.17.1 or later"), from which the portal extracts the concrete version.

The collected string is validated before it is stored — control characters, oversized values, range operators (`^`, `>=`), and anything that is not a plausible version token are rejected to "unknown" rather than persisted.

### When it is blank

The fixed version shows `—` (and the API returns `null`) when:

- The Trivy DB reports no fix for this component / CVE (the upstream advisory has no patched version yet — a true zero-day or an as-yet-unfixed CVE), **or**
- the finding was discovered by a older scan that pre-dates this collection. Re-scan the project to backfill it.

A blank fixed version means **"no fix version is known"**, not "no fix exists" — always confirm against the upstream advisory before concluding a CVE is unfixable.

### Read it from the API

The fixed version appears as `fixed_version` on the finding detail's affected components and on the component drawer's nested CVE references:

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

<!-- docs-uat: id=vulns-api-finding-detail kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
# finding detail — fixed_version on each affected component
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://trustedoss.example.com/v1/vulnerability_findings/${FINDING_ID}"
```

```json
{
  "cve_id": "CVE-2021-44228",
  "affected_components": [
    {
      "name": "log4j-core",
      "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "fixed_version": "2.17.1"
    }
  ]
}
```

:::note Upgrade recommendations build on this
The fixed version is the input to the **upgrade recommendation (recommended version)**: once each finding knows its fix version, the portal computes the minimal safe bump per component. See [Upgrade recommendation (recommended version)](#upgrade-recommendation-recommended-version).
:::

## Upgrade recommendation (recommended version)

While the [fixed version](#fixed-version--the-version-that-remediates-the-cve) answers "what patches *this* CVE", the **recommended version** answers the next question — "what one version do I bump this component to so it is clean?". It is the **minimum safe upgrade**: the lowest version that resolves **all** of the component's open CVEs at once.

The finding drawer shows it in a **Recommended upgrade** panel, above the references and affected components.

### How it is computed

A single component can carry several open CVEs, each fixed at its own version. The recommended version is the **semantic-version maximum** of those per-CVE [fixed versions](#fixed-version--the-version-that-remediates-the-cve) — the lowest version that is at least every individual fix:

- Component `log4j-core@2.14.1` has two open CVEs, fixed at `2.16.0` and `2.17.1`. The recommended version is **`2.17.1`** — bumping to it clears both.

Only **open** findings count. CVEs you have dispositioned (`Not affected`, `False positive`, `Fixed`) are excluded — exactly the same set the [build gate](#severity-model) considers, so the recommendation never tells you to chase a CVE you already closed.

### Priority signals

The panel also surfaces three signals so you can tell a "fix this now" upgrade from a "fix it eventually" one:

- **Direct dependency** — the component is one you declared yourself (graph depth `1`), so you can bump it in your own manifest immediately. A transitive dependency shows no badge — you fix it by upgrading the direct parent that pulls it in (see [Direct vs. transitive](./components-and-licenses.md#dependency-depth)).
- **Highest severity** — the most severe CVE among the component's open findings.
- **Highest EPSS** — the highest [exploitation probability](#epss--exploitation-probability) among them.

These signals **order** the recommendations (a direct, high-EPSS, critical upgrade is the one to do first); they never change the recommended *version* itself.

### When there is no recommendation

The portal deliberately declines to recommend a version — and says why — rather than suggest a misleading partial upgrade:

- **No known fix version** — at least one of the component's open CVEs has no [fixed version](#fixed-version--the-version-that-remediates-the-cve) (a true zero-day, or a finding scanned by an older build that pre-dates this collection). Bumping to the maximum of the *known* fixes would falsely imply the component is fully clean, so the panel shows a "no recommendation" hint instead.
- **Unparseable fix versions** — every available fix string was malformed and could not be compared.

A "no recommendation" state is informational, not an error — confirm the un-fixed CVEs against their upstream advisories.

### In the CI build-gate comment

The SCA PR comment the [build gate](../ci-integration/github-actions.md) posts includes a **Recommended upgrades** section listing the highest-priority bumps (direct and most severe first), each as `component current → recommended` with the CVEs it resolves. It only appears when there is at least one actionable upgrade.

### Read it from the API

The finding detail (`GET /v1/vulnerability_findings/{finding_id}`) carries an `upgrade_recommendation` object:

```json
{
  "cve_id": "CVE-2021-44228",
  "upgrade_recommendation": {
    "recommended_version": "2.17.1",
    "reason": "ok",
    "direct": true,
    "max_severity": "critical",
    "max_epss": 0.974,
    "finding_count": 2
  }
}
```

`reason` is `ok` (a version was computed), `no_fix_version`, `unparseable_version`, or `no_open_findings`; `recommended_version` is `null` for every value except `ok`.

## Group by upgrade — the remediation worklist {#group-by-upgrade}

The [recommended version](#upgrade-recommendation-recommended-version) is computed per component, but the flat findings table is organised per CVE — so a component with five open CVEs occupies five rows, all fixed by the same single bump. The **By upgrade** view inverts the table: instead of "every open finding, one row each", it shows **every upgrade the project needs, one card each** — the whole remediation worklist at a glance.

Switch views with the toolbar's **Group by** control: **Flat** (the default findings table) ⇄ **By upgrade**. The choice is per-visit — navigating away from the tab returns you to Flat.

![Vulnerabilities tab — By upgrade view with one remediation cluster per component, most-actionable first](/img/screenshots/user-vulns-group-by-upgrade.png)

### Reading a cluster

Each card is one component's **minimum safe upgrade** — the same value the drawer's [Recommended upgrade](#upgrade-recommendation-recommended-version) panel shows, aggregated across the whole project:

- The header reads **Upgrade `{component}` `{current}` → `{recommended}`**, with a **Fixes N** count — how many open findings that single bump resolves.
- The same three [priority signals](#priority-signals) order the list, most-actionable first: a **Direct** badge (a dependency you declared yourself, so you can bump it in your own manifest), the highest severity, and the highest EPSS among the cluster's findings.
- Expand a card to see the individual findings it covers — each carries its own **Fixed in `{version}`** — and clicking one opens the same finding drawer as the flat table.

Components whose open findings have **no published fix** are grouped under **No upgrade available** rather than given a misleading partial bump; the card states the reason ("Some CVEs have no fix version yet" or "Fix version could not be parsed").

### In lock-step with the build gate

Only **open** findings are clustered, which is exactly the set the [build gate](#severity-model) counts. Findings you have closed as `Not affected`, `False positive` or `Fixed` are excluded; `Suppressed` findings stay in because the gate still counts them. The summary line above the cards ("Upgrades: N · Findings they resolve: M") describes precisely the work that stands between the project and a clean gate.

### Read it from the API

<!-- docs-uat: id=vulns-upgrade-clusters-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities/upgrade-clusters expect=status:200 tier=nightly -->
The view is served by a single endpoint:

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

<!-- docs-uat: id=vulns-api-upgrade-clusters kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://trustedoss.example.com/v1/projects/${PROJECT_ID}/vulnerabilities/upgrade-clusters"
```

A cluster in the response looks like this (finding fields abbreviated):

```json
{
  "scan_id": "0197fa2e-…",
  "total_findings": 9,
  "clusters": [
    {
      "component_name": "log4j-core",
      "component_purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "current_version": "2.14.1",
      "recommended_version": "2.17.1",
      "reason": "ok",
      "direct": true,
      "max_severity": "critical",
      "max_epss": 0.974,
      "finding_count": 2,
      "findings": [{ "cve_id": "CVE-2021-44228", "fixed_version": "2.17.1" }]
    }
  ]
}
```

Clusters are computed against the project's **latest succeeded** scan by default; pass `?scan_id=` to anchor them to a specific succeeded scan instead — the same snapshot semantics as the findings list, so an id that is not one of this project's succeeded scans returns `404`. A project with no succeeded scan (or no open findings) returns `200` with an empty `clusters` list and `total_findings: 0`. Reading the view requires `developer` or higher, the same bar as the findings list.

## Download a report (PDF or Excel)

The portal renders a project-level **vulnerability report** from the latest successful scan: a risk summary, the severity and license distribution, the vulnerabilities (with CVE id, CVSS, EPSS, KEV state, and affected component), and the component list. It is generated on demand — there is no batch job to schedule. Two formats are offered: a **PDF** for reading / sharing, and an **Excel (`.xlsx`)** workbook (three sheets — Overview, Components, Vulnerabilities) for filtering and pivoting the data yourself.

### Download from the UI

1. Open the project.
2. Click the **Reports** tab.
3. On the **Vulnerability report** card, click **Download PDF report** or **Download Excel**. The button shows **Generating…** while the document is built, then the download starts.

The file name is `vulnerability-report-<project>.pdf` or `vulnerability-report-<project>.xlsx`. Any inline error from the last attempt appears beside the buttons, and each download is recorded in the Reports tab's export-history table.

:::note Excel formula-injection safety
Cell values sourced from scanned third-party metadata (component names, purls, CVE summaries) are neutralised before export: a value that begins with `=`, `+`, `-`, or `@` is written as literal text, so opening the workbook can never execute a package name as a spreadsheet formula.
:::

### Download from the API

<!-- docs-uat: id=vulns-report-pdf-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerability-report.pdf expect=status:200 retry=5x2s tier=nightly -->
Fetch the report over the API. The PDF endpoint returns the PDF bytes:

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

<!-- docs-uat: id=vulns-api-report-pdf kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://trustedoss.example.com/v1/projects/${PROJECT_ID}/vulnerability-report.pdf"
```

<!-- docs-uat: id=vulns-report-xlsx-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerability-report.xlsx expect=status:200 retry=5x2s tier=nightly -->
The Excel endpoint returns the `.xlsx` workbook bytes:

<!-- docs-uat: id=vulns-api-report-xlsx kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://trustedoss.example.com/v1/projects/${PROJECT_ID}/vulnerability-report.xlsx"
```

The PDF response is `application/pdf`; the Excel response is `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`. Both carry `Content-Disposition: attachment` (the `-OJ` flags tell curl to save under the server-supplied file name) and always reflect the **latest succeeded** scan — pinning to a specific historical scan id is not supported in this release.

| Status | Meaning |
|---|---|
| `200` | PDF download. |
| `401` | Not authenticated — supply a valid token. |
| `404` | Project does not exist, or the caller is not a member of its team (existence-hidden, same posture as the SBOM export). |
| `500` | The PDF renderer failed; the body is `application/problem+json`. Retry, then check the worker image (see Troubleshooting). |

:::note Access
Downloading the report requires `developer` or higher. Cross-team callers receive `404`, not `403`, so a non-member cannot tell whether the project exists.
:::

An organization can set a header line, replace the "BomLens Portal" brand text, and narrow which columns the PDF/HTML report renders; see [Report format templates](../admin-guide/report-format-templates.md). The PDF endpoint also accepts `vulnerability_columns` / `component_columns` query parameters to override the organization default for a single request.

## VEX documents — export & import

Your triage can leave the portal as a standards document and come back in:
**export** the project's current finding statuses as an OpenVEX or
CycloneDX VEX document, or **import** an external one to auto-apply its
statements (a vendor's "not affected" verdict, an edited round-trip, a CI
artifact). Both directions, the status mappings, and the UI buttons live on
their own page — see [VEX documents — export & import](./vex.md).

## Re-detection

The **automatic re-match** compares the stored SBOM of a project's current results with the vulnerability database again, so new CVEs appear without a re-scan. A Celery beat task starts it every 6 hours, with whatever database the last refresh (`TRIVY_DB_REFRESH_HOURS`, default 168) left on the worker.

| Scan | Re-matched? |
|---|---|
| Source scan | Yes, from the SBOM preserved with the source. One archive is kept per project, normally the latest scan's, so older scans of other branches are not re-matched. Not at all with `SCAN_SOURCE_RETENTION=none`. |
| Uploaded SBOM | Yes, from the file you uploaded, while it is the newest result of its branch or tag. Scans without a ref count as one group whatever their kind, so a newer container scan without a ref also ends the re-match of an upload without one. An older upload of the same ref is left out even if it has a release label. |
| Container image | **No.** The image's package list is not stored in a form that can be matched again. Scan the image again to find new CVEs, for example [on a weekly schedule](../best-practices/scan-frequency.md#container-images). |

Archived projects and results replaced by a newer scan are not re-matched, except a scan that a [gate verdict](../reference/gate-verdicts-api.md#reevaluation) stands on.

Each run takes up to `VULN_REMATCH_BATCH_SIZE` scans (default 50), those waiting longest first. A scan that fails waits for its next turn and does not hold up the others. An administrator sees how many scans are behind in the **CVE re-matching** row of [`/admin/health`](../admin-guide/disk-and-health.md#health).

The re-match updates each scan's `vulnerability_findings` rows in place: a finding still reported keeps its id, status, assignment and any [request for a second person](#transition-approvals); a new match is added; a finding no longer reported is removed.

When a re-match finds a new Critical or High CVE, the portal sends it to the Slack and Teams webhooks configured for the deployment. It sends no in-app notification. Email goes only to addresses that a [routing rule](./notifications.md#routing-rules) without a kind list adds, and a deployment with neither a webhook nor such a rule gets no new-CVE message. For one scan, the first 10 findings are sent one by one and the rest as a single summary message. See [admin notifications](../admin-guide/vulnerability-data.md#notifications).

## Suppression vs. not affected vs. fixed

A common point of confusion:

- **Not affected** — you are confident the vulnerable code path does not run. Use sparingly; analysts should be able to point at the file or module.
- **Suppressed** — explicitly silenced for a reason that does not fit the other states (e.g., "internal compensating control"). Use even more sparingly; suppressions should have an expiry date noted in the justification.
- **Fixed** — the component was upgraded / patched, the next scan will (probably) confirm. The portal will auto-promote a `Fixed` finding to closed once the next scan no longer reports it.

## Verify it worked

After triaging:

<!-- docs-uat: id=vulns-status-badge-updates kind=ui harness=vulnStatusUpdates(portal-web) tier=nightly -->
1. The status badge updates immediately in the table.
<!-- docs-uat: id=vulns-audit-recorded kind=sql ctx=postgres expect=rows:>0 tier=nightly -->
2. The audit log records `target_table=security_findings&action=update` with the new `verdict_status`, the earlier one under `previous`, and `analysis_justification` when you gave one.

   ```sql
   -- replace the project, status and justification with those of your triage
   SELECT count(*) FROM audit_logs a
     JOIN security_findings f ON f.id::text = a.target_id
     JOIN projects p ON p.id = f.project_id
    WHERE a.target_table = 'security_findings'
      AND a.action = 'update'
      AND a.diff ->> 'reason' = 'sca_verdict'
      AND a.diff ->> 'verdict_status' = 'analyzing'
      AND a.diff -> 'previous' ? 'verdict_status'
      AND a.diff ->> 'analysis_justification' = 'docs-uat triage assertion'
      AND p.name = 'portal-web'
      AND a.created_at > now() - interval '1 hour';
   ```
<!-- docs-uat: id=vulns-excluded-risk-score kind=manual tier=manual -->
3. Excluded findings stop counting toward the project's risk score.
<!-- docs-uat: id=vulns-excluded-build-gate kind=manual tier=manual -->
4. Excluded findings are excluded from the build gate the next time it is evaluated, with no new scan.

## Troubleshooting

### Findings reappear after suppression

A finding that comes back as `New` after the next scan was probably suppressed at the **scan** level rather than at the **project** level. The portal pins suppression to the project / component / CVE triple — re-check that the suppression metadata matches.

### Severity changed between scans

Upstream feeds occasionally re-score CVEs (NVD analyst review, vendor advisories). The portal stores the severity at scan time and updates on the next resync. The drawer shows both values when they differ.

### A CVE is missing from the report

Possible causes:

- The component's `purl` does not match the Trivy DB's normalization (rare; Maven `groupId:artifactId` style is the most common culprit). File an issue with the scan report.
- The Trivy DB had not finished downloading when the scan ran. The automatic re-match fills them in within a few hours, except for container scans, which need a new scan.
- The CVE is in an ecosystem the Trivy DB does not yet cover. See [Data sources — Ecosystem coverage](../reference/data-sources.md#ecosystem-coverage).

### PDF report download returns `500`

The PDF is rendered in-request with weasyprint. A `500` (with an `application/problem+json` body) means the renderer is unavailable — most often the backend image predates the weasyprint dependency. Rebuild the backend image and retry; if it persists, file an issue with the project id and the request timestamp.

## Roadmap

Items the manual previously promised that are not in this release; tracked for later releases.

- "Last seen" column on the findings table (most recent scan that confirmed the finding) — planned.
- Per-component filter and discovered-date range filter on the findings toolbar — planned; today the search box covers component lookup.
- Standalone **Fix availability** drawer section — today the fix version surfaces as `fixed_version` inside the **Affected** section (real data in this release — see [Fixed version](#fixed-version--the-version-that-remediates-the-cve)), and the per-component minimum safe bump surfaces in the **Recommended upgrade** panel ( — see [Upgrade recommendation](#upgrade-recommendation-recommended-version)).

## See also

- [VEX documents — export & import](./vex.md)
- [Components & licenses](./components-and-licenses.md)
- [Approvals](./approvals.md)
- [Vulnerability data (Trivy DB)](../admin-guide/vulnerability-data.md)
- [Data sources](../reference/data-sources.md)
- [GitHub Actions — gating on CVEs](../ci-integration/github-actions.md)
