---
id: vulnerabilities
title: Vulnerabilities
description: "The Vulnerabilities tab of a project: the findings table, filters, the finding drawer, changing a status and changing many findings at once."
sidebar_label: Vulnerabilities
---

# Vulnerabilities

The **Vulnerabilities** tab lists every CVE (Common Vulnerabilities and Exposures) the scan pipeline correlated against the project's components, with its status. Findings persist across scans: once a CVE is found, it stays in the project's history with its status and triage notes until the underlying component is removed or upgraded.

![Project detail — Vulnerabilities tab with severity filter and per-row CVE links](/img/screenshots/user-vulns-list.png)

:::note Audience
Engineers triaging individual findings; security leads tracking SLA. Mutating the VEX status requires `developer` or higher; bulk suppression requires Team Admin.
:::

This page describes the tab itself: the table, the filters, the drawer and changes to many findings at once. The other pages about vulnerabilities:

- [Triage](./triage.md): how a status is chosen, who has to approve it, and what it changes in the build gate
- [Vulnerability signals](./vulnerability-signals.md): severity, EPSS and KEV
- [Deadlines and ownership](./vulnerability-deadlines.md): SLA, assignee, deadline and ticket
- [Fix vulnerabilities](./fixing-vulnerabilities.md): fixed version, recommended upgrade and the remediation panel
- [Reports](./reports.md): the PDF and Excel report

## When the list shows zero findings {#vuln-data-unavailable-banner}

Zero findings means the scan matched no vulnerabilities. If vulnerability matching cannot run, for example because the Trivy DB is not available yet on a fresh install, the scan fails and shows the reason; it does not end with an empty list. What each engine does is in [When the database is missing or too old](../admin-guide/vulnerability-data.md#db-missing). See [Verify it worked](../admin-guide/vulnerability-data.md#verify-it-worked) for the command that checks the DB on disk.

Libraries found by [source matching](./components-and-licenses.md#source-match) are the exception: the vulnerabilities of most of them are not checked, and the tab says how many of them the scan holds.

## The findings table {#the-findings-table}

Columns:

- **CVE ID**: the CVE-YYYY-NNNN identifier, with the **KEV** badge beside it when the CVE is listed in the CISA KEV (Known Exploited Vulnerabilities) catalog; see [KEV: known exploited vulnerabilities](./vulnerability-signals.md#kev). The CVE ID is plain text in the table; the drawer links it to NVD and OSV.
- **Priority**: the stored [priority tier](./devsecops-findings.md#priority-screens) with its reasons. The column exists only while the deployment computes priorities (`PRIORITY_STORAGE_ENABLED`).
- **Title**: short summary from the advisory.
- **Component**: the affected component (`name@version`), with a `+N` count when more components are affected.
- **Severity**: color-coded badge.
- **CVSS**: numeric CVSS v3 base score from the scanner's ratings: NVD's when NVD has rated the CVE, otherwise the rating from the source the severity came from, otherwise the first other rating source by name. CVEs rated only in CVSS v2 or v4.0 show a dash. The score is shared by every project with the CVE: the first scan that rates it sets it, and later scans only fill it while it is empty.
- **EPSS**: the EPSS probability rendered as a percentage (for example `97.3%`). CVEs without an EPSS value show a dash. See [EPSS: exploitation probability](./vulnerability-signals.md#epss--exploitation-probability).
- **Reachability**: whether the vulnerable code is reachable on the project's call graph; see below.
- **SLA due**: the remediation-SLA due date, graded **Overdue** / **Due soon** / **On track**; a dash when there is no deadline: none applies to the finding, or it has not been calculated yet. See [Remediation SLA and aging](./vulnerability-deadlines.md#sla).
- **Owner**: who is fixing the finding; see [Owning a finding](./vulnerability-deadlines.md#assignment).
- **Status**: current VEX status.
- **Discovered**: when *this* scan recorded the finding. A re-scan resets it; the SLA clock uses **First detected** instead; see [First detected vs. Discovered](./vulnerability-deadlines.md#first-detected-vs-discovered).

Title, Owner and Discovered start hidden so the default columns fit a 1440 px screen with the sidebar open. Where the Priority column exists, a browser that has not chosen columns also starts with CVSS, EPSS and Reachability hidden, to make room for it. Turn columns on from the **View** menu's **Columns** list; the table widens and scrolls sideways when they do not fit, and your choice is remembered in this browser. The header row stays at the top while you scroll down, and the select box and CVE column stay at the left while you scroll sideways. The same menu sets the row height (compact 32 px or comfortable 40 px) for every table. Hovering a row, or moving focus into it, shows a button that copies its CVE id.

The **Reachability** column is hidden while no loaded finding has a reachability verdict. It appears as soon as one does, and a column you switch on in the menu always stays.

Reachability says whether the vulnerable code can be reached on the project's call graph: **Reachable**, **Not reachable** or **Not analyzed**. Only Go modules are analyzed today (best effort, after a source scan), so findings in other ecosystems stay **Not analyzed**, and so do Go findings when the analysis could not run. **Not analyzed** is not a verdict of safety. See [Reachability analysis](../reference/analysis-types.md#reachability-detail).

### Filtering the table {#filter-bar}

Above the table, a row of chips splits the findings into **All**, **Fix available** (a fixed version is known), **No fix yet**, **Known exploited** (listed in CISA KEV) and **Critical and High**. Each chip shows how many findings choosing it keeps, with the other filters applied, and choosing it shows exactly those rows (`?segment=fix_available`, `no_fix`, `kev` or `critical_high`). A chip with no findings cannot be chosen. While the **VEX-suppressed only** filter is on, the chips show no counts, because that filter narrows the rows in the browser.

Under the chips is the filter bar: a **search** box (free text against CVE ID / title / component), then **Status**, **Severity** and **Sort**. **Add filter** adds **Reachability**, **Owner**, **SLA** (`sla`), an **EPSS threshold** (`min_epss`), **VEX-suppressed only** and **License category**. At the right end are **View**, **Export CSV** and **VEX**. Every filter in force shows as a chip under the bar; select a chip's **×** to remove that filter, or **Clear all** to remove them together.

The default sort is **Priority**: KEV-listed findings first, then severity, then EPSS; see [Priority sort](./vulnerability-signals.md#priority-sort). The sort control also includes **EPSS** (`sort=epss`) and **SLA due** (`sort=sla_due`); rows without a value for the chosen key sort last.

The **KEV deadlines** count on the Overview tab opens this table filtered to the same findings: open KEV findings past CISA's due date or due within a week (`?kev_due=1`). The filter shows as the **KEV deadline** chip.

<!-- docs-uat: id=vulns-list-segment-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities?segment=critical_high expect=status:200 tier=nightly -->
<!-- docs-uat: id=vulns-list-kev-due-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities?kev_due=true expect=status:200 tier=nightly -->

The **Group by** control at the right of the chips swaps the flat findings table for the upgrade-centric remediation worklist; see [Group by upgrade](./fixing-vulnerabilities.md#group-by-upgrade).

<span id="the-drawer--finding-detail"></span>

## The drawer: finding detail {#the-drawer-finding-detail}

Click any row to open the drawer. It shows these parts, in this order:

- **Header**: the severity, the CVSS score, the **EPSS score and percentile** (only when the daily EPSS sync has scored the CVE; otherwise nothing is shown), the **KEV badge** with the remediation due date when the CVE is in the CISA KEV catalog, the **SLA chip** (due date plus the Overdue / Due soon / On track state), the reachability chip and the status badge. Below them are the **CVE ID** with a copy button and **Look it up** links to NVD and OSV, the **First detected** row (the start of the SLA clock), and the CVSS **Vector** with a copy button. See [EPSS: exploitation probability](./vulnerability-signals.md#epss--exploitation-probability), [KEV: known exploited vulnerabilities](./vulnerability-signals.md#kev) and [Remediation SLA and aging](./vulnerability-deadlines.md#sla).
- **VEX provenance**: only when an imported VEX document set the status; see [VEX documents](./vex.md).
- **Summary**: the advisory's summary and description.
- **Recommended upgrade**: the lowest version that clears all of the component's open CVEs; see [Upgrade recommendation](./fixing-vulnerabilities.md#upgrade-recommendation-recommended-version).
- **References**: vendor advisories, fix commits, exploit databases.
- **Why this match**: which advisory feed reported this package as affected: GitHub Security Advisory for language ecosystems, the distribution's own tracker (Alpine Secdb, Debian Security Tracker, Rocky Linux updateinfo) for OS packages. This is who is making the claim, which is what a developer disputing a finding is arguing with. The link opens that feed's advisory listing, not this CVE; the per-advisory links are under **References** above. Some scans report no feed at all, and the section says so rather than sitting empty.
- **Affected components**: the project's component, the version it has and its purl, plus **Fixed in**, the version that remediates this CVE *for this component*, when the scan pipeline could determine one (the line is left out otherwise). See [Fixed version](./fixing-vulnerabilities.md#fixed-version--the-version-that-remediates-the-cve). The drawer does not show the CWE or the dependency depth. Whether the component is a **direct** dependency you declared or a transitive one appears as the **Direct dependency** badge in **Recommended upgrade**. A CVE in a direct dependency is usually yours to fix by bumping the declared version; a CVE in a transitive dependency is fixed by upgrading the direct parent that requires it. See [Direct vs. transitive (dependency depth)](./components-and-licenses.md#dependency-depth).
- **Analysis**: the **Justification** box and the status buttons. **The buttons you see depend on the finding's _current_ state.** Every terminal decision is routed through the `analyzing` state, so a brand-new finding cannot jump straight to a verdict:
  - **`new`** (just discovered): **Move to analyzing** (`analyzing`) or **Suppress** (`suppressed`). You **cannot** go directly to "not affected", "exploitable", "false positive" or "fixed"; triage first.
  - **`analyzing`** (working state): the five verdicts **Mark exploitable**, **Mark not affected**, **Mark false positive**, **Mark fixed** and **Suppress**.
  - any **terminal** state (`exploitable`, `not_affected`, `false_positive`, `fixed`, `suppressed`): **Move to analyzing**, to re-triage.

  Write the reason in the **Justification** box first, then click a button; there is no separate dialog. Moving **into** `suppressed` requires Team Admin or higher (suppression is gated to keep the audit trail clean), and the **Suppress** button is disabled for other roles. Every other transition is `developer` or higher. When your organization asks for a second person on a status, the change is refused and a **Request approval** button appears; see [When a status needs a second person](./triage.md#transition-approvals).
- **Ownership**: who is fixing the finding, the deadline and the ticket; see [Owning a finding](./vulnerability-deadlines.md#assignment).
- **Exception**: asks for a [finding exception](./devsecops-findings.md#exceptions-request) for this vulnerability.
- **Status history**: the timeline of status changes, each with the earlier and the new status, when it changed and the ID of the user who changed it. The justification is not shown here; it is in the audit log (see [Verify it worked](#verify-it-worked)).

![Vulnerability drawer: Analysis section with VEX action buttons and justification textarea](/img/screenshots/user-vulns-drawer-vex.png)

## Bulk-transition findings {#bulk-transition}

When several findings share the same disposition (for example, ten findings all on the same library that you've just upgraded), the toolbar's **Bulk action bar** lets you transition them in one shot instead of opening each drawer.

![Bulk action bar: selected-count + Set status to + Apply / Clear, shown after ticking two rows](/img/screenshots/user-vulns-bulk-bar.png)

1. Tick the row-level checkboxes, or the header checkbox to select the rows loaded so far. The table loads 100 rows at a time as you scroll, and a selection holds at most 200 rows. If more than 200 findings share a disposition, narrow the filters and work through them in several rounds. The selection clears when you change the filters or the sort, so a stale selection cannot leak across views.
2. The action bar at the top of the table shows the selected count and a **Set status to** list with the statuses that every selected row can move to. If the selected rows have no state in common that they can all move to, the list is disabled with a message explaining why. A `developer` is not offered **Suppressed**.
3. Choose a status, enter the justification once and choose **Apply**. The same text is recorded on every row. `Exploitable`, `Not affected` and `False positive` need at least 10 characters, as in the drawer.
4. The result alert reads "N succeeded, M failed (of total)". It names at most 3 failed rows with the reason; for the rest it only counts them (**+N more**). The table reloads at once. Refused rows stay selected and the justification stays in its field, so you can correct the request and apply it again.

A request carries one target status for all selected rows. If your organization asks for a second person on that status (see [When a status needs a second person](./triage.md#transition-approvals)), the whole request is refused with `409` and no row changes.

The response is **per-row**: every selected finding gets an outcome. Each row carries `success`, an HTTP-style `status_code`, and a machine-readable `error` code. The codes are:

- **transitioned**: `success: true`, `status_code: 200`, `error: null`. The status actually flipped.
- **already_at_target**: `success: true`, `status_code: 200`, `error: "already_at_target"`. The row was already in the requested status; an idempotent no-op is a success, not a failure (it just writes no audit row).
- **invalid_transition**: `success: false`, `status_code: 422`. The move is not allowed by the workflow matrix; the row carries `allowed_to` listing the legal next states.
- **justification_required**: `success: false`, `status_code: 422`. The target needs a justification of at least 10 characters and the request had none, or a shorter one.
- **forbidden**: `success: false`, `status_code: 403`. The actor's role is insufficient (e.g. a `developer` moving a row to `Suppressed`).
- **not_found**: `success: false`, `status_code: 404`. The id is not a finding in this project.

The envelope's `succeeded` / `failed` counts sum these (`already_at_target` counts as succeeded).

Server-side the request is a single `POST /v1/projects/{id}/vulnerabilities:bulk-transition` call with the selected finding ids and a target status. The endpoint runs the same state-machine guard as the per-row endpoint and emits one audit-log row per actually-transitioned finding. The cap is **200 ids per call**. For larger selections, submit in chunks.

:::caution Suppressed transitions still require Team Admin
The bulk endpoint does **not** widen the permissions of the per-row endpoint. Moving *any* selected finding into `Suppressed` still requires Team Admin (or higher) on the project's team. Because a request has one target status, a `developer` who sends `Suppressed` gets every row back as `forbidden` (`status_code: 403`) and nothing changes. The screen does not offer **Suppressed** to that role.
:::

### When a change has to wait {#change-busy}

A status change (single or bulk), an assignment change and a ticket status refresh wait while a scan of the same project and kind is being saved, up to 10 seconds. If the save takes longer, the request answers `503` with a `Retry-After` header and nothing is changed; retry after that many seconds. Because each change can wait like this, the status and assignment changes share a per-user budget with the security finding changes (`SECURITY_FINDING_MUTATION_RATE_LIMIT`, default `30/minute`); a request over it answers `429`. The ticket status refresh keeps its own budget (`TICKET_STATUS_REFRESH_RATE_LIMIT`). Your role is checked before the wait, and again only if the project moved to another group meanwhile, so a role lowered during those few seconds does not stop that one change.

## VEX documents - export & import {#vex-documents--export--import}

Your triage can leave the portal as a standards document and come back in:
**export** the project's current finding statuses as an OpenVEX or
CycloneDX VEX document, or **import** an external one to auto-apply its
statements (a vendor's "not affected" verdict, an edited round-trip, a CI
artifact). Both directions, the status mappings, and the UI buttons live on
their own page — see [VEX documents — export & import](./vex.md).

## Re-detection {#re-detection}

Every 6 hours the portal compares the stored SBOM of each project's current results with the vulnerability database again, so new CVEs appear without a re-scan. Source scans and uploaded SBOMs are re-matched; a container image is not, so scan the image again to find new CVEs. Which scans are re-matched and what is sent when a new Critical or High CVE appears are described in [Re-detection](../admin-guide/vulnerability-data.md#re-detection).

## Verify it worked {#verify-it-worked}

After triaging:

<!-- docs-uat: id=vulns-status-badge-updates kind=ui harness=vulnStatusUpdates(portal-web) tier=nightly -->
1. The status badge updates immediately in the table.
<!-- docs-uat: id=vulns-audit-recorded kind=sql ctx=postgres expect=rows:>0 tier=nightly -->
2. The finding's drawer lists the change under **Status history**. The audit log records `target_table=security_findings&action=update` with the new `verdict_status`, the earlier one under `previous`, and `analysis_justification` when you gave one. A super admin reads it on `/admin/audit` by filtering the target table and the action. An operator with database access can count it with the query below. The query is what the documentation tests run: replace the project, status and justification with those of your triage.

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
3. The default risk score (v1) ignores verdicts, so it does not change. With [risk model v2](./projects.md#risk-model-v2) on, findings closed as not affected, false positive or fixed leave the score.
<!-- docs-uat: id=vulns-excluded-build-gate kind=manual tier=manual -->
4. Excluded findings are excluded from the build gate the next time it is evaluated, with no new scan.

## Troubleshooting {#troubleshooting}

### A fixed finding shows as New on another branch {#a-fixed-finding-shows-as-new-on-another-branch}

A verdict belongs to the finding of the project, not to one scan. A person's `Fixed` reads `New` on a scan that is not of the default branch, because fixing the package on the default branch says nothing about a branch that still has the old version. The finding stays `Fixed` on the default branch; see [Resolved automatically, and back again](./triage.md#finding-lifecycle).

### Severity changed between scans {#severity-changed-between-scans}

Upstream feeds occasionally re-score CVEs (NVD analyst review, vendor advisories). The portal stores the severity at scan time and updates it at the next scan or re-match (every 6 hours by default).

### A CVE is missing from the report {#a-cve-is-missing-from-the-report}

Possible causes:

- The component's `purl` does not match the Trivy DB's normalization (rare; Maven `groupId:artifactId` style is the most common culprit). File an issue with the scan report.
- The CVE is in an ecosystem the Trivy DB does not yet cover. See [Data sources — Ecosystem coverage](../reference/data-sources.md#ecosystem-coverage).

### PDF report download returns `500` {#pdf-report-download-returns-500}

The PDF is rendered in-request with weasyprint. A `500` (with an `application/problem+json` body) means the renderer is unavailable — most often the backend image predates the weasyprint dependency. Rebuild the backend image and retry; if it persists, file an issue with the project id and the request timestamp.

## Sections that moved {#moved-sections}

Sections of this page moved to other pages. A link that still uses an old anchor of this page lands here. Use the new place:

- [Severity model](./vulnerability-signals.md#severity-model)<span id="severity-model"></span>
- [VEX state machine](./triage.md#vex-state-machine)<span id="vex-state-machine"></span><span id="required-justification"></span><span id="transition-approvals"></span>
- [Resolved automatically, and back again](./triage.md#finding-lifecycle)<span id="finding-lifecycle"></span><span id="default-branch-hint"></span>
- [EPSS - exploitation probability](./vulnerability-signals.md#epss--exploitation-probability)<span id="epss--exploitation-probability"></span><span id="epss-vs-cvss--what-each-one-answers"></span><span id="how-the-portal-displays-epss"></span><span id="sort-and-filter-by-epss"></span><span id="read-epss-from-the-api"></span>
- [KEV - known exploited vulnerabilities](./vulnerability-signals.md#kev)<span id="kev"></span><span id="kev-vs-epss-vs-cvss"></span><span id="how-the-portal-displays-kev"></span><span id="kev-due-date-status"></span><span id="priority-sort"></span><span id="where-the-data-comes-from"></span>
- [Remediation SLA and aging](./vulnerability-deadlines.md#sla)<span id="sla"></span><span id="first-detected-vs-discovered"></span><span id="assignment"></span><span id="due-date-precedence"></span><span id="when-the-assignee-can-no-longer-act"></span><span id="assignment-on-screen"></span><span id="assignment-filter"></span><span id="ticket-status"></span><span id="per-severity-windows"></span><span id="the-three-states"></span><span id="person-deadline"></span><span id="filter-and-sort-by-sla"></span><span id="breach-alerts"></span><span id="read-it-from-the-api"></span>
- [Storing a Jira credential (admin)](../admin-guide/ticket-integration.md#ticket-status-credential)<span id="ticket-status-credential"></span>
- [Fixed version - the version that remediates the CVE](./fixing-vulnerabilities.md#fixed-version--the-version-that-remediates-the-cve)<span id="fixed-version--the-version-that-remediates-the-cve"></span><span id="it-is-per-component--cve-not-per-cve"></span><span id="where-the-value-comes-from"></span><span id="when-it-is-blank"></span><span id="read-it-from-the-api-1"></span>
- [Upgrade recommendation (recommended version)](./fixing-vulnerabilities.md#upgrade-recommendation-recommended-version)<span id="upgrade-recommendation-recommended-version"></span><span id="how-it-is-computed"></span><span id="priority-signals"></span><span id="when-there-is-no-recommendation"></span><span id="in-the-ci-build-gate-comment"></span><span id="read-it-from-the-api-2"></span>
- [Group by upgrade - the remediation worklist](./fixing-vulnerabilities.md#group-by-upgrade)<span id="group-by-upgrade"></span><span id="reading-a-cluster"></span><span id="in-lock-step-with-the-build-gate"></span><span id="read-it-from-the-api-3"></span><span id="remediation-panel"></span>
- [Download a report (PDF or Excel)](./reports.md#download-a-report-pdf-or-excel)<span id="download-a-report-pdf-or-excel"></span><span id="download-from-the-ui"></span><span id="download-from-the-api"></span>
- [Suppression vs. not affected vs. fixed](./triage.md#suppression-vs-not-affected-vs-fixed)<span id="suppression-vs-not-affected-vs-fixed"></span>


## See also {#see-also}

- [VEX documents — export & import](./vex.md)
- [Components & licenses](./components-and-licenses.md)
- [Approvals](./approvals.md)
- [Vulnerability data (Trivy DB)](../admin-guide/vulnerability-data.md)
- [Data sources](../reference/data-sources.md)
- [GitHub Actions — gating on CVEs](../ci-integration/github-actions.md)
