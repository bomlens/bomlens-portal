---
id: dashboard
title: Dashboard
description: "The post-login landing page in BomLens Portal: what needs attention, risk over time, portfolio severity and license mix, and recent runs."
sidebar_label: Dashboard
---

# Dashboard

After you sign in, the portal lands on the **Dashboard** (`/`), a single-page summary of the part of your portfolio you can see: every project your team memberships give you access to.

:::note Switching teams does not narrow this page
The team control in the global bar records which team you are acting *as* — new projects are created under it — but it does not filter what you see. The Dashboard and the project list show everything your memberships reach, whichever team is selected. Scoping a view is something a screen asks for explicitly, through its own filters.
:::

![Dashboard: Needs attention and Risk over time boxes on the left, severity and license distributions on the right, portfolio by team and recent scans below](/img/screenshots/user-dashboard.png)

The page exists to answer the questions you typically arrive with, in the order you tend to ask them:

- *What needs me right now?* (action queue)
- *Is the pile growing or shrinking?* (risk over time)
- *Who is carrying the risk?* (portfolio by team)
- *How many projects carry criticals, and is the license mix shifting?* (severity and license distributions)
- *What ran recently?* (recent scans list)

:::note Audience
Any signed-in user. The data scoping follows your team memberships — projects in teams you do not belong to do not contribute. Super-admins see every team's data.
:::

## What's on the page

The Dashboard is a set of summary boxes, laid out like an overview page: the work and its direction in the wide left column, the two distributions in a narrow right column, and the full-width lists below. Below 1024 px wide the columns stack. The page has no number cards. Each count sits in a row, a legend or the header meta line, and selecting it opens the rows it counts; a count of zero is dimmed and opens nothing.

The header's meta line under the title gives the number of projects you can see (a link to the project list) and when the page last refreshed.

Above the boxes, until it is finished with, sits **Getting started**: four steps for a new deployment, each linking to the screen that does it. Register a project, run the first scan, set a license policy, issue a CI key. The head shows how many are done. While nothing is done the steps are open; once some are, the box starts folded to its head line so the risk summary stays on the first screen. The arrow folds or opens the steps and the page remembers that choice, and the close button hides the box for good if the list is not for you. Each step's tick is read from the server, not remembered in your browser, so a colleague who did the work is credited on your screen too. The box disappears once all four are done. Note what the ticks mean, because each is narrower than it looks. The scan step counts only a scan that *succeeded* and has not been superseded by a later one. The policy step means a license policy applies to you, which an organisation-wide default does on your behalf; nothing records that anyone read it, and until one exists the [built-in license categories](../reference/license-policies.md) apply. The key step means a key was issued and not revoked, which an expired key still satisfies.

When you have saved a search (see [Search](./search.md)), a box with your saved searches also sits at the top; it is not shown while you have none.

The first three boxes are the ones a single-run scan report cannot produce: each needs an account, teams, and scan history that outlives the run that created it.

Counts of findings are taken from each project's **current scan**, the one the [build gate](./projects.md#build-gate-verdict-overview-tab) reads: the latest succeeded scan of the default branch, or of any branch when the default branch has none.

1. **Needs attention**: four count rows. *Approvals waiting* counts components nobody has reviewed and opens `/approvals`. *KEV deadlines* counts projects whose current scan has an open known-exploited (KEV) finding past its CISA due date or due within a week, and its second line splits them into overdue and due soon. *Builds blocked* counts projects whose current scan fails the build gate, as the project's own gate result says, and its second line gives the number of projects per cause. A project with two causes is counted under both. Where the organization's gate reads [exceptions](../reference/gate-result-checks.md#same-verdict), the line also says how many projects pass only because an approved exception released their critical findings; those are not in the count. *Not scanned lately* counts projects with no successful scan in 14 days. The last three open the project list filtered to exactly those projects (`/projects?kev_due=1`, `?gate=blocked`, `?stale=1`), so the number in the row is the number of rows the list shows. If every count is zero the box head says nothing is waiting. If the queue fails to load, the box says so instead of showing zeros, because "nothing is waiting on you" and "we could not check" are different answers.
2. **Risk over time**: three metric rows over a 7-, 30- or 90-day window, chosen in the box head. *Open critical* and *Open KEV* are levels: the standing exposure on the last day, read from each project's current scan only, with the change since the first day of the window and a sparkline. *New vs resolved* is a flow over the scans of every branch: how many findings they opened and closed compared with the previous scan of the same project, branch and scan kind, with a sparkline of the running balance. Each row names its source and window. *Open critical* opens the project list filtered to projects whose worst severity is Critical, and *New vs resolved* opens the scan list; *Open KEV* has no list of its own and opens nothing. A level stays the same on a day when no project's current scan changed, so a flat line can mean nothing changed *or* nobody scanned the default branch, and the line under the rows says so. Past days are computed from the scans that still exist and the default branch as it is set now, so changing the default branch, or retention deleting an old scan, can change them. A scan with nothing before it to compare against contributes no flow at all, because scan retention deletes superseded snapshots and "no earlier scan on record" does not mean "nothing came before". The same daily numbers are available to screen readers as a table.
3. **Vulnerability severity** (right column): one bar of the projects you can see, each counted once under its worst severity in its current scan, with a legend of shape, count and word per grade (Critical, High, Medium, Low, Info, No findings). Selecting Critical, High, Medium or Low opens the project list filtered to that severity. The count does not read VEX status, so a finding marked `Not affected`, `False positive`, `Fixed` or `Suppressed` still counts here. The [build gate](./projects.md#build-gate-verdict-overview-tab) differs: it drops `Not affected`, `False positive` and `Fixed`, and still counts `Suppressed`.
4. **License classification** (right column): the same kind of bar for license classes (Forbidden, Conditional, Unknown, Allowed), each project counted once under its worst class. Selecting a class opens the project list filtered to it.
5. **Portfolio by team**: every project you can see, grouped by the team that owns it, worst first (up to 12 teams, and 12 projects per team; the rest are not listed here, so use the project list for them). A project shows its worst severity as a shape and a word with that grade's count; a project nobody has scanned says *Never scanned* instead of a grade, because its numbers are identical to a clean project's and its meaning is not.
6. **Recent scans**: a full-width table of the most recent scans across the portfolio, with the project (a link to its detail page), the scan kind (`source`, `container` or `sbom`), a status badge, when it started and how long it took. **View all scans** opens the scan list.

The boxes read four endpoints (`/v1/dashboard/action-queue`, `/v1/dashboard/trends`, `/v1/dashboard/portfolio` and `/v1/dashboard/summary`), plus the project and scan lists, each scoped server-side to the projects your team memberships reach. `/v1/dashboard/action-queue` returns each bucket's exact count (`gate_blocked_count`, `stale_project_count`, `kev_sla.project_count`) next to a preview list of at most ten projects; the rows show the count, not the length of the list. The page renders skeletons while the first responses are in flight. Subsequent reloads use the cached response and refetch in the background.

## Services by risk {#services-by-risk}

While both `SERVICES_ENABLED` and [`RISK_V2_ENABLED`](./projects.md#risk-model-v2) are on, a **Services** box follows the portfolio. It lists the [services](./services.md) you can see, by name, each linked to its page:

- **Risk score (v2)** is the highest v2 overall score among the service's linked projects. **Unknown** means no linked project has a known score, not that the service is safe.
- **Coverage** says when the score may understate the risk: some checks are unknown, a project could not be read or has no v2 score, or the service links more projects than the box reads.

The box shows the first 8 services and reads up to 10 linked projects of each. Open **All services** for the rest.

## Global search (⌘K)

Press **⌘K** (macOS) / **Ctrl+K** (Windows / Linux), or click the search box in the header, to open the command palette from anywhere in the app. It searches across every project you can access — scoped server-side to your teams, so results never include another team's data — in four groups:

- **Projects** — jump to a project by name.
- **Pages** — jump to a top-level page (Dashboard, Scans, Policies, …).
- **Components** — find a package by name or purl across your projects; selecting a hit opens that project's **Components** tab filtered to the term.
- **CVEs** — find a vulnerability by CVE id; selecting a hit opens that project's **Vulnerabilities** tab filtered to it.

The Components and CVEs groups query as you type (from three characters up, debounced); Projects and Pages match instantly. Everything is keyboard-navigable: arrow keys to move, Enter to open, Esc to close.

## Empty state

A brand-new deployment with no projects shows **Getting started** and nothing else, rather than a page of zeros. If you have closed **Getting started**, a centered call-to-action ("No projects yet") takes its place; its **Register project** button opens `/projects/new`.

## Error state

If the summary, project list or scan list request fails, the page replaces the boxes with a single inline error ("Could not load dashboard data.") and a **Retry** button, which repeats only the requests that failed. Zeros are never drawn in place of data that did not load. The navigation stays usable. The **Needs attention**, **Risk over time** and **Portfolio by team** boxes load on their own requests, and each shows its own error line if its request fails.

## Verify it worked

After signing in for the first time:

<!-- docs-uat: id=dashboard-active-in-nav kind=ui harness=dashboardActiveInNav tier=nightly -->
1. The header avatar shows your initials and the sidebar highlights **Dashboard**.
<!-- docs-uat: id=dashboard-severity-distribution kind=ui harness=dashboardSeverityDistribution tier=nightly -->
2. The **Vulnerability severity** box shows a bar and a legend entry for Critical, High, Medium and Low (zero is fine). An entry with a count opens the project list filtered to that severity; an entry with zero is dimmed and opens nothing.
<!-- docs-uat: id=dashboard-recent-scans kind=ui harness=dashboardRecentScans tier=nightly -->
3. The recent-scans list either lists at least one row or shows the empty-state message ("No scans yet. Open a project to start one.").
<!-- docs-uat: id=dashboard-services-hidden-when-off kind=ui harness=dashboardServicesHiddenWhenOff tier=nightly -->
4. With `RISK_V2_ENABLED` off (the default), there is no **Services** box.

## See also

- [What to fix first](./prioritisation.md)
- [Projects](./projects.md): drill into a single project from a recent-scans row.
- [Scans](./scans.md): the global scan list that **View all scans** opens.
- [Approvals](./approvals.md): the queue the *Approvals waiting* row opens.
