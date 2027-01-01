---
id: projects
title: Projects
description: Register, configure, and archive projects in BomLens Portal, the unit that ties together scans, components, vulnerabilities, and obligations.
sidebar_label: Projects
---

# Projects

A **project** is the unit of source-tracked software the portal knows about. It owns scans, components, vulnerabilities, license findings, obligations, and a generated `NOTICE` file. Most workflows start by adding a project.

:::note Audience
Engineers and team leads who scan their own services. Requires sign-in. The role on the project's team must be `developer` or higher to create / archive; Team Admin to restore an archived project or change visibility.
:::

## Anatomy of a project

| Field | Description |
|---|---|
| **Name** | Display label (free text). Need not be unique — two projects in the same team may share a name; the **slug** is the unique key. |
| **Slug** | URL-safe identifier: 1 to 64 lowercase letters, digits and `-`, not starting or ending with `-`; `organization` is reserved. Unique within a team - a duplicate slug is rejected with `409`. The registration screen derives it from the name; over the API you send it. |
| **Description** | Optional free-text summary surfaced on the project list and Overview tab. |
| **Git URL** | Optional. Git URL the scan pipeline clones from; without one, upload a `.zip` or a folder when you scan. Use HTTPS (see [Troubleshooting](#troubleshooting)). A private repository needs a stored credential. See [Private repositories](#private-repositories). |
| **Default branch** | The project's main line (defaults to `main`). The portal compares it with each scan's ref, or with the branch the scan received when it named no ref, to tell default branch scans from others. It does not choose the branch the **Scan** button clones; see [Branch selection for source scans](./scans.md#from-the-ui). Editable from **Project Settings** after creation. |
| **Visibility** | `team` (the only value accepted in this release — visible to members of the owning team). Set automatically on creation; mutable only via PATCH. |
| **Outbound license** | Optional. The license this project is distributed under, as an SPDX id or expression (`Apache-2.0`, `MIT OR Apache-2.0`). It is `declared_license` over the API. Set it on the project's **Settings** tab; the registration form does not have it. The **Compliance** tab judges every dependency against it ([Outbound license conflicts](./components-and-licenses.md#outbound-license-conflicts)); empty means no judgement. |
| **Owning team** | The team the project belongs to. Defaults to the team selected in the global bar; if you belong to several, the creation form lets you override it. |
| **Owning part of the organization** | Optional free text: a division, a cost center, a squad: whatever your organization calls it. Filters the project list. |
| **Who to ask** | Optional free text: a name, a team alias or an address. |
| **Distribution** | Optional. How the software reaches its users. See [Distribution](#distribution-model). |

## Organizational attributes {#organizational-attributes}

Two of these fields are deliberately free text. A division, a cost center and a squad are the same slot to different organizations, and a fixed vocabulary would be wrong for most of them. Whatever you type is stored trimmed, so `Platform` and `Platform ` end up as one bucket in the filter rather than two that look identical on screen.

Leave them empty and nothing changes: a project with no attributes appears in every unfiltered list, exactly as before. Set them and the project list can be narrowed to one owning unit.

### Distribution {#distribution-model}

Unlike the two above, this is a fixed list, because it is not an organizational label. It is what decides which license obligations bind: offering a network service and shipping a binary are the difference between AGPL section 13 applying and not.

| Setting name (**Project Settings**) | API value | Meaning |
|---|---|---|
| Used inside the organization only | `internal` | Used inside the organization; not conveyed to anyone outside it. |
| Offered as a network service | `saas` | Offered to users over a network. |
| Shipped as a binary | `binary` | Shipped as a compiled artefact. |
| Shipped as source | `source` | Shipped as source. |
| Shipped inside a device | `embedded` | Shipped inside a device. |
| Not decided | empty | Not stated; see below. |

A misspelt value is rejected rather than stored, so a typo cannot quietly become a sixth category that nothing matches.

**Not decided is a valid answer, not a blank to fill.** A project that has not said how it ships is judged as though it ships every way, which is the conservative reading and is what the portal already assumes. Nothing about verdicts changes when you set this field in this release; it records the fact and drives the filter.

The project list has a **Distribution** filter with one option that is not a stored value: **Not decided**, which finds the projects still to be filled in. Equality never matches an empty column, so this needs its own option, and it is the one you want while working through a portfolio.

## Adding a project — UI

1. Sign in.
2. Click **Projects** in the sidebar.
3. Click **Register project** in the top-right.
4. Fill out the form:
   - **Name** (required, at most 100 characters)
   - **Description** (optional, at most 500 characters)
   - **Git URL** (optional). Leave it empty to upload a `.zip` or a folder when you run a scan. See [Private repositories](#private-repositories) for a private repository.
   - **Default branch** (optional, `main` when empty)
   - **Team**: the team the project belongs to. It follows the team selected in the global bar, and a team you belong to can be picked here.
5. Click **Create project**.

   ![New project form - name, description, and Git URL fields](/img/screenshots/user-projects-create-form.png)

The screen derives the project's slug from the name (lowercase, spaces become hyphens, other characters are dropped). A name that gives a slug already used in the team is refused with `409` and the message "A project with this name already exists in the team." Change the name, and keep at least one letter or digit in it. Over the API you choose the slug yourself.

You land on the project's **Overview** tab. From here you can run the first scan - see [Scans](./scans.md).

![Project detail - Overview tab with the Needs attention and Risk boxes, project info and the build gate](/img/screenshots/user-project-detail-overview.png)

Visibility (`team`) is set by the server. Review the project's settings in **Project Settings**.

### The project list {#project-list}

The **Projects** sidebar entry lands on the project list: every project your team memberships reach, with status badges, severity counts, a **Scan** action (a play icon shown when you hover the row or move focus into it), and columns for the number of releases and scans and the time of the last scan:

![/projects list: table with the project name, vulnerability counts by severity, releases, scans, and the last scan with its status](/img/screenshots/user-projects-list.png)

The three columns are:

- **scans** — total scans this project has ever run (any status; archived runs included).
- **releases** — count of release snapshots the project has accumulated (see [Releases](#the-releases-tab)).
- **last scan** - relative time of the most recent scan attempt, whatever its status. Blank until the first scan is made.

The list endpoint aggregates these three fields server-side in a single query, so the list is cheap to render even on portfolios of hundreds of projects.

### Finding a project

The toolbar search box matches a project's **name**, **slug**, or **git URL**, and runs on the server against your whole portfolio — not just the projects currently on screen. Type at least part of any of the three; the term is debounced and mirrored into the URL (`?search=`), so a filtered list is reload-safe and link-shareable.

The page renders one server page at a time: 100 projects, with no next page. If more projects match than fit on it, a notice above the list says how many matched and how many are shown - narrow the search to reach the rest. The status, team, severity and sort controls work on the 100 shown only, so search first.

### Filters from the dashboard {#queue-filters}

The rows of the dashboard's **Needs attention** box open this list with a filter in the URL. Each one is decided on the server before the list is paged, so it covers your whole portfolio and the total matches the row's count:

| URL | Keeps the projects that |
|---|---|
| `?gate=blocked` | the build gate blocks on their current scan: the latest succeeded scan of the default branch, or of any branch when that one has none. When the project sets no default branch, `main` counts as it. The [gate result](../reference/gate-result-checks.md#same-verdict) answers the same |
| `?kev_due=1` | have an open KEV finding on their current scan that is past its CISA due date or due within 7 days |
| `?stale=1` | have had no successful scan in 14 days (counted from creation when none ever succeeded) |

An active filter shows as a chip under the filter bar, together with the bar's own filters (Status, Distribution, Team) and a segment chosen in the distribution charts; remove it there, or use **Clear all**. The filters combine with each other and with the search box. Archived projects are left out unless the list includes them.

### Detail-page tabs

The detail page exposes the following tabs, left-to-right:

| Tab | What it shows |
|---|---|
| **Overview** | Risk axes (Security + License), the [Build gate verdict](#build-gate-verdict-overview-tab), the **Project info** card (description, repository, default branch, visibility, credential), and recent scans. |
| **Releases** | Snapshots of the project at each terminal scan — the snapshot list, a "view snapshot" pin action, and per-release diff entry points. See [The Releases tab](#the-releases-tab). |
| **Components** | Every component the scan discovered. See [Components & licenses](./components-and-licenses.md). |
| **Vulnerabilities** | Open and triaged CVE findings, plus a remediation panel with per-component upgrade recommendations and the opt-in npm remediation PR flow. See [Vulnerabilities](./vulnerabilities.md). |
| **Source** | The fetched first-party source tree from the latest succeeded scan, with file-level license findings highlighted. |
| **Compliance** | Two views of the license data: licenses by SPDX identifier and tier, and per-component obligations with NOTICE-file generation. See [Components & licenses → Obligations](./components-and-licenses.md#obligations). |
| **DevSecOps** | The state of the six security checks, findings, exceptions and verdicts. See [DevSecOps](./devsecops.md). |
| **Identification** | Shown only once a source match ran: whether it was confirmed, what the project is judged on, and the matches to decide about. See [Copied open source](./components-and-licenses.md#source-match). |
| **Reports** | Generate-cards for NOTICE, SBOM (CycloneDX / SPDX, byte-stable), Vulnerability PDF, and VEX **plus** the project's unified download / export history. See [The Reports tab](#the-reports-tab) and [SBOM](./sbom.md). |
| **Settings** | Project metadata (name, description, Git URL, default branch, **Outbound license**, and the organizational attributes), Git credential, archive action, CI-integration helpers. |

:::note Older tab links
Earlier versions had separate Licenses, Obligations, SBOM and Remediation tabs. Bookmarks that still use `?tab=licenses`, `?tab=obligations`, `?tab=sbom` or `?tab=remediation` open the tab that now holds that view.
:::

## Adding a project — API

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

<!-- docs-uat: id=projects-api-create kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
PROJECT_ID=$(printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -fsS -X POST https://<your-host>/v1/projects \
  -H "Content-Type: application/json" \
  -d '{
    "team_id": "'"${TEAM_ID}"'",
    "name": "checkout-service",
    "slug": "checkout-service",
    "description": "Storefront checkout service",
    "git_url": "https://github.com/acme/checkout-service.git"
  }' | jq -r .id)
echo "${PROJECT_ID}"
```

The command keeps the project's UUID in `PROJECT_ID`. It is the value you wire into the GitHub Action's `project-id` input and the GitLab CI variable.

**Required fields**: `team_id`, `name`, and `slug`. Optional: `description`, `git_url`, `default_branch`, `visibility`, `declared_license`, `ai_usage_context`, `business_unit`, `owner_contact` and `distribution_model`. The schema rejects unknown fields (`extra="forbid"`), so omitting `team_id` or `slug` returns `422` (`missing: body.team_id`).

Finding your `team_id`: in the UI the project-create form has a team selector, so you never type the UUID. Over the API **any** signed-in user reads their teams from `GET /auth/me` (the auth router is mounted at `/auth`, not `/v1`), the response carries a `memberships[]` array, each entry with its `team_id`, `team_name`, and your `role` in that team. (`GET /v1/admin/teams` also lists teams but is **super-admin only**, a Team Admin calling it gets `404`.) In this release the `team_id` field is **not** derived from your session, it must be in the request body.

## Visibility

- **`team`** (default and only accepted value in this release) — only members of the owning team see the project, its scans, and its findings.

Visibility is set automatically on creation. PATCH currently rejects any value other than `team`. Audit log records the actor on every PATCH.

See [Roadmap](#roadmap) for `organization` (org-wide read) availability.

## Archive

- **Archive**: keeps the project, its history, scans, and findings, but hides it from default lists and disables new scans. From 0.31.1 its obligation records can be read but not changed. Its scan schedule cannot be changed either. Useful when a service is retired but you still need its compliance trail.

`DELETE /v1/projects/{id}` performs a soft-delete (archive). The portal does not currently expose a permanent-delete operation; audit-log entries persist regardless.

The Archive action lives on **Project Settings → Archive** and uses an inline confirm strip to prevent accidents.

### Restore an archived project {#restore}

Open the project (on its group's page, tick **Include archived** to list it) and select **Unarchive project** in **Project Settings → Archive**. Over the API, send `{"archived": false}` to `PATCH /v1/projects/{id}`. A `developer` can archive a project, but only a Team Admin of its team or a `super_admin` can restore it; anyone else gets `403`. Restoring an active project changes nothing. `"archived": true` is refused with `422`: archive with `DELETE`. A `503` with `Retry-After` means an upload was being judged or the group was being changed; nothing was restored, so try again. The restore is one `unarchive` row in the audit log.

What comes back:

- Scans, uploads and edits work again, and the project returns to lists, dashboards and service pages. Its history, settings, API keys, webhook secret and service links were never removed.
- Webhook deliveries are accepted again with the same secret. See [Archived projects](../ci-integration/webhooks.md#archived-projects) for deliveries sent in the meantime.
- Scheduled scans run at their next time. Runs missed while archived are not made up.
- Approved exceptions, including those of the group, apply to the project's security findings at once, and their deadlines, priorities and open gate verdicts are computed again.

What does not:

- Deadlines are not extended by the time the project was archived. A finding whose deadline passed meanwhile is overdue as soon as the project is restored. With `FINDING_HISTORY_ENABLED` on, the next hourly run records it as a missed deadline. Deadlines that passed longer ago send no notification and show only in the overdue list.
- Capacity retries and follow-up scans dropped because of the archive do not run. Start a scan instead.
- Daily posture snapshots have no rows for the archived days.
- A project removed with its team cannot be restored: deleting a team deletes its archived projects.

:::caution Archived because a credential leaked?
The webhook secret, the stored repository credential and the project's API keys work again as they were. If you archived the project because one of them leaked, revoke it at its source and replace it before you rely on the project again.
:::

The findings are those of the last scan until you scan again. New vulnerabilities published since are matched when the project's turn in the automatic re-match comes, or in the next scan.

## Private repositories

Source scans clone the repository from inside the worker container. A private repository is scanned with a read-only token that you store on the project:

1. Register the project with the HTTPS URL **without** the token, for example `https://github.com/acme/checkout-service.git`.
2. Open the project's **Settings** tab. Under **Git credential (private repository)**, paste the token into **Access token** and choose **Save credential**. A Team Admin of the project's team (or a super admin) can do this. A `developer` can register the project but must ask a Team Admin to save the token.
3. Scan the project.

The token is encrypted when it is stored and is never shown again; the tab only shows **Credential set**. Use **Replace** to store a new token and **Remove** to delete it. Over the API, send `git_credential` (at most 8192 characters) to `PATCH /v1/projects/{id}`, or `clear_git_credential: true` to remove it; sending both returns `422`. Project responses carry only `has_git_credential`.

The token is for the server of the repository URL it was stored with: scheme, host and port. Another path on that server keeps it. When you change the URL to another server, or empty it, **Settings** asks for a token for the new server or for the stored one to be removed, in the same save. Over the API, send `git_credential` or `clear_git_credential: true` in the request that changes `git_url`; without either the answer is `422` with `reason: "git_credential_required"` and nothing is changed. A URL that holds `***` in place of a user name or password is taken only when it is the one the project shows, and changes nothing; with any other path or server it is refused with `reason: "git_url_masked"`, so send the whole URL. If the URL moves to another server while a scan is starting, that scan fails and asks to be run again.

The stored token is used for `https` URLs only. A URL that already carries a token in its userinfo (`https://<token>@github.com/...`) is used as written and the stored token is ignored, so do not put a token in the URL. If you did, change the URL to the one without the token, store the token under **Settings**, and revoke the old token at the Git host. If the portal's encryption key (`GITHUB_APP_ENCRYPTION_KEY`) is malformed or, in production, empty, saving the credential returns `503`; see [Encryption key rotation](../admin-guide/encryption-key-rotation.md).

The portal cannot clone over SSH, and a stored credential is not used for an SSH URL. The registration and Settings screens say so when you enter one. The address is still saved, because uploading an SBOM and matching webhook deliveries do not need a clone. Leave a password out of it: the screens do not accept one, and project responses show one as `***`. The same goes for a `git://` address. Change it to the HTTPS clone URL before you run a source scan.

## Project status above the tabs and on Overview {#project-status}

Under the project name, above every tab, one meta line states where the project stands, so reading it costs no navigation while you work inside any tab:

- **Build gate**: what CI would decide right now, **Pass**, **Blocked** or **Never scanned**. A blocked gate is the word "Blocked" in red; nothing is filled with colour. What blocked the build is listed in the Overview tab's [build gate card](#build-gate-verdict-overview-tab).
- **Risk score**: the Overview tab's overall score, from the same computation (the worse of the security and license axes).
- **Approvals waiting**: component approvals still pending or under review for this project. The number opens the approvals queue filtered to this project; a zero is plain text.

The detail behind the line is on the **Overview** tab, in two summary boxes next to each other:

| Box and row | What it says |
|---|---|
| **Needs attention**, *KEV deadlines* | Known-exploited findings against their CISA remediation date; the second line splits them into overdue and due within a week. No list holds exactly these findings, so the row opens nothing. |
| **Needs attention**, *Approvals waiting* | The same count as the meta line, with the same link. |
| **Risk**, *Risk score* | The score, with its source (the latest successful scan). Selecting it opens the Vulnerabilities tab. |
| **Risk**, *Open critical* | The critical count in the latest succeeded scan, its change across the last few succeeded scans and a sparkline. Fewer than two scans draws no line and no change, because one point is not a trend. Selecting it opens the Vulnerabilities tab filtered to Critical. |

Every number is produced by the service that owns it elsewhere in the product, so this summary cannot disagree with the tab below it. Two states are deliberately distinct: a project with **no successful scan** shows "Never scanned" rather than a passing gate and no score or critical count, and a summary that fails to load says so instead of rendering zeros, which would be an absent answer read as a reassuring one. While you view an older release (a pinned snapshot), the meta line and the two boxes are hidden, because approvals and KEV deadlines describe the project as it is now.

### Notices on the Overview tab {#overview-notices}

Above the summary boxes, the Overview tab shows a notice only when something needs saying, most urgent first. Each notice is one box with a title line and a short description; several notices of one kind share one box, with a line each and the full text behind **Details**.

- **Known-malicious packages**: the count and a link to them. The box keeps the page's colour; only its icon is red.
- **The scan found no components**: why, for a build system the portal cannot read or for a scan that failed to do its job.
- **This scan did not do all of its work**: license lookups that were skipped, license detection in your own files that did not run, and scan steps that did not complete.
- **Components that need maintenance**: components past end-of-life and components behind the latest patch of their release line, each with a link to the filtered Components tab.

## Risk score — two axes

The Overview tab now surfaces **two** risk axes on the project gauge instead of one composite number, so the two failure modes can be read independently:

- **Security risk** — driven by the project's open vulnerability mix. The band (Critical / High / Medium / Low / Info) is set by the **most severe** open finding; within the band the score scales as `n / (n + 4)` (non-saturating, so the band itself is the primary signal — adding more findings cannot bump you up a band).
- **License risk** - driven by the project's license-tier mix. **Forbidden** licenses dominate the band; **Conditional** rows raise the score within the band but never promote it to `Critical` on their own (a conditional component alone no longer makes the risk 100).

The legacy single `risk_score` field is still exposed on the API as `max(security_axis, license_axis)` for back-compat with the build gate and CI integrations; the UI uses the two-axis breakdown.

Both axes refresh after every scan and after every CVE re-detection. Read them as relative indicators across your portfolio, not absolute SLAs — drilling into the project shows the per-axis breakdown.

:::note Old "single risk gauge" screenshots
Older screenshots show a single gauge labelled "Risk". The two-axis card replaces it. The numbers are not strictly comparable between the old single score and either of the two new axes - re-baseline against your portfolio after the upgrade.
:::

### Risk model v2 {#risk-model-v2}

With `RISK_V2_ENABLED` on, `GET /v1/projects/{id}/overview` and `GET /v1/projects/{id}/governance` also return `risk_v2`, the risk of the project as it is now, one axis per check. It is off by default. The fields above keep their v1 meaning. See also [What to fix first](./prioritisation.md).

While it is on, the **Overview** tab shows both models:

- The **Risk** box has the v1 and v2 overall scores side by side. v2 reads **Unknown** when no check is known.
- **Risk by check** lists every axis with its score, or why there is none. A score from a check that is out of date is marked **Out of date**. The highest axis is the v2 overall score.
- The line under the project name counts the **Unknown checks**.

The [Dashboard](./dashboard.md#services-by-risk) lists services by v2 risk. A project view pinned to a past scan shows v1 only.

#### v1 and v2 {#v1-and-v2}

| | v1 | v2 |
|---|---|---|
| What it reads | Components of the latest successful scan | Open findings of every check, now |
| Verdicts | Not applied | Findings closed as not affected, false positive or fixed leave the score |
| A check that never ran | Not represented | Unknown, never zero |
| Where it is used | Overview, releases, comparison, reports | Overview and Dashboard, current view only |

#### API fields {#risk-model-v2-api}

| Field | Meaning |
|---|---|
| `model` | `v2`. |
| `overall` | The highest known axis, or `null` when no axis is known. |
| `axes` | One entry per axis: `axis`, `state`, `score` and `reason`. |
| `unknown_axes` | How many listed axes have a `null` score. |

The axes are `dependency` (SCA), `container`, `code` (SAST), `secret` (secret detection), `configuration` (IaC), `runtime` (DAST) and `license`. A check declared not applicable has no axis.

`state` is the check's state: `covered`, `stale`, `failed` or `never`. For `license` it is judged from the portal's own scans. `score` is `null`, which means unknown and never zero, and `reason` says why (`reason` is `null` when there is a score):

| `reason` | Meaning |
|---|---|
| `never` | The check never succeeded. |
| `failed` | The newest attempt failed. |
| `not_judged` | The check ran, but its findings are not judged yet: no run the portal treats as a baseline has been judged, or the [findings workflow](./devsecops-findings.md) is turned off. |

Otherwise the score is 0 to 100 from the open findings of that check, using the security bands described above for every check. Findings closed as not affected, false positive or fixed leave the score. A suppressed package finding (SCA or container) stays open, as it does for the build gate. Any open secret keeps the `secret` axis at 50 or higher. An open finding of unknown severity counts as medium, because unknown is not zero. Findings of severity info add nothing, except to the secret axis. The v1 scores still ignore both.

The dependency axis can differ from the v1 security score, which counts components of the latest scan and does not apply verdicts.

Releases, the release comparison and the PDF and Excel reports stay on v1 and say so: `risk_model: "v1"` in the API responses, and a `Risk model` line and an `x-risk-model` header for the reports. An overview request pinned to a past scan (`scan_id`) has no `risk_v2`.

## Build gate verdict (Overview tab)

The **Overview** tab shows a **Build gate** card next to the risk gauge. It surfaces the same build-blocking verdict the CI integration computes, so you can read the gate result in the portal without opening a CI log. The card evaluates the project's **main line**: the newest successful scan whose branch matches the project's default branch (falling back to `main`, and to the newest successful scan of any branch if neither matched). In a project where a successful source scan named that branch, a scan without a ref that received it counts too. The card links to the scan it judged, whose page shows the branch. If that is not the branch you want, change **Default branch** in **Project Settings**. A project scanned on several branches therefore shows a stable verdict instead of one that flips to whichever branch finished last.

Over the API, a CI job should name its own branch: `GET /v1/projects/{id}/gate-result?ref=<branch>` evaluates that branch alone, so a release branch's critical CVE cannot block `main`'s pipeline. Fully-qualified refs (`refs/heads/main`, `$GITHUB_REF`) are normalized the same way scan triggers normalize them. A branch with no successful scan returns the no-signal pass rather than borrowing another branch's findings.

The **build gate** (also called the **policy gate**) is the CI-blocking mechanism that exits non-zero when a build carries critical CVEs, forbidden-tier licenses or, by default, known-malicious packages. The concept and how to wire it into a pipeline live in [GitHub Actions → the build gate](../ci-integration/github-actions.md#outputs) and [Glossary → Build gates](../reference/glossary.md#build-gates); this card is the read-only, in-UI view of the same verdict.

The card shows:

| Element | Meaning |
|---|---|
| **Pass / Blocked badge** | `Pass` (green, shield-check) when the latest successful scan trips none of the gate's conditions (by default no critical CVEs, no forbidden licenses and no known-malicious packages); `Blocked` (red, shield-x) otherwise. |
| **Reason** | On `Blocked`, one line per condition that tripped the gate, each with its count. The counts carry the risk colour; the text and the rest of the card keep the normal text colour, so only the badge reads as an alarm. Known-malicious packages come first, with what to do about them. |
| **Critical CVEs** | Count of open critical-severity findings on the evaluated scan. Open = status not in `not_affected`, `fixed`, `false_positive`. The counts in this and the rows below appear on one line, each label followed by its count. On `Blocked`, a count already listed under **Reason** is not repeated on that line, and the same goes for the forbidden-license and EPSS counts below. |
| **Forbidden licenses** | Count of distinct components carrying at least one forbidden-tier license. |
| **`EPSS ≥ {threshold}`** | Shown **only** when an operator has enabled the EPSS gate (`GATE_EPSS_THRESHOLD` set on the portal). Count of open findings whose EPSS score meets or exceeds the threshold. Hidden when the EPSS gate is disabled (the default). See [Gate the build on EPSS](../ci-integration/github-actions.md#gate-the-build-on-epss-optional). |

:::note No scan yet
A project that has never had a successful scan shows a neutral **No scan yet** state instead of a green pass — there is nothing to evaluate. Run a scan (see [Scans](./scans.md)) and the card fills in.
:::

CVE — Common Vulnerabilities and Exposures; EPSS — Exploit Prediction Scoring System. See the [Glossary](../reference/glossary.md) for both.

Operators can switch on more conditions (known-exploited CISA KEV findings, end-of-life components, incomplete scans) and the card then lists them with the others; known-malicious packages always count. The conditions are listed in [Merge gates](./merge-gates.md#gate-conditions).

The card is read-only: it reflects the verdict but does not change policy. The severity condition is fixed at Critical and has no setting. The EPSS threshold is an operator setting; see [GitHub Actions](../ci-integration/github-actions.md) and [`GATE_EPSS_THRESHOLD`](../reference/env-variables.md#build--policy-gate).

## Project info (Overview tab) {#project-info-card}

The Overview tab has a **Project info** card next to the risk gauges. It collapses the project's identifying metadata into one read-only block, so you do not have to open **Settings** for a quick lookup:

| Item | Notes |
|---|---|
| **Description** | The project's free-text summary. |
| **Repository** | A link to the Git URL. The URL is shown without any token embedded in it. |
| **Default branch** | Editable from **Settings**. |
| **Visibility** | **Team-only**. |
| **Credential** | **Credential configured** when a Git credential is stored. See [Private repositories](#private-repositories). |

## The Releases tab {#the-releases-tab}

:::note[Project, scan, release, version, branch]

Four words, and they are not interchangeable. A **project** is what you manage: a repository or image. A **scan** is one analysis run of it, with a status: queued, running, succeeded, failed, cancelled. A **release** is a succeeded scan read as a point-in-time record; every succeeded scan is one release, which is why the Releases tab lists more rows than you have shipped builds. A **version** (`v1.2.3`) is an optional label you attach when triggering a scan, naming the unit you intend to ship. It is a property of a release, not a separate thing, and a labeled release is exempt from retention. A **branch** is the line of development a scan targeted; unlike a version it keeps moving, and newer scans on the same branch supersede older ones.

:::

Every time a scan reaches a terminal `succeeded` status the portal records a **release snapshot** — an immutable point-in-time view of the project (component list, license tier mix, vulnerability findings, scan id) tagged with the scan's completion timestamp. The **Releases** tab on a project lists those snapshots newest-first:

| Column | What it shows |
|---|---|
| **Version** | The release label, if the scan carried one. |
| **Branch** | The normalized git ref the scan ran against (`main`, `pr-12`), or, when the trigger carried no ref, the branch the scan received, marked `repository default`. `ad-hoc` when that is not known, as for an upload. |
| **Date** | When the scan completed. |
| **Risk** | The risk score at snapshot time. |
| **Severity** | Critical / High / Medium / Low counts at snapshot time. |
| **Gate** | The build gate verdict on that scan, judged when you open the tab. |

The gate of a release is judged when you open the tab, with the policies, triage and exceptions of that moment, not with those of the release date. Where the organization's gate reads [exceptions](../reference/gate-result-checks.md#same-verdict), the tab says so and shows beside the gate how many critical findings an exception released. The release comparison and the release you open do the same.

The tab shows the labeled scans and, for each ref, its newest succeeded scan; a scan that a newer scan of the same ref replaced is not listed. The release count in the project list counts every succeeded scan, so it can be larger than the number of rows here.

Click a release row to open the **Overview** tab pinned to that scan; **Back to latest** in the snapshot banner releases the pin. The pin propagates as a `?scan=<id>` URL parameter so the deep link survives reload and can be shared with a teammate - every tab on the project (Components, Vulnerabilities, Licenses, …) reads from the pinned snapshot until you clear the pin in the breadcrumb. Removing the pin restores the *latest succeeded* scan as the data anchor everywhere.

Downloads follow the pin too. With a release pinned, the **NOTICE** you download is composed from that release's licenses, not from the newest scan — so the attribution document you shipped with an earlier release stays retrievable after later scans succeed. Over the API this is `GET /v1/projects/{id}/notice?scan_id=<id>`; as with every other snapshot-anchored read, an id that is not one of this project's succeeded scans returns `404`.

### Looking a version up by name

Over the API, `GET /v1/projects/{id}/releases?release=4.0` returns the snapshot carrying that version label. Because a labelled scan supersedes any earlier scan claiming the same label, the answer is at most one row - read its `scan_id` and pin it on the detail endpoints (`?scan_id=`) to read that release's components, licenses, findings, SBOM, or NOTICE. An unknown label returns an empty list rather than a `404`: not having shipped 9.9 yet is a normal answer, and a `404` would be indistinguishable from "no such project".

The match is exact, not a search — `4.0` does not find `4.0.1`. Surrounding whitespace is trimmed on both sides.

Every detail read also takes the label directly, so you rarely need the two-step. `GET /v1/projects/{id}/notice?release=4.0`, `.../overview?release=4.0`, `.../vulnerabilities?release=4.0` and the rest read as of that version — a permanent URL you can put in a ticket, because the label follows the snapshot that currently holds it. Pass `?scan_id=` instead to pin one immutable scan; if you pass both, `scan_id` wins. An unknown label returns `404`, the same response an unusable `scan_id` gets, so neither reveals whether the other exists.

### Filtering by branch

Both `GET /v1/projects/{id}/releases?ref=main` and `GET /v1/projects/{id}/scans?ref=main` narrow to one branch. A bare branch and a fully-qualified ref (`refs/heads/main`, `refs/pull/12/merge`) both work — they are normalized the same way scan triggers normalize them, so a branch reaches its own rows either way.

The two lists answer different questions. Releases covers succeeded scans only, so it is the branch's usable history; the scans list covers every status, so it is where a branch's failed attempts stay visible.

Branch and version are separate axes and neither replaces the other. A branch keeps moving — the newest scan on it supersedes the previous one — while a version names a shipped unit and is displaced only by another scan claiming that same version.

The companion **Compare** screen (the **Compare** button on the Releases-tab toolbar, enabled once the project has at least two releases) takes two snapshot ids, a **base** and a **target**, and shows what changed between them: added / removed / version-changed components, introduced / resolved vulnerabilities, and the risk-score, per-severity, license-tier, and build-gate deltas. A **swap** control flips base and target. The button defaults to comparing the newest release (target) against the one before it (base), and the two ids live in the URL (`?base=&target=`) so a specific comparison can be shared. It is the canonical diff view for "what changed between release X and release Y". A release can carry several versions of one package, or several artifacts of one version (a Maven classifier, an RPM architecture). What both releases have is left out. Of the rest, one on each side with the same purl qualifiers counts as a change, as does a single remaining one on each side; anything else is listed as added and removed.

## The Reports tab {#the-reports-tab}

The **Reports** tab is a single landing page that unifies the project's downloadable artifacts:

- Four **generate cards** for **NOTICE**, **SBOM**, **Vulnerability PDF**, and **VEX**. The **NOTICE** and **Vulnerability PDF** cards download directly. The other two are links: **Jump to SBOM downloads** scrolls to the SBOM section below, and **Go to Vulnerabilities** opens the Vulnerabilities tab, where VEX export and import live. The currently pinned `?scan=` snapshot is preserved across the jump, and a link opens in a new tab like any other.
- An **SBOM downloads** section below the cards. **Download CycloneDX JSON**, the default export, is the primary button; CycloneDX XML, SPDX JSON and SPDX Tag-Value sit beside it. Under them, **Signature & verification** offers the signature bundle (`.zip`) and the individual signature artifacts for checking the SBOM with cosign.
- A **Recent activity** table on the right, with columns **When** (relative + absolute timestamp), **Who** (the actor's email; **Deleted user** for an account that was removed), **Type** (Notice, SBOM, Vuln PDF, VEX or, from 0.31.1, Vuln Excel), **Format** (the exact format string - `cyclonedx-json`, `spdx-tv`, `openvex`, etc.), **Scan** (first eight characters of the scan id), and **Size** (humanized; a dash when the renderer did not record a size).
- A toolbar **Type** multi-select filter and Prev / Next pagination, both mirrored to the URL as `?rpt_type=<type>` / `?rpt_page=<n>` so a filtered view is reload-safe and link-shareable.

Authorisation is the same posture as the SBOM and PDF exports - any team member with at least `viewer` can read history; non-members receive `404` (existence-hide). The history table is **append-only**: there is no edit, delete, or replay action. To re-download an artifact, click the relevant generate card and re-export it from the domain tab.

:::note The Reports tab does not duplicate the domain-tab download UX
Apart from the direct NOTICE and PDF downloads, generate cards link to the place where the format lives (the SBOM section, the Vulnerabilities tab) rather than spawning a generation dialog inside the Reports tab. The intent is to keep one canonical UX per format and avoid drift between two download surfaces. The added value of the tab is the **history** view across all formats in one place.
:::

## Verify it worked

After creating a project:

<!-- docs-uat: id=projects-appears-idle kind=ui harness=projectCreateAppearsIdle(docs-uat-new-project) tier=nightly -->
1. The project appears in **Projects** with status **Idle** (no scans yet).
<!-- docs-uat: id=projects-overview-zero kind=sql ctx=postgres expect=rows:>=1 tier=nightly -->
2. The Overview tab shows zero components and zero vulnerabilities. The query below is for operators with database access.

   ```sql
   -- components / vulnerabilities are scan-scoped, so a project
   -- without a scan necessarily shows zero of both
   SELECT count(*) FROM projects p
    WHERE p.name = 'docs-uat-new-project'
      AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.project_id = p.id);
   ```

<!-- docs-uat: id=projects-audit-create kind=sql ctx=postgres expect=rows:>0 tier=nightly -->
3. The audit log (`/admin/audit`, super-admin only) records `target_table=projects&action=create` with your `user_id`. An operator with database access can count the entry:

   ```sql
   SELECT count(*) FROM audit_logs
    WHERE target_table = 'projects'
      AND action = 'create'
      AND actor_user_id IS NOT NULL
      AND created_at > now() - interval '1 hour';
   ```

## Troubleshooting

### "Enter a valid repository URL" {#repository-url-is-invalid}

The registration screen asks for a valid repository URL (`https://`, `ssh://`, `git@host:…` or `git+ssh://`). The **Settings** tab accepts the same forms. Use the HTTPS clone URL: the portal has no place to store an SSH key, so a source scan of a project with an SSH URL fails with a message that says to change it. The portal does not verify reachability; that happens at scan time. A repository whose host name resolves to a private address (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), a loopback or link-local address, or another reserved range is refused, when you save the URL and again when a scan starts. There is no setting that allows one in this release. If the URL is rejected at form submission, check for typos first, then what the host name resolves to on the server.

<span id="project-slug-already-in-use"></span>

### "A project with this name already exists in the team" {#slug-in-use}

The **slug** is unique per team, and the registration screen builds it from the
name, so a name that gives the same slug is refused with `409`. Change the name,
for example `checkout-service-legacy`. Over the API you send the slug yourself.

### Forbidden when creating a project

Your role on the owning team is below `developer`. Ask a super admin to give you the right role; see [Users & teams](../admin-guide/users-and-teams.md).

## Roadmap

Items the manual previously promised that are not in this release; tracked for later releases.

- Project tags for portfolio grouping — planned.
- `organization` (org-wide) visibility — planned.
- SSH deploy-key generation from **Project Settings** — planned.
- Permanent project delete with typed-name confirmation — under design; soft-delete (archive) is currently the only option.

## See also

- [Scans](./scans.md) — run your first scan
- [Vulnerabilities](./vulnerabilities.md) — triage findings
- [Components & licenses](./components-and-licenses.md) — read the component list
- [Users & teams](../admin-guide/users-and-teams.md) — role model
