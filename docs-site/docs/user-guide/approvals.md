---
id: approvals
title: Approvals
description: Approve component approvals for conditional licenses, finding status changes and exceptions, and integrate with legal review.
sidebar_label: Approvals
---

# Approvals

The **Approvals** page holds three kinds of requests: component approvals, finding status changes and finding exceptions. Components carrying a **conditional license** (LGPL, MPL, EPL, CDDL) trigger an approval workflow. The build proceeds, but the component shows up on the page until a reviewer with sufficient authority disposes it. [Requests of the findings workflow](#findings-requests) covers the other two.

:::note Audience
Engineers with `developer` or higher in the project's group requesting approval (`POST /v1/approvals` answers `403` below that); a direct Team Admin of that group, or a super admin, disposing requests. A Team Admin who only inherits access from a group above can see a request but gets `403` when deciding it.
:::

## State machine

```
Pending ──► Under review ──► Approved
                       └──► Rejected
```

| State | Set by | Meaning |
|---|---|---|
| **Pending** | Auto, when a conditional-license component is first detected. | Awaiting a reviewer to claim it. |
| **Under review** | Reviewer (Team Admin or higher). | A reviewer has claimed the request and is investigating. |
| **Approved** | Reviewer. | Use of the component is approved subject to the noted obligations. |
| **Rejected** | Reviewer. | Component should be removed; verdict is recorded for audit. See the [Rejected verdict caveat](#rejected-verdict) — the build gate does **not** auto-block on a Rejected verdict in this release. |

Transitions are recorded in the audit log.

## The approvals queue

Sidebar → **Approvals**. Status changes waiting on you come first, then **Component requests** with how many there are. The filter bar above the table has **Status** and **Requested**, a date range against `requested_at`: **Any time**, the last 7, 30 or 90 days, or **Custom range**, which shows **From** and **To** fields that take dates in the form `YYYY-MM-DD`. A field that does not hold a real date is marked and not applied. The refresh button at the right reloads the queue, and **View** sets the row height. Filters in force show as chips under the bar, including the project when a link scoped the queue to one; remove a chip to drop that filter. Paging, when there is more than one page, sits under the table.

Each row shows:

- **Component** — the component's display name with the package URL (`purl`) on a second monospace line; falls back to the first 8 characters of the component UUID when the row's underlying component name could not be resolved.
- **Project** — the project the request is scoped to, rendered as a click-through link to `/projects/{id}` with the project name (one row per project even when the same component appears in many). Falls back to the project UUID prefix when the name is unavailable. The link stops click propagation so opening the project does not also open the row's drawer.
- **Status**: Pending / Under review / Approved / Rejected.
- **Requested by** — the user (or system) that created the request.
- **Requested at** — the request timestamp.
- **Open**: a button that appears when you hover the row or move focus into it, and opens the request's drawer. Selecting anywhere in the row does the same.

![/approvals queue: open requests with Pending and Under review status badges, component, project, requester and request time](/img/screenshots/user-approvals-inbox.png)

## Requesting approval

When the scan pipeline detects a new conditional-license component, a Pending request is created automatically. No manual action required.

A decision covers the component in that project, not one version of it, so the portal records the set of licenses the component carried when it was approved or rejected. That set is read from the project's most recent finished source scan that contains the component, on any branch. Container and SBOM scans are not used, because only source scans open approval requests. On a later scan:

- If the component still carries the same licenses, no new request is opened, even when the version changed. The existing decision stands.
- If the set differs (a license was added, removed, or replaced), a new Pending request is opened so somebody reviews the change.
- Only the most recent decision is compared. If the component was approved under one license and later rejected under another, a scan that finds the first license again opens a new request.
- If the component carries different licenses on two branches, the decision covers the set of the branch scanned last. A scan of the other branch opens a new request.
- Licenses found by the optional SCANOSS step are not part of the set, because that step runs after the approval check.
- Licenses found by [source matching](./components-and-licenses.md#source-match) are part of the set. A component can need a new decision when the match gives it another license. If you approve a component while the match service does not answer, the portal can ask again once it does, because the licenses from the match are back in the set.
- Decisions made on a release that did not record the set have none. The next scan that finds such a component opens one new request for that component; once it is decided, the rules above apply.

The portal exposes a `POST /v1/approvals` endpoint for clients that need to seed a request before a scan runs (e.g., adding the dependency in a PR you have not yet pushed). The matching UI form is deferred — see [Roadmap](#roadmap).

## Disposing a request

1. Open the row to slide in the drawer.
2. Click **Start review**. The state moves to Under review and the reviewer field is set to you.
3. The drawer shows the component, project, team, status, requester and decider. It does not show the license or obligations: read them on the project's **Components** and **Compliance** tabs.
4. Choose **Approve** or **Reject**. For a component request the drawer has no note field. To keep a note for audit, set `decision_note` (up to 2000 characters) through the API:

   Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` comes from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

   ```bash
   # Read the current version from the ETag response header
   curl -sS -D - -o /dev/null -H "Authorization: Bearer $ACCESS_TOKEN" \
     https://<your-host>/v1/approvals/<request-uuid>

   # Send that value in If-Match, quotes included
   curl -sS -X PATCH https://<your-host>/v1/approvals/<request-uuid>/transition \
     -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
     -H 'If-Match: "<version>"' \
     -d '{"action": "approved", "decision_note": "Dynamic linking only, notice added"}'
   ```

   The request must be **Under review** before it can be approved. `412` means someone changed the request in the meantime: read the version again.

![Approval drawer — Pending status with Start Review and Reject decision buttons](/img/screenshots/user-approvals-decision-drawer.png)

From **Pending**, **Reject** is also available directly without going through Review — useful when the request is a clear miss.

A successful disposition:

- Locks the verdict on the underlying component for that project.
- Records the verdict in the audit log.
- Does not change the project's risk score or the build gate result. Approval is a record: neither calculation reads it, and a new scan does not change that.
- Notifies the requester when the request is approved or rejected (`approval_state_changed`: in-app, plus Slack or Teams when the requester's switch for that channel is on). No email is sent, the team is not notified, and a request that a scan created has no requester to notify.

### Rejected verdict {#rejected-verdict}

:::warning
An approval marked **Rejected** does **not** currently re-classify the
underlying component as forbidden in the build gate — the gate
evaluates the `forbidden` license tier only (see [Merge gates](./merge-gates.md)). The Rejected verdict is
recorded on the approval row and in the audit log for evidence, but in this release it does **not** block CI: a subsequent scan still classifies
the component as `conditional` and the build proceeds. Until
promotion-on-rejection lands (the roadmap), enforce the verdict in
one of two ways: remove the dependency in code review, or make the license
block the build by setting its tier to `forbidden` in the
[license policy](../reference/license-policies.md#category_overrides) (**Policies → Category overrides**). The second way
reaches every component under that license in the policy's scope.
:::

## Cross-project approvals

When the same component appears in multiple projects, each project gets its own Pending request. A verdict never propagates on its own, because:

- Projects can have different distribution models (closed-source SaaS vs. shipped binary).
- The same license has different obligations depending on the linkage model (LGPL static vs. dynamic).

For components where the answer really is the same everywhere, an organization can rule once instead of asking every team the same question.

### Organization-wide rulings {#organization-verdicts}

A **ruling** is one answer about a component, recorded for the whole organization. It applies to every project that has not decided for itself, and it never overrides one that has.

Only a super admin opens and decides a ruling, because the answer reaches every team. Any member of the organization can read the rulings and their reasons: a component showing as Approved in your project may be inherited, and you should be able to see why.

What members read is the **reason**, not the deliberation. The note an administrator writes while deciding, and the names of the people who requested and decided, are returned only to callers who could have written them. Assume the reason itself is read by everyone in the organization, because it is.

A ruling moves through the same four states as a per-project request, carries a reason (required, unlike the per-project note), and uses the same `If-Match` version so two administrators cannot silently overwrite each other.

**What applies to a project, in order:**

1. The project's own decided approval, if it has one. Approved or Rejected both count.
2. Otherwise the organization's decided ruling, if there is one.
3. Otherwise nothing has been decided.

Only *decided* answers fall through. A ruling still Pending or Under review is a question, not an answer, and does not reach any project.

The direction is deliberate: a team that reviewed a component in the context of its own use knows something the organization does not, so a local decision wins. Where a team has not decided, the organization is answering a question nobody local answered, which is what a default is for.

**What a ruling does not do.** It does not touch open per-project requests. A team reviewing a component keeps that review, and their answer will win when they reach it. It does not write anything onto projects either: the fallback happens when somebody reads, so a ruling is cheap to make and cheap to change.

**Changing the organization's mind.** A decided ruling is a record and is not edited. Open a new ruling on the same component and decide it; the new answer applies from then on and the old one stays as evidence of what was decided before.

**Where you see it.** A component drawer whose answer came from the organization shows a note saying so, with the reason. A component your team decided shows nothing extra, because the status already tells you.

## Asking before using {#intake-requests}

Everything above happens after a scan finds a component. Some organizations decide the other way round: somebody asks whether a package may be used, and the answer arrives before it is in the build.

That surface is **off unless a deployment turns it on** (`INTAKE_REQUESTS_ENABLED=true`), and off means it is not there rather than there and refusing: no menu entry, and its routes answer `404`. Whether your organization reviews packages ahead of use is a question about how you work, not one the portal should decide, and if you review what a scan finds then the approvals queue above already is that.

Where it is on, **Intake** appears in the sidebar:

1. Anybody on the project's team files a request, including at the lowest grade. The person who wants to add a dependency is usually not the person who decides, and a queue only an administrator can file into is one people route around. The form asks which project the package is for: pick it from the list, or type part of its name, slug or Git URL to search.
2. The request carries a **purl** (`pkg:npm/lodash`), not a package name. The purl is what a later scan matches the answer against; a name would be answered and then never found again.
3. A team administrator moves it through the same four states an approval uses, for the same reason: it is the same judgement about the same package, asked earlier.
4. **When a scan later finds that package, the answer is carried onto the approval it opens.** Somebody who asked first is not asked again. Both answers carry: a package the team refused does not come back as a fresh question.

Only decided requests carry. One still under review is a question, not an answer, and treating it as one would mark a component approved because somebody had opened a review.

## Requests of the findings workflow {#findings-requests}

The panel of status changes above the queue lists every request waiting on
you in one list, oldest first and 25 to a page; the heading counts them all. A row says its kind and, for a finding, its check:

- a **finding**'s status that the gate policy gives to two people. SCA and
  container vulnerabilities are findings like any other, so they share this
  kind with code, secret and configuration findings and are told apart by
  the check the row names (**Check: SCA**, **Check: Container**,
  **Check: SAST** and so on). The row shows the finding's severity as a
  shape and a word, its advisory or rule, and its package or file.
- the **release of a hold** of resolutions ([held resolutions](devsecops-findings.md#holds)),
- a **finding exception** ([exceptions](devsecops-findings.md#exceptions)),
  with its scope, its check, the advisory or rule and the package it names,
  and its last day; a row says when the requester named you to decide.

The link on a row opens the subject. A vulnerability (check SCA or
Container) opens the project's **Vulnerabilities** tab with that
vulnerability's drawer; any other finding opens the findings view of the
**DevSecOps** tab with the finding's drawer. A hold opens the findings view
and an exception its drawer. Requests on vulnerabilities the portal's own
scans found are listed either way; the other requests only where the
findings workflow is on (`SECURITY_FINDING_STATES_ENABLED`).

A Team Admin of the subject's group other than the requester decides each
one, with an optional note kept on the record. Rejecting an exception needs
the note as its reason. A refusal is named on the row: you asked for it, you
retired the scan target or designated the baseline key behind a hold, the
check takes its baseline from the portal's own scan, the subject changed
meanwhile, or an upload is being processed (with the seconds to wait).

A request on a vulnerability covers that package and vulnerability in every
scan of the project (see
[Resolved automatically, and back again](./triage.md#finding-lifecycle)),
and its link opens the vulnerability as the latest scan that found it shows
it. The API names such a request `subject_kind` `security_finding` with
`finding_id` null. Since 0.31.0 there are no `sca_finding` requests: the
upgrade requires every one to be decided or moved first (see
[Upgrading](../installation/upgrade.md#sca-verdict-contract)).

<!-- docs-uat: id=approvals-findings-queue-api kind=api auth=admin url=/v1/transition-approvals expect=status:200 tier=nightly -->
The queue behind the panel is `GET /v1/transition-approvals`. Each item
carries `check_type`, `vulnerability_finding_id` (the scan row the
Vulnerabilities tab opens, null for a finding no scan row stands behind),
`subject_ref`, `subject_package_purl`, `subject_location` and `severity`.
The sidebar count and the project header count are component requests, not
these status changes; the panel heading counts every status change waiting, on
all pages (`total`).

## Change requests {#change-requests}

Where change requests are on (the default since 0.32.0), the page has a
second tab, **Change requests**, with the number of pending ones. A request is a
policy change that would weaken enforcement while the organization asks for a
second person, as an organization created on 0.32.0 or later does. Nothing has
changed until it is approved. License policies and group moves do not wait
([the full list](../reference/change-requests-api.md#what-waits)).

Each row shows the kind of change, its target, who asked, when, when it expires
and whether the policy moved since the request (**Policy since request**). The
oldest come first, 25 to a page, and the number on the tab counts them all. Open
a row to read the reason given and every value before and after. A request to release
[source match evidence](./merge-gates.md#source-match) says first how many libraries
block a build now and why.

A request to use [decisions about a source match](./components-and-licenses.md#source-match-decide)
shows what leaves the SBOM, joins it or gets another version, the problems that go away, the new
ones, the libraries whose vulnerabilities cannot be looked up, and each decision with its reason.
It marks a version that the match did not find, and a file given to a library with lighter
license terms than another candidate, or with a candidate whose terms are not known.

It also says when the branch was scanned again or more was decided since the preview, and which
other branches and tags were scanned at the same commit, for which the approval does not count.
A decision whose files or libraries change after the approval is not
used. Somebody in the group without the developer role sees only what the request itself names.

Whoever made such a request, or a group administrator, can replace it with a newer preview. The
requester is told when somebody else did, and the reason given stays with the request.

An administrator of the group the change reaches, other than the requester, can
**Approve** or **Reject** it, with an optional note. A change for the whole
organization is decided by a super admin. The requester can **Withdraw** it.
The portal shows why a decision was refused, for example:

- you asked for the change, so another administrator has to decide it,
- the policy changed after the request, so it was not applied; reject it or ask
  again,
- the change cannot be applied as it stands (a deployment setting or the target
  changed); it stays pending until rejected, withdrawn or expired.

The requester column shows a short id for somebody who is not a member of the
group. The kinds and their rules are listed in the
[change requests API](../reference/change-requests-api.md).

## Integration with external review systems

Creating a component approval request sends no notification and no outbound event. Reviewers find waiting requests on the **Approvals** screen, or read them from the API with a signed-in user's access token (see [API overview](../reference/api-overview.md)):

<!-- docs-uat: id=approvals-pending-queue-api kind=api auth=admin url=/v1/approvals?status=pending expect=status:200 tier=nightly -->
```bash
curl -sS -H "Authorization: Bearer <access-token>" \
  "https://<your-portal>/v1/approvals?status=pending"
```

An integration with an external review system is built on that call: poll the list, and create the ticket for each new request in your tracker.

The portal sends one event when a request is decided. When a person opened the request, approving or rejecting it sends `approval_state_changed` to that requester and, when `TICKET_WEBHOOK_URL` is set, to your [ticket webhook](../admin-guide/ticket-integration.md).

## Verify it worked

After disposing a request:

<!-- docs-uat: id=approvals-state-badge-updates kind=ui harness=approvalsDispose tier=nightly -->
1. The state badge updates immediately.
<!-- docs-uat: id=approvals-audit-recorded kind=sql ctx=postgres expect=rows:>0 tier=nightly -->
2. The audit log records an `update` row for `component_approvals` with `previous_status`, `new_status`, `decision_note` in the diff. A super admin reads it on `/admin/audit` by filtering the target table and the action; an operator with database access can count it with the query below.

   ```sql
   SELECT count(*) FROM audit_logs
    WHERE target_table = 'component_approvals'
      AND action = 'update'
      AND diff ? 'previous_status'
      AND diff ? 'new_status'
      AND created_at > now() - interval '1 hour';
   ```

<!-- docs-uat: id=approvals-requester-notified kind=sql ctx=postgres expect=rows:>0 retry=10x3s tier=nightly -->
3. The original requester (if any) receives an in-app notification, and a Slack or Teams message when that channel is configured and on in their preferences. The requester sees the in-app notification under the bell; the query below is for operators with database access.

   ```sql
   SELECT count(*) FROM notifications
    WHERE kind = 'approval_state_changed';
   ```
<!-- docs-uat: id=approvals-reject-no-autoblock kind=manual tier=manual -->
4. **Note**: a Rejected verdict does **not** auto-promote the component to `forbidden` in the next scan's build gate in this release — see the [Rejected verdict caveat](#rejected-verdict) for the manual follow-up.

## Troubleshooting

### Approval queue is empty but conditional-license components exist

The request was already disposed (Approved / Rejected). The default queue view filters to Pending + Under review. Switch the status filter to **All statuses**.

### Cannot start review on a request

You need to be a direct Team Admin of the project's group, or a super admin. A Team Admin who only inherits access from a group above can see the request but gets `403`. Ask a direct Team Admin of the group to decide it.

### Rejected verdict did not block the next CI build

By design in this release, see the [Rejected verdict caveat](#rejected-verdict). The build gate evaluates the `forbidden` license tier only; the approval verdict does not back-propagate to the underlying license category. To block the build, remove the dependency, or change the license's tier to `forbidden` in the [license policy](../reference/license-policies.md): on the **Policies** screen add a row under **Category overrides** (or set `category_overrides` over the API). It needs no redeploy and counts from the next time the gate is evaluated. The override applies to every component under that license in the policy's scope, not only the rejected one. To keep one component under a license you forbid in general, add a [license exception](../reference/license-policies.md#license_exceptions) for it. [License policy design](../best-practices/policy-design.md#approval-workflow) explains when to use which.

To add the override in the portal, as a Team Admin of the team or a super admin:

1. Open **Policies** in the sidebar.
2. Pick the team in **Team** and click **Edit team policy**.
3. Check that **Policy enabled** is on. Under **Category overrides**, click **Add override**, enter the SPDX id and choose the forbidden category.
4. Click **Save policy**.

### Approved verdict still warns in the next scan

Approval does not change the risk score, the gate result or the conditional-license warning, so a new scan shows the same warnings. The decision is a record of who agreed to the use. The component leaves the queue, and a new request opens only when the set of licenses changes.

## Roadmap

Items the manual previously promised that are not in this release; tracked for later releases.

- Filter by project / license / component / requested-by on the queue toolbar - planned; today the filters are **Status** (including **All statuses**) and a **Requested** date range.
- License / Reviewer / Justification columns on the queue rows — planned; today these surface inside the drawer only.
- "New request" UI form (Project / purl / Justification) — planned; the `POST /v1/approvals` endpoint is the only way to seed a manual request today.
- Multi-select bulk verdict for Team Admin reviewers: planned.

## See also

- [Components & licenses](./components-and-licenses.md)
- [Audit log](../admin-guide/audit-log.md)
- [Users & teams — roles](../admin-guide/users-and-teams.md#roles)
