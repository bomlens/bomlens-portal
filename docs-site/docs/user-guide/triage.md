---
id: triage
title: Triage
description: "The consolidated map of BomLens Portal triage: how a finding flows across VEX vulnerability triage, component approval, and the build gate."
sidebar_label: Triage
---

# Triage

**Triage** is where a raw scan result becomes a decision. BomLens Portal has three triage surfaces, each documented in full on its own page: **VEX vulnerability triage** for CVEs, **component approval** for conditional-license components, and the **build gate** that turns those decisions into a pass/fail for CI. This page is the map that ties them together, one place to see how a single finding travels across all three, and, just as important, **which decisions actually reach the build gate and which do not**.

VEX (Vulnerability Exploitability eXchange) is the standard vocabulary for recording whether a CVE (Common Vulnerabilities and Exposures) genuinely affects your product. A CVE is the public identifier for a known vulnerability.

:::note Audience
Engineers and team leads who triage findings and need to understand how their decisions affect CI. Recording a VEX verdict requires `developer` or higher; disposing a component approval and moving a finding into `Suppressed` require Team Admin.
:::

## Where to start {#where-to-start}

| What you are looking at | Read |
|---|---|
| A vulnerability in a package | [Vulnerabilities](./vulnerabilities.md) |
| A result of a security check, such as a secret or a SAST finding | [DevSecOps findings](./devsecops-findings.md) |
| A commit that the gate blocked | [Merge gates and gate verdicts](./merge-gates.md) |
| A component with a conditional license | [Approvals](./approvals.md) |

The sections below explain how a decision on each of these is recorded and what it changes.

## The three triage surfaces {#surfaces}

Each surface owns a different kind of decision. Read the linked page for the full state machine, permissions, and API; this page only shows how they connect.

| Surface | Applies to | Decision recorded | Reaches the build gate? |
|---|---|---|---|
| [VEX vulnerability triage](#vex-state-machine) | A CVE finding on a component | The finding's exploitability verdict (New → Analyzing → a terminal VEX state) | **Yes** - excluded states drop out of the Critical-CVE count |
| [Component approval](./approvals.md#state-machine) | A component carrying a conditional license (LGPL, MPL, EPL, CDDL) | Whether the component's license use is approved (Pending → Under review → Approved / Rejected) | **No**: the gate never reads the approval verdict (see [the caveat](#approval-does-not-gate)) |
| [Build gate](./merge-gates.md#gate-conditions) | The project's latest successful scan | Pass / Blocked for CI | It **is** the outcome: it reads VEX verdicts and the `forbidden` license tier |

## How a finding flows {#flow}

A finding enters triage the moment a scan detects it. Its path depends on what kind of finding it is — a vulnerability or a conditional-license component — and the two paths converge only at the build gate.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Detected: Scan detects finding
  Detected --> VEX: CVE on a component
  Detected --> Approval: Conditional-license component

  state "VEX triage" as VEX
  state "Component approval" as Approval

  VEX --> Gate: Counted (New / Analyzing / Exploitable / Suppressed)
  VEX --> Cleared: Excluded (Not affected / False positive / Fixed)

  Approval --> ApprovalRecorded: Approved / Rejected
  ApprovalRecorded --> Gate: Only if the license tier is forbidden

  state "Build gate" as Gate
  Gate --> Fail: Open Critical CVE, forbidden license or known-malicious package
  Gate --> Pass: Nothing blocks

  Cleared --> Pass
```

The two tracks are independent by design:

- A **CVE finding** is triaged with a [VEX verdict](#vex-state-machine). Every finding starts in `New`, moves through `Analyzing`, and lands on a terminal state. The three *excluded* states (`Not affected`, `False positive`, `Fixed`) drop the finding out of the build-gate count. The *open* states (`New`, `Analyzing`, `Exploitable`) keep it counting, and so does `Suppressed`: it records a team decision but does not clear the gate. When many findings share a disposition, [bulk-transition](./vulnerabilities.md#bulk-transition) them in one action rather than one drawer at a time.
- A **conditional-license component** raises a [component approval](./approvals.md#state-machine) request in parallel. A reviewer approves or rejects it, and the verdict is recorded for audit — but the gate does not consult it (see below).

## Where each decision reaches the build gate {#gate-reach}

This is the point the three surfaces are most often confused on. The conditions the build gate counts, and which finding statuses it stops counting, are described once in [What the build gate counts](./merge-gates.md#gate-conditions).

VEX triage feeds the vulnerability conditions directly: moving a finding to `Not affected`, `False positive` or `Fixed` removes it from the count the next time the gate is evaluated, with no new scan. Component approval feeds **none** of the conditions.

With [`DEPENDENCY_SCOPE_EXCLUDED_ENABLED`](./components-and-licenses.md#excluded-scope) on, the Critical-CVE and forbidden-license conditions skip Go modules that a BomLens engine scan marks `excluded`; uploaded SBOMs are judged as before. The [per-gate SCA result](../reference/gate-result-checks.md) then carries the reason code `scope_excluded` with the number left out, also when the gate is in violation; the commit status names that number only on a pass.

After you turn that setting on or off, the verdict already stored for a commit stays as it was until the gate is evaluated again. Run the gate check again (or scan again) before relying on it.

### Component approval does not gate the build {#approval-does-not-gate}

:::warning
A **Rejected** component approval does **not** block the build. The gate evaluates the `forbidden` license tier only (`apps/backend/services/policy_gate.py`); it never reads the approval verdict. A rejected component still classifies as `conditional` on the next scan, and the build proceeds. See the [Rejected verdict caveat](./approvals.md#rejected-verdict) for the full explanation and the manual follow-up (remove the dependency, or escalate the license to `forbidden`).
:::

To make a license actually block CI, change its tier rather than its approval verdict — a team can promote a license to `forbidden` at runtime through a [license policy](../reference/license-policies.md#dynamic-gate-evaluation), no redeploy required. To make a non-Critical CVE block CI, add the [EPSS build-gate dimension](../ci-integration/github-actions.md#gate-the-build-on-epss-optional).

:::note One gate, latest scan only
The gate always reads the project's **latest successful scan**, with your triage decisions as they stand when the gate is evaluated. A decision you record changes the verdict without a new scan: run the CI gate check again, or in commit status mode wait about a minute for the portal to judge the commit again. See [What the build gate counts](./merge-gates.md#gate-conditions).
:::

## VEX state machine {#vex-state-machine}

Findings follow the [CycloneDX VEX (Vulnerability Exploitability eXchange)](https://cyclonedx.org/capabilities/vex/) seven-state model. Each finding starts in **New** and transitions as analysts triage it.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> New
  New --> Analyzing: Move to analyzing
  New --> Suppressed: Suppress
  Analyzing --> Exploitable: Mark exploitable
  Analyzing --> Not_affected: Mark not affected
  Analyzing --> False_positive: Mark false positive
  Analyzing --> Fixed: Mark fixed
  Analyzing --> Suppressed: Suppress
  Exploitable --> Analyzing: Move to analyzing
  Not_affected --> Analyzing: Move to analyzing
  False_positive --> Analyzing: Move to analyzing
  Fixed --> Analyzing: Move to analyzing
  Suppressed --> Analyzing: Move to analyzing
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

### Record that a CVE does not affect you {#record-not-affected}

A new finding cannot go straight to **Not affected**; it passes through **Analyzing** first.

1. Open the project's **Vulnerabilities** tab and click the finding to open its drawer.
2. Click **Move to analyzing**.
3. Write the reason in the **Justification** box (at least 10 characters), for example "vulnerable code path is in a `dev_only` module".
4. Click **Mark not affected**.

The status badge changes at once. The next time the build gate is evaluated it no longer counts the finding. A VEX export reports it as `not_affected`.

### Required justification {#required-justification}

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

## Resolved automatically, and back again {#finding-lifecycle}

### What the finding layer is {#finding-layer}

The **finding layer** is the single record that each vulnerability finding of a
project has, shared by every scan of that project. The status, the assignee,
the ticket and the first-detection date are kept there, not per scan. Releases
before 0.31.0 kept them per scan until the project's verdicts were moved to the
finding layer (your administrator saw this on **/admin/health**); 0.31.0
requires the move to be finished. Each finding has two states:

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
and a new scan took over the latest one. After it, a verdict applies to that
package and vulnerability in every scan of the project and check. You change
it from the latest scan: the drawer of a past scan is read-only, with the
Justification box and every status button disabled and the tooltip
**Read-only historical snapshot**. A past scan therefore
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
**Exception** section of the drawer or the CVE page. In the default setup the
exit code mode's `gate` field does not read exceptions: an excepted finding
counts as its status says (the operator setting `GATE_FIELD_REFLECTS_EXCEPTIONS`
changes this; see [Exceptions in gate](../reference/gate-result-checks.md#exceptions-in-gate)).
The merge gates of [commit status mode](./merge-gates.md#released) do read them.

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

## Suppression vs. not affected vs. fixed {#suppression-vs-not-affected-vs-fixed}

A common point of confusion:

- **Not affected** - you are confident the vulnerable code path does not run. Use sparingly; analysts should be able to point at the file or module.
- **Suppressed**: explicitly silenced for a reason that does not fit the other states (e.g., "internal compensating control"). Use even more sparingly. A suppression has no expiry and does not take the finding out of any gate. To accept a risk for a limited time, ask for an [exception](./devsecops-findings.md#exceptions-request) instead; an approved exception has a last day.
- **Fixed**: the component was upgraded or patched. A default branch scan that no longer reports the finding resolves it to `fixed` automatically (see [Resolved automatically, and back again](#finding-lifecycle)), and the finding opens again if a later scan reports it again. There is no `closed` status.
- **Exception**: an approved [finding exception](./devsecops-findings.md#exceptions) with a last day.

The four compare like this:

| | Counts toward the gate | Expires | Needs approval |
|---|---|---|---|
| **Not affected** | No | No | Only if your organization asks for a second person on it |
| **Suppressed** | Yes, in every gate | No | Only if your organization asks for a second person on it |
| **Fixed** | No | Reopens when a default branch scan reports it again | No |
| **Exception** | Not in [commit status mode](./merge-gates.md#released); the exit code mode's `gate` field still counts the finding by default | Yes, on its last day | Yes, another Team Admin of the group decides |

## Verify it worked

Walk one finding of each kind through its surface and confirm the gate reads the VEX track but not the approval track.

<!-- docs-uat: id=triage-vex-to-gate kind=manual tier=manual -->
1. On the **Vulnerabilities** tab, move an open Critical CVE to `Not affected`. The status badge updates immediately (the same transition the VEX harness covers below). When the gate is evaluated again, the [build-gate](./merge-gates.md#gate-conditions) Critical-CVE count drops by one.
<!-- docs-uat: id=triage-vex-badge kind=ui harness=vulnStatusUpdates(portal-web) tier=nightly -->
2. The VEX status badge reflects the new state without a page reload.
<!-- docs-uat: id=triage-approval-not-gated kind=manual tier=manual -->
3. Reject a conditional-license component's approval, then re-scan. The build gate verdict is **unchanged** — confirming approval does not gate — while the [Approvals](./approvals.md) queue and audit log both record the Rejected verdict.

## Troubleshooting

### A rejected component did not block CI

By design — component approval never reaches the gate. See [Component approval does not gate the build](#approval-does-not-gate). Block it by promoting the license to `forbidden` via a [license policy](../reference/license-policies.md#dynamic-gate-evaluation), or remove the dependency.

### A suppressed CVE still counts in the gate

By design. `Suppressed` is not an excluded state, so a suppressed Critical CVE keeps failing the gate. Only `Not affected`, `False positive` and `Fixed` take a finding out of the count. If one of those is true for the finding, record it instead. A verdict recorded after the latest scan applies without a new scan: run the gate check again. See the [VEX state machine](#vex-state-machine).

### A non-Critical CVE I care about never fails the build

By default the only CVE condition is Critical severity (forbidden licenses and known-malicious packages are the other two). Add the EPSS dimension so a high-probability CVE fails regardless of severity. See [Gate the build on EPSS](../ci-integration/github-actions.md#gate-the-build-on-epss-optional).

## See also

- [Vulnerabilities](./vulnerabilities.md) — the full VEX state machine, severity model, and bulk-transition
- [Approvals](./approvals.md) — the component approval workflow and the Rejected-verdict caveat
- [GitHub Actions](../ci-integration/github-actions.md) — wiring the build gate into CI
- [License policies](../reference/license-policies.md) — change a license tier so it actually gates
