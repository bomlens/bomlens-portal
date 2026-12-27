---
title: DevSecOps findings
description: List a project's security check findings, open one in a drawer, change its status, assignee and ticket, change many at once, decide held resolutions, retire scan targets and ask for exceptions.
sidebar_label: DevSecOps findings
---

# DevSecOps findings

<!-- docs-uat: id=devsecops-findings-login kind=ui harness=login(dev@demo.trustedoss.dev,DemoTest2026!) tier=nightly -->
The **Findings** view of a project's **DevSecOps** tab lists what the security
checks found. A finding is one problem, identified by its check and its
fingerprint, however many runs reported it. The view reads the
[Security findings API](../reference/security-findings-api.md).

:::note Can be switched off
Finding statuses are turned on by `SECURITY_FINDING_STATES_ENABLED`, which is
on by default. A deployment that sets it to `false` keeps them off. While it
is off, the tab does not show the
**Findings** view, and a link straight to it says that findings are not
available on this server. The Status and CI integration views still show
every upload.
:::

## The list {#list}

The list holds the findings that a baseline run has reported. Each row shows
the severity, the rule, the check, the source, the location, the status, the
assignee and when the finding was last seen. Severity and status are written
out next to their colour. The source says who reported the finding: **Upload**
for a SARIF upload, **Portal scan** for the portal's own SCA and container
scans, or both.

<!-- docs-uat: id=devsecops-findings-source kind=ui harness=devsecopsFindingsSource(portal-api) tier=nightly -->
The filters above the list narrow it by check, status and severity, and the sort
control orders it by severity, last seen or first seen. Source, assignee (anyone,
you, or nobody) and exception (covered by one or not) are under **Add filter**. A
finding covered by an approved [exception](#exceptions) today says **Excepted**
next to its status. More rows load as you scroll. A deployment that stores
[priorities](#priority) also has a priority column, a tier filter, a reason filter
and a priority sort.

A finding has no status when no baseline run has reported it, when it is an
SCA or container upload of the secondary source, or while the first state
calculation of its check has not run. The status filter calls this
"No status".

### Findings only pull requests reported {#pr-only}

Findings that only pull request runs, or other runs that are not baseline
runs, reported are in their own section below the list. Open it to see them.
They have no status and there is nothing to resolve: they leave the section
when a baseline run reports them after the pull request is merged, or when
retention removes their runs. An exception can still be requested for one from
its drawer ([Ask for an exception](#exceptions-request)), so a pull request
that a finding blocks does not have to wait for the merge.

### Folded SCA and container uploads {#secondary}

The SCA and container checks have two sources, the portal's own scan and SARIF
uploads, and one of them is the
[baseline source](../admin-guide/security-check-uploads.md#baseline-source).
While the portal's own scan is the baseline, the uploaded findings of that
check are folded away. A banner above the list says how many and offers to show
them. Their status is not changed here. Where the portal's own findings are is
described in [SCA and container findings](#sca).

## SCA and container findings {#sca}

Once a project's vulnerability verdicts of the SCA or container check have
moved to the findings layer, the list shows the portal's own findings of that
check: one per package and vulnerability, with **Portal scan** as the source.
Until then they are on the project's Vulnerabilities tab, and a notice above
the list says so for each check and links to the tab. An administrator sees
where each project stands on the
[health page](../admin-guide/disk-and-health.md).

A finding of these checks has an arrow before its rule. Select it to expand
the row, and again to fold it. The expanded row shows:

- The package, the vulnerability, the version the newest portal scan found and
  the version that fixes it. A finding only an upload reported has no portal
  scan, so the versions say so.
- **Status from the scans** and **Person's verdict**. The status follows the
  default branch: it is resolved when the finding is gone and reopened when it
  comes back. The verdict is what a person decided, and it stays when the
  status moves. When the two differ, the row also shows a person icon next to
  the status. Before the check's verdicts move there is one **Status**, as on
  the other checks.
- When it was resolved and how often it came back.
- The deadline, with **Set by a person** when a day committed on the
  Vulnerabilities tab is the earlier one, and **Overdue** once it has passed.
  A finding with no deadline (no status, the secondary source, or paused by
  an exception) shows the day a person set on it as **Set by a person, not
  an SLA**. That day is never overdue and sends no alert.
- A link that opens the finding's row in the Vulnerabilities tab drawer.

A folded upload finding of the secondary source shows its package only, with
no status, verdict or deadline.

On a check whose verdicts moved, a status change in the drawer sets the
person's verdict. The buttons offer the moves from the verdict, not from the
status from the scans, and the drawer shows the verdict above them. This also
works on a finding the scans have given no status yet, such as one only pull
request scans reported.

The status filter keeps findings by the status from the scans, not by the
person's verdict. A finding a person called exploitable that the default
branch no longer reports is found under Fixed.

## One finding {#drawer}

Select a rule to open the finding in a drawer from the right. The address
keeps the finding (`?finding=<id>`), so a reload or a shared link opens the
same drawer. The drawer shows:

- The location, the tool, and for SCA and container the baseline source of
  the check.
- When the finding was first and last seen, when it entered the workflow, when
  it was resolved and why, and how often it came back.
- Its state in each scan target: reported, not reported, or resolution held
  with the reason.
- The runs that reported it, newest first.

A secret shows the rule, the location and the commit only. The portal never
stores the matched value. When no scan target reports the secret any more, the
drawer says so, and reminds you that the credential still has to be revoked.

## Change the status {#status}

Developers and higher change a finding's status in the drawer. The buttons
offer only the moves the workflow allows from the current status, the same
workflow as [SCA vulnerabilities](triage.md). Suppressed is not offered:
an accepted risk on a security check finding is an exception with an expiry
date.

- Exploitable, Not affected and False positive need a reason of at
  least 10 characters.
- Moving a secret to Fixed needs you to confirm that the credential was
  revoked and to say how. Do not paste the secret itself into the note.
- When your organization's gate policy gives the status to two people, the
  finding does not change. The drawer says that a request went to the Team
  Admins and links to the [approval queue](approvals.md).

The change carries the status you saw. If an upload or another person moved
the finding meanwhile, the drawer says so and offers to load it again.

When an upload of the same check is being processed, the change waits for it
briefly. If the upload is still running, the drawer asks you to try again and
says after how many seconds. Too many changes in a short time are refused for
a while, and the drawer says how long to wait.

## Assignee and ticket {#assignment}

The drawer sets the assignee, from the active members of the project's group,
and a ticket link and key. Only the fields you change are saved. "Check the
ticket" asks the issue tracker for the ticket's status; when the tracker does
not answer, the last known status stays.

## Change many findings at once {#bulk}

Select findings with the boxes at the start of the rows, or all loaded rows
with the box in the header, then choose a status and **Apply**. Up to 200
findings change at once, with the same reason rules as one finding. Findings
without a status and folded uploads cannot be selected.

Each finding is answered on its own: the ones the workflow allows change, and
the others are listed with the reason, for example a finding whose status does
not allow the move. A status that needs two people is refused for the whole
selection; change those findings one at a time to send a request for each.

## Checks without a baseline key {#baseline-key-missing}

Only a baseline run resolves a finding. When a check received uploads but no
[baseline upload key](../admin-guide/security-check-uploads.md#baseline-keys)
is designated for it, a banner above the list names the check: its findings
stay open until a Team Admin designates a key. Team Admins get a link to the
CI integration view, where keys are designated.

## Held resolutions {#holds}

Some resolutions are not recorded on their own. When a baseline run would
resolve many findings at once, when the tool's version changed, when the
run's rule list does not say whether a rule was checked, or when a scan target
was retired, the portal holds those resolutions for a Team Admin. A hold is
the batch one baseline run would have resolved in one scan target. The
findings stay open while they are held.

Open **Held resolutions** above the list and choose a check. The address keeps
the panel (`?holds=<check>`), and a scan target in the finding drawer whose
resolution is held links to it. The panel lists the open holds first; the
status filter also shows released and dismissed ones. Each row shows the scan
target, the reason, the status, how many findings it holds now and held when
it opened, and the baseline run. Notes say when the scan target is retired,
when a release request is waiting for a second person, and when only a super
admin can release the hold. More holds load with **Load more holds**.

Viewers and developers read the panel. Team Admins decide.

### Release or dismiss {#holds-decide}

Select open holds, up to 50 at once, write a justification of at least 10
characters (blanks at either end do not count), and choose:

- **Release** records the held resolutions at the time of the run that made
  the hold. A retired scan target's hold resolves at the time of the release
  instead. A finding that another scan target still reports leaves the hold
  without resolving, and a finding with its own waiting status request stays
  in the hold, which then stays open.
- **Dismiss** keeps the findings open. The next baseline run of the scan
  target judges them again.

Each hold is answered on its own, with what happened or why it was refused:

- You designated or made the baseline key behind the hold's run, or you
  asked for the portal scan behind it. Somebody else releases it.
- The key designation behind the run is gone, or the portal's run does not
  record who started its scan. Only a super admin who did not make the key
  releases it.
- You retired the scan target yourself. Somebody else releases its hold.
- The hold was already released or dismissed.
- The check takes its baseline from the portal's own scan, so the holds of
  its uploaded findings are not released. Dismissing still works.
- Every finding in the hold has its own open request. Decide those first.

A hold of the portal's own scan has no baseline key. The person who asked
for that scan takes the designator's place: they cannot release the hold or
approve its release, even as a super admin, and this stays true after
retention deletes the scan or the account is removed. A scheduled scan
counts as asked for by the person who last edited the schedule (or created
it, when nobody has edited it since). A scan a webhook started has nobody
behind it, so any Team Admin of the project can release its holds; the scan
keeps the account name of whoever pushed in its metadata. A portal run recorded before
the portal kept who started its scan does not say so, and only a super admin
releases its holds.

None of these limits apply to a dismissal, because it resolves nothing.
Dismissing a hold that has a release request waiting closes the request as
rejected, and the bar says so before you dismiss.

### When a release needs two people {#holds-two-person}

When your organization's gate policy gives Fixed to two people, a release is
refused with that reason, and the answer offers **Send the release requests**.
One request per hold goes to the [approval queue](approvals.md) with the same
justification, and the hold is released when another Team Admin approves it.
A request that cannot be sent says why: a request for the hold is already
waiting, the hold closed meanwhile, or the policy no longer needs a second
person.

When an upload of the same check is being processed, a decision waits for it
briefly. If the upload is still running, the panel asks you to try again and
says after how many seconds. The same applies to too many changes in a short
time.

## Retire a scan target {#retire}

A scan target that nothing scans any more keeps its findings open until the
daily sweep retires it. A Team Admin can retire it now: choose **Retire**
next to the target in the finding drawer, or in its row of the hold panel,
and give a reason of at least 10 characters. A target with no findings and no
holds is retired from the **Status** view: expand the check's row, where its
scan targets are listed with their current baseline run, and choose
**Retire** next to the target. A target the findings workflow has not judged
a run of yet is not offered.

Retiring resolves nothing. The findings that only this target still reports
are held with the reason "the scan target was retired", for another Team
Admin to release or dismiss; the person who retired the target cannot release
that hold. A new baseline run of the target brings it back. A target that is
already retired, or no longer in the check, is refused with that reason.

## Exceptions {#exceptions}

An exception accepts the risk of findings until a date, with a reason and a
second person's approval. While it applies, an open finding (New, Analyzing
or Exploitable) reads as suppressed and is marked **Excepted**; its own status
does not change, so the finding reads as before when the exception ends or is
revoked. An exception applies through its last day (UTC), and from the next
day the screens stop counting it even before the daily job marks it expired.

There are four scopes. When more than one covers a finding, the narrowest
wins: one finding, then a rule in the project, then a path pattern, then a
rule of a group.

| Scope | Who asks | Covers |
|---|---|---|
| One finding | developer or above | That finding |
| A rule in this project | Team Admin | Findings of one rule of one check in the project |
| A path pattern | Team Admin | Findings whose location matches the pattern, optionally of one check and one rule |
| A rule in a group | Team Admin of the group | Findings of one rule of one check in the group's projects, and in the projects of the groups below it when groups pass access down |

### Ask for an exception {#exceptions-request}

Open a finding and choose **Ask for an exception**. A developer asks for that
finding; a Team Admin can also choose its rule in the project or a path
pattern. A Team Admin asks for a rule or a path pattern without a finding
with **Ask for a rule exception** in the **Exceptions** panel above the list,
and for a group rule on the group's page (**Exceptions** tab).

Fill in:

- **Decision**: accept the risk as it is, or another control mitigates it
  (say which in the reason).
- **Why the risk is accepted**: at least 10 characters. The approver judges
  from this text.
- **Last day (UTC)**: after today and no later than your organization's
  limit, `SECURITY_FINDING_EXCEPTION_MAX_DAYS` (180 days by default). A later
  day is refused with the last day allowed.
- **Pause the SLA while this exception applies**: off unless you check it.
  While the exception applies, the covered findings' remediation deadline
  stands still. The approver sees this choice in Approvals and in the
  exception's drawer.
- **Ask a Team Admin to decide** (optional): one of the group's own Team
  Admins other than you. Any Team Admin of the group other than you may
  still decide.

The request goes to [Approvals](#exceptions-approvals). Nothing changes until
it is approved. A request with the same scope as one already requested or
approved is refused.

### Path patterns {#exceptions-path}

A path pattern is a glob over the finding's location: `*` and `?` match
within one directory, `**` across directories, and `**/` also matches no
directory (`src/**/test_*.py` covers `src/test_a.py`). The whole location has
to match. The pattern starts with a directory or file name without wildcards
(`tests/**`, not `**/tests`), so it never covers every path of the project,
and holds at most 16 wildcard characters. The form checks this as you type
and, from a finding, says whether the pattern covers that finding's location.

### The Exceptions panel and drawer {#exceptions-drawer}

**Exceptions** above the list shows the project's exceptions and the group
rules that reach it (marked **From a group**), requested and approved ones
first; the status filter also shows rejected, expired and revoked ones. The
address keeps the panel (`?exceptions=1`). A row opens the exception in a
drawer from the right (`?exception=<id>`), and a covered finding's drawer
links to its exception.

The drawer shows the scope, the status and whether the exception applies
today, the reason, the last day, how many findings it covers now, whether it
pauses the remediation deadline, and when it was requested, approved and
closed with the reason for a rejection or revocation.

### Revoke an exception {#exceptions-revoke}

A Team Admin, or the person who asked for it, revokes an approved exception
before its last day with **Revoke** and a reason. The covered findings read
as their own status again and their deadline runs again. A group rule shown
on a project is revoked on its group's page, where the drawer links. A
requested exception is not withdrawn; a Team Admin rejects it instead.

### Decide in Approvals {#exceptions-approvals}

[Approvals](approvals.md#findings-requests) lists exception requests next to
status requests of security findings and hold release requests. A Team
Admin of the group other than the requester approves or rejects each one with
an optional note; rejecting an exception needs the reason. A row says when
the requester named you to decide.


## Priority {#priority}

A priority is not a build gate condition: the gate keeps its own
conditions, and a change of priority does not change a gate result. One
exception: a [per-gate check policy](../reference/check-policies-api.md#block-priority)
can set a priority threshold (`block_priority`, only while
`BLOCK_PRIORITY_ENABLED` is on). That gate then also counts findings at or
above the tier, and waits while a finding has no stored priority yet.

The priority answers "what should be fixed first". Each finding gets one of
four tiers, `urgent`, `high`, `medium` and `low`, and a list of reason codes
that say which inputs moved it. The model is versioned; this page describes
model `p1`, and model `p2`, which adds one rule for
[reported deployments](#priority-deployments). How priority relates to services and risk model v2 is in
[What to fix first](./prioritisation.md).

### Priority on the screens {#priority-screens}

<!-- docs-uat: id=devsecops-findings-priority kind=ui harness=devsecopsFindingsPriority(portal-api) tier=nightly -->
Priority is shown only where `PRIORITY_STORAGE_ENABLED` is on. With it off, the
findings list and the Vulnerabilities tab have no priority column, filter or sort.

On the findings list the **Priority** column says the tier and, on a second line,
the main reasons, with a count of the rest. Unknown inputs are listed after known
ones. Select the cell to open the row and read every reason code with its
explanation, and the tier per service when there is one. **Not computed** means
the portal has not computed that finding yet.

**Sort by** **Priority** puts the most urgent findings first. If you have not
chosen a status, the list also narrows to New, Analyzing and Exploitable, and
drops that narrowing when you leave the sort. The **Tier** filter is next to
**Severity**, and the **Reason** filter is under **Add filter**. Several values of
one filter match any of them.

The project's Vulnerabilities tab has the same column and row explanation. Its
**Priority** sort keeps [its own order](./vulnerability-signals.md#priority-sort), and
it has no tier or reason filter. While priority is on, the CVSS, EPSS and
reachability columns start hidden there so the column fits; turn them on from
**View**, **Columns**. If you chose your columns before, your choice is kept and
**Priority** stays hidden: open **View**, then **Columns**, and turn on
**Priority**. The findings list shows a finding once even when a new computation
moved it between two loaded pages.

### Base tier {#priority-base}

A finding starts from a tier set by its severity:

| Severity | Base tier |
|---|---|
| `critical` | `high` |
| `high` | `medium` |
| `unknown` | `medium` |
| `medium` | `low` |
| `low` | `low` |
| `info` | `low` |

A severity nobody could normalise is not treated as the lowest one.

### Rules and reason codes {#priority-rules}

| Reason code | When | Effect |
|---|---|---|
| `kev` | The vulnerability is in the CISA Known Exploited Vulnerabilities (KEV) catalog | At least `urgent` |
| `secret` | The finding is a leaked secret, which every finding of the secret detection check is | At least `high` |
| `epss_high` | The EPSS percentile is `0.95` or higher | `+1`, group `exploitability` |
| `reachable` | Reachability analysis found a call path to the vulnerable code | `+1`, group `exploitability` |
| `internet_exposed` | The service is declared internet-facing | `+1`, group `context` |
| `exposure_unknown` | No service declares the exposure | `+1`, group `context` |
| `production` | The service is declared production | `+1`, group `context` |
| `environment_unknown` | No service declares the environment | `+1`, group `context` |
| `deployed_production` | Model `p2` only: a current deployment record reports the scan with this finding as running in production | `+1`, group `deployment` |
| `unreachable` | Reachability analysis proved there is no call path | `-1` |
| `severity_unknown` | The severity is `unknown` | None, the base tier already places it |
| `kev_unknown` | An SCA or container finding whose KEV status is not known | None |
| `epss_unknown` | An SCA or container finding with no EPSS record | None |
| `reachability_unknown` | An SCA or container finding that reachability analysis did not cover | None |
| `fix_available` | A fixed version is known | None |
| `fix_unknown` | An SCA or container finding for which nobody knows whether a fix exists | None |

The effects apply in this order: the base tier, then one tier up for each
group with a rule that holds (a group counts once, however many of its rules
hold), then one tier down for `unreachable`, then the floors of `kev` and
`secret`. A floor wins over `unreachable`, so a KEV finding stays `urgent`.
No tier goes above `urgent` or below `low`.

An input that nobody knows never lowers the tier. An unknown exposure or
environment raises the tier like an internet-facing production service
would, and gets its own reason code. On the SAST, IaC, DAST and secret
detection checks, KEV, EPSS, reachability and a fixed version do not apply,
so they add no unknown code there. Reachability analysis covers Go projects
only, so most findings carry `reachability_unknown`.

From 0.31.1, reachability and the fixed version come from the newest scan of the project's
default branch that saw the finding. For a finding no such scan saw, they come
from the last portal scan that did. A scan of another branch does not change
them for a finding the default branch has. An SBOM uploaded without a ref counts
as a scan of the default branch and carries no reachability, so it can turn a
finding's reachability into `reachability_unknown`.

A finding's own tier is computed without a service, so it always has the
`context` raise. For each [service](../reference/services-api.md) the project belongs to,
the tier is computed again from the stored reason codes and what the
service declares, when the findings are read, and only for the services you
can see. The [Security findings API](../reference/security-findings-api.md#priority)
returns both.

### Reported deployments, model p2 {#priority-deployments}

With `DEPLOYMENT_RECORDS_ENABLED` and `SERVICES_ENABLED` both on,
priorities are computed with model `p2`; otherwise they stay on model `p1`, and `p1` is what this page
describes everywhere else. Model `p2` is `p1` plus one rule. A person or CI
[reports which scan or release of a project a service runs](../reference/deployment-records-api.md).
A finding that a scan of a current production record saw gets
`deployed_production` and one tier up, in its own group, so among findings
whose other inputs are the same the ones running in production come first.

A deployment record is a reported value: the portal does not check that the
scan is what runs. It only raises. A newer record that names another scan
takes the raise away from findings that are not in that scan, and puts them
back where model `p1` would put them, never lower. Only records of a
service the project is still linked to count, by the rule every read uses.
An unlink, applied directly or through a change request, and an owner move
that removes links already outside the tree recompute the project at once,
and the raise goes with the link. A link that a group move leaves outside
the tree stops counting at the project's next recompute or the daily
backfill. Turning the setting on or
off changes the model; each stored value moves to the other model at its
next recompute or the daily backfill, and until then its service tiers are
not shown.

### Order inside a tier {#priority-order}

Inside one tier, KEV findings come first. Then severity, in the order of the
base tier table above. Then EPSS: findings at or above the percentile
threshold, then the findings with no EPSS as a group of their own, then the
findings below the threshold, each group by EPSS score, highest first. A
finding with no EPSS is not put at the bottom, because a missing score is not
a low one.

### When the priority is computed {#priority-storage}

With `PRIORITY_STORAGE_ENABLED` on (off by default, see
[Environment variables](../reference/env-variables.md)), each finding keeps
its tier, its order and its reason codes, and the portal computes them again
when an input changes:

- an upload of the check is processed, or a portal scan of the project is saved;
- a person changes a finding's status or verdict;
- the check's baseline source or, from 0.31.1, the project's default branch changes;
- the daily EPSS or KEV refresh changes a score or a listing;
- reachability analysis finishes;
- a scan is deleted, by hand or by scan retention, so the inputs it gave are gone;
- with deployment records on, a production deployment is reported, a scan of a
  deployed release finishes, a service is linked or unlinked, or a group move
  changes which production deployments count.

A daily pass at 03:35 UTC computes every finding of every project that is not
archived, which covers the first values after the setting is turned on and
any change the steps above could not finish (for example because an upload
held the check at that moment). Every finding is computed, open or closed,
so a finding that is opened again has its priority at once. An archived
project keeps the values it had until it is
[restored](./projects.md#restore), which computes them again.

The order is stored as one number per finding (`priority_key`), so a list
sorts on a single column; a lower number comes first. Its bits, from the most
significant:

| Bits | Field |
|---|---|
| 26-27 | Tier: 0 `urgent`, 1 `high`, 2 `medium`, 3 `low` |
| 25 | KEV: 0 listed, 1 not listed or unknown |
| 22-24 | Severity: 0 critical to 5 info |
| 20-21 | EPSS group: 0 at or above the threshold, 1 no EPSS, 2 below |
| 0-19 | 1,000,000 minus the EPSS score in millionths (1,000,000 with no score) |

Findings with the same number are ordered by first seen, then by id.

The findings list sorts and filters by this value (`sort=priority`,
`priority_tier`, `priority_reason`; see
[Ordering by priority](../reference/security-findings-api.md#priority)).
A list ordered by priority pages without gaps or repeats only while no
computation runs. If one runs between two pages, a finding whose tier moved
can show up on both pages or on neither. The Vulnerabilities tab's
**Priority** sort keeps its own order (KEV, severity, EPSS); its rows carry
the stored tier beside it.
