---
title: DevSecOps findings
description: List a project's security check findings, open one in a drawer, change its status, assignee and ticket, change many at once, decide held resolutions and retire scan targets.
---

# DevSecOps findings

The **Findings** view of a project's **DevSecOps** tab lists what the security
checks found. A finding is one problem, identified by its check and its
fingerprint, however many runs reported it. The view reads the
[Security findings API](../reference/security-findings-api.md).

:::caution Not enabled yet
Finding statuses are turned on by `SECURITY_FINDING_STATES_ENABLED`, which is
off by default in this release. While it is off, the tab does not show the
**Findings** view, and a link straight to it says that findings are not
available on this server. The Status and CI integration views still show
every upload.
:::

## The list {#list}

The list holds the findings that a baseline run has reported. Each row shows
the severity, the rule, the check, the location, the status, the assignee and
when the finding was last seen. Severity and status are written out next to
their colour.

The filters above the list narrow it by check, status, severity and assignee
(anyone, you, or nobody), and sort it by severity, last seen or first seen.
The list loads more rows as you scroll.

A finding has no status when no baseline run has reported it, when it is an
SCA or container upload of the secondary source, or while the first state
calculation of its check has not run. The status filter calls this
"No status".

### Findings only pull requests reported {#pr-only}

Findings that only pull request runs, or other runs that are not baseline
runs, reported are in their own section below the list. Open it to see them.
They have no status and there is nothing to resolve: they leave the section
when a baseline run reports them after the pull request is merged, or when
retention removes their runs.

### Folded SCA and container uploads {#secondary}

The SCA and container checks have two sources, the portal's own scan and SARIF
uploads, and one of them is the
[baseline source](../admin-guide/security-check-uploads.md#baseline-source).
While the portal's own scan is the baseline, the uploaded findings of that
check are folded away. A banner above the list says how many and offers to show
them. Their status is not changed here; the portal's own findings are on the
Vulnerabilities tab.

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
  finding does not change. The drawer says that a request went to the Group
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
stay open until a Group Admin designates a key. Group Admins get a link to the
CI integration view, where keys are designated.

## Held resolutions {#holds}

Some resolutions are not recorded on their own. When a baseline run would
resolve many findings at once, when the tool's version changed, when the
run's rule list does not say whether a rule was checked, or when a scan target
was retired, the portal holds those resolutions for a Group Admin. A hold is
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

Viewers and developers read the panel. Group Admins decide.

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

- You designated or made the baseline key behind the hold's run. Somebody
  else releases it.
- The key designation behind the run is gone. Only a super admin who did not
  make the key releases it.
- You retired the scan target yourself. Somebody else releases its hold.
- The hold was already released or dismissed.
- The check takes its baseline from the portal's own scan, so the holds of
  its uploaded findings are not released. Dismissing still works.
- Every finding in the hold has its own open request. Decide those first.

None of these limits apply to a dismissal, because it resolves nothing.
Dismissing a hold that has a release request waiting closes the request as
rejected, and the bar says so before you dismiss.

### When a release needs two people {#holds-two-person}

When your organization's gate policy gives Fixed to two people, a release is
refused with that reason, and the answer offers **Send the release requests**.
One request per hold goes to the [approval queue](approvals.md) with the same
justification, and the hold is released when another Group Admin approves it.
A request that cannot be sent says why: a request for the hold is already
waiting, the hold closed meanwhile, or the policy no longer needs a second
person.

When an upload of the same check is being processed, a decision waits for it
briefly. If the upload is still running, the panel asks you to try again and
says after how many seconds. The same applies to too many changes in a short
time.

## Retire a scan target {#retire}

A scan target that nothing scans any more keeps its findings open until the
daily sweep retires it. A Group Admin can retire it now: choose **Retire**
next to the target in the finding drawer, or in its row of the hold panel,
and give a reason of at least 10 characters.

Retiring resolves nothing. The findings that only this target still reports
are held with the reason "the scan target was retired", for another Group
Admin to release or dismiss; the person who retired the target cannot release
that hold. A new baseline run of the target brings it back. A target that is
already retired, or no longer in the check, is refused with that reason.
