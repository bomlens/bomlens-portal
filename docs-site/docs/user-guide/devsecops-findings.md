---
title: DevSecOps findings
description: List a project's security check findings, open one in a drawer, change its status, assignee and ticket, and change many at once.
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
