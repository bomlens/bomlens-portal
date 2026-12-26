---
id: findings-workflow-threat-model
title: Threat model of the findings workflow
description: Who can change the status of security check findings, the known risks, what defends against each and what the portal accepts.
sidebar_label: Findings workflow threat model
---

# Threat model of the findings workflow

:::note Audience
Super admins and security reviewers who decide how far to rely on the statuses,
holds, exceptions and deadlines of security check findings. Assumes the
[DevSecOps findings](../user-guide/devsecops-findings.md) guide and the
[Security check uploads](./security-check-uploads.md) admin guide.
:::

The findings workflow gives each finding of an uploaded security check (SAST,
IaC, DAST, secret detection, and SARIF uploads for SCA and container) a status.
A **baseline run**, an upload made with a key a Team Admin designated, can
open, resolve and reopen findings. People triage them, decide held
resolutions, retire scan targets and accept risks with exceptions. Every
finding with a status has a remediation deadline.

This page lists who can change those records, the risks the portal knows of,
what defends against each, and what it accepts. It covers the workflow only.
How uploads reach the portal and how to keep keys away from the wrong jobs is
in [Upload security check results](../ci-integration/sarif-upload.md#key-access).

## Who can do what {#trust-boundaries}

| Actor | What it can change | What limits it |
|---|---|---|
| A CI job holding a baseline upload key | Opens, resolves and reopens findings of its check, through what its SARIF contains | Drop, tool version and rule list holds; the audit log; the key can be revoked |
| A CI job holding another key | Adds findings that only pull request or other runs reported. They get no status and resolve nothing | Cannot resolve or reopen anything |
| Developer | Status of one finding or many (not Suppressed), assignee, ticket, exception requests for one finding | Reasons of at least 10 characters, two-person approval where the gate policy asks for it, the next baseline run reopens a finding marked Fixed that is still there, a rate limit per person |
| Team Admin | Designates baseline keys, pins the baseline source, releases and dismisses holds, retires scan targets, asks for and approves exceptions | Not their own request; not the holds of a key they designated or made; not the hold of a target they retired; wide exceptions need a second Team Admin |
| Super admin | What a Team Admin can, and releases holds whose key designation is gone | Not the holds of a key they made, nor of a portal scan they asked for |
| Scheduled tasks and retention | First statuses, daily retirement of idle targets, exception expiry, deadlines, deletion of old data, the move of vulnerability verdicts | Take the same lock as uploads and write audit entries for status changes |
| An operator with a shell in the backend container | Arms and runs the move of vulnerability verdicts, and moves them back | Audit entries for each arming, move and move back; the operator name is recorded as given |

The portal identifies an upload only by the key that came with it. Who can run
a job that reads the key is decided by your CI system, not by the portal.

## Risks and what defends against them {#risks}

### A baseline key holder resolves findings by leaving them out {#key-holder-omits}

Anyone who can make a baseline run decides what it reports. A run that leaves
out a finding, through an ignore file, a severity filter or an edited file,
resolves it as if it had been fixed. The portal cannot tell a fix from an
omission. A baseline key is, by design, the permission to resolve findings.

Defenses:

- Only a Team Admin designates a key, and states that its jobs run on the
  default branch, scan everything and do not filter the SARIF.
- When one run would resolve at least `SECURITY_CHECK_DROP_HOLD_MIN` (20)
  findings of a scan target, and at least `SECURITY_CHECK_DROP_HOLD_RATIO`
  (0.5) of what that target showed, the resolutions are held for a Group
  Admin. A changed tool version, and a rule list that does not show the rule
  was checked, also hold.
- The person who designated the key and the person who made it cannot release
  the holds of its runs.
- Every status change a run makes writes an audit log entry, and the cleaned
  copy of each upload is kept for the
  [retention period](./security-check-uploads.md#retention), so a reviewer can
  see what the run contained.

Accepted: an omission below the drop thresholds resolves without anyone
deciding. Lower the two settings for stricter review, at the cost of more
holds.

### The uploader decides where a finding is {#uploader-controls-location}

The location (`location_uri`), the rule and the scan target of a finding come
from the SARIF file. Path pattern and group rule exceptions match on them, and
they also cover findings that only pull request runs reported. An uploader can
therefore place a finding under a path an exception covers.

Defenses: exceptions are approved by a second person and end on a fixed day,
and a path pattern must start with a directory or file name without
wildcards.

What it can change depends on the installation. Where `GATE_CHECKS_ENABLED`
is on, the per-gate results and `overall` of the gate result leave out the
findings an approved exception covers, and where `GATE_VERDICTS_ENABLED` is
on as well, the commit status posted to the code host is judged from them. On
such an installation an uploader who moves a result to a location a path
exception covers can let a merge pass. Where both are off (the default), the
exceptions change only how a finding reads on the screens. The `gate` field of
the older gate result does not read exceptions. Approve path exceptions
narrowly, with a second person and a short expiry, and do not approve one that
starts with a wildcard.

Accepted: the portal trusts the locations in a SARIF file. Whether secret
detection may have exceptions wider than one finding is left to your policy.

### Renames and moves start a new deadline {#new-clock}

A finding whose identity depends on its line number keeps its earlier deadline
when it moves to another line in the same run. When its file is renamed, or it
leaves in one run and comes back at another line in a later run, it is a new
finding with a new deadline, and the old one is resolved. An uploader can use
this to restart deadlines.

The same pairing can also give a genuinely new finding of the same rule in the
same file the start of an older one, so it can be overdue early. Releasing a
tool version hold does not pair moved findings at all: a finding the same run
opened keeps its own deadline.

Defenses: every resolution and new finding is in the audit log and in the
finding's history, and a mass change is held.

Accepted: deadlines follow the identities the uploaded files give.

### A baseline source switch moves deadlines {#source-switch}

The SCA and container checks have two sources, and only the
[baseline source](./security-check-uploads.md#baseline-source) gives SARIF
uploads a status. A Team Admin who pins the portal's own scan and later
switches back makes the findings that arrived in between start their deadline
at the switch, not at their first detection. While the uploads are the
secondary source, their findings have no deadline and no overdue notification
goes out.

Defenses: every change needs a reason, writes an audit log entry, notifies
every Team Admin of the project, and counts against the per-person rate
limit. The automatic choice is recorded when the check is first judged, so
somebody who can only run scans or upload SBOMs cannot change it.

Accepted: a Team Admin can delay deadlines this way, in plain view.

### A person closes a finding that is not fixed {#human-close}

A developer can mark a finding Fixed, Not affected or False positive.

Defenses: a Fixed finding that the next baseline run still reports goes back
to New and counts a reopening, keeping its deadline. Not affected and False
positive need a reason. Moving a secret to Fixed needs a confirmation that it
was revoked. Suppressed is never offered; an accepted risk is an exception with
a last day. The gate policy can give a status to two people. Every change
writes an audit log entry, and changes are limited per person
(`SECURITY_FINDING_MUTATION_RATE_LIMIT`).

Accepted: runs do not reopen Not affected and False positive; they only count
that the finding came back.

### Who may release a hold {#hold-release}

Releasing a hold records resolutions that no run proved on its own, so the
portal keeps the people behind that run out of it: the person who designated
the key and the person who made it. The person who retired a scan target
cannot release its hold. Where the key designation is gone, only a super admin
who did not make the key can release it. A hold of the portal's own scan has
no key, so the person who asked for that scan stands in for the designator.
The portal records that person on its run when the run is stored, with no
link to the account or the scan, so neither retention nor removing the
account lifts the exclusion. A portal run stored before this was recorded is
a super admin's to release.

Accepted:

- The portal does not exclude whoever made the upload beyond the key, such as
  a Team Admin who can read the CI secret or changed the pipeline, because it
  cannot know who that is. When the key's maker is not recorded, only the
  designator is excluded.
- A scan a webhook started has no requester, so any Team Admin of the
  project can release its holds, including the person whose push it
  scanned. Any Team Admin who can issue the project's webhook secret can
  start such a scan and then release its holds. This is accepted on the same
  basis as the CI secret above: the portal cannot tell who sent a signed
  delivery. The scan keeps the pushing account (`vcs_sender`) in its
  metadata so a reviewer can see it; the release does not use it. A
  scheduled scan is not in this group: it counts as asked for by the
  schedule's last editor, who is then excluded.
- Dismissing a hold resolves nothing and has none of these limits. A dismissal
  closes a release request another Team Admin sent, as rejected and with no
  decider. The screen warns before the dismissal, and the request's note says
  why it closed.

### Notifications that do not reach everyone {#notice-gaps}

- The held-findings reminder counts as sent once any Team Admin of the
  project received it. A person who becomes a Team Admin meanwhile hears at
  the next reminder, up to 7 days later.
- A super admin who asked for or approved an exception without a membership in
  its group is not told when it expires. This is intended: the notices follow
  the group.
- Findings of the secondary source get no hold or overdue notifications.

The full list is under
[Security check notifications](../user-guide/notifications.md#security-check-notifications).

### Deadlines are counted in whole days {#date-rounding}

Deadlines are UTC dates. A pause counts whole UTC days, so a finding can gain
or lose up to a day around a pause. For up to an hour after an exception's last
day, a finding it covered can read as having no deadline until the hourly
refresh.

### Ticket checks use the organization's tracker credential {#ticket-lookup}

Anyone who can set a finding's ticket link (developer or above) can point it at
any issue of a tracker site the organization stored a
[credential](../user-guide/vulnerabilities.md#ticket-status-credential) for,
and read that issue's status name and whether it is resolved. SCA tickets
behave the same way.

Defenses: one call per click, the outbound address check, only hosts with a
stored credential, and `TICKET_STATUS_REFRESH_RATE_LIMIT`.

Accepted: give the stored tracker account access only to the projects the
portal needs to read.

### A secret pasted into a revocation note {#revocation-note}

Moving a secret finding to Fixed asks how the credential was revoked. The
screen says not to paste the secret, but nothing checks the text. The note is
stored on the finding and in the audit log, which cannot be edited.

If it happens, make sure the credential is revoked, as the note claims. Moving
the finding out of Fixed clears the note on the finding; the audit entry stays
until a deliberate [audit log purge](./audit-log.md#retention).

### Long lock holds delay uploads {#lock-contention}

Uploads and people's changes of one project and check share one lock. A large
first calculation, a release of 50 holds or a group rule over many projects
holds it long enough for uploads to queue and for other changes to answer 503.
A group rule on a very large group tree can also exhaust PostgreSQL's lock
table. See
[Running the findings workflow](./security-check-uploads.md#findings-workflow-operations).

### Retention removes the evidence of old resolutions {#retention}

A finding with a status is kept until
`SECURITY_FINDING_RESOLVED_RETENTION_DAYS` (730) days after it was resolved. A
finding that an exception, an approval request or an open hold names is kept,
and exceptions are never deleted. The run an open hold rests on is kept.

Accepted: after that period a resolution and a person's verdict remain only in
the audit log, which is never pruned automatically. The `ref` filter of the
findings list reads the stored occurrences, so it shows less as old runs are
removed.

### Moving the vulnerability verdicts {#sca-verdict-cutover}

From 0.30.0 the task `trustedoss.sca_verdict_cutover` moves each project's
vulnerability verdicts (`sca` and `container`) from the scan findings to the
finding layer
([Moving the vulnerability verdicts](./security-check-uploads.md#sca-verdict-cutover)).
It also gives every finding a first status from the current default branch
scan, which resolves the findings that scan no longer reports. That is a
mass resolution nobody decided finding by finding.

0.31.0 ends the move (migration 0117): the scan findings no longer have the
verdict columns, so no code path can write a verdict where nothing reads
it, and the beat, the arming, `--finalize` and the way back are gone. What
the columns held is kept in `vulnerability_finding_verdict_archive`, on
which the application role holds no privilege at all (it keeps ticket links
and analysis text, and nothing in the portal reads it). The upgrade refuses a database
0.30.1 did not finish (the upgrade script, the Helm pre-upgrade hook and the
migration's own check), so no verdict is dropped unmoved. A two-person
request may still name a scan finding (`finding_id`); the server resolves it
to the finding it links to under the judgment lock, after the same
existence check (404 for a project the caller cannot see), grade (403) and
archive (409) answers as a direct change. The defenses below are those of
0.30.x, while the move ran.

Defenses:

- **Arming.** The beat moves nothing until someone with a shell in the
  backend container has armed it: a preview over every project shows the
  counts and arms nothing, and only the same preview with `--arm` writes the
  marker. The marker records when, the name the operator gave and what the
  preview counted, and each arming writes an audit entry. The move starts
  at the next beat run, within 15 minutes; setting
  `SCA_VERDICT_CUTOVER_ENABLED=false` and creating the containers again
  stops it before or after arming. A preview with a failed, busy or
  overlong project and check, or with the findings workflow off, does not
  arm, and a marker recorded with another workflow setting counts as not
  armed.
- **The same holds as a run.** A verdict unit whose latest default branch
  scan dropped past `SECURITY_CHECK_DROP_HOLD_MIN` and
  `SECURITY_CHECK_DROP_HOLD_RATIO` is left as it is. A project and check
  whose every unit is held, whose scans name no target, or whose default
  branch scans are older than `SECURITY_CHECK_TARGET_RETIRE_DAYS` while
  newer scans are of other branches, is not moved.
- **A record of the move.** Each move writes an audit entry for every
  finding whose verdict or owner changed, or whose scans disagreed, and a
  summary entry with the counts, from the system actor.
- **The write ban.** Once a project and check is moved, the trigger
  `trg_vulnerability_findings_cutover_verdict_write` refuses a write of the
  moved columns on its scan findings, so no code path can write a verdict
  where nothing reads it any more. A daily consistency check counts what
  should not exist and notifies every super admin.
- **The way back.** `python -m scripts.sca_verdict_reverse_sync` needs the
  same shell, names the projects, records the operator in the audit log and
  restores the `fixed` verdicts the move reopened from the move's own audit
  entries ([Moving a check back](./security-check-uploads.md#sca-verdict-reverse-sync)).

Accepted:

- Who may arm, move and move back is decided by who has a shell in the
  backend container. The portal records the name the operator gives and
  does not check it.
- Arming is once per installation. A project and check that becomes movable
  later (a new project, a default branch set later) moves without a preview
  of its own.
- Where the scans of a finding disagreed, the most recent verdict wins. The
  finding's audit entry lists the 20 most recent verdicts that lost and only
  counts the rest.
- Anyone holding the application's database credentials can write the
  arming marker directly, and on an install where the application and the
  migrations share one database role, delete it. The audit entry is written
  only by the script.
- A verdict changed after the move shows on past scans too, in their lists,
  build gate results and exports. The automatic resolution never does.
- The write ban, like the [audit log triggers](./audit-log.md#schema), can be
  dropped by the database role that owns the schema, which is the
  application's role in the default install.
- A move back cannot undo a held resolution that a two-person request
  names; only a backup from before the move can. It gives the findings that
  SARIF uploads also reported the status the uploads give, not the one the
  portal's scans gave.
- Waiting requests the move closes as duplicates notify nobody.

## Services, priority and risk model v2 {#prioritisation}

These features read the findings to say what to fix first
([What to fix first](../user-guide/prioritisation.md)). No build gate reads a
service or a v2 score. A gate reads a finding's priority only where
`BLOCK_PRIORITY_ENABLED` is on (off by default), and then a check policy's
`block_priority` makes the gate block on it. With that setting off, nothing
below turns a failing build into a passing one, and what it can change is where
people look first.

| Actor | What it can change | What limits it |
|---|---|---|
| Team Admin of the owner group, or a super admin | Creates and renames services, declares exposure, environment and data classification, links and unlinks projects, moves a service to another group | Signed-in session only (API keys get 401); an audit entry and the service history, with lowering changes marked |
| Team Admin | Declares a check not applicable, which removes its v2 axis | A reason and an audit entry; a second person where the organization's [change approval](../reference/change-requests-api.md) asks for one |
| Developer or above | Closes a finding, which takes it out of the v2 score and the open lists | The limits of the [status workflow](#human-close) |
| A CI job holding an upload key | The findings it reports, with their rule, severity and location | See below |
| The portal | Stored priority columns | Only the priority computation writes them; no person or upload sets a tier |

### A lowered declaration hides urgency {#lowered-declaration}

Declaring a service `internal` or `non_production` can lower the tier its
findings have on that service's page and in `service_priorities`. While the
organization's `policy_change_approval` is `off`, the default in this
release, one Team Admin can do this alone. The stored tier of a finding and
the order of the findings list do not change.

Defenses: only the owner group's Team Admin, the history marks the change as
`lowered`, and the audit entry keeps the previous value. Under
`loosening_only` or `all` the change becomes a `service_attribute`
[change request](../reference/services-api.md#approval) that another Team
Admin of the owner group, or a super admin, has to approve. So does a link
or unlink that lowers a project's effective service tier (`service_link`),
which closes the route of creating a low-ranked service, linking another
service's projects to it and unlinking them there. A move to another
organization, which would leave the approval behind, is refused while the
organization asks for approval or a request on the service waits. So is a
group move that would lower a project's effective tier by leaving a link
outside its owner tree, or bringing a stale one back. An approved
`service_attribute` request is applied only to the projects linked when it
was opened (the request records their count and a hash).

Accepted: with `policy_change_approval` at `off` no second person approves
it. Lowering exposure or environment is then recorded in the audit log and
shown in the service's history.

Operating notes: a `PATCH` that sets exposure or environment, or names an
owner group, takes the organization's lock in every mode, so it can answer
503 (`busy`) while another policy change holds the organization; clients
retry. Every exposure or environment change applied directly raises the
organization's `policy_revision`, which turns every request pending in the
organization, whatever it is about, into a `revision_conflict` at approval;
its requester asks again.

What a member sees: the gate judges a project's effective tier over every
service linked to it, the stored and authoritative tier, while the findings
list shows only the services the reader can see. A member who cannot see some
linked service may therefore see a lower tier for a project than the one the
gate protects. That per-reader view is not protected by the gate: approval
guards the tier over all services, and the hidden service's tier still holds
there. An owner move that would lower a linked project's tier is refused like
a group move, and changing `GROUP_CASCADE_ENABLED` can change tiers with no
request, so operators change it deliberately. An unlink's justification travels as
a query parameter of the `DELETE`, so access logs and proxies record it; it
should not hold sensitive text.

### What a reported value cannot do {#reported-values}

- An upload has no way to declare a service's exposure or environment. Those
  come only from what a person set on the service.
- An upload cannot mark a finding unreachable. Reachability comes from the
  portal's own analysis, and KEV and EPSS from the portal's catalogs.
- An unknown input never lowers a tier or counts as zero risk.

What it can do: the severity and the rule of an uploaded finding come from the
SARIF file, and the vulnerability it names decides which KEV and EPSS records
apply. A job can therefore report a lower severity, or name no vulnerability
the catalogs know, and get a lower tier and score. It can also name a
known-exploited vulnerability and raise them.

Accepted: the portal trusts the content of a SARIF file, as for
[locations](#uploader-controls-location). Keep baseline keys on jobs you
control.

### Who sees the results {#prioritisation-visibility}

A service shows only the linked projects the reader can see, filtered again on
every read, and a finding's tier per service is computed only for services the
reader can see ([Services API](../reference/services-api.md#visibility)).

## Gate verdicts and commit statuses {#gate-verdicts}

The merge gates add ways to write a result that a code host acts on. The aim is
that nobody can turn a failing commit into a passing one through the portal, and
that the ways around it on the host are known. See
[Running merge gates](./merge-gate-operations.md).

| Surface | Who can use it | What it can do |
|---|---|---|
| `POST /v1/projects/{id}/gate-verdicts` | A `developer` or a project API key | Store a verdict and post a status for any commit of the project, including `failed` (API value `failure`) |
| Pipeline and app webhooks | A holder of the project's or app's webhook secret | Post `pending` on a commit of an eligible project, or have its stored verdict posted on a newer GitLab pipeline |
| Posting account (connection token or GitHub App) | The portal; anyone who obtains the token | Write commit statuses on every repository the token reaches |
| The status itself | Anyone allowed to write commit statuses on the repository | Post `success` under the gate's name |

**Verdict endpoint.** The result is computed by the portal from its own policy
and evidence; the request chooses only the commit, the scan and the pipeline.
`scan_id` must be a succeeded scan that checked out that commit. A caller can
block a commit (for example by naming one with no scan) but cannot make it pass.
The uploaded results of the CI job are caller-reported, so the upload gates stay
at `observe` on the status; a push-only actor cannot turn a status green with an
empty report. `repository` is a consistency check, not a boundary: the project
fixes where a status goes. Writes are rate limited per key or person and capped
per project. Text taken from findings is stripped of control characters and CI
command prefixes before it reaches a comment or a job log.

**Webhooks.** They take no login and are checked before anything is read or
written; the checks, replay handling and rate limits are described in
[How the receivers check a delivery](./commit-status-guard.md#webhook-checks).
A webhook cannot choose a result. It adds `pending`, which blocks, or, when a
commit with a verdict runs in a newer GitLab pipeline, has that same verdict
posted there. That verdict may be `success`, so the pipeline id in the hook is
checked on GitLab first: it must be a pipeline of the project on that commit.

**Posting accounts.** Only a super admin registers a connection or allows an app
credential to post. Tokens are stored encrypted and never returned. The host's
address is checked at storage and at use, redirects are not followed, and
`allowed_namespaces` keeps a changed project Git address from writing to another
team's repository. A token also lets its holder write statuses directly, so give
the connection an account nobody else uses, with the narrowest access that posts.

**Forged statuses.** The portal cannot prevent another actor with write access
from posting under the gate's name. With
`COMMIT_STATUS_FORGERY_CHECK_ENABLED` it judges a status by its author, posts
its own again, records an audit entry and notifies the group admins
([Forgery alerts](./commit-status-guard.md#forgery)). On GitHub a check run of
the same name is reported but cannot be replaced; pin the expected source of the
required check to the portal's app. Accepted: the forged status is visible until
the next check, a merge in that window is possible, and the other
[limits](./commit-status-guard.md#limits). Protect who may write statuses on the
host, and use merge trains or merge queues to narrow the window.

**Ways the gate stays open.** Each of these is a host or CI setting the portal
cannot enforce: the status is not required on the host; on GitLab the verdict job
is removed and no pending webhook exists, or GitLab has
[disabled it](./commit-status-guard.md#webhook-disabled); the job passes by design in commit
status mode; an administrator bypasses the rule. A policy can also be weakened
without a second person while `policy_change_approval` is `off`, the default.
A change to a result that sends no signal is corrected by the safety net later,
so a status can lag behind an expired exception for a while.

## See also

- [DevSecOps findings](../user-guide/devsecops-findings.md)
- [Running merge gates](./merge-gate-operations.md)
- [Security check uploads](./security-check-uploads.md)
- [Upload security check results](../ci-integration/sarif-upload.md)
- [Security findings API](../reference/security-findings-api.md)
- [Audit log](./audit-log.md)
