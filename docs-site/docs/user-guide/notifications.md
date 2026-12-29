---
id: notifications
title: Notifications
description: Read, configure, and silence in-app, email, Slack, and Teams notifications for scan, gate, CVE, SLA, and approval events.
sidebar_label: Notifications
---

# Notifications

<!-- docs-uat: id=notifications-login kind=ui harness=login(dev@demo.trustedoss.dev,DemoTest2026!) tier=nightly -->
The notification system tells you about events on projects you care about: scheduled scans finishing or failing, approval decisions on requests you filed, findings past their remediation deadline, newly published malicious-package advisories, and the security check events listed under [Triggers](#triggers). Notifications go out over **four channels** (in-app, email, Slack, Microsoft Teams), and you decide globally which channels you receive on. Which events reach which channel today is spelled out under [What each channel carries](#channels-today).

:::note Audience
Any signed-in user. Routing rules, the way to mail others about new CVEs, have no screen: a Team Admin writes them over the API ([Writing a rule](#writing-a-rule)). The header bell and `/notifications` page are visible to every role; operators configure the transports with the `SMTP_*`, `SLACK_WEBHOOK_URL` and `TEAMS_WEBHOOK_URL` settings listed in [Environment variables](../reference/env-variables.md). Notifications are deleted after 180 days (`NOTIFICATION_RETENTION_DAYS`).
:::

:::note
Not every trigger in the catalog has a sender in this release. The
[Triggers](#triggers) table says, for each one, when it is sent and when it is
not. A scan you start yourself does not send a notification: its progress is on
the scan page.
:::

## The header bell

Every page has a bell icon in the top-right of the header. The badge shows the number of **unread** in-app notifications:

- 0 — no badge.
- 1–99 — exact count.
- 100+ — capped at **99+** so the badge does not break the layout.

![Header bell with the unread-count badge — the red circle to the upper right of the bell carries the current unread total](/img/screenshots/user-notifications-bell.png)

Click the bell to navigate directly to the **`/notifications`** inbox. The bell does not surface a dropdown preview in this release. See [Not in this release](#roadmap).

## The Inbox at `/notifications`

`/notifications` is the full list of every notification you have received, newest first. Pages of 20 are loaded one at a time; use the **Previous** / **Next** controls at the bottom to walk through history.

![Notifications inbox at /notifications: three unread rows, the unread filter, Mark all as read, and the delivery preferences](/img/screenshots/user-notifications-inbox.png)

Each row shows:

- **Title** - bold while unread.
- **Body** - one or two lines.
- **Kind icon**: the icon shows the kind of notification (scan, approval, security and so on), not the channel it travelled through.
- **Timestamp** — absolute on hover, relative otherwise.
- **Mark read**: a click anywhere on the row marks it read; the row dims.
- **Open** — clicking navigates to the source resource and marks read on the way.

Bulk actions: **Mark all as read** marks every unread notification of yours as read, not only the page you see.

Titles and bodies follow the language you picked for the portal. A
notification names the message it carries and the values in it (a project
name, a count, a date), and the page words it in English or Korean and
formats dates for your locale. Notifications written before this release, and
any message this version of the portal does not know yet, show the English
text they were stored with.

## Delivery preferences {#preferences}

Below the inbox, the **Delivery preferences** section shows four **global, per-channel** toggles. The choice applies across every trigger, there is no per-trigger matrix in this release (see [Not in this release](#roadmap)).

![Notifications preferences — per-channel toggles for email, Slack, Teams, and the always-on in-app row](/img/screenshots/user-notifications-prefs.png)

| Channel | Default | Notes |
|---|---|---|
| In-app | on | The fallback channel. It cannot be turned off. |
| Email | on (operator alerts only) | Requires `SMTP_*` configured by the operator. For a super admin, the switch decides whether [operator alerts](../admin-guide/alerting.md#operator-alerts) go to the account's address. No other notification of yours is mailed there: the rest goes only to the addresses a [routing rule](#routing-rules) adds. See [What each channel carries](#channels-today). |
| Slack | off | Requires `SLACK_WEBHOOK_URL` configured. |
| Teams | off | Requires `TEAMS_WEBHOOK_URL` configured. |

### How to get new Critical and High CVEs {#new-cve-alerts}

A new Critical or High CVE found by the re-match does not reach your inbox. It reaches you in one of these ways:

| Way | Set up by | Where |
|---|---|---|
| Slack or Teams message | An operator sets `SLACK_WEBHOOK_URL` or `TEAMS_WEBHOOK_URL` in `.env` | The channel of the webhook. One webhook serves the whole deployment |
| Email | A Team Admin writes a [routing rule](#writing-a-rule) for `new_critical_cve` (from 0.31.1; before that, one with no kind list) with the email channel and the addresses | The addresses in the rule |
| In the portal | Nothing is sent. Open the project's **Vulnerabilities** tab, or the [dashboard](./dashboard.md) | The screen |

### What each channel carries {#channels-today}

| Channel | What is sent today |
|---|---|
| In-app | Every notification in the [Triggers](#triggers) table that has a sender. |
| Email | The password reset message, and messages that a [routing rule](#routing-rules) sends to addresses an administrator added. The rule must add the email channel as well as the addresses. This covers `scan_completed`, new Critical and High CVEs found by the re-match (`new_critical_cve`, from 0.31.1) and exhausted webhook retries (`webhook_capacity_retry_exhausted`). Super admins also get [operator alerts](../admin-guide/alerting.md#operator-alerts) (`operator_alert`) at the address of their account. A person's other notifications are not sent there. |
| Slack, Teams | The approval decision for a request you filed (`approval_state_changed`, when your switch for the channel is on), new Critical and High CVEs found by the re-match (to the deployment's webhook, not to individuals), and messages for operators: a backed-up scan queue, exhausted webhook retries, a failed Trivy DB refresh, and the disk, backup, audit export and scheduled task alerts (`operator_alert`). A routing rule can add messages, such as `scan_completed`. |

A routing rule applies only to an event that names a project, and only to kinds that have external message text. `scan_failed` and `vuln_sla_breach` stay in-app even when a rule matches.

Each switch saves as soon as you change it; there is no Save button. While the
change is being saved the switches wait and the section shows **Saving…**. If
the save fails, the switch moves back to the value that is still stored and an
error appears above the switches; change it again to retry.

## Routing rules: who else hears {#routing-rules}

Your toggles decide what reaches you. A routing rule decides who else hears,
and it is written by an administrator rather than by the person receiving it.
The rule an organization actually has is usually of this shape: "the security
team hears about every critical finding", or "release@ gets a line whenever a
scan finishes in this one project".

A rule names some conditions and some destinations. Every condition is
optional and an absent one matches everything:

- **Kinds**: which triggers it covers. Empty means all of them.
- **Minimum severity**: that severity and everything above it. A rule naming
  one does not fire for a notification that carries no severity at all, since
  "no severity" is the absence of an answer rather than a low one.
- **Project**: one project, and it must be a project the rule's scope covers.

And the destinations: channels to add, addresses to add, or both. A rule that
names neither is refused, because a row that does nothing reads later as a row
that is broken.

<!-- docs-uat: id=notification-rules-list-api kind=api auth=admin url=/v1/notification-rules/teams/${TEAM_ID} expect=status:200 tier=nightly -->
Team administrators write rules for their own team at
`POST /v1/notification-rules/teams/{team_id}`; a super admin writes rules for
the whole deployment at `/v1/notification-rules/org/{organization_id}`. Reading
is open to everyone in the team, so people can see what reaches them without
being able to change it. A team's list includes the organization's rules,
because those apply to the team too.

:::note Rules add, and never take away
Every rule whose condition matches contributes, and the results are combined.
A rule cannot remove a recipient or switch off a channel somebody enabled. If a
rule could turn notifications off, a person's notifications could stop without
any sign of why, so rules only add.

Write no rules and nothing changes. Every notification goes exactly where it
went before.

:::

### Writing a rule {#writing-a-rule}

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

There is no screen for rules; use the API. Only a Team Admin of the team, or a super admin, can write one (`group_admin` or higher); a developer asks a Team Admin. `TEAM_ID` is the `team_id` of the team in the answer of `GET /auth/me`. The fields are `name` (required, up to 200 characters), `kinds`, `min_severity`, `project_id`, `channels`, `email_recipients` (at most 50 addresses) and `is_active`. An unknown kind, severity or channel is refused with `422`. A rule applies only to events that carry a project, so `approval_state_changed`, `malicious_detected` and similar events are not reached by it. For new CVEs, from 0.31.1, name `new_critical_cve`; `cve_detected` covers the same event. Before that `new_critical_cve` is refused, so leave `kinds` out. Example, mailing the security team about new CVEs of High severity or above in one team:

<!-- docs-uat: id=notifications-rule-create-api kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-token -->
```bash
curl -sS -X POST "https://<your-host>/v1/notification-rules/teams/${TEAM_ID}" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" -H 'Content-Type: application/json' \
  -d '{"name": "Security team: high CVEs", "kinds": ["new_critical_cve"], "min_severity": "high", "channels": ["email"], "email_recipients": ["security@example.com"]}'
```

Delete a rule with `DELETE /v1/notification-rules/{rule_id}` (answer `204`).

## How fresh is the bell?

The frontend polls the unread count every **60 seconds** while the tab is active. Two optimisations keep the channel lean:

- When the browser tab is **hidden** (Page Visibility API reports `hidden`), polling **pauses** to conserve battery and server bandwidth.
- When the tab regains focus, the frontend fires an **immediate** poll so the badge catches up before the next 60-second tick.

If you have multiple portal tabs open, each polls independently — the unread state is server-authoritative, so the counts converge.

## Triggers

These triggers fire notifications:

| Trigger | When it fires |
|---|---|
| `scan_completed` | A **scheduled** scan of a project finishes successfully. Every member of the project's team receives it. A scan you start yourself, or one started by a webhook or CI, sends nothing. |
| `scan_failed` | A **scheduled** scan of a project fails. Same recipients and same limit as `scan_completed`. |
| `cve_detected` | Not sent. A new CVE found by the re-match goes to the deployment's Slack and Teams webhooks, not to the inbox; see [Re-detection](../admin-guide/vulnerability-data.md#re-detection). |
| `license_violation` | Not sent. A forbidden license shows on the project's **Compliance** tab and fails the build gate. |
| `approval_pending` | Not sent when a component approval request is created: the reviewer finds waiting requests on the **Approvals** screen. The kind is used when a user anonymisation request expires, which is not a component approval. |
| `approval_state_changed` | A component approval request that you filed is approved or rejected. Moving a request to review sends nothing. A request that a scan created has no requester, so nobody is told about its outcome. |
| `policy_gate_failed` | Not sent. The CI job reports a failed gate through its exit code, or, in commit status mode, through the commit status. |
| `vuln_sla_breach` | Open findings on a project's current scan crossed their remediation-SLA due date since the previous daily sweep (02:45 UTC; a missed run is caught up by the next one, up to 7 days back). While the findings workflow is on, the default, most deadline alerts arrive as `security_check` instead; see [Breach alerts](./vulnerability-deadlines.md#breach-alerts). Each alert covers one project and links to its Vulnerabilities tab pre-filtered to overdue. It goes to every active member of the owning team. Archived projects are skipped. See [Remediation SLA and aging](./vulnerability-deadlines.md#sla). |
| `malicious_detected` | A component already present in a project's latest succeeded scan was named by a newly published malicious-package advisory (weekly re-check, Sundays 02:40 UTC). No scan produces this finding — nobody re-scans an old release. Delivered to every member of the owning team. Treat it as an incident, not an upgrade: the published artifact is the attack, so remove it and rotate any credential the build had access to. See [Malicious packages](./components-and-licenses.md#known-malicious-packages). |
| `security_check` | Security check uploads and their findings need a person: a baseline upload key is expiring or no longer valid, resolutions are held, an exception ended, findings passed their deadline, or the baseline source of a check changed. Each message and who gets it are listed under [Security check notifications](#security-check-notifications). |
| `account_security` | Something changed about how you sign in: two-step sign-in was turned on, a new set of recovery codes was issued, or an administrator cleared your second factor. It goes to the account concerned and links to your profile. If you did not make the change, change your password and tell your administrator. |
| `change_request_decided` | A change request that you filed (a policy, a service link or another protected setting) was applied, rejected or expired. It links to **Approvals**. |
| `commit_status_forged` | An account other than the portal wrote a commit status under the project's status name, and the portal posted its own status again. It goes to the Team Admins of the project and links to the project's DevSecOps tab. |
| `exception_requested` | Somebody asked for a [finding exception](./devsecops-findings.md#exceptions-request) and it waits for a decision. It goes to the Team Admin the requester named to decide it; when nobody was named, to every Team Admin of the exception's group, including those of a group above it when groups pass access down. The requester is never told. It links to **Approvals**. |
| `exception_decided` | A finding exception you asked for was approved or rejected. You are told only while your account is active and you can still read the group. An approval says the gate verdicts it reaches are judged again; other blocking reasons, such as a forbidden license, still count. |
| `operator_alert` | Super admins only. A volume is filling up or cannot be read, the automatic backup failed or is overdue, the audit log export stopped, or a scheduled task did not start; and once more when it is over. See [Alerts from the portal itself](../admin-guide/alerting.md#operator-alerts). |

Channel selection is global: the **Delivery preferences** section decides which channels deliver every trigger. Some triggers are delivered **in-app only** and never go out via email, Slack, or Teams: `vuln_sla_breach`, `malicious_detected`, `account_security`, `change_request_decided`, `commit_status_forged`, `security_check`, `exception_requested` and `exception_decided`.

The two exception triggers are sent only while both `SECURITY_FINDING_STATES_ENABLED` and `GATE_VERDICTS_ENABLED` are on. Without gate verdicts no merge waits on the decision, and the approver works from **Approvals** directly.

### Security check notifications {#security-check-notifications}

Every `security_check` notification is in-app only. Archived projects get
none. The messages about findings are
sent only while the findings workflow is on
(`SECURITY_FINDING_STATES_ENABLED`, on by default).

| Message | When | Who gets it |
|---|---|---|
| Baseline upload key expires soon | Daily at 03:10 UTC, when a designated key expires within 14 days. Once per designation. | Team Admins of the project |
| Baseline upload key no longer valid | Daily at 03:10 UTC, when a designated key was revoked, expired, or its issuer lost the role. Once per designation. | Team Admins of the project |
| Baseline key's service account has no steward | Daily at 03:10 UTC. Once per designation. | Team Admins of the project |
| Check the scan targets | Daily at 03:10 UTC, when a check has more than 20 active scan targets or three or more new ones in 7 days. Again every 7 days while it lasts. | Team Admins of the project |
| Findings held for review | Daily at 03:10 UTC, one per project and check with open [holds](./devsecops-findings.md#holds). Again every 7 days while a hold stays open. Holds of secondary-source findings are left out. | Team Admins of the project. Once one of them has been sent it, the rest of the 7 days counts as told, so a person who becomes a Team Admin meanwhile hears at the next reminder. |
| Finding exception expired | Daily at 02:55 UTC, when an approved [exception](./devsecops-findings.md#exceptions) passed its last day. | Team Admins of the exception's group, the requester and the approver, each only while they still have a role in that group, or in a group above it when groups pass access down. A super admin who asked or approved without such a membership is not told. |
| Security findings past their deadline | Daily at 03:05 UTC, one per project, when open findings crossed their remediation deadline since the previous run. Paused, secondary-source and archived findings are left out. | Everyone with a role in the project's group, and in the groups above it when groups pass access down |
| SARIF uploads are now the baseline / The portal's own scan is now the baseline | When a Team Admin changes the [baseline source](../admin-guide/security-check-uploads.md#baseline-source) of the SCA or container check. | Team Admins of the project |
| SCA verdict layers disagree | Daily at 03:25 UTC, when the consistency check of the verdict layers finds defects, once per day while it does. A clean check sends nothing. The message gives the number of defects and of pairs and opens **/admin/health**. | Every active super admin |
| SARIF uploads are the secondary source | Once, when a check is first judged and the portal's own scan becomes its baseline without anyone choosing it. | Team Admins of the project |

## Verify it worked

<!-- docs-uat: id=notifications-scan-completed-badge kind=manual tier=manual -->
- Let a scheduled scan of a project in your team finish (see [Scheduled scans](../ci-integration/scheduled-scans.md)), or have a request you filed approved or rejected. The bell badge increments and `/notifications` shows the new row.
<!-- docs-uat: id=notifications-mark-read-decrements kind=ui harness=notificationsMarkReadDecrements tier=nightly -->
- Open `/notifications` in a second tab and mark a row read; the first tab's bell badge decrements within 60 seconds.
<!-- docs-uat: id=notifications-email-disable-inapp-only kind=ui harness=notificationsEmailDisableInappOnly tier=nightly -->
- Globally disable Slack under **Delivery preferences** (the switch saves on change); after the next `approval_state_changed` event, confirm the notification arrives in-app only.

## Troubleshooting

- **Bell badge never updates** — the tab may be hidden behind another window. Bring it to the foreground; the immediate poll on focus refreshes the count.
- **To see why a message did not go out**: a super admin can open [Notification delivery](../admin-guide/notification-delivery.md), which lists each channel's result.
- **Email never arrives.** Apart from operator alerts to super admins, the portal does not email a person's own notifications. Besides those and the password reset message, mail goes only to addresses an administrator added with a routing rule. Setting up SMTP does not change that.
- **Slack message never arrives** — confirm the operator has set `SLACK_WEBHOOK_URL` and that the channel still exists. Slack returns 404 silently when a webhook is revoked.

## Not in this release {#roadmap}

- The bell opens `/notifications` directly; it has no dropdown preview.
- The inbox uses Previous / Next pagination, not infinite scroll.
- The channel choice is global across all triggers; there is no per-trigger switch.

## See also

- [Authentication & profile](./auth-and-profile.md): sign-in, password reset and your profile.
- [Integrations](./integrations.md) — webhook secrets are separate from notification channels.
- [Disk & system health](../admin-guide/disk-and-health.md) — operator setup for SMTP / Slack / Teams.
