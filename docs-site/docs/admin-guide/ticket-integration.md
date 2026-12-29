---
id: ticket-integration
title: Ticket integration
description: Post events worth a ticket to your own tracker with a generic outbound webhook, off by default.
sidebar_label: Ticket integration
---

# Ticket integration

The portal can post an event to a URL you own when something happens that is
worth a ticket. Your adapter turns that into a ticket in whatever tracker you
run.

Off by default. With no URL configured nothing is called: no request, no
queued task, no log line about a skipped delivery.

## Why it is generic

There is no built-in adapter for any particular tracker, and that is a
decision rather than a gap. The mapping from an event to a ticket is where
organisations differ most, and they differ in ways no setting captures: which
project the ticket lands in, which issue type, which custom fields are
mandatory, who it is assigned to, whether an existing ticket should be updated
instead of a new one raised. An adapter for one tracker would serve one
organisation and mislead every other one into thinking the feature was for
them.

What you write is small: an endpoint that accepts a JSON POST and calls your
tracker's own API.

## Configuration

| Setting | Meaning |
|---|---|
| `TICKET_WEBHOOK_URL` | Where to post. Empty means off. |
| `TICKET_WEBHOOK_TOKEN` | Optional bearer token. Empty means none, which is right when the URL already carries a secret in its path. |
| `TICKET_WEBHOOK_EVENTS` | Which event kinds are worth a ticket, comma separated. Name the kinds you want (see [Event names](#event-names)). Empty means all of them. Kinds meant for one person (`account_security`, `password_reset`, `user_deactivated`) are never sent. |

Most deployments name a few kinds. A finished scan is worth a line in a chat
channel and is usually not worth a ticket anybody will close; a new critical
CVE usually is. The recommended value to start from is
`TICKET_WEBHOOK_EVENTS=new_critical_cve,malicious_detected`. Always name the
kinds you want.

Password reset messages go only to the account's email address.

### Event names {#event-names}

The name in `TICKET_WEBHOOK_EVENTS` is the `event` of the payload. It is not
always the name shown on the notification settings screen: the screen lists
`cve_detected`, which the portal never sends, so writing it here produces no
ticket and no error. A misspelt name is ignored in the same silent way.

| Event | When | One event for |
|---|---|---|
| `new_critical_cve` | A rematch finds a new High or Critical CVE in a project. A failed Trivy database refresh also arrives under this name, with a `cve_id` that starts with `TRIVY-DB-REFRESH-` | Each new CVE and component version in a project; past ten in one scan, the rest arrive as one summary event |
| `scan_completed`, `scan_failed` | A scheduled scan ends (scans started by a person or a webhook send none) | Each member of the team |
| `approval_state_changed` | A component approval request is approved or rejected and a requester is recorded | The requester |
| `vuln_sla_breach` | The 02:45 UTC check finds open findings past their deadline. While the findings workflow is on, the default, most of these arrive as `security_check` ([Breach alerts](../user-guide/vulnerability-deadlines.md#breach-alerts)) | Each member, per project |
| `malicious_detected` | The weekly re-check flags a component already in a project | Each member of the team |
| `security_check` | The findings workflow (which includes findings past their deadline), the baseline checks and the daily consistency check report a problem | Each person who is told (super admins, a project's Team Admins, everyone with a role in the project's group for findings past their deadline, or the requester and approver of an expired exception) |
| `approval_pending` | An anonymisation request expired | The requester and each active super admin |
| `queue_backlog_alert` | A task queue stayed over its threshold | The deployment |
| `webhook_capacity_retry_exhausted` | A webhook scan found no capacity after its retries | The deployment |
| `operator_alert` | A disk, the automatic backup, the audit export or a scheduled task has a [new problem](./alerting.md#operator-alerts) (from 0.32.0) | The deployment |

There is no event for "a component waits for review": creating an approval
request sends nothing.

An event is posted once per notification, and a notification addressed to
several people is posted once per person. A team of ten members therefore
sends the same scheduled-scan POST ten times, and the same holds for
`vuln_sla_breach`, `malicious_detected` and `security_check`. Deduplicate in
your adapter on a stable key: `project_id` plus `event` plus the date for
scans and SLA breaches, `context.checked_at` for the daily consistency check, `project_id` plus `context.cve_id` for `new_critical_cve`,
and the component and advisory (for a malicious package, the package URL and
the advisory id) for `malicious_detected`.

An [alert from the portal itself](./alerting.md#operator-alerts) (`operator_alert`)
is posted once per new problem, not once per super admin, and not when it is
repeated or over. `context` has `alert` (`disk`, `backup`, `audit_export` or `tasks`), `state` (always `problem`), `severity`,
`title`, `body` and `link`.

## The payload

```json
{
  "version": 1,
  "event": "new_critical_cve",
  "occurred_at": "2026-08-20T09:12:44.128301+00:00",
  "source": "bomlens-portal",
  "context": {
    "cve_id": "CVE-2026-1234",
    "project_id": "3f1c…",
    "project_name": "payments-api",
    "severity": "CRITICAL"
  }
}
```

`version` is bumped when a field changes meaning or disappears. Adding a field
does not bump it, so write your adapter to ignore keys it does not know.

`context` is passed through as the portal built it and its keys depend on the
event. Read the ones you need and ignore the rest; that way a new event kind
needs no change on your side.

## What happens when your tracker is unavailable

Nothing that matters. The post is made by a background task, never by the flow
that produced the event, so a tracker having a slow morning cannot become a
scan that takes eleven minutes and one that is down cannot become a scan that
failed.

| Your response | What the portal does |
|---|---|
| 2xx | Done. |
| 5xx, timeout, connection refused | Retries with backoff, up to five retries after the first attempt (six tries in all). |
| 4xx, including `429` | Gives up at once. A receiver that answers `429` therefore loses the event; answer `5xx` when you want a retry. A receiver that rejects the document will reject it again in ten minutes, and the retries would be the only thing in your log. |

An event that cannot be delivered is logged and dropped. The work it described
is still in the portal, where somebody will find it on the screen that is
about that work; the ticket is a convenience on top of that, not the record.

## Storing a Jira credential (admin) {#ticket-status-credential}

The **Refresh ticket status** control on a finding reads the ticket from Jira Cloud (see [Reading a ticket's status back](../user-guide/vulnerability-deadlines.md#ticket-status)). It needs the credential that this section describes.

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

A super-admin stores one login per Jira Cloud site per organization: the
account's email and an
[API token](https://id.atlassian.com/manage-profile/security/api-tokens),
not a password:

<!-- docs-uat: id=vuln-ticket-credential-put kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-token -->
```bash
curl -X PUT \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"host":"mycompany.atlassian.net","username":"bot@example.com","api_token":"'"$JIRA_API_TOKEN"'"}' \
  "https://<your-host>/v1/admin/organizations/$ORG_ID/ticket-credentials"
```

`host` is the tracker's host exactly as it appears in a pasted ticket link
(`mycompany.atlassian.net`); a pasted `https://mycompany.atlassian.net/` is
normalised for you. The token is write-only: it is stored encrypted and
never returned by any endpoint, including the one that created it, so `GET`
shows the host and username and nothing else.

One credential is shared by every team in the organization that pastes a
link to the same Jira site, the same shape as the
[container registry credentials](../user-guide/scans.md#private-registries), and
for the same reason: a Jira site is organization infrastructure, not a
per-team secret. Anyone who can set a ticket link on a finding they can edit
can trigger a check against the issue that link names; the portal always
reads the issue key from the link itself, so a check can never be pointed at
an unrelated issue on the shared site. Jira's own per-issue permissions on
the account behind the stored token still apply, the same as they would for
anyone else using that account.

## Verify it worked

<!-- docs-uat: id=ticket-webhook-off-by-default kind=manual tier=manual -->
1. With no `TICKET_WEBHOOK_URL`, run a scan that produces a critical finding
   and confirm your receiver logs nothing at all.
<!-- docs-uat: id=ticket-webhook-delivers kind=manual tier=manual -->
2. Point `TICKET_WEBHOOK_URL` at a request bin, repeat, and confirm one POST
   arrives with the envelope above.

## See also

- [Notifications](../user-guide/notifications.md): who hears about an event
  is a separate question from what gets a ticket.
