---
id: notification-delivery
title: Notification delivery
description: Find out why a notification did not arrive, channel by channel.
sidebar_label: Notification delivery
---

# Notification delivery

**Administration > Notification delivery** (`/admin/notifications`) shows what
each notification did on email, Slack, Teams and the ticket webhook. Only a
super admin can open it. The screen reads; it does not send anything again.

One line is one notification, however many attempts it took. The list opens on
**Did not get through**: notifications with a channel that failed. Switch to
**All** to see the rest, and narrow by channel, type and period (UTC). Open a
line to see each channel's counts and what to check.

In-app notifications are not shown as a channel. A notification that only went
in-app is left out once its run records a result. A run with no result (from
before this feature, still running or stopped) shows as **No record**, and may
be one of those.

<!-- docs-uat: id=notification-delivery-api kind=api auth=admin url=/v1/admin/notifications/deliveries expect=status:200 tier=nightly -->
The same data is at `GET /v1/admin/notifications/deliveries`.

<!-- docs-uat: id=notification-delivery-unknown-filter kind=api auth=admin url=/v1/admin/notifications/deliveries?kind=bogus expect=status:422 tier=nightly -->
It takes `status` (`failed`, `permanent`, `temporary`, `sent`,
`not_configured`, `no_record`), `channel` (`email`, `slack`, `teams`,
`ticket`), `kind`, `from`, `to`, `cursor` and `limit` (50 unless set, 100 at
most). An unknown value is answered with 422. Pass `next_cursor` back as
`cursor` for the next page. There is no total count. With `channel`, `status`
is that channel's result.

## Results {#results}

| Result | Meaning |
| --- | --- |
| Failed, not retried | A channel refused the message, some email recipients were refused, or a webhook answered with something other than 2xx, 4xx or 5xx |
| Failed temporarily | A server error, timeout or lost connection, or a mail server that asked to try later. The line's details say what happens next |
| Sent | Every channel that was tried accepted it: a webhook answered 2xx, the mail server accepted each recipient |
| Not configured | No channel was set up, email had no recipients, or the type has no message outside the portal. This is not a failure |
| No record | There is no result to judge by: the run happened before this feature, is still running, stopped early, or an earlier attempt handled the channel without recording how it went |

A notification takes the worst result among its channels. A failed channel stays
visible after a later attempt succeeds on the others, and after the channel is
removed from the settings. So does an email recipient that was still waiting and
is no longer on the list at a later attempt.

If one channel fails with an error that stops the task, a channel after it that
is set up, still has something to send and has no earlier result shows as not
tried. A channel with an earlier result keeps it, and one that is not set up
shows as not configured.

If a retry cannot read what earlier attempts did (Redis lost it or does not
answer), the channels that look complete show as No record. The counts are then
those of the attempts from that one on.

The list does not update by itself. It is read again when you open the screen,
return to the window or press Refresh.

For a temporary failure the details say whether another attempt is scheduled,
running, or given up after five retries. They also say when the last attempt no
longer sent on that channel, for example because it was turned off; nothing more
is scheduled then.

The portal does not send differently because of what this screen shows:

- A Slack or Teams webhook that answered 4xx (429 included) is called again only
  if another channel causes a retry. A refused email recipient is not tried
  again.
- A ticket webhook that answered 4xx is not called again. It is sent by its own
  task, so it has a line of its own.
- A webhook that answered something other than 2xx, 4xx or 5xx, a redirect for
  example, is not sent again.

If a worker dies, or Redis does not answer, between a send and the record of it,
the history cannot tell whether that send got through. Such a channel shows as
handled earlier with no result recorded. While Redis is not answering, a line
may also show only what its last attempt did.

## What the history keeps {#stored}

The type, each channel's counts, a failure code and the HTTP or SMTP reply
number. It does not keep addresses, webhook URLs, subjects, message text,
project names or the other server's replies. Email recipients are counted, not
identified. To find who was not reached, check the recipients in
[notification routing](../user-guide/notifications.md#routing-rules) and the
mail server's log.

Each code on the screen comes with what to check. The history is part of the
task run records, so it is deleted after `TASK_RUN_RETENTION_DAYS` (90 by
default). See [Scheduled tasks](./scheduled-tasks.md).

The public live demo does not show this screen.
