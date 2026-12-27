---
id: commit-status-guard
title: Pending statuses and forgery alerts
description: Put a pending commit status on each pipeline until the gate verdict replaces it, and repost the gate's status when another account writes one under its name.
sidebar_label: Pending statuses and forgery alerts
---

# Pending statuses and forgery alerts

In [commit status mode](../ci-integration/gate-mode.md) the CI job asks for a
verdict and the portal posts it as a commit status. Two gaps remain. If the job
never runs (someone removed it from the pipeline), no status appears and a merge
rule that only waits for statuses that exist lets the change through. And anyone
who can write commit statuses on the repository can post `success` under the
gate's name.

Two settings close these gaps. Both are off by default.

- `COMMIT_STATUS_PENDING_ENABLED` (Helm: `env.commitStatusPending`): when a pipeline starts, the portal posts a
  `pending` status under the gate's name on the pipeline's commit. The verdict
  replaces it. If the verdict never comes, the status stays `pending` and the
  merge stays blocked.
- `COMMIT_STATUS_FORGERY_CHECK_ENABLED` (Helm: `env.commitStatusForgeryCheck`): every 5 minutes the portal reads the
  statuses on recent commits. Where another account wrote a status under the
  gate's name, it posts its own again, records an audit entry and notifies the
  Team Admins.

Both need `GATE_VERDICTS_ENABLED` and the beat entry
`trustedoss.commit_status_guard` (every 5 minutes, in the default schedule).
Without either, both settings stay off and the log has the configuration error
`config.commit_status_guard_missing`.

## Which projects get a pending status {#eligible}

A project gets a pending status only when all of these hold:

- it has posted a gate verdict before on its current repository, so its CI
  already runs in commit status mode;
- at least one of its gates is set to block (an observe-only project gets
  none);
- its code host connection, or the GitHub App installation that receives the
  event, can post statuses for that repository.

A project that never asks for verdicts is left alone, so turning the setting on
does not block merges of projects that have not switched to commit status mode.

A pending status is never posted over a verdict the portal has already posted
on the same commit, and each pipeline gets at most one.

## Require the status on each host {#require}

A status that nobody requires blocks nothing. Require it before you rely on
the pending status.

On GitLab there is no list of required status names. Turn on **Settings >
Merge requests > Pipelines must succeed**. GitLab then counts external
statuses as part of the pipeline, so a `pending` or `failed` status under the
gate's name keeps the merge request from merging. Turn off **Skipped pipelines
are considered successful**.

On GitHub, add the gate's status name (`bomlens-portal/<project-slug>`, shown
on the project's DevSecOps tab after the first verdict) as a required status
check in the branch protection rule or ruleset of the target branch.

## Connect the webhooks {#webhooks}

### GitLab {#webhooks-gitlab}

Add a project webhook in GitLab (**Settings > Webhooks**):

- URL: `https://<your-host>/v1/webhooks/gitlab/projects/<project-id>/pipeline`,
  with the portal project's id;
- Secret token: the project's webhook secret (see
  [Issuing a webhook secret](../ci-integration/webhooks.md#issuing-a-webhook-secret));
- Trigger: **Pipeline events** only.

The pending status goes on the commit the pipeline ran on and names the
pipeline, so in a merged results pipeline it goes on the merge result commit,
the same commit the verdict is posted on. A source scan can be pinned to
that commit from 0.31.1, with the template of that release
([details](../ci-integration/gate-mode.md#merged-results)). With an older template
no verdict replaces the pending status and the merge request stays blocked, so
copy the template again before you add this webhook. For a merge request from a
fork the pinned scan still fails, so its pending status stays
([conditions](../reference/commit-pinned-scans.md#merged-results)).

### GitHub {#webhooks-github}

In the settings of the GitHub App whose credential is registered in the
portal, set the webhook URL to `https://<your-host>/v1/webhooks/github-app` and
the webhook secret to the one registered with the credential, and subscribe
the app to **Pull request** events. The portal posts the pending status on the
pull request's head commit when it is opened, reopened or updated.

### How the receivers check a delivery {#webhook-checks}

- The GitLab token is compared, in constant time, before the body is read; the
  GitHub signature (`X-Hub-Signature-256`) is checked against each app
  credential's secret before the body is parsed.
- A wrong token or signature, an unknown project or app, and a project without
  a webhook secret all get the same `401`, so the answer does not tell which
  projects exist.
- Each delivery is accepted once; a repeat answers `duplicate`. A GitLab
  delivery is known by its `Idempotency-Key` header (GitLab 17.4 and later),
  which stays the same when GitLab retries or you resend it; an older GitLab
  sends none, and the delivery is then known by its pipeline and the status it
  announces. An app delivery is known by `X-GitHub-Delivery`. An event older
  than 24 hours is ignored, so a captured body sent again under a new id posts
  nothing, and a commit gets one pending row however often its event comes.
- Requests are limited per source address: the Pipeline Hook by
  `PIPELINE_WEBHOOK_RATE_LIMIT` (default `1200/minute`, because the hook fires
  on every status change of every pipeline, all from the GitLab instance's
  address), the app by `WEBHOOK_RATE_LIMIT`. The body is limited by
  `WEBHOOK_MAX_BODY_BYTES`. From 0.31.1, set them in `.env`; on 0.31.0, in an
  [override file](../reference/env-variables.md#reading-order). On Helm, use `env.extraEnv`.
- Secrets and tokens are never written to the log.

### When GitLab stops sending {#webhook-disabled}

GitLab disables a webhook whose deliveries keep failing. A failure is any
`4xx` or `5xx` answer (a wrong token's `401`, an unknown project's `401`, a
`429` from the rate limit), a timeout or a connection error. After four
failures in a row the webhook is disabled for a while, from one minute up to
24 hours, and then tried again; after 40 in a row it stays disabled (GitLab
17.11 and later). On a self-managed GitLab this depends on the
`auto_disabling_web_hooks` feature flag.

While it is disabled no pending status is posted, so a pipeline whose
verdict job does not run is not blocked. The portal records when the last
verified delivery arrived for each project, and shows it in two places:

- the commit status posting notice in the project's **Settings** says whether
  deliveries arrive (none yet, within the last 24 hours, or not for longer),
  with the time of the last one for developers and above;
- the **Pipeline webhooks** panel of the admin health page (super admins)
  counts the projects that posted a verdict in the last 24 hours, so their
  pipelines ran, but got no delivery in that time, and opens each project's
  settings.

To turn the webhook on again, fix the cause (the token, the URL, the portal's
reachability), then open **Settings > Webhooks** in the GitLab project, and
use **Test > Pipeline events** on the webhook. A `2xx` answer turns it back
on. The webhook's **Recent events** list shows each answer GitLab received.

## What a pending status means {#pending}

`pending` under the gate's name means the pipeline started and the portal has
not yet posted a verdict for that commit. Normally the CI job's verdict
replaces it within the pipeline's run.

If it stays `pending`:

- the CI job that asks for the verdict did not run (removed, skipped by a rule,
  or failed before the verdict step). This is the case the pending status is
  there for: the merge stays blocked until a verdict is posted;
- the job ran in the default mode and not in commit status mode;
- the portal could not post the verdict; the DevSecOps tab shows the delivery
  state of the verdict.

To unblock a commit, run the job in commit status mode. A developer, a Team Admin or a project key can also post
a verdict for the commit from the API.

## Forgery alerts {#forgery}

The forgery check reads the statuses on head commits whose verdict was posted
in the last 30 days (`GATE_VERDICT_REPOST_WINDOW_DAYS`) and on pending statuses
still waiting for a verdict. A status under the gate's name counts as foreign
when the host reports an author other than the account the portal posts with
(the connection's account, or the GitHub App's bot account as recorded from the
portal's own post). When the portal does not know its account for an older
head, a status in another state than the verdict counts as foreign.

A `pending` status another account wrote before the portal's own is foreign
too: the portal posts its own over it and keeps checking the commit. The
portal's own `pending` that GitLab cancelled with its pipeline (a cancelled
pipeline, or one auto-cancelled by a newer pipeline) is not a forgery and is
left as it is. When a commit that already has a verdict runs in a newer GitLab
pipeline, the portal posts the verdict on that pipeline too, because a merge
request reads the statuses of its newest pipeline. The pipeline id in the hook
is checked on GitLab first: it must be a pipeline of the project on that
commit, so a made-up id in a forged hook moves nothing.

On GitHub the check also lists check runs under the gate's name. A required
check is met by a commit status or a check run of that name, and the portal
never writes check runs, so every such check run is reported. It cannot be
replaced by a status; see [Limits](#limits). Reading check runs needs the
app's **Checks** read permission; without it they are skipped, and the
project is listed on the **Pipeline webhooks** panel of the admin health page
until a listing works again.

When it finds one, the portal:

- posts its own status again (the verdict, or `pending` if there is none yet);
- records the audit action `commit_status.forged` with the forged state and the
  author's id and name;
- sends the notification "Commit status overwritten" to the Team Admins who
  have in-app notifications on.

The same account forging the same commit again within an hour is posted over
each time but recorded and notified once. Each check run counts on its own,
because every workflow run of a shared app has the same author.

The status that was written under the gate's name points at someone who can
write commit statuses on the repository: a person with that permission, a CI
token or a stolen token. Check who it was in the host's audit log and narrow
who may write statuses on the protected branches.

## Limits {#limits}

- Between a forged status and the next guard run (up to 5 minutes, longer if
  the host is slow) the forged status is what the host shows. A merge in that
  window is possible; GitLab merge trains and GitHub merge queues narrow it.
- On GitHub a check run named like the gate's status meets a required check
  of that name, and the portal can report it but not replace it. In the branch
  protection rule (or ruleset) of each protected branch, set the expected
  source of the required check to the GitHub App the portal posts with, so a
  check run or status from anyone else does not count.
- On GitHub only the newest 100 statuses of a commit are read. A commit with
  more statuses than that may hide an older forged one.
- A project that stops using commit status mode keeps its reserved status name
  and keeps getting pending statuses while the pipeline webhook stays
  configured. Remove the webhook when you switch the project back.
