---
id: merge-gate-operations
title: Running merge gates
description: Turn on per-gate policies and commit statuses in order, require the status on GitHub and GitLab, move gates from observe to block, and merge in an emergency.
sidebar_label: Running merge gates
---

# Running merge gates

:::note Audience
Super admins who turn the merge gates on, and the people who own the repository
settings on the code host. What the gates mean for developers is in
[Merge gates and gate verdicts](../user-guide/merge-gates.md).
:::

A merge is blocked only when three things hold together: the portal judges the
commit, it posts the result as a commit status, and the code host **requires**
that status. Without the third, the status is displayed and the merge is
allowed.

## Turn the settings on in order {#switches}

The first three settings are on by default since 0.32.0; the others are off. Turn them
on in this order, and restart the backend, workers and beat process after each change. With Helm, use the value in
the second column.

| Setting | Helm value | What turns on | Needs |
|---|---|---|---|
| 1. `VCS_CONNECTIONS_ENABLED` | `env.vcsConnections` | [Code host connections](./vcs-connections.md). On by default since 0.32.0 | A token or a GitHub App. Set `PORTAL_PUBLIC_URL` (`env.portalPublicUrl`) to the https address of the portal, so statuses link to the verdict page |
| 2. `CHECK_POLICIES_WRITE_ENABLED` and `CHANGE_REQUESTS_ENABLED` | `env.checkPoliciesWrite`, `env.changeRequests` | [Per-gate policies](../reference/check-policies-api.md) and approval of weakening changes. On by default since 0.32.0 | Two admins per group, or two super admins: an organization created on 0.32.0 or later [asks for approval from the start](../installation/upgrade.md#policy-change-approval) |
| 3. `GATE_CHECKS_ENABLED` | `env.gateChecks` | Per-gate results in `gate-result`, and [observation counts](../reference/gate-result-checks.md#observation-counts). On by default since 0.32.0 | Nothing else |
| 4. `COMMIT_PINNED_SCANS_ENABLED` | `env.commitPinnedScans` | Scans of exactly the commit CI built | Nothing else |
| 5. `GATE_VERDICTS_ENABLED` | `env.gateVerdicts` | [Verdicts and commit statuses](../reference/gate-verdicts-api.md) | Required: the beat task `trustedoss.gate_verdict_repost` (in the default schedule; without it the setting counts as off and the log has `config.gate_verdicts_without_repost`). Recommended: 1, to post statuses (without it a verdict is stored and answered with `posted: false`), and 4, to pin commits (the CI commit status mode needs it) |
| 6. `COMMIT_STATUS_PENDING_ENABLED` | `env.commitStatusPending` | [Pending status](./commit-status-guard.md) when a pipeline starts | Setting 5, the beat task `trustedoss.commit_status_guard`, and webhooks on each project |
| 7. `COMMIT_STATUS_FORGERY_CHECK_ENABLED` | `env.commitStatusForgeryCheck` | [Forgery check](./commit-status-guard.md#forgery) every 5 minutes | Setting 5 and the same guard task |

`HOST_TEXT_LANGUAGE` (`en` or `ko`) sets the language of status descriptions,
merge request comments and the job log summary. Exceptions need
`SECURITY_FINDING_STATES_ENABLED`, which is on by default.

## Connect the code host {#connections}

Register a [code host connection](./vcs-connections.md) and bind it to the
groups whose projects may post statuses, or allow a GitHub App credential to
post them. Then:

- Set `allowed_namespaces` on each binding, so the token writes only to the repositories you intend.
- Use an account for the connection that no person and no CI job uses. The
  forgery check tells your status from others by the account that wrote it.
- Open each project's **Settings** tab. It says which connection would post
  statuses, or why none would. It does not contact the host. With pending
  statuses on, it also says when the last pipeline webhook delivery arrived, and
  the **Pipeline webhooks** panel of the admin health page lists the projects
  whose deliveries stopped
  ([details](./commit-status-guard.md#webhook-disabled)).

The environment tokens `GITHUB_TOKEN` and `GITLAB_TOKEN` keep posting merge
request comments but never commit statuses. They are deprecated from 0.32.0
([details](./vcs-connections.md#deployment-default)).

## Require the status on the host {#require}

First post a verdict once, so the status exists: run the CI job in
[commit status mode](../ci-integration/gate-mode.md), or add the step of
[rollout step 3](#rollout). Until the status is required, a commit status mode
job blocks nothing, so keep an exit code job that long. The status name is
`bomlens-portal/<project-slug>`; the exact name is in the verdict response
(`status_name`) and on the commit.

### GitHub {#require-github}

1. Open the repository's **Settings > Rules > Rulesets** (or
   **Settings > Branches** for a branch protection rule).
2. Select the rule of the target branch, or create one.
3. Turn on **Require status checks to pass** and add
   `bomlens-portal/<project-slug>`. GitHub offers a name in its search only
   after it was reported in the repository recently.
4. When the portal posts through a GitHub App, set the expected source of the
   required check to that app. Otherwise a check run of the same name, which the
   portal can report but not replace, meets the requirement
   ([Limits](./commit-status-guard.md#limits)).
5. Decide who may bypass the rule. If administrators are allowed to bypass it,
   it does not bind them.

Each project of a repository with several projects needs its own required
status.

### GitLab {#require-gitlab}

1. Open the project's **Settings > Merge requests**.
2. Under **Merge checks**, turn on **Pipelines must succeed**.
3. Turn off **Skipped pipelines are considered successful**.
4. Turn on `COMMIT_STATUS_PENDING_ENABLED` and add the
   [pipeline webhook](./commit-status-guard.md#webhooks-gitlab).

GitLab has no list of required status names. An external status counts as part
of the pipeline: a `failed` or `pending` status blocks the merge, but a
pipeline that succeeds **without** our status can be merged. If the job that
asks for the verdict is removed, only the pending status from step 4 keeps the
merge blocked. GitLab disables a webhook whose deliveries keep failing, and
from then on no pending status is posted; see
[When GitLab stops sending](./commit-status-guard.md#webhook-disabled).

### Without a required status {#without-required}

| Missing | What happens |
|---|---|
| No required status check on GitHub | The status shows as failed, and the merge button stays available |
| GitLab without "Pipelines must succeed" | Same: a failed status does not stop the merge |
| Required check on GitHub with no expected source | A check run named like the status meets it |
| GitLab without the pending webhook, or with a webhook GitLab disabled | Removing the verdict job lets a successful pipeline merge |
| Status mode without any of the above | Nothing blocks: the CI job itself exits 0 whatever the verdict |

## From observe to block {#rollout}

Only the SCA gate can change the commit status in this release
([why](../user-guide/merge-gates.md#two-ways)). The observation counts include
all six gates and count only commits whose gate ran in `observe` or `warn`, so
they are zero until verdicts are stored.

1. Keep your exit code job as it is. It goes on blocking as before, whatever you
   set below, because `gate` does not read the per-gate policies.
2. A super admin sets the **organization's** SCA gate to `observe` or `warn` on
   the **Policies** screen. SCA is `block` by default, and the organization row is
   the floor of every group, so no group can observe it on its own. The change
   lowers the floor and may need a second super admin.
3. Store verdicts without requiring the status: add a CI step that calls
   [`POST gate-verdicts`](../reference/gate-verdicts-api.md#request) after the
   scan. Pin the scan to the commit (`TRUSTEDOSS_PIN_COMMIT: "true"`, or
   `pin-commit: 'true'` in the Action), so the
   gate judges the commit the request names. In a GitLab merged results pipeline
   the upload jobs of the exit code mode record the source branch head, so the
   upload gates read as no run for the merge result commit
   unless `TRUSTEDOSS_UPLOAD_BUILT_COMMIT: "true"` is set too. A pinned source
   scan needs 0.31.1 and the template of that release there
   ([details](../ci-integration/gate-mode.md#merged-results)).
4. After a few weeks, read the counts on the **Policies** screen or from
   [`observation-counts`](../reference/gate-result-checks.md#observation-counts).
   `would_block_commits` is what `block` would have stopped. Fix or except those
   findings first.
5. Set the SCA gate of one group to `block` (a group may be stricter than the
   organization).
6. Require the status on the host while the exit code job and the step from
   step 3 still run. Every pipeline then posts a verdict, and the exit code job
   keeps blocking. A change whose commit has no verdict yet stays blocked until
   its pipeline runs again.
7. Only after the status is required, switch the group's jobs to commit status
   mode and remove the extra step. A commit status mode job exits 0 even when
   the gate fails, so switching before the status is required would leave
   nothing that blocks.
8. Repeat for the next group. When every group blocks, set the organization's
   SCA gate back to `block`, so new groups start blocking too.

`warn` keeps the status `success` and adds `Warning:` to its description
(`경고:` with `HOST_TEXT_LANGUAGE=ko`).

## Emergency merge {#emergency}

Try these in order, and stop at the first that works.

1. **Fix the finding or accept it.** A status change on the Vulnerabilities tab
   or an [exception](../user-guide/merge-gates.md#request-exception) approved by
   another Team Admin posts a new status without a new pipeline. An exception
   removes that finding only. If another blocking reason remains, such as a
   forbidden license, the new status is still `failed`, and its description and
   the verdict page name that reason. Check the verdict page before you go on to
   step 3.
2. **Re-run the verdict.** If the status is stuck `pending` or the post failed,
   re-run the CI job that asks for the verdict. The verdict page shows the
   delivery state.
3. **Lift the requirement on the host**, merge, and restore it at once. On
   GitHub, use a bypass the rule already grants, or remove the status from the
   required checks. On GitLab, a Maintainer turns **Pipelines must succeed** off
   and back on. The portal cannot see this, so record who did it, why and which
   change in your ticket system; the host keeps its own audit log.

Do not post `success` under the gate's name yourself: with the forgery check on,
the portal replaces it at its next run and alerts the Team Admins. Turning
`GATE_VERDICTS_ENABLED` off is not a bypass either: the last status stays on the
host and the requirement still applies.

## Turning it off {#rollback}

1. Bring back the exit code job, and keep posting verdicts (the step of
   [rollout step 3](#rollout)) so the required status still arrives.
2. Remove the required status on the host.
3. Remove the verdict step, then turn the settings off.

In another order, either nothing blocks for a while, or commits stay blocked on
statuses nothing updates.

## Check the defaults of your version {#defaults}

A missing run fails by default, on every gate, and only SCA starts in `block`.
In a development checkout, this prints nothing and exits 0 when that holds:

<!-- docs-uat: id=merge-gate-missing-run-default kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
docker-compose -f docker-compose.dev.yml exec backend python -c "from services.security_check_policy import BUILT_IN_DEFAULTS as d, COMMIT_STATUS_OBSERVE_ONLY as o; assert {v.missing_run_mode for v in d.values()} == {'failed'}; assert [c for c, v in d.items() if v.enforcement_mode == 'block'] == ['sca']; assert set(o) == set(d) - {'sca'}"
```

While the pending status setting is off, the app webhook answers 404:

<!-- docs-uat: id=merge-gate-pending-off-404 kind=api method=POST url=/v1/webhooks/github-app expect=status:404 tier=nightly -->
- A `POST` to `/v1/webhooks/github-app` answers 404 with the default settings.

## See also

- [Threat model of the findings workflow](./findings-workflow-threat-model.md#gate-verdicts)
- [Code host connections](./vcs-connections.md)
- [Pending statuses and forgery alerts](./commit-status-guard.md)
- [Commit status mode](../ci-integration/gate-mode.md)
