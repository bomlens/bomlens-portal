---
id: gitlab-ci
title: GitLab CI
description: "Wire BomLens Portal into GitLab CI with the include-able templates/gitlab-ci.yml: trigger, poll, gate, comment."
sidebar_label: GitLab CI
---

# GitLab CI

The portal ships an `include`-able GitLab CI template that mirrors the GitHub Action: it triggers a scan, polls until terminal, and evaluates the build gate. The template is a single job; you can extend or override any field.

:::note MR comments need settings on the portal
The template posts the SCA report as a merge request note. For that to work, set
these on the portal:

- `GITLAB_TOKEN`, a token that may write notes on the projects you scan. It is
  deployment-wide, so the portal comments as one identity everywhere.
- `GITLAB_API_BASE`, if you self-host. It defaults to
  `https://gitlab.com/api/v4`, and a self-hosted instance is
  `https://gitlab.example.com/api/v4`.

- `PR_COMMENT_REPOSITORIES`, which pairs each GitLab project or group with the
  portal group whose projects may comment there. Empty, no note is posted. See
  [Repositories the tokens may comment on](../admin-guide/vcs-connections.md#comment-repositories).

The note goes to the repository in the project's **Git URL**, on the host of
`GITLAB_API_BASE`. The portal answers `422` for any other repository, or when the
project has no Git URL, and the job log shows the reason. If projects clone from
another host name of the same GitLab, list those names in `GITLAB_HOST_ALIASES`,
separated by commas (`gitlab.example.com,git.internal.example`). Do not list
another GitLab server: a project there would be treated as the project with the
same path on this one. Ports are not compared, so two GitLab servers on one host
are not told apart.

If that instance presents a certificate from an internal authority, this call
verifies it the same way every other outbound call does: see
[Private certificate authorities](../admin-guide/private-ca.md).
:::

:::note Audience
Engineers maintaining a GitLab project that uses GitLab CI / CD. You need an API key for the portal — see [API keys](../admin-guide/api-keys.md).
:::

## Quick start

Start with exit code mode, the template's default: the job fails when the gate
fails, and it works with every portal. Commit status mode, in which the portal
posts a commit status instead, is available from v0.31.0, and
the portal settings it needs are off by default.

### Exit code mode {#quick-start-exit-code}

The job fails when the gate fails. This is what the template does when
`TRUSTEDOSS_GATE_MODE` is not set.

Replace `<your-host>` with the address of your portal.

<!-- docs-uat: id=gitlab-quickstart-pipeline kind=manual tier=manual -->
```yaml
# .gitlab-ci.yml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/v0.32.0/templates/gitlab-ci.yml'

variables:
  TRUSTEDOSS_API_URL: 'https://<your-host>'
  TRUSTEDOSS_PROJECT_ID: '<project UUID>'
  # TRUSTEDOSS_API_KEY is a masked CI/CD variable — never put it here.
```

The base template is hidden — extend it from one of your own jobs to materialize it; pipelines that don't extend the base do not auto-trigger SCA. Add a job such as:

```yaml
sca:
  extends: .trustedoss-sca
```

### Commit status mode {#quick-start-status}

Available from v0.31.0. An older template does not have this setting, so it stays
in exit code mode and posts no status. The portal must
have `GATE_VERDICTS_ENABLED` and `COMMIT_PINNED_SCANS_ENABLED` on, and a code host
connection that may post statuses for the repository; ask the portal
administrator.

With a template that has it, one more variable selects the mode:

```yaml
variables:
  # For the whole pipeline, so the SARIF upload jobs record the same commit.
  TRUSTEDOSS_GATE_MODE: status
```

BomLens Portal then posts a commit status on `CI_COMMIT_SHA`. In a project with
[merged results pipelines](gate-mode.md#merged-results), source scans need 0.31.1
and the template of that release.

A commit status mode job passes whatever the verdict, so until steps 1 to 3 are
done it blocks nothing. Keep the exit code job, and change over in this order:

1. In the project's merge settings, turn on **Pipelines must succeed** and turn off
   **Skipped pipelines are considered successful**. Without the first, not even the
   exit code job blocks a merge.
2. Next to the exit code job, add the step that asks for a verdict
   ([rollout step 3](../admin-guide/merge-gate-operations.md#rollout)), so every
   pipeline posts the status and the exit code job still blocks.
3. GitLab has no list of required statuses, so have the portal administrator set
   up the pending status and its pipeline webhook. Without the pending status, a
   pipeline that never asks for a verdict can be merged.
4. Only then switch the job to commit status mode and remove the extra step.

[Require the status on the host](../admin-guide/merge-gate-operations.md#require-gitlab)
has the steps, and [Commit status mode](gate-mode.md) what the job does.

## Setup

### 1. Generate an API key

In the portal: **/integrations → API keys → Create API key**. Pick scope `project` and bind it to the project this pipeline scans (or `team` to cover every project a team owns). Set "What this key may do" to Read and write; this pipeline triggers a scan, which a read-only key (the default) is refused. API keys otherwise inherit the issuing user's role. See [API keys](../admin-guide/api-keys.md).

### 2. Store the key as a masked CI/CD variable

In your GitLab project: **Settings → CI/CD → Variables → Add variable**.

- Key: `TRUSTEDOSS_API_KEY`
- Value: the full key (`tos_<prefix>_<secret>`)
- Type: `Variable`
- Flags: **Masked** (yes), **Protected** (only if every pipeline that uses the key runs on a protected ref; merge request pipelines usually do not)
- Environment scope: leave the default `*`, which always works. To limit which jobs receive the key, set `trusca-upload`, the environment the template declares (its name predates the product's rename). This needs a template from 0.26.0 or later, as the include on this page is; with 0.25.0 or earlier keep `*`, or the job receives no key

The masked flag prevents the key from appearing verbatim in job logs.

With the `trusca-upload` scope, only jobs that declare the `trusca-upload` environment receive the key. `.trustedoss-sca` declares it with `action: access`, which creates no deployment. The default scope (`*`) keeps working, and every job in the pipeline then receives the key. Environment-scoped variables are not visible in `rules:`, so a job whose condition tests the key variable must change that condition, or it drops out of the pipeline. The scope does not stop someone who can edit `.gitlab-ci.yml` on a branch: they can declare the environment and read a key that is not Protected. For SARIF uploads and their second key, see [Upload SARIF results](./sarif-upload.md#gitlab-ci).

### 3. Set the URL and project ID

You can put `TRUSTEDOSS_API_URL` and `TRUSTEDOSS_PROJECT_ID` either:

- In `.gitlab-ci.yml` under `variables:` (visible to anyone with read access).
- Or as CI/CD variables (better if you maintain multiple environments).

Either way, only `TRUSTEDOSS_API_KEY` must be masked.

## Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `TRUSTEDOSS_API_URL` | yes | — | Portal base URL. |
| `TRUSTEDOSS_API_KEY` | yes | — | API key (masked CI/CD variable). |
| `TRUSTEDOSS_PROJECT_ID` | yes | — | Project UUID. |
| `TRUSTEDOSS_SCAN_KIND` | no | `source` | `source` or `container`. |
| `TRUSTEDOSS_IMAGE_REF` | when `container` | (none) | Image the portal pulls, e.g. `registry.example.com/acme/api:1.4.0`. Push it before the job runs. |
| `TRUSTEDOSS_RELEASE` | no | (none) | [Release label](../admin-guide/scan-retention.md#release-label-from-ci) of the scan: letters, digits and `.`, `_`, `/`, `-`, at most 100 characters; anything else is refused with `422`. Retention cleanup does not remove a labelled scan (a team admin can still delete it), so set it for release builds only, e.g. `$CI_COMMIT_TAG`. From 0.32.0. |
| `TRUSTEDOSS_FAIL_ON_GATE` | no | `true` | Only `false`, in any letter case, is advisory: the job continues with a failed gate and says so. Any other value exits 1 on gate fail. |
| `TRUSTEDOSS_POLL_TIMEOUT` | no | `1800` | Max seconds to wait for terminal state. |
| `TRUSTEDOSS_POLL_INTERVAL` | no | `30` | Seconds between polls. |
| `TRUSTEDOSS_GATE_MODE` | no | `exit_code` | `exit_code` exits 1 when the gate fails. `status` asks BomLens Portal to post a commit status on `CI_COMMIT_SHA` and exits 1 only when it could not. Set it for the whole pipeline. See [Commit status mode](gate-mode.md). |
| `TRUSTEDOSS_PIN_COMMIT` | no | `false` | `true` makes an exit_code mode scan check out exactly `CI_COMMIT_SHA` instead of the branch. |
| `TRUSTEDOSS_UPLOAD_BUILT_COMMIT` | no | `false` | `true` makes the SARIF upload job of exit_code mode record `CI_COMMIT_SHA`, as status mode does, instead of the merge request's source branch head. Set it for the whole pipeline. See [SARIF upload](sarif-upload.md#gitlab-ci). |
| `TRUSTEDOSS_VERDICT_TIMEOUT` | no | `600` | Status mode: seconds to wait while a gate is still running. |
| `TRUSTEDOSS_POST_MR_COMMENT` | no | `true` | `true` posts the SCA report as a note on the merge request in merge request pipelines. The portal needs `GITLAB_TOKEN` (see the note at the top of the page). Any other value skips the step. |

The gate result's `gate` is `pass` or `fail`. Any other value stops the job with a `FATAL:` line and exit code 1 before the verdict is recorded, even when `TRUSTEDOSS_FAIL_ON_GATE` is `false`, the same as an unexpected HTTP status from the gate endpoint: a verdict the template cannot read is never treated as a pass.

## Recipes

### Advisory mode

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/v0.32.0/templates/gitlab-ci.yml'

variables:
  TRUSTEDOSS_API_URL: 'https://<your-host>'
  TRUSTEDOSS_PROJECT_ID: '<project UUID>'
  TRUSTEDOSS_FAIL_ON_GATE: 'false'

sca:
  extends: .trustedoss-sca
```

The job stays green; the MR note still posts.

<span id="run-only-on-protected-branches"></span>

### Run only on protected branches and merge requests

Override the rules of the included job. The job still needs a job that extends it:

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/v0.32.0/templates/gitlab-ci.yml'

sca:
  extends: .trustedoss-sca
  rules:
    - if: '$CI_COMMIT_REF_PROTECTED == "true"'
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
```

The second rule runs the scan in every merge request pipeline as well. Drop it to scan protected branches only.

### Container scan as a separate job

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/v0.32.0/templates/gitlab-ci.yml'

trustedoss:scan-container:
  extends: .trustedoss-sca
  variables:
    TRUSTEDOSS_SCAN_KIND: 'container'
    TRUSTEDOSS_IMAGE_REF: '$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA'
```

`TRUSTEDOSS_IMAGE_REF` is required for a container scan: without it the job stops with `FATAL: TRUSTEDOSS_SCAN_KIND is 'container' but TRUSTEDOSS_IMAGE_REF is empty.` before any request. The portal pulls the image itself, so push it in an earlier job and make sure the portal can read the registry.

### Pin to a tag

Pin the `include` URL to a release tag (`v0.32.0`) instead of `main` for reproducible pipelines.

## Anatomy of the template (advanced)

If your runner cannot reach GitHub for the `include`, copy the template into your own repository and include the copy:

```yaml
include:
  - local: 'ci/trustedoss-sca.yml'   # your copy of templates/gitlab-ci.yml

sca:
  extends: .trustedoss-sca
```

The template is [`templates/gitlab-ci.yml`](https://github.com/bomlens/bomlens-portal/blob/main/templates/gitlab-ci.yml). Copy the whole file from the release tag you use rather than writing the job yourself: it handles edge cases (network blip during poll, masked-token rotation, polling, the gate and the merge request note) you do not want to re-implement. The file defines the hidden job `.trustedoss-sca` with `image`, `environment`, `before_script`, `script` and `rules`, which your own job extends.

## How the ref becomes a retention key

The template forwards the pipeline's ref as scan metadata under its full name: `refs/heads/<branch>` on a branch pipeline, `refs/heads/<source branch>` on a `merge_request_event`, and `refs/tags/<tag>` on a tag pipeline. For a merge request from a fork it sends the bare name of the source branch, or `refs/merge-requests/<IID>/head` when that name itself starts with `refs/`, and the commit status verdict names no ref. The portal normalizes that ref (`refs/heads/main` → `main`, `refs/merge-requests/7/head` → `mr-7`, a bare name passes through) and uses `(project, normalized ref)` as the **retention key**: the latest successful scan for a key stays live and supersedes the previous one.

That ref is also what the worker checks out, so the scan sees the code on that branch rather than the repository's default HEAD. If it has disappeared by the time a worker starts — the branch deleted after a merge, say — the scan falls back to the default branch and records `metadata.ref_fallback` with the ref it wanted.

The template sends the MR IID too, as `metadata.merge_request_iid`. From 0.31.1 the portal uses it to check a [merged result](../reference/commit-pinned-scans.md#merged-results). It is not the retention key. An MR's scans therefore group under its source branch name rather than `mr-<iid>`. If you would rather key on the MR, send `refs/merge-requests/$CI_MERGE_REQUEST_IID/head` as the ref in both the trigger and the gate query. The worker still checks out the source branch tip, because that ref is the head of the merge request's source branch, not the merge result. To scan the merge result, pin the scan to its commit; this needs 0.31.1 and the template of that release ([merged results pipelines](gate-mode.md#merged-results)).

The same ref goes to the gate query, and that is what keeps an MR's verdict its own. Without it the portal answers with the newest succeeded scan of the project's **main line**, so an MR pipeline that just waited out its own scan would be judged by `main`.

No configuration is needed: running the template on branches and MRs gives correct per-branch and per-MR grouping. To keep a scan permanently (for a tagged release), set `TRUSTEDOSS_RELEASE`; the [Scan retention](../admin-guide/scan-retention.md) page covers the full model and the release exemption.

## When the scan found no components {#empty-scan}

The gate result carries `component_outcome`, and the template prints it on the verdict line as `components=<value>`. Two values mean the scan produced no components, so every count is 0 for that reason and a `pass` means nothing was judged:

- `empty_with_manifests`: the source declares dependencies (dependency manifests are present), but the scan produced no components. Something failed during the scan, for example dependency resolution. Check the scan log.
- `empty_no_manifests`: the source has no dependency manifest BomLens Portal reads. Check that BomLens Portal supports the build system.

For either value the template prints a `WARNING:` line after the verdict and leaves the exit code alone, so the job still passes. The value is also written to `trustedoss.env` as `TRUSTEDOSS_COMPONENT_OUTCOME` for later jobs.

To fail the build on `empty_with_manifests` instead, an administrator sets `GATE_INCOMPLETE_SCAN_ENABLED=true` on the portal (see [the optional gate axes](./github-actions.md#gate-axes)). The gate then returns `fail` with `incomplete_scan_basis` set to `empty_with_manifests`, and the template exits 1 as it does for any failed gate. See [When a scan finds nothing](../user-guide/scans.md#empty-scan) for what each case means.

## Branch / merge protection

To enforce SCA on every MR:

1. **Settings → Repository → Protected branches** — protect `main`.
2. **Settings → Merge requests → Merge checks** — toggle "Pipelines must succeed".

MRs whose SCA job (the one extending `.trustedoss-sca`) is failing cannot be merged.

## Troubleshooting

### `Authorization` header is missing in the included job

GitLab strips empty variables. Confirm `TRUSTEDOSS_API_KEY` is defined for the relevant environment / branch: its environment scope must be `*` or match the job's `environment` (`trusca-upload` in the template). The variable's "Protected" flag means it is only injected on protected refs, so adjust if you also want it on regular MRs.

### MR note is not posted

The step only runs in merge request pipelines (`CI_PIPELINE_SOURCE` is `merge_request_event`) and when `TRUSTEDOSS_POST_MR_COMMENT` is `true`. The job log prints `MR comment ...` when the portal accepted the request and a `WARN:` line when it did not; a failed note never fails the job. If the pipeline is a merge request pipeline and the note is still missing, check in this order:

1. `GITLAB_TOKEN` is set on the portal and has not expired.
2. The token's user may write notes on the project you scan.
3. On a self-hosted GitLab, `GITLAB_API_BASE` points at your instance (`https://gitlab.example.com/api/v4`).
4. `PR_COMMENT_REPOSITORIES` [allows the project for its portal group](../admin-guide/vcs-connections.md#comment-repositories). If not, the job log says `Repository Not Allowed` and names the group's id.
5. The `WARN:` line in the job log names the reason the portal gave.

### Job runs out of time at the polling step

`TRUSTEDOSS_POLL_TIMEOUT` defaults to 30 minutes — large repos can exceed that. Raise to 3600 (1 hour) and re-run.

### "Forbidden" on `POST /scans`

Keys carry no per-action permissions, so this is never about a missing `scan:trigger`. The `detail` in the response body names the cause, which is one of four: the key is read-only (the default; issue a key whose "What this key may do" is Read and write), the issuing user is not a member of the project's team, their role in the project's own group is below `developer`, or the key is scoped to a *different* project than `TRUSTEDOSS_PROJECT_ID`. Check the key's scope binding on **/integrations → API keys**, and the issuer's role in the project's group.

Note that `GET /gate-result` answers a cross-project probe with 404 rather than 403 — it hides whether the project exists at all. The two endpoints differ on purpose.

## See also

- [GitHub Actions](./github-actions.md)
- [Jenkins](./jenkins.md)
- [Webhooks](./webhooks.md)
- [API keys](../admin-guide/api-keys.md)
- [Scan retention](../admin-guide/scan-retention.md) — how per-branch / per-MR scans are kept and reclaimed
