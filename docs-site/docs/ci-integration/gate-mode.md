---
id: gate-mode
title: Commit status mode
description: Let BomLens Portal post a commit status for the commit a pipeline built, instead of failing the CI job on the gate.
sidebar_label: Commit status mode
---

# Commit status mode

The [GitLab CI template](gitlab-ci.md) and the [GitHub Action](github-actions.md)
can gate a merge in two ways. By default the CI job itself fails when the gate
fails. In commit status mode the job asks BomLens Portal for a verdict on the
commit it built, the portal posts a commit status on that commit, and the code
host's merge rules read that status. The [Jenkins example](jenkins.md) keeps the
exit code and only offers to pin the scan to the commit.

## The two modes {#modes}

| Mode | GitLab | Action | What decides the merge |
|---|---|---|---|
| exit code (default) | `TRUSTEDOSS_GATE_MODE: exit_code` | `gate-mode: exit-code` | The job's exit code, from `GET gate-result` |
| commit status | `TRUSTEDOSS_GATE_MODE: status` | `gate-mode: status` | The commit status BomLens Portal posts, from `POST gate-verdicts` |

A pipeline that sets neither keeps the exit code mode and runs exactly as
before: the same requests, the same output, the same exit codes. The
templates keep that default, and the quick starts of these guides show it first.
Commit status mode is available from v0.31.0, and it is optional: it needs the portal
settings below, which are off by default.

In commit status mode the job:

1. starts a scan of exactly the commit it built (`commit_sha` in the scan
   request),
2. waits for the scan as before,
3. sends that commit and the full name of its ref to
   [`POST /v1/projects/{id}/gate-verdicts`](../reference/gate-verdicts-api.md),
   and asks again while the verdict is pending,
4. posts the merge request or pull request comment as before,
5. exits 0 when the commit status was posted, whatever the verdict.

## Turning it on {#turn-on}

:::warning The job passes when the gate fails
In commit status mode the job exits 0 even when the gate fails; only the commit
status carries the result. If the host's merge settings require the CI job
itself (a required check on the job, or "pipelines must succeed" with no
required status), switching to this mode lets merge requests and pull requests
with failing gates through. Keep an exit code job until the BomLens Portal
commit status is [required on the host](../admin-guide/merge-gate-operations.md#require);
until then nothing else blocks. The status has to be posted once before GitHub
offers its name, and GitLab has no list of required statuses, so follow the steps
there. Requiring the job as well is fine, as long as the commit status is
required too.
:::

On the portal, commit status mode needs `GATE_VERDICTS_ENABLED` and
`COMMIT_PINNED_SCANS_ENABLED`, and a code host connection that may post
statuses for the project's repository. Without the first, the verdict request
answers 404; without the second, the scan request answers 422. The job names
the setting in both cases.

In GitLab, set the variable for the whole pipeline, as a project CI/CD variable
or under the top-level `variables:`, so the SARIF upload job sees it too:

```yaml
variables:
  TRUSTEDOSS_GATE_MODE: status
```

Do not set it under the `.trustedoss-sca` job's own `variables:` only: the
upload job would then keep recording the source branch head instead of the
commit the status is posted on. The verdict counts the uploads of that commit,
so run the SCA job after the jobs that upload SARIF results (give the job
that extends `.trustedoss-sarif` an earlier stage than the SCA job).

In GitHub Actions:

```yaml
- uses: bomlens/bomlens-portal/actions/scan@<commit>
  with:
    api-url: ${{ vars.TRUSTEDOSS_API_URL }}
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    gate-mode: status
```

Keep an exit code job until the status is
[required on the host](../admin-guide/merge-gate-operations.md#require). A status
that nobody requires blocks nothing.

## What the job log shows {#job-log}

Once the portal has stored a verdict, the job prints a summary written by the
portal: the overall result, each gate's state and commit status mode, the five
most severe findings behind failing gates with the number of the rest, and two
links: the verdict page, and the findings of the failing gate, where an
exception is requested.

```text
=== BomLens Portal gate verdict ===
This job does not fail on a failing gate; read the result on the commit status.
Overall: fail (commit status: failure, posted: true)
  sca: violation [block] blocking=2
  sast: no_run [observe] blocking=0
Most severe findings:
  [critical] sca: CVE-2025-0001 left-pad@1.0.0
  [high] sca: CVE-2025-0002 openssl@3.0.1
Gate verdict details: https://portal.example.com/projects/<project>/gate-verdicts/<verdict>
Request an exception (findings of the sca gate): https://portal.example.com/projects/<project>?tab=devsecops&view=findings&gate_check=sca&gate_severity=critical,high
===================================
```

The words carry the result, so nothing depends on colour. The findings are
read when the verdict is written, so an exception granted later is not
reflected. The links appear only when the portal has an https
`PORTAL_PUBLIC_URL`, and the exception link only while finding states are on.
There is no address that opens the request form itself. In GitHub Actions the
same lines are added to the step summary.

The text is written in `HOST_TEXT_LANGUAGE` (`en` or `ko`), as are the commit
status description and the merge request comment.

## Approved exceptions {#exceptions}

Where the organization has
[`gate_reflects_exceptions`](../reference/gate-result-checks.md#exceptions-in-gate)
on, `gate`, the pull request or merge request comment and the
[SARIF document](./github-actions.md#sarif-exceptions) state one verdict. A
critical finding that `gate` does not count because of an approved exception
leaves the comment's critical count and its upgrade list, and the comment says
how many there are:

```text
- Released by an approved exception, not counted above: 1
```

- The comment gives only the number. The reason and the approver are in
  BomLens Portal, because everyone who can read the pull request reads the
  comment.
- Other blockers (forbidden licences, EPSS, KEV, end of life, incomplete scans,
  malicious packages) still fail the gate. A critical finding the EPSS or KEV
  rule blocks on is not released: it stays in the counts and the document, and
  the reason says `1 critical CVE has an exception but EPSS or KEV still blocks it`.
- An excepted finding below critical stays counted: `gate` never blocked on it.
- After an exception is revoked or its last day has passed, the next request
  counts the finding again. A comment already posted changes when the pipeline
  runs again.
- The comment and the document can show more critical findings than `gate`
  counts, with the setting on or off. `gate` leaves out a critical finding
  proven unreachable when `GATE_REACHABLE_CRITICAL_ONLY` is on, and one in a Go
  module the engine marked `scope: excluded` when
  `DEPENDENCY_SCOPE_EXCLUDED_ENABLED` is on. Both stay in the comment's critical
  count and in the document, and are not counted as released.
- A pull request and the default branch can differ on the same finding. An
  exception by path pattern (`path_pattern`) releases findings only on the
  project's current scan, which is the newest one of the default branch once
  that branch has been scanned. The finding is then missing from the default
  branch's document, while on the pull request `gate` still counts it and the
  comment and the document still list it. The code host can show it there as a
  new alert. An exception for the finding itself applies to both.

The setting belongs to the organization: on for one created on 0.32.0 or later,
off for an older one until a super admin
[turns it on](../reference/check-policies-api.md#turn-on-gate-exceptions). While
it is off, the comment and the document count released findings as before.

## Which commit {#which-commit}

The status is posted on the commit the pipeline built, because that is where
the code host looks for it.

- GitLab: `CI_COMMIT_SHA`. In a merged results pipeline that is the merge
  result commit, not the source branch head. In commit status mode the SARIF
  upload job records the same commit. In exit code mode it does so with
  `TRUSTEDOSS_UPLOAD_BUILT_COMMIT: "true"` (off by default).
- GitHub: the pull request's head commit, or the pushed commit. Set
  `commit-sha` to choose another. The pull request merge ref commit is not
  used, because a status posted on it does not show on the pull request.

The value must be a full commit id of 40 or 64 hexadecimal characters. Anything
else stops the job before the first request. A container scan does not check
out a commit, so it is not pinned, and the verdict request then names the
commit without naming the scan.

### GitLab merged results pipelines {#merged-results}

From 0.31.1 a source scan can be pinned in a merged results pipeline or a merge
train, in commit status mode and with `TRUSTEDOSS_PIN_COMMIT: "true"`. The commit
is on no branch, so the portal checks it against the merge request
([conditions](../reference/commit-pinned-scans.md#merged-results)). Copy the
template again: an older copy does not say that the commit is a merged result,
and its scan fails with `the requested commit ... is not on <branch>`.

When either branch moves on, GitLab replaces the merge result commit. Start a new
pipeline for the merge request then; running the job again fails.

## Waiting for a decided verdict {#waiting}

The verdict is pending while a gate in `block` mode waits for a run that has
not finished, and when the commit has
[no finished scan or upload](../reference/gate-verdicts-api.md#status) and no
gate in `block` mode fails. The job then asks again every `TRUSTEDOSS_POLL_INTERVAL` seconds
(`poll-interval-seconds` in the Action) until the verdict is decided, for at
most `TRUSTEDOSS_VERDICT_TIMEOUT` seconds (`verdict-timeout-seconds`, default
600). When the portal answers that another verdict of the same commit is being
written (409) or that the rate limit is reached (429), the job waits and asks
again within the same limit. A request that gets no answer is cut off at the
time left (at most 60 seconds a request), and the last wait is shortened so
the job asks once more at the limit. When the time runs out the job fails with
a message that names the setting, and the commit status stays pending.

## Exit codes {#exit-codes}

| Mode | Situation | Exit code |
|---|---|---|
| `exit_code` | The gate passes | 0 |
| `exit_code` | The gate fails | 1 |
| `exit_code` | The gate fails, and fail-on-gate is false | 0 |
| `exit_code` | The portal answers the gate request with an error | 1 |
| `status` | The commit status is posted, and the verdict is pass | 0 |
| `status` | The commit status is posted, and the verdict is fail | 0 |
| `status` | The verdict is stored, but the commit status is not posted | 1 |
| `status` | A gate is still running when the wait runs out | 1 |
| `status` | The portal cannot be reached | 1 |
| `status` | Gate verdicts are switched off on the portal | 1 |
| `status` | The commit id is not valid | 1 |
| `status` | The wait limit or the poll interval is not valid | 1 |
| `exit_code` | The commit id is not valid, and the pin is on | 1 |
| `exit_code` | The commit id is not valid, and the pin is off | 0 |
| either | The gate mode is not valid | 1 |

In the Action the first mode is spelled `exit-code`, and fail-on-gate is the
`fail-on-gate` input; in the GitLab template it is `TRUSTEDOSS_FAIL_ON_GATE`.
The pin is `TRUSTEDOSS_PIN_COMMIT` in GitLab and `pin-commit` in the Action
(see [below](#pinning)); with the pin off, the exit code mode does not read the
commit id at all. The wait limit is `TRUSTEDOSS_VERDICT_TIMEOUT` (at most 5
digits) and the poll interval `TRUSTEDOSS_POLL_INTERVAL` (at most 4 digits,
asked at most every 300 seconds); in the Action they are
`verdict-timeout-seconds` and `poll-interval-seconds`.

To check this table against the templates in a checkout of the repository
(needs Python 3 with PyYAML, bash, dash, curl and jq), run from its root:

<!-- docs-uat: id=ci-gate-mode-exit-codes kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
python3 tools/ci-exit-codes/check.py docs-site/docs/ci-integration/gate-mode.md
```

## Pinning the scan without commit status mode {#pinning}

`TRUSTEDOSS_PIN_COMMIT: "true"` in the GitLab template and the Jenkins example,
or `pin-commit: 'true'` in the Action, makes an exit code mode scan check out
exactly the commit the pipeline built, instead of the latest state of the
branch. It needs `COMMIT_PINNED_SCANS_ENABLED` on the portal. In Jenkins the
commit is `GIT_COMMIT`. A pull request build that merges the target branch
locally has a commit the code host never saw, which the portal cannot fetch, so
build the pull request's own revision when you turn this on.

From 0.31.1, with the template, the example or the Action of that release, the gate
then judges that scan, named by its id and its commit, not the ref's
latest result. The Action's `sarif-file` describes the same scan. If a scan of the
same commit that started later finishes first, a portal with `GATE_CHECKS_ENABLED` refuses the
older one with 422 and the job fails; run it again.

That request reads the gates of uploaded SARIF results for the same commit, so in a GitLab
merged results pipeline also set `TRUSTEDOSS_UPLOAD_BUILT_COMMIT: "true"`.
Otherwise the upload job records the source branch head and those gates read as
no run.
