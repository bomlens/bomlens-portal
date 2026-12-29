---
id: sarif-upload
title: Upload security check results (SARIF)
description: Send the SARIF output of your own scanners to a project's DevSecOps tab from GitHub Actions, GitLab CI or Jenkins.
sidebar_label: Upload SARIF results
---

# Upload security check results (SARIF)

BomLens Portal records the results of six security checks on a project's
[DevSecOps tab](../user-guide/devsecops.md). Your scanners run in your CI, and
an upload step sends their SARIF 2.1.0 output to BomLens Portal. This page sets up that
step with the templates for GitHub Actions, GitLab CI and Jenkins.

The upload API and these templates require BomLens Portal 0.25.0 or later.

This page is about results you send to BomLens Portal. For the SARIF document
BomLens Portal writes from its own scan, and how approved exceptions change it, see
[Publish findings to code scanning](./github-actions.md#sarif-exceptions).

## What your scanners write {#result-files}

Each scanner writes one file into `trustedoss-sarif/`, named after the check:

| File | Check |
|---|---|
| `secret_detection.sarif` | Secret detection |
| `sast.sarif` | SAST |
| `sca.sarif` | SCA |
| `container.sarif` | Container |
| `iac.sarif` | IaC |
| `dast.sarif` | DAST |

Optionally, write the tool's exit code to `<check>.exit`. The run then shows
whether the job passed. One file holds the output of one tool.

## Settings {#settings}

| Name | Value |
|---|---|
| `TRUSTEDOSS_API_URL` | Base URL of your BomLens Portal server |
| `TRUSTEDOSS_PROJECT_ID` | Project UUID, shown in the CI integration view of the DevSecOps tab |
| `TRUSTEDOSS_API_KEY` | A read-write [API key](../admin-guide/api-keys.md), used by pull request and merge request jobs |
| `TRUSTEDOSS_BASELINE_API_KEY` | The key whose uploads count as evidence. Keep it where pull request and merge request jobs cannot read it |
| `TRUSTEDOSS_SCAN_TARGET` | Empty for a whole-repository scan. See [scanning in parts](#scan-target) |
| `TRUSTEDOSS_SERVICE` | Optional. The service this pipeline deploys to. Sent only when set; a [reported value](../reference/sarif-upload-api.md#reported-service) that only suggests a service link |
| `TRUSTEDOSS_ENVIRONMENT` | Optional. `production` or `non_production`. Sent only when set; it never changes a priority or a service's environment |

The key's issuer, or its service account, needs the Developer role or higher on
the project's team.

<!-- docs-uat: id=sarif-upload-guide-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:401 tier=nightly -->
- An upload without a valid key gets 401.

## GitHub Actions {#github-actions}

1. Copy [`templates/github-actions-sarif.yml.example`](https://github.com/bomlens/bomlens-portal/blob/main/templates/github-actions-sarif.yml.example)
   to `.github/workflows/trusca-sarif.yml`.
2. Add the repository variables `TRUSTEDOSS_API_URL` and `TRUSTEDOSS_PROJECT_ID`.
3. Create the environment `trusca-upload` with the secret `TRUSTEDOSS_API_KEY`.
4. Create the environment `trusca-baseline`, limit its deployment branches to
   the default branch, and add the secret `TRUSTEDOSS_BASELINE_API_KEY`. Keep
   that secret out of the repository secrets.
5. Add your scanner steps where the file marks them.

If your default branch is not `main`, change the `push` branch in the file.
Pull requests from forks get no secrets, so their results are not uploaded. If
your GitHub plan has no environments for the repository, there is no place only
the default branch can read, and you should not designate a baseline key held
in a repository secret without accepting that other workflows can read it.

## GitLab CI {#gitlab-ci}

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/<release-tag>/templates/gitlab-ci.yml'

sast:
  script:
    - ./run-your-scanner.sh   # writes trustedoss-sarif/sast.sarif
  artifacts:
    when: always
    paths: [trustedoss-sarif/]
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'

trusca-sarif:
  extends: .trustedoss-sarif

trusca-sarif-baseline:
  extends: .trustedoss-sarif-baseline
```

The upload jobs run in the `.post` stage and receive the artifacts of the
earlier jobs. GitLab creates no pipeline from `.post` jobs alone, so give each
scanner job rules for merge requests and the default branch, as above.

The upload jobs need GitLab Runner 17.3 or later. They start from an empty
directory (`GIT_STRATEGY: empty`), so that files committed to the repository are
never uploaded. An older runner checks the repository out anyway, and the job
then skips the upload with a warning.

Which commit a run is recorded for: in a merge request pipeline the upload job
sends the source branch head (`CI_MERGE_REQUEST_SOURCE_BRANCH_SHA`), otherwise
`CI_COMMIT_SHA`. In [commit status mode](./gate-mode.md#which-commit), or with
`TRUSTEDOSS_UPLOAD_BUILT_COMMIT: "true"`, it sends `CI_COMMIT_SHA`, the commit
the pipeline built, which in a merged results pipeline is the merge result
commit. Set either for the whole pipeline (a project CI/CD variable or the
top-level `variables:`). The templates of 0.32.0 are planned to send
`CI_COMMIT_SHA` by default.

Set the variables under **Settings, CI/CD, Variables**. The environment scopes
below apply only to templates from 0.26.0 or later. With 0.25.0 or
earlier, keep the scope of both keys at `*`, or the jobs receive no key and the
upload is skipped.

| Variable | Environment scope | Flags |
|---|---|---|
| `TRUSTEDOSS_API_KEY` | `trusca-upload` | **Masked**. Not Protected if merge request pipelines run on unprotected branches |
| `TRUSTEDOSS_BASELINE_API_KEY` | `trusca-baseline` | **Protected** and **Masked** |

Protect the default branch. The template jobs declare these environments with
`action: access`, which creates no deployment, so a scoped key reaches them and
not the other jobs of the pipeline. `.trustedoss-sca` declares `trusca-upload`
too, so the [SCA job](./gitlab-ci.md) keeps receiving the key. A job of yours
that uses the key, or that replaces `environment`, needs a matching scope.
Variables left at the default scope (`*`) keep working and reach every job.

- Environment-scoped variables are not visible in `rules:`, so a job whose
  condition tests a key variable must change that condition, or it drops out of
  the pipeline.
- If you use `trusca-sarif-baseline` without a baseline key, it uploads with
  `TRUSTEDOSS_API_KEY`. Add that variable a second time with the scope
  `trusca-baseline`, or the job skips the upload.
- A scope does not restrict the people who write the pipeline. Someone who can
  edit `.gitlab-ci.yml` on a branch can declare `trusca-upload` and read a key
  that is not Protected. A Protected variable also reaches pipelines on every
  other protected branch and tag, so limit who can push to them.

## Jenkins {#jenkins}

Use [`templates/Jenkinsfile.example`](https://github.com/bomlens/bomlens-portal/blob/main/templates/Jenkinsfile.example)
in a multibranch pipeline, with the credentials it lists. Add your scanner
stages after `Preflight`, which empties `trustedoss-sarif/`. The upload runs
after the build, also when it failed.

For evidence uploads, add a Secret text credential, set
`TRUSTEDOSS_BASELINE_CREDENTIAL` to its id, and set `TRUSTEDOSS_DEFAULT_BRANCH`
if it is not `main`. Jenkins cannot hide a credential from pull request builds
by itself: someone who can change the Jenkinsfile in a pull request may be able
to read it, so limit who can run those builds.

In the branch source, build pull requests at their head revision. A merged
revision would report a commit that exists only on the build agent.

## What the upload step does {#behaviour}

- It does nothing, and says so, when the URL, project id or key is missing.
- It never fails the job. A refused upload leaves a warning with the server's
  `title` and `detail` in the log.
- It reports an upload as accepted only when the server answered 200 or 202 with
  a run id. Any other answer, such as a proxy page with status 200 or an answer
  that broke off, leaves a warning that the upload was not accepted.
- It retries 408, 429 and 503 up to three times, waiting for `Retry-After` when
  that is a number of seconds, otherwise 10 seconds.
  Requests and waits for all files stay within `TRUSTEDOSS_UPLOAD_TIME_LIMIT`
  seconds (default 600). Sending the same run again does not create a second run.
- It passes the API key to `curl` on standard input, so the key is not in the
  process arguments or the log.
- It warns when `TRUSTEDOSS_API_URL` is `http`, because the key is then sent
  unencrypted.
- It sends the link to the CI run only when that link is `https`.
- Pull request and merge request jobs never use the baseline key.
- A default branch job whose key is not designated for a check still uploads,
  and warns.

The request itself is described under
[`POST /v1/projects/{project_id}/security-checks/sarif`](../reference/sarif-upload-api.md).

## Reading the result per gate {#gate-checks}

With `GATE_CHECKS_ENABLED` on (the default since 0.32.0), the build gate also answers
for every gate on the commit the job built. Pass the same commit the upload
step reported:

<!-- docs-uat: id=sarif-upload-guide-gate-checks kind=manual tier=manual -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -fsS --get \
    "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-result" \
    --data-urlencode "ref=${CI_COMMIT_REF_NAME}" --data-urlencode "commit_sha=${CI_COMMIT_SHA}" |
  jq '{gate, overall, checks: [.checks[] | {check_type, state, verdict, decides_overall}]}'
```

`overall` is `fail` when a gate whose enforcement mode is `block` fails,
`pending` when one of them still waits for a result, and `pass` otherwise.
Gates set to `warn` or `observe` are reported but never change it. A job
that decides on `overall` passes only when it is exactly `pass`; on
`pending` it asks again after a while and fails when its time limit is
reached, and any other value or a missing field fails it
([example](../reference/gate-result-checks.md#ci)). `gate` keeps its old
meaning, so a job that already reads `gate` is not affected, but the two can
disagree ([cases](../reference/gate-result-checks.md#disagree)). With the
setting on, the server refuses a pinned scan that is neither the current
result nor the newest scan of the given commit (422); this stops mistakes and
is not a security boundary. The fields, the rules and the errors are
described under [Per-gate checks on the build gate](../reference/gate-result-checks.md).

## Evidence uploads {#evidence}

Only uploads made with a designated key count as evidence that a result was
resolved. In the project's DevSecOps tab, a Team Admin
[designates the baseline key](../user-guide/devsecops.md#baseline-keys) for each
check. A service account key is recommended. Designate a key only when the jobs
that use it:

1. Run on the default branch.
2. Scan the whole repository or scan target, not the changes of one commit.
3. Write the SARIF without a severity filter or ignore file. To fail the build
   on a threshold, run that check separately from the file you upload.

Pin the version of every scanner. When a tool's version is unknown or changes,
a result that disappears cannot be told apart from a result the tool stopped
looking for. For secret detection, fetch the full history and redact the values
in the report.

A finding that a baseline run no longer reports is resolved, except when the run
would resolve many findings of its scan target at once, the tool's version
changed, or the run's rule list does not show that the rule was checked. Those
resolutions wait in a [hold](../user-guide/devsecops-findings.md#holds) until a
Team Admin releases or dismisses them.

## Who can read the keys {#key-access}

A scanner that runs in the same job as the upload can read the keys of that
job. If you do not trust a scanner, run it in a separate job that has no key,
pass its SARIF file on as an artifact, and upload from a second job. In GitLab,
a job has no key only when the key variables have an
[environment scope](#gitlab-ci) and the job does not declare that environment.
In Jenkins,
also run pull request builds on agents that other builds do not use. BomLens Portal
cannot tell who sent an upload beyond the key that came with it: what protects
the evidence is your CI system's control over which jobs can read the baseline
secret.

## Scanning in parts {#scan-target}

When separate jobs scan separate things (a matrix, folders of a monorepo,
several images or lockfiles), give each its own `TRUSTEDOSS_SCAN_TARGET`, such
as the folder or the image repository name. Results of one target do not
resolve those of another. Keep the value the same from run to run, without
build numbers, `?` or `#`.

When you rename a target or stop scanning it, the old target keeps its findings
open. A daily task retires it after `SECURITY_CHECK_TARGET_RETIRE_DAYS` (90)
days without a baseline run, and a Team Admin can
[retire it](../user-guide/devsecops-findings.md#retire) sooner. Retiring
resolves nothing: the findings only that target reported wait in a hold for a
Team Admin.

```yaml
strategy:
  matrix:
    service: [api, web]
# in the upload step's env:
#   TRUSTEDOSS_SCAN_TARGET: services/${{ matrix.service }}
```
