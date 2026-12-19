---
id: gate-verdicts-api
title: Gate verdicts and commit statuses
description: Record the gate verdict for a commit with POST gate-verdicts and post it as a commit status on GitHub or GitLab.
sidebar_label: Gate verdicts
---

# Gate verdicts and commit statuses

:::note Switched by a setting
The endpoint is off by default. `GATE_VERDICTS_ENABLED=true`
(`env.gateVerdicts=true` for Helm) turns it on. While the setting is off,
`POST /v1/projects/{project_id}/gate-verdicts` answers 404 and the OpenAPI
document leaves it out. Posting the status also needs a
[code host connection](../admin-guide/vcs-connections.md)
(`VCS_CONNECTIONS_ENABLED=true`); without one the verdict is stored and the
answer says it was not posted.
:::

A CI job calls this endpoint when its pipeline has finished. The portal
judges every gate for the commit (the same results as
[per-gate checks](gate-result-checks.md)), stores the verdict, and posts it
on the commit as a commit status through the project's code host
connection. A merge request or pull request then shows the portal's status
next to the pipeline's own, and a branch rule that requires it blocks the
merge while it is failing.

## Request {#request}

The endpoint takes an API key or a user's access token. The caller needs the
`developer` role on the project, as for a SARIF upload; a project API key
reaches only its own project, and a read-only key is refused.

The body is JSON:

- `commit_sha` (required): the commit the pipeline built, 40 or 64
  hexadecimal characters (GitLab `CI_COMMIT_SHA`, GitHub `github.sha`).
- `pipeline_id`: the host pipeline id (GitLab `CI_PIPELINE_ID`). GitLab
  attaches a status to a pipeline, so the portal posts on GitLab only when
  this is given. GitHub ignores it.
- `scan_id`: the scan the job started. It must be a succeeded scan of the
  project that checked out `commit_sha`, and the newest such scan. Without
  it the SCA gate uses the newest scan of the commit.
- `repository`: the repository the job runs in (GitLab `CI_PROJECT_PATH`,
  GitHub `github.repository`). When given, it must be the repository the
  status is posted to, compared without regard to case, so a pipeline that
  sends another project's id is refused before anything is written.

<!-- docs-uat: id=gate-verdicts-request kind=manual tier=manual -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -fsS -X POST \
    "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-verdicts" \
    -H "Content-Type: application/json" \
    -d "{\"commit_sha\":\"${CI_COMMIT_SHA}\",\"pipeline_id\":${CI_PIPELINE_ID},\"repository\":\"${CI_PROJECT_PATH}\"}"
```

## What the status says {#status}

Each gate counts with its commit status mode
(`checks[].policy.commit_status_enforcement_mode`):

| Mode | A failing gate | A pending gate |
|---|---|---|
| `block` | Status `failed`, the description starts with `Blocked:` | Status `pending` (unless another gate failed) |
| `warn` | Status stays `success`, the description adds `Warning:` | No effect |
| `observe` | Status stays `success`, the description counts the findings that would block | No effect |

The commit status mode is the gate's `enforcement_mode`, except that
container and DAST, and for now SAST, secret detection and IaC, are capped
at `observe`. An upload is reported by the CI job, and until a project can
name a protected key for the uploads that decide a status, anyone who can
push could send an empty report. Those gates still decide `overall` and the
exit code as their `enforcement_mode` says.

A missing run is not a pass. A gate with no completed run for the commit is
`no_run`, which `missing_run_mode` (`failed` by default) turns into a
failing verdict, and a scan that is still running is `pending`. This is the
difference from `GET gate-result`, whose `gate` field passes when there is
no scan at all. When uploads to the project were refused in the current or
the previous hour, the description names their HTTP status codes, so a
missing run can be told apart from a refused upload.

## Status name {#status-name}

The status is posted as `bomlens-portal/<project slug>`. The slug is made
ASCII: lower case, runs of characters other than letters, digits, `.`, `_`
and `-` become one `-`, and it starts and ends with a letter or digit. When
another project of the same repository was created earlier with the same
slug, or already posts under that name, an 8-character id suffix is added
(`bomlens-portal/payments-api-1a2b3c4d`). A project keeps the name it first
posted under, even when its slug changes later, so a branch rule that
requires the name keeps working. The name is at most 255 characters.

The stored verdicts accept only names of this form, which this query checks
against the database rule:

<!-- docs-uat: id=gate-verdicts-status-name-rule kind=sql ctx=postgres expect=rows:1 tier=nightly -->
```sql
WITH rule AS (
  SELECT substring(pg_get_constraintdef(oid) FROM '''(\^[^'']+)''') AS pattern
  FROM pg_constraint WHERE conname = 'ck_gate_verdicts_status_name'
)
SELECT pattern FROM rule
WHERE 'bomlens-portal/payments-api' ~ pattern
  AND 'bomlens-portal/payments-api-1a2b3c4d' ~ pattern
  AND 'bomlens-portal/payments.api_v2' ~ pattern
  AND NOT 'bomlens-portal/Payments' ~ pattern
  AND NOT 'bomlens-portal/-api' ~ pattern
  AND NOT 'other/payments-api' ~ pattern;
```

## Response {#response}

A stored verdict answers `201 Created`:

```json
{
  "id": "0b6e…",
  "project_id": "5d1a…",
  "commit_sha": "4f2c9a1b7d3e5081ac6420f9e8b1d7c3a5920e64",
  "status_name": "bomlens-portal/payments-api",
  "overall": "fail",
  "target_state": "failure",
  "description": "Blocked: sca 2 at or above critical",
  "sha_source": "ref_head",
  "evidence_scan_id": "6f1c…",
  "evidence_run_ids": [],
  "checks": [{"check_type": "sca", "state": "violation", "verdict": "fail"}],
  "posted": true,
  "reason": null,
  "created_at": "2026-12-20T09:14:03.120Z"
}
```

`checks` has the fields of [per-gate checks](gate-result-checks.md#response)
(shortened here). `overall` is the build's answer, `target_state` the commit
status; they differ when a gate that decides `overall` is capped at
`observe` for the status, or is set to `warn` or `observe`.

A post that fails does not fail the request. The verdict is stored, `posted`
is `false`, and `reason` is one of:

| `reason` | Meaning |
|---|---|
| `no_connection` | No connection serves the project: `VCS_CONNECTIONS_ENABLED` is off, the project has no repository address, or no binding or app installation covers its repository. |
| `pipeline_id_required` | The connection is a GitLab one and the request had no `pipeline_id`. |
| `host_unauthorized` | The host rejected the connection's credential (401 or 403). |
| `host_not_found` | The host answered 404: the repository or the commit is not there, or the pipeline belongs to another commit. |
| `host_unavailable` | The host was not reached, timed out, or answered with an error. |
| `host_refused` | The portal refused the request before sending it. |

The answer and the server log never carry the host's response body or the
connection's token. The verdict row records whether the post succeeded, the
host's status code, the number of attempts and the account it was posted
as.

## Order of writes {#ordering}

Two requests for the same commit are handled one after the other. The second
waits until the first has stored its verdict and posted it, then judges the
gates on what is there now. So statuses reach the host in the order their
verdicts were stored, and an older verdict never replaces a newer one on the
host. A second request that waits longer than 10 seconds is refused with
409 `verdict-busy`; send it again.

A newer upload for the same commit and scan target replaces the older one
in the next verdict. A stored verdict keeps the scan and runs it was judged
on.

## Errors {#errors}

Errors are `application/problem+json`, judged in this order:

| Case | Status | `type` |
|---|---|---|
| No token, or an invalid one | `401` | `about:blank` |
| Read-only API key | `403` | `about:blank` |
| Project that does not exist, that the caller may not see, or another project's API key | `404` (`Project Not Found`) | `about:blank` |
| Role below `developer` | `403` | `…/gate-verdict-role-insufficient` |
| Body that is not a JSON object, an unknown or malformed field, or over 16 KiB | `422` | `…/gate-verdict-invalid-body` |
| `commit_sha` of 40 to 64 characters that is not a full hex commit id | `422` | `…/gate-verdict-invalid-commit-sha` |
| `scan_id` that is not a succeeded scan of the project | `404` | `…/gate-verdict-scan-not-found` |
| `scan_id` that checked out another commit | `422` | `…/gate-verdict-commit-mismatch` |
| `scan_id` that is not the newest scan of the commit | `422` | `…/gate-verdict-scan-not-selectable` |
| `repository` that is not where the status goes | `422` | `…/gate-verdict-repository-mismatch` |
| Archived project | `409` | `…/gate-verdict-project-archived` |
| Another request for the commit held it over 10 seconds | `409` | `…/gate-verdict-verdict-busy` |
| No status name free for the project on its repository | `409` | `…/gate-verdict-status-name-unavailable` |
| The evidence changed while the verdict was written | `409` | `…/gate-verdict-evidence-changed` |

`…` stands for `https://docs.trustedoss.io/errors`. The project's 404 and the
role's 403 always come first, so a caller outside the project learns nothing
from a malformed body or the project's state.

<!-- docs-uat: id=gate-verdicts-off-404 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-verdicts expect=status:404 tier=nightly -->
- With the setting off (the default), the route answers 404 to everyone.
