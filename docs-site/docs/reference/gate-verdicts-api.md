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
(`VCS_CONNECTIONS_ENABLED`, on by default); without one the verdict is stored and the
answer says it was not posted.

The setting also needs the Celery beat process running the repost task
`trustedoss.gate_verdict_repost` (every 5 minutes, scheduled by default).
If a deployment's beat schedule leaves that task out, the backend logs the
configuration error `config.gate_verdicts_without_repost` and treats the
endpoint as off: without the repost, a status whose post timed out or
failed would stay wrong on the host.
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
  project that checked out `commit_sha`, and in a request without a full `ref`
  the newest such scan. It does not choose what the SCA gate judges: that is the
  newest scan of the commit, or, for a ref, its own newest scan where a decision on
  the source match is approved.
- `repository`: the repository the job runs in (GitLab `CI_PROJECT_PATH`,
  GitHub `github.repository`). When given, it must be the repository the
  status is posted to, compared without regard to case, so a pipeline that
  sends another project's id is refused before anything is written.
- `ref`: the full name of the ref the pipeline runs for (`refs/heads/main`,
  `refs/tags/v1.2.0`; GitHub `github.ref`). Decisions on the
  source match that were approved for this ref then count. A bare name or a
  malformed one is not refused: it counts as a request without a ref, for which
  no approved decision counts. A commit has one status, so a commit asked for as
  several refs is judged for each of them, and the worst result is posted: the
  status is `success` only when every ref passes. `asked_refs` of the response
  lists them (null for a request without a ref), and `ref` is the one whose result
  the verdict holds. [Which refs a commit is judged for](#refs) says which of them
  the next request takes over. The audit log
  has the ref of a request when the verdict holds the result of another
  (`requested_ref`). Under the ref of a pull request (`refs/pull/<n>/head`, which the
  action sends for one from a fork) or in a merged results pipeline, approved
  decisions do not count. A pull request sent as its branch counts as that branch.

The repository a status goes to is fixed by the project: its code host
connection, or without one its repository address. `repository` is a
consistency check that catches a pipeline configured with the wrong project
id; it is optional, compares only the path, and is not a security boundary.
Leaving it out never lets a status reach another repository.

Any caller with the `developer` role (or a project API key) can record a
verdict for any commit of the project, and so put a `failed` status on it,
for example by leaving out `scan_id` for a commit with no scan. This is
accepted: a CI job that holds a developer key can already fail its own
pipeline, and the status only ever reflects the project's gates for that
commit. It cannot make a failing commit pass, and the verdict records the
user or key that asked for it.

The example is for a branch pipeline. On a tag pipeline, send
`refs/tags/${CI_COMMIT_TAG}`.

<!-- docs-uat: id=gate-verdicts-request kind=manual tier=manual -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -fsS -X POST \
    "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-verdicts" \
    -H "Content-Type: application/json" \
    -d "{\"commit_sha\":\"${CI_COMMIT_SHA}\",\"pipeline_id\":${CI_PIPELINE_ID},\"repository\":\"${CI_PROJECT_PATH}\",\"ref\":\"refs/heads/${CI_COMMIT_BRANCH}\"}"
```

## Which refs a commit is judged for {#refs}

A request judges the commit for its own ref and for the refs of the verdict before it.
It takes over:

- a ref with a succeeded scan of the commit, made for that ref;
- a request without a ref, listed as null.

A ref without such a scan counts for its own request alone. The next request leaves
it out, unless the ref has a scan of the commit by then or one is queued or running. A scan
started without a ref counts for the default branch. `ref_results` of the response
gives the status, the scan and whether the ref is kept (`kept`) for each one. A
[re-evaluation](#reevaluation) judges the refs of the stored verdict.

When a branch or tag is deleted, the next verdict or re-evaluation leaves it out, and the
audit log row of that verdict lists it (`deleted_refs`). The portal learns of a deletion
from the [webhook](../ci-integration/webhooks.md) of the project (on GitLab, that of a tag
from its tag push events), so without one a deleted ref stays. If every ref of a verdict
was deleted, a re-evaluation keeps them. A deletion from before the ref last asked or was
last scanned does not count: the ref was made again under the same name.

At most 64 refs are kept. A commit that was scanned for more does not pass: the SCA gate
fails with `too_many_refs`, and null stands for the others in the list. That stays so after
refs are deleted, until the list is [cleared](#clear-refs). While the list is full, null also
stands for a ref without a scan, which does not fail the commit by itself.

### Clearing the list {#clear-refs}

`POST /v1/projects/{project_id}/gate-verdicts/{verdict_id}/clear-refs` empties the list and
judges the commit again. It takes a signed-in user's token (not an API key) with the
`group_admin` role, and no body. `verdict_id` is the verdict in force of the commit.
The commit is judged once as a request without a ref, for which no approved decision counts,
and the result is posted to the same pipeline. The next request starts a new list, so run
the pipelines whose refs should count again. The answer is that of a request, and the
audit log row of the new verdict has the person, the refs that were cleared (`cleared_refs`) and
the verdict before it (`previous_verdict_id`).

### Approving decisions for a tag {#tag}

A decision on the source match is approved for one branch or tag and takes effect at its next
scan. An approval for a branch does not count for a tag on the same commit, and the
reverse. To release a tag whose source match needs a decision:

1. Push the tag. Its pipeline scans the tag and asks for a verdict with
   `refs/tags/<name>`.
2. Have the decisions approved for the tag.
3. Run the tag's pipeline again. Its scan applies the decisions, and its request judges the
   commit with them.

The commit has one status, so if its branch asked for a verdict too, the status is
`success` only when the branch also passes.

## What the status says {#status}

Each gate counts with its commit status mode
(`checks[].policy.commit_status_enforcement_mode`):

| Mode | A failing gate | A pending gate |
|---|---|---|
| `block` | Status `failed`, the description starts with `Blocked:` | Status `pending` (unless another gate failed) |
| `warn` | Status stays `success`, the description adds `Warning:` | No effect |
| `observe` | Status stays `success`, the description counts the gates that would block, labelled `Observe mode, not enforced` | No effect |

The commit status mode is the gate's `enforcement_mode`, except that
container and DAST, and for now SAST, secret detection and IaC, are capped
at `observe`. An upload is reported by the CI job, and until a project can
name a protected key for the uploads that decide a status, anyone who can
push could send an empty report. `GET gate-result` and its exit code still
follow `enforcement_mode` for those gates; the `overall` stored here uses the
same cap as the status.

A newer upload for the same commit and scan target replaces the older one in
the next verdict, even an upload with no results. Under a `block` policy that
can turn an upload gate's own verdict from fail to pass or back; while the
gate is capped at `observe` it moves neither the status nor the stored
`overall`.

A missing run is not a pass. A gate with no completed run for the commit is
`no_run`, which `missing_run_mode` (`failed` by default) turns into a
failing verdict, and a scan that is still running is `pending`. This is the
difference from `GET gate-result`, whose `gate` field passes when there is
no scan at all.

A `warn` or `observe` gate does not turn a missing run into a pass either. When
the table gives `success` but the commit has no finished scan and no finished
upload run, and at least one gate applies to the project, the status and
`overall` are `pending`, and the description is `Waiting: no finished scan or
upload of this commit; scan or upload, then run the pipeline again`. Once a scan
of the commit finishes, the next verdict from CI decides; the status does not
change by itself, so run the pipeline again if the job has ended. Once results are
uploaded, the next verdict from CI or a [re-evaluation](#reevaluation) decides,
whichever comes first, so the portal can post `success` before the pipeline asks
again. In
[status mode](../ci-integration/gate-mode.md) the CI job asks again while the
status is `pending`, so a scan in progress is waited for. If the pipeline
neither scans the commit nor uploads results, the job waits until its verdict
time limit (`TRUSTEDOSS_VERDICT_TIMEOUT` in the GitLab template,
`verdict-timeout-seconds` in the GitHub Action, 600 seconds by default) and
fails.

When uploads to the project were refused in the current or
the previous hour, the description names their HTTP status codes, so a
missing run can be told apart from a refused upload.

The description is written in `HOST_TEXT_LANGUAGE` (`en`, the default, or
`ko`; the table above shows the English words), readable without colour, and
at most 140 characters for GitHub or 255 for GitLab. Each failing gate gives
its reasons: the findings still counted at or above its block severity, those
below it that count by their [priority](check-policies-api.md#block-priority)
(`2 at priority high or above`, only with `BLOCK_PRIORITY_ENABLED` on), the
other blockers in words (`forbidden license`, `EPSS`, `KEV`, `end of life`,
`incomplete scan`, `malicious package`) and how many results an exception
released, for example
`Blocked: sca forbidden license, 2 released by exception`. How many gates in
`observe` would block comes after, as
`Observe mode, not enforced: N gate(s) would block`. When the text does not
fit, parts are left out in this order: the details of the `observe` gates,
their count, the details of the `warn` gates, the number of scope-excluded
components, the reasons of the deciding gates, then the names past the first
two. The result word at the start and the upload refusal codes stay. With no connection the 140 character
form is stored.

The status links to the verdict's page,
`<PORTAL_PUBLIC_URL>/projects/{project_id}/gate-verdicts/{verdict_id}`, when
`PORTAL_PUBLIC_URL` is an https address without user information, query or
fragment and the link is at most 255 characters. Otherwise the status is
posted without a link. While gate verdicts are on, the merge request or pull
request comment of a scan also starts with the commit status of the scanned
commit, the five most severe findings behind failing gates and the rest
counted, the same link, and a link to the findings of the failing gate, where
an exception is requested. The findings are read when the comment is written,
so they can differ from the counts in the stored description. The response's
`summary_lines` carries the same list for the job log.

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
SELECT count(*) FROM rule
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
  "ref": "refs/heads/main",
  "asked_refs": ["refs/heads/main"],
  "ref_results": [
    {"ref": "refs/heads/main", "state": "failure", "scan_id": "6f1c…", "kept": true}
  ],
  "status_name": "bomlens-portal/payments-api",
  "overall": "fail",
  "target_state": "failure",
  "description": "Blocked: sca 2 at or above critical",
  "verdict_url": "https://portal.example.com/projects/5d1a…/gate-verdicts/0b6e…",
  "summary_lines": ["=== BomLens Portal gate verdict ===", "…"],
  "sha_source": "ref_head",
  "evidence_scan_id": "6f1c…",
  "evidence_run_ids": [],
  "checks": [{"check_type": "sca", "state": "violation", "verdict": "fail"}],
  "posted": true,
  "delivery_state": "posted",
  "reason": null,
  "created_at": "2026-12-20T09:14:03.120Z"
}
```

`checks` has the fields of [per-gate checks](gate-result-checks.md#response)
(shortened here). `overall` is the answer of the gates that block the
status (`pass`, `fail` or `pending`), `target_state` the commit status.

`delivery_state` says where the status stands on the host:

| `delivery_state` | Meaning |
|---|---|
| `posted` | The host accepted it, and no earlier post of the commit can land after it. |
| `unknown` | The request was sent but its outcome is not known (no answer in time, or a gateway answer 502, 503 or 504), or the host accepted it while an earlier request of the commit, this verdict's own included, may still land after it. The portal posts the newest verdict again. |
| `failed` | The host refused it or was not reached. The next verdict, or the repost, sends the newest one again. |
| `none` | Nothing was sent (no connection, or GitLab without `pipeline_id`). |

A post that fails does not fail the request. The verdict is stored, and
`reason` is one of:

| `reason` | Meaning |
|---|---|
| `no_connection` | No connection serves the project: `VCS_CONNECTIONS_ENABLED` is off, the project has no repository address, or no binding or app installation covers its repository. |
| `pipeline_id_required` | The connection is a GitLab one and the request had no `pipeline_id`. |
| `host_unauthorized` | The host rejected the connection's credential (401 or 403). |
| `host_not_found` | The host answered 404: the repository or the commit is not there, or the pipeline belongs to another commit. |
| `host_unavailable` | The host was not reached, the connection broke, or it answered with an error. A broken connection after the request was written, or a gateway answer (502, 503, 504), leaves it `unknown`. |
| `host_refused` | The portal refused the request before sending it, or GitLab refused the change from the state the status has to another one. |
| `host_timeout` | No answer within 6 seconds. When the request had gone out the host may still apply it (`unknown`); when the time ran out before (making the credential), it is `failed`. |
| `credential_unavailable` | The credential could not be made for this post: an installation token that could not be minted, or a token that could not be decrypted. The target stays and the next post tries again. |
| `earlier_post_unsettled` | Accepted (`posted: true`), but an earlier post of the commit that timed out may still land after it (`unknown`). |

The answer and the server log never carry the host's response body or the
connection's token, and a `repository` the server logs is written without
user information or query. The verdict row records the delivery state, the
host's status code, the number of attempts, the account it was posted as,
and the pipeline id and text it was posted with, so the same status can be
posted again.

## Order of writes {#ordering}

Two requests for the same commit are handled one after the other. The second
waits until the first has stored its verdict and posted it, then judges the
gates on what is there now. So statuses reach the host in the order their
verdicts were stored, and an older verdict never replaces a newer one on the
host. A second request that waits longer than 10 seconds is refused with
409 `verdict-busy`; send it again. A stored verdict keeps the scan and runs
it was judged on.

A post the portal gave up on is the one case the order cannot cover: the
host may apply it later, after a newer verdict's post. The verdict is then
stored as `unknown` before the request goes out and stays so, a newer
verdict accepted within the next 5 minutes stays `unknown` too, and the
portal posts the newest verdict again once the older request can no longer
land. This counts every request of the commit that may have gone out
without an answer, the verdict's own earlier ones included, so a verdict
posted again after its own timeout does not end the wait. A newest verdict
whose post failed is posted again the same way.

Each request uses one database connection from start to end and gives up on
the host after 6 seconds in all (minting an installation token and name
resolution included), so a slow host or token endpoint holds a connection
for a bounded time and cannot hold the commit's lock past it. Where the
status goes is decided from the configuration before the write takes its
slot; the credential is made only within those 6 seconds.

## Reading stored verdicts {#reads}

Two reads return what was stored. They take a signed-in user's token (not an
API key) with the `viewer` role on the project, and are off with the setting.

| Request | Answer |
|---|---|
| `GET /v1/projects/{project_id}/gate-verdicts` | The verdicts, newest first, as a page (`page`, `page_size`). `heads_only=true` keeps the verdict in force per commit; `commit_sha` keeps one commit. Each entry carries `is_head` (the verdict in force for its commit and status name), `failed_checks` (the gates that decide `overall` and failed) and `excepted_count` (findings an exception released), besides the delivery fields. |
| `GET /v1/projects/{project_id}/gate-verdicts/{verdict_id}` | One verdict with its gates (`checks`), evidence ids, `evaluated_at` and `reevaluation_note`. |

A project the caller may not see, and a verdict that is not the project's,
answer `404`. An API key is refused with `401`.

In the portal, the DevSecOps tab of a project lists the verdict in force per
commit under **Verdicts**, and each one opens at
`/projects/{project_id}/gate-verdicts/{verdict_id}`: the result per gate, the
findings an exception released, links to the findings of a failing gate (the
project's current findings at the blocking level, which can differ from the
counts stored with the verdict) and the other verdicts of the commit. A gate
whose commit status mode is not `block` is marked as not having decided the
result. The status text is written in `HOST_TEXT_LANGUAGE` and is shown
as it was posted, whatever the interface language. A link
to that page keeps its address through sign-in, password or single sign-on.

<!-- docs-uat: id=gate-verdicts-list-off-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-verdicts expect=status:404 tier=nightly -->
- With the setting off (the default), the reads answer 404 to everyone.

## Re-evaluation and repost {#reevaluation}

A stored verdict is judged again when something it stands on changes, and
the status is posted again only when the result is different:

- an exception approved, revoked, or past its last day;
- a gate policy, a license policy, a "does not apply" declaration or the
  organisation's settings changed, directly or by an approved change
  request;
- a person's verdict or status on a finding;
- a rematch of the scan the verdict was judged on;
- a baseline source switched, or a baseline upload key designated or
  revoked;
- a project moved to another group, or a group moved under another one;
- a branch or tag deleted, when the commit was asked for as another ref too;
- a recomputed finding priority moved to another tier, while
  `BLOCK_PRIORITY_ENABLED` is on and a policy of that gate sets a
  [priority threshold](check-policies-api.md#block-priority).

A change reaches the verdicts it can move: a project's own row its
project, a group's policy the projects of that group and its subgroups, an
organisation's policy or settings the projects of the organisation. The
signals of one minute are merged into one run, so a burst of saves or a
rematch over many scans judges each verdict once. The scan a verdict inside
the repost window was judged on stays in the periodic vulnerability rematch
after its branch has moved on to newer commits, so a new vulnerability
still reaches that verdict.

The new judgement uses the same SCA scan as the stored verdict and the
upload runs the commit has now. Changing `HOST_TEXT_LANGUAGE` alone stores
and posts nothing; a new verdict is written in the language set then, and a
repost sends the stored text. A verdict that was judged without a scan
is left alone once a scan of the commit exists: the next verdict from CI
decides. When the SCA scan the verdict was judged on no longer records the
commit, a verdict that does not pass keeps its result. A passing one is judged
on that scan and fails (`baseline_sha_mismatch`) where the SCA gate blocks,
because its pass can no longer be checked. The portal never clears the commit of
a finished scan, so this means the scan's row was changed outside it.

When the status, its description, `overall`, the exceptions the verdict records,
each gate's counts, reasons and enforcement, and the refs with the status of each are the same, nothing is stored
or posted. When only details the description does not show differ, such as three
critical findings instead of two behind a shortened text, a new verdict is
stored with the delivery of the old one and nothing is posted; the status on
the host then links to the earlier verdict, whose history lists the new one.
Otherwise a new verdict is stored, created by neither a person nor a key, and posted
with the stored `pipeline_id`; its audit row has request id
`gate_verdict_reevaluation` and the change that caused it. A change and a
CI request for the same commit wait for each other as two requests do, and
a re-evaluation or repost takes one of the project's
`GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT` write slots like a request: when
none is free it waits for the next run instead of holding CI requests up.

Priorities move often (EPSS and KEV are read daily), so a move alone is
posted only when it changes the status, `overall` or the kinds of reason a
gate has: findings by severity or by priority, a wait for a priority, another
blocker. When only the counts moved, a new verdict with the new counts is
stored without a post: it keeps the description that was posted and the repost window of the
verdict it replaces. A verdict that waits for a priority
(`priority_pending`) is judged again when the
[wait ends](check-policies-api.md#priority-wait). A verdict stored while
`BLOCK_PRIORITY_ENABLED` was on keeps its priority fields in the answer after
the setting is turned off: they are the reason it had.

A re-evaluation that stores nothing sets `evaluated_at` on the verdict, and
`reevaluation_note` says why it was not judged again, or is null when it was:

| `reevaluation_note` | Meaning |
|---|---|
| `scan_commit_changed` | The verdict does not pass, and the scan it was judged on no longer records its commit. The next verdict from CI decides. |
| `scan_appeared` | The verdict was judged without a scan and the commit has one now. The next verdict from CI decides. |
| `status_name_moved` | The project posts under another status name. |

The verdict page shows the note under its plain reason line.

When the scan or runs a verdict was judged on are gone (removed, or a
passing verdict's runs pruned), the verdict can no longer be checked: a
`failure` saying the evidence was removed is stored and posted once. When the
verdict stood on uploads alone, their runs were deleted and no gate in `block`
mode fails, it is judged as a commit with
[no finished scan or upload](#status) instead: the status becomes `pending`.

Every verdict records the exceptions that released a result it counted:
for the SCA gate the exception in force on each released finding, for an
upload gate each exception that released an occurrence of a finding all of
whose occurrences were released. An exception past its last day or revoked
is not recorded, so the verdict a re-evaluation stores after it no longer
names it.

The repost task also runs a safety net every 5 minutes:

- a newest verdict whose post is `unknown` or `failed` is posted again,
  first 5 minutes after the last attempt, then waiting twice as long after
  each attempt, up to 6 hours. A post that may still land waits out its
  5 minutes first;
- the 50 open verdicts judged longest ago are judged again, in a time
  budget of their own, so reposts never use it up. This catches a change
  that sent no signal, such as an exception reaching its last day before
  the daily expiry sweep, and a signal lost with the broker. A verdict
  skipped this way counts as judged, and so does one whose judgement failed
  with an error, so the next run moves on to others.
  Until then the status can stay as it was for up to the time it takes the
  safety net to reach that verdict.

The admin [system health](../admin-guide/disk-and-health.md) page shows
when the repost task last finished a run, and marks it degraded once that
is 15 minutes ago or more.

The portal records that a status request may have reached the host before
it sends it, so a worker that stops before the answer still counts as a
request that may land late.

Only open verdicts are judged or posted again: the newest verdict of the
commit, of a project that is not archived, stored within
`GATE_VERDICT_REPOST_WINDOW_DAYS` (default 30). A verdict stored by a
re-evaluation starts that window again, unless only the gates' counts, reasons
or enforcement changed: it then keeps the window of the verdict it replaced.
Nothing of this runs while
`GATE_VERDICTS_ENABLED` is off.

## Limits {#limits}

`GATE_VERDICT_RATE_LIMIT` (default `60/minute`) bounds the writes per API key,
or per person for a user token; past it the answer is 429 `rate-limited`
with `Retry-After`. `GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT` (default 4)
bounds the writes of one project in progress at once, over all backend
processes; one past it is refused at once with 429 `too-many-writes`
(`Retry-After: 1`) instead of waiting for a database connection. Both come
after the project's 404 and the role's 403.

## Errors {#errors}

Errors are `application/problem+json`, judged in this order:

| Case | Status | `type` |
|---|---|---|
| No token, or an invalid one | `401` | `about:blank` |
| Read-only API key | `403` | `about:blank` |
| Project that does not exist, that the caller may not see, or another project's API key | `404` (`Project Not Found`) | `about:blank` |
| Role below `developer` | `403` | `…/gate-verdict-role-insufficient` |
| Over `GATE_VERDICT_RATE_LIMIT` | `429` | `…/gate-verdict-rate-limited` |
| Body that is not a JSON object, an unknown or malformed field, or over 16 KiB | `422` | `…/gate-verdict-invalid-body` |
| `commit_sha` of 40 to 64 characters that is not a full hex commit id | `422` | `…/gate-verdict-invalid-commit-sha` |
| `scan_id` that is not a succeeded scan of the project | `404` | `…/gate-verdict-scan-not-found` |
| `scan_id` that checked out another commit | `422` | `…/gate-verdict-commit-mismatch` |
| `scan_id` that is not the newest scan of the commit, without a full `ref` | `422` | `…/gate-verdict-scan-not-selectable` |
| `repository` that is not where the status goes | `422` | `…/gate-verdict-repository-mismatch` |
| Archived project | `409` | `…/gate-verdict-project-archived` |
| Every write slot of the project taken | `429` | `…/gate-verdict-too-many-writes` |
| A lock the write needs (the commit's, or evidence a retention sweep holds) was held over 10 seconds | `409` | `…/gate-verdict-verdict-busy` |
| No status name free for the project on its repository | `409` | `…/gate-verdict-status-name-unavailable` |
| The evidence changed while the verdict was written | `409` | `…/gate-verdict-evidence-changed` |

[Clearing the list of refs](#clear-refs) refuses an API key with `401` and a role below
`group_admin` with `403`, and answers `404` (`Verdict Not Found`) for a verdict that is not
the project's. A verdict that is not in force any more is `409`
`…/gate-verdict-verdict-superseded`. The limits and the other `409` rows apply as above.

`…` stands for `https://docs.trustedoss.io/errors`. The project's 404 and the
role's 403 always come first, so a caller outside the project learns nothing
from a malformed body or the project's state.

<!-- docs-uat: id=gate-verdicts-off-404 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-verdicts expect=status:404 tier=nightly -->
- With the setting off (the default), the route answers 404 to everyone.
