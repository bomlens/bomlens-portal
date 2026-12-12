---
id: security-findings-api
title: Security findings API
description: List a project's security check findings, read one finding's history, and compare a run with the previous one.
sidebar_label: Security findings API
---

# Security findings API

:::caution Not enabled yet
These endpoints are part of the findings workflow that is still being built.
They answer only when `SECURITY_FINDING_STATES_ENABLED` is on, and turning it
on is not supported in this release. With it off, every endpoint here answers
404 with the problem type `security-findings-disabled`, for every caller and
every project.
:::

A finding is one problem a security check reported in a project, identified by
the check and the finding's fingerprint. The same finding reported by many runs
is one finding. These endpoints read findings; nothing here changes them.

```
GET /v1/projects/{project_id}/findings
GET /v1/projects/{project_id}/findings/{finding_id}
GET /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes
Authorization: Bearer <access token>
```

Every endpoint takes a signed-in user's access token and needs the Viewer role
or higher on the project's team. An API key gets 401.

## Answer order {#answer-order}

The API answers with the first of these that applies: authentication (401), a
query parameter outside its form or list (422), findings not enabled (404), the
project (404 when you cannot see it, the same answer as for a project that does
not exist), a `cursor` or `ref` the API cannot use (422), then the finding or
run (404). An archived project's findings stay readable.

<!-- docs-uat: id=security-findings-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/findings expect=status:401 tier=nightly -->
- Without a token, the answer is 401, whatever the project is.

<!-- docs-uat: id=security-findings-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings expect=status:404 tier=nightly -->
- For a project you cannot see, the answer is 404.

<!-- docs-uat: id=security-findings-status-422 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings?status=open expect=status:422 tier=nightly -->
- A filter value outside its list, such as `status=open`, gets 422.

## Listing findings {#list}

`GET /v1/projects/{project_id}/findings` returns one page of findings and the
cursor of the next page.

| Parameter | Values | Keeps |
|---|---|---|
| `check_type` | `secret_detection`, `sast`, `sca`, `container`, `iac`, `dast` | Findings of these checks |
| `status` | `new`, `analyzing`, `exploitable`, `not_affected`, `false_positive`, `suppressed`, `fixed`, `none` | Findings in these statuses. `none` is a finding outside the workflow (status null) |
| `severity` | `critical`, `high`, `medium`, `low`, `info`, `unknown` | Findings of these severities |
| `assignee` | `me`, `none` or a user id | Findings assigned to you, to nobody, or to that user |
| `fingerprint_basis` | `tool`, `resource`, `line`, `package` | Findings whose fingerprint was computed from this |
| `pr_only` | `true`, `false` | `true`: findings no baseline run has seen |
| `ref` | A branch or ref, such as `main` or `refs/pull/7/merge` | Findings a run on this ref reported, among the runs retention still keeps |
| `held` | `true`, `false` | `true`: findings whose resolution waits for a Group Admin |
| `hold_reason` | `rules_listing`, `tool_version_changed`, `drop`, `unit_retired`, `initial_calc` | Findings held for one of these reasons |
| `sort` | `severity` (default), `last_seen`, `first_seen` | The order, described below |
| `limit` | 1 to 100, default 50 | Findings per page |
| `cursor` | The `next_cursor` of the previous page | The next page |

Parameters marked repeatable in the API schema (`check_type`, `status`,
`severity`, `fingerprint_basis`, `hold_reason`) take several values, for
example `?status=new&status=analyzing`. A finding has to match every parameter
you give.

`severity` lists the worst findings first, and among findings of the same
severity the most recently seen first. `last_seen` and `first_seen` list the
newest first. Findings that tie on these keys keep a fixed order, so walking
the pages never repeats or skips one, also when new findings arrive in
between. Pass the cursor with the same `sort` that produced it; a cursor of
another sort gets 422.

A finding's `status` is null when it is outside the workflow: no baseline run
has seen it (`pr_only` is `true`), it is an SCA or container upload the
portal's own scan of the project supersedes, or the first state calculation of
its check has not run yet.

### Checks that cannot resolve findings {#baseline-key-missing}

`baseline_key_missing_check_types` lists the checks that received uploads but
have no active baseline upload key. Only a baseline run can resolve a finding,
so the findings of these checks stay open until a Group Admin designates a key.
See [Baseline upload keys](../admin-guide/security-check-uploads.md#baseline-keys).

## One finding {#detail}

`GET /v1/projects/{project_id}/findings/{finding_id}` returns the finding with:

- `occurrences`: the runs that reported it, newest first, at most 50.
  `occurrence_total` counts all of them. Runs that retention removed are not
  listed.
- `units`: the finding's state in each scan target (tool family and
  `scan_target`): `present`, `absent`, or `held` with the hold's reason and id.
- The first and last observation (`first_seen_at`, `last_seen_at`), when it
  entered the workflow (`first_detected_at`), when it was resolved
  (`resolved_at`, with `resolution_context`), and how often it came back
  (`reopened_count`).

A finding of another project gets the same 404 as one that does not exist.

## Changes of one run {#run-changes}

`GET /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes`
compares a run with the newest completed run before it that has the same
check, tool family, scan target and ref. `appeared` lists what the run
reported and that run did not, `disappeared` the other way round, worst
severity first, up to `limit` (1 to 100, default 50) each. The totals count
all of them, and `new_total` counts the findings no run had reported before.

When there is no earlier run on the same ref, every finding of the run appears
and `previous_run_id` is null. When the run has not finished processing, or
retention already removed what it or the previous run reported, `comparable`
is `false` with the reason in `not_comparable_reason`.

## Secrets {#secrets}

A secret finding (`secret` is `true`) shows the rule, the location and the
commit only. The portal never stores the matched value, and an occurrence of a
secret carries no message. `no_longer_detected` is `true` once every scan
target that showed the secret no longer does; the credential still has to be
revoked.
