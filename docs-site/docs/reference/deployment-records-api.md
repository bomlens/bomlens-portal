---
id: deployment-records-api
title: Deployment records API
description: Report which scan or release of a project a service runs in production, from a person or a CI pipeline, and read what was reported.
sidebar_label: Deployment records API
---

# Deployment records API

:::note Off by default
These endpoints are turned on by `DEPLOYMENT_RECORDS_ENABLED` (Helm:
`env.deploymentRecords`) together with `SERVICES_ENABLED`. Both are off by
default. While either is off, every route below answers 404 with the same
body as a route that does not exist, before authentication, and the routes
are left out of the OpenAPI schema.
:::

<!-- docs-uat: id=deployments-off-404 kind=api url=/v1/services/00000000-0000-0000-0000-000000000000/deployments expect=status:404 tier=nightly -->
With the setting off, `GET /v1/services/{service_id}/deployments` answers 404
even without a token.

A deployment record says "this [service](./services-api.md) runs this scan
(or this release) of this project in this environment". A person or a CI
pipeline reports it. The portal keeps what was reported, who reported it and
when, and shows it as reported: it does not check that the scan is what runs.

The newest record of one service, project and environment is the current
one; older records are history. With `PRIORITY_STORAGE_ENABLED` on as well,
findings in the scan of a current `production` record get the reason code
`deployed_production` and one tier up (priority model `p2`, see
[Reported deployments](../user-guide/devsecops-findings.md#priority-deployments)).
A `non_production` record is shown and moves nothing.

## Report a deployment {#report}

`POST /v1/projects/{project_id}/deployments`

| Field | Required | Meaning |
|---|---|---|
| `service_id` | Exactly one of the two | The service. Sending both `service_id` and `service` answers 422. |
| `service` | Exactly one of the two | The service by name, among the services linked to the project that the caller can see. |
| `environment` | Yes | `production` or `non_production`. |
| `scan_id` | At least one of the two | The project's scan that runs. |
| `release_label` | At least one of the two | The release that runs: the project's live succeeded scans carrying this `metadata.release` label. |

Who may report: a person with the `developer` role or higher on the project,
or a read-write API key whose scope covers the project and whose issuer has
that role (the rule of the [SARIF upload](./sarif-upload-api.md)). A record
from a session is stored with source `human` and the user; a record from an
API key with source `ci` and the key. The project must be linked to the
service, and the caller must be able to see the service. For a service that a
parent group owns, use a `team` key of that group or an `org` key: a key of a
subgroup, or of a project in it, does not see the service and gets 404.

The answers, in this order:

| Status | When |
|---|---|
| 401 | No credential, or one that is not valid. |
| 403 | A read-only API key. This is judged before the project is looked up. |
| 404 | The project does not exist, the caller may not read it, or the key's scope does not cover it. |
| 403 | A role below `developer` on the project. |
| 429 | Too many reports: 60 a minute per key or user, a fixed value that is not configurable, counted apart from the SARIF upload. `Retry-After` says when to try again. |
| 413 | The body is larger than 16 KiB. |
| 422 | The body is not valid (`errors` lists the fields), for example both `service_id` and `service`, or neither. |
| 404 | The service does not exist or the caller cannot see it, or no service of that name is linked to the project. |
| 409 | The project is archived, the project is not linked to the service (or the link is outside the owner group's tree now), or two linked services carry the reported name. |
| 422 | `scan_id` is not one of the project's scans. |
| 201 | The record, as below. |

The body is read only after the project's 404 and 403 and the rate limit,
so a caller who may not write to the project learns nothing from the body.
Once the body has arrived the credential and the role are judged again, as
for the SARIF upload: a key revoked, made read-only or orphaned while the
body arrived gets 401 or 403, a role lost meanwhile gets 403, and nothing is
stored.

## Read the records of a service {#read}

`GET /v1/services/{service_id}/deployments`

Sessions with the `viewer` role or higher. The records of the linked projects
the caller sees, newest first. By default only the current record of each
project and environment; `current_only=false` lists the history too.
`environment` and `project_id` narrow the list. A service the caller cannot
see answers 404. The list is paged with `page` and `page_size` (default 50, at most 200).

Each record:

| Field | Meaning |
|---|---|
| `service_id`, `service_name` | The service. |
| `project_id`, `project_name` | The project. |
| `environment` | As reported. |
| `scan_id`, `release_label` | As reported. |
| `resolved_scan_ids` | The project's scans the record names now, newest first: the reported scan while it exists, and the live succeeded scans carrying the reported label. Empty when neither is there, for example when the scan was deleted or the release has not been scanned yet. |
| `source` | `human` or `ci`. |
| `reported_by_user_id` | The person who reported it; null for CI and for a deleted user. |
| `reported_by_api_key_prefix` | The prefix of the API key that reported it; null for a person and for a deleted key. |
| `reported_at` | When the portal received the report. |
| `current` | The newest record of its service, project and environment. |

The service page shows the current records in a "Reported deployments"
section, with a note that the values are reported and not checked.

## Report from a CI pipeline {#ci}

Report after the deployment step, with the same read-write API key the
pipeline uses for the SARIF upload. The key goes to curl on standard input, so it does not show in the process list. A release label is the steadier
reference: the labelled scan is the one snapshot of that release and
retention keeps it, while a plain scan may be deleted by retention later.

<!-- docs-uat: id=deployments-ci-report kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" |
  curl -q -K - -sS --fail-with-body -X POST \
  -H "Content-Type: application/json" \
  "$TRUSTEDOSS_URL/v1/projects/$TRUSTEDOSS_PROJECT_ID/deployments" \
  -d "{\"service\": \"web-shop\", \"environment\": \"production\", \"release_label\": \"$RELEASE\"}"
```

A report is one request; a pipeline that reports the same deployment twice
leaves two records, and the newer one is current. A failed report does not
need to fail the deployment: nothing in the portal depends on it except the
priority and the service page.

## What a record does not do {#limits}

- It never lowers a priority. Reporting a new production scan takes the
  raise away from findings not in that scan and puts them back where model
  `p1` would put them, never lower (a reported value cannot lower a
  priority below what people declared).
- It does not change the service's declared exposure or environment, and it
  is not a build gate condition.
- There is no way to withdraw a record. Report the version that runs now
  instead.
- A finding's own stored tier counts every current production record of its
  project from a service it is still linked to, including services the
  reader cannot see; the reason code names no service. A record whose link
  is gone stays in the history and raises nothing.

## Retention {#retention}

A daily task (`trustedoss.deployment_record_retention`, 04:25 UTC) removes
records that a newer record of the same service, project and environment
replaced and that are older than `AUDIT_LOG_RETENTION_DAYS`, with an audit
row for each. `0` keeps every record. A current record stays until it is
replaced, or until its service or project is deleted. Every report is in the
audit log as well.
