---
id: api-overview
title: API overview
description: REST API surface — auth, paths, errors, pagination, and pointers to the live OpenAPI / Swagger UI.
sidebar_label: API overview
---

# API overview

The portal exposes a REST API rooted at `/v1`. FastAPI generates the OpenAPI 3.1 schema. A production install does not serve the interactive documentation (`/docs`, `/redoc`, `/openapi.json`) on its public address. The schema is published with this documentation site as [OpenAPI download](#openapi-schema), and Swagger UI is available only in a development environment at `http://localhost:8000/docs`. This page is a high-level orientation.

:::note Audience
Engineers integrating with the portal — CI runners, partner tooling, custom dashboards. Familiarity with HTTP, JSON, and OAuth-style bearer tokens.
:::

:::tip Full reference
This page is the orientation. For the complete, browsable endpoint-by-endpoint reference (request bodies, response schemas, and validation rules), see the **[API reference (Redoc)](pathname:///reference/api)**. It is rendered from the OpenAPI schema of a default installation and ships with the docs site (no running backend required). Endpoints of features that are off by default, such as services, gate verdicts and deployment records, are not in that schema. They are described on their own pages and are missing from the Redoc reference, the [Postman collection](./postman-collection.md) and the [Python SDK](./python-sdk.md).
:::

:::info Path mapping
Paths start with `/v1`, `/auth`, `/ws` or `/health`, with no prefix in front. Traefik forwards these four to the backend unchanged. Any other path is answered by the web application, so a request to `/api/...` returns the application's HTML page, not an API response.
:::

## Base URL

```
https://<your-portal>/v1
```

Call paths without a trailing slash. A request with one is answered with a `307` redirect to the path without it, which some HTTP clients do not follow for a `POST`.

## Authentication

Both kinds of credential use the `Bearer` scheme; there is no separate `ApiKey`
scheme. Every protected endpoint takes a user's access token. An API key is
accepted only on the [endpoints listed below](#api-key-endpoints) and gets `401`
everywhere else.

### Bearer JWT (interactive sessions)

<!-- docs-uat: id=api-overview-bearer-header kind=manual tier=manual waiver=header-format-illustration -->
```http
Authorization: Bearer <access_token>
```

Issued by `POST /auth/login`. 30-minute lifetime by default. Refresh via the rotation cookie returned at login.

An account with multi-factor authentication turned on signs in in two steps. `POST /auth/login` answers `202` with a body that has no token:

```json
{ "mfa_required": true, "mfa_token": "<pending token>", "expires_in": 300 }
```

Send the `mfa_token` and the code from the authenticator app to `POST /auth/mfa/verify`, which answers with the access token and the refresh cookie as a normal login does. A client that expects `200` and an `access_token` from the first call stops at this step. The OpenAPI schema does not declare the `202`.

### API key (machine clients)

<!-- docs-uat: id=api-overview-api-key-header kind=manual tier=manual waiver=header-format-illustration -->
```http
Authorization: Bearer tos_<prefix>_<secret>
```

The portal recognizes the `tos_` prefix and routes the bearer to the API-key validator. See [API keys](../admin-guide/api-keys.md).

### Endpoints that accept an API key {#api-key-endpoints}

| Method | Path | What it does |
|---|---|---|
| `POST` | `/v1/projects/{project_id}/scans` | Trigger a scan |
| `GET` | `/v1/scans/{scan_id}` | Scan status |
| `GET` | `/v1/scans/{scan_id}/provenance` | How a scan was produced |
| `POST` | `/v1/scans/{scan_id}/post-pr-comment` | Post the pull request comment |
| `POST` | `/v1/projects/{project_id}/sbom-ingest` | Upload an SBOM |
| `GET` | `/v1/projects/{project_id}/scans/{scan_id}/conformance` | Conformance of an uploaded SBOM |
| `POST` | `/v1/projects/{project_id}/security-checks/sarif` | Upload SARIF |
| `GET` | `/v1/security-check-runs/{run_id}` | Result of an upload |
| `GET` | `/v1/projects/{project_id}/gate-result` | Gate result |
| `GET` | `/v1/projects/{project_id}/gate-result/sarif` | Gate result as SARIF |
| `POST` | `/v1/projects/{project_id}/gate-verdicts` | Store a verdict and post a commit status |
| `POST` | `/v1/projects/{project_id}/deployments` | Record a deployment |

A read-only key is refused every request that changes something (`403`), so only
the `GET` rows work with it. A project key reaches its own project only. With a
key, `GET /v1/security-check-runs/{run_id}` shows only the runs that key
uploaded; any other run is `404`. Some of
these endpoints also need a feature setting to be on. Everything else, including
the SBOM, VEX, NOTICE and report downloads, takes an access token.

### Anonymous endpoints

The following do **not** require a JWT:

- `GET /health` (backend liveness)
- `GET /health/ready` (readiness)
- `GET /healthz` (frontend container liveness; not a v1 surface)
- `POST /auth/register`
- `POST /auth/login`
- `POST /auth/refresh`
- `POST /auth/logout`
- `POST /auth/mfa/verify` (second step of a sign-in with multi-factor authentication)
- `POST /auth/forgot-password`
- `POST /auth/reset-password`
- `GET  /auth/oauth/providers`
- `GET  /auth/oauth/{provider}/authorize`
- `GET  /auth/oauth/{provider}/callback`
- `POST /v1/client-errors` (browser error reports)
- `POST /v1/webhooks/github` (HMAC-authenticated)
- `POST /v1/webhooks/gitlab` (token-authenticated)
- `POST /v1/webhooks/github-app` and `POST /v1/webhooks/gitlab/projects/{project_id}/pipeline` (verified by signature or token, and present only when the feature is on)
- `GET /metrics` (answers `404` when metrics are off or the configured metrics token is missing or wrong)

Do not build a firewall or proxy rule from this list alone; read the endpoint in the schema.

## Get a token and the IDs {#get-a-token-and-ids}

The examples in this guide use `ACCESS_TOKEN`, `TEAM_ID`, `PROJECT_ID` and `SCAN_ID`, and the address `<your-host>`. Replace `<your-host>` with the address of your portal. The commands need `curl` and `jq`. Run them in one shell session, so that the variables stay set.

1. Sign in. The password is read without being shown. The token lasts 30 minutes (see [Bearer JWT](#authentication)); run the command again when a call answers `401`. Sign-in is limited to 5 attempts a minute per IP address (`429`). For an account with multi-factor authentication the answer is `202` and has no token: send its `mfa_token` and the code to `POST /auth/mfa/verify`, in a JSON body with the fields `mfa_token` and `code`.

   Run this first, alone, and type the password (nothing is shown). It is a separate block because the shell would read the next pasted line as the password.

   <!-- docs-uat: id=api-overview-get-token-password kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   read -r -s -p "Password: " PASSWORD; echo; export PASSWORD
   ```

   Then run this. The password goes to `curl` on standard input, so it does not show in the process list. A multi-factor account answers `202` without a token, and `curl -f` does not treat that as an error, so the last line reports an empty token.

   <!-- docs-uat: id=api-overview-get-token kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   export EMAIL=you@example.com
   ACCESS_TOKEN=$(jq -n '{email: env.EMAIL, password: env.PASSWORD}' \
     | curl -fsS -X POST "https://<your-host>/auth/login" \
         -H "Content-Type: application/json" -d @- \
     | jq -r '.access_token // empty')
   unset PASSWORD
   [ -n "$ACCESS_TOKEN" ] || echo "No token: wrong password, or a multi-factor account (see above)."
   ```

   For an account with multi-factor authentication, run the password block above, then these three in place of the second block. The first gets the pending token, which lasts 5 minutes:

   <!-- docs-uat: id=api-overview-mfa-pending kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   export EMAIL=you@example.com
   MFA_TOKEN=$(jq -n '{email: env.EMAIL, password: env.PASSWORD}' \
     | curl -fsS -X POST "https://<your-host>/auth/login" \
         -H "Content-Type: application/json" -d @- \
     | jq -r '.mfa_token // empty')
   unset PASSWORD
   export MFA_TOKEN
   [ -n "$MFA_TOKEN" ] || echo "No mfa_token: wrong password, or no second factor on this account."
   ```

   Type the code from the authenticator app. Run this line alone:

   <!-- docs-uat: id=api-overview-mfa-code kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   read -r -s -p "Code: " CODE; echo; export CODE
   ```

   Then exchange both for the access token. The password and the code are not on any command line:

   <!-- docs-uat: id=api-overview-mfa-token kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   ACCESS_TOKEN=$(jq -n '{mfa_token: env.MFA_TOKEN, code: env.CODE}' \
     | curl -fsS -X POST "https://<your-host>/auth/mfa/verify" \
         -H "Content-Type: application/json" -d @- \
     | jq -r '.access_token // empty')
   unset CODE MFA_TOKEN
   [ -n "$ACCESS_TOKEN" ] || echo "No token: wrong or expired code."
   ```

2. Read your team. `memberships` lists every team you belong to, with your role in it. Use the `team_id` of the team that owns the project.

   <!-- docs-uat: id=api-overview-get-team kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
     curl -q -K - -fsS "https://<your-host>/auth/me" | jq '.memberships'
   TEAM_ID="<team_id from the list>"
   ```

3. Find the project. `q` matches the name. The project's UUID is also in the address of its page in the portal, `/projects/<PROJECT_ID>`.

   <!-- docs-uat: id=api-overview-get-project kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
     curl -q -K - -fsS -G "https://<your-host>/v1/projects" \
     --data-urlencode "q=checkout-service" | jq '.items[] | {id, name}'
   PROJECT_ID="<id from the list>"
   ```

4. Find a scan. `POST /v1/projects/${PROJECT_ID}/scans` answers with the scan, and its `id` is the scan number; the examples that start a scan show how to keep it. For an earlier scan, list the project's scans:

   <!-- docs-uat: id=api-overview-get-scan kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-credentials -->
   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
     curl -q -K - -fsS "https://<your-host>/v1/projects/${PROJECT_ID}/scans" \
     | jq '.items[] | {id, status}'
   SCAN_ID="<id from the list>"
   ```

An [API key](../admin-guide/api-keys.md) replaces `ACCESS_TOKEN` only on the [endpoints that accept one](#api-key-endpoints).

## Errors — RFC 7807

All 4xx and 5xx responses carry `Content-Type: application/problem+json` with this shape:

```json
{
  "type":     "about:blank",
  "title":    "this API key is read-only; issue a read-write key to change anything",
  "status":   403,
  "detail":   "this API key is read-only; issue a read-write key to change anything",
  "instance": "/v1/projects/<project UUID>/scans"
}
```

Many errors, like this one, have `type` `about:blank`. Tell them apart by the status code, the `title` and the extension fields rather than by `type`. Errors that have their own kind carry a `type` under one of three prefixes: `https://docs.trustedoss.io/errors/`, `https://trustedoss.dev/problems/` or `urn:trustedoss:problem:`. A client that branches on `type` has to handle `about:blank` as the common case.

`title` and `detail` are always English, regardless of the caller's `Accept-Language` or the signed-in user's UI language preference. The backend has no i18n framework (no gettext/babel, no `Accept-Language` handling anywhere in the request path); only `apps/frontend`'s UI strings are translated. See [Server-generated output is English-only](../contributor-guide/coding-standards.md#server-generated-output-is-english-only).

Domain extensions are `snake_case` and modelled in the OpenAPI schema. Two well-known examples:

| Type | Status | Title and extension | Triggered by |
|---|---|---|---|
| `about:blank` | 422 | `Last Super Admin Protected`, `last_super_admin_protected: true` | Demoting or deactivating the last super admin. |
| `about:blank` | 503 | `Workspace Disk Full` | New scan rejected because disk is above the hard limit. |

## Pagination

**There is more than one shape.** The list endpoints did not converge on a single
contract, so read the shape off the endpoint you are calling, in the
[OpenAPI schema](#openapi-schema) or the table below, rather than assuming one.
The last column counts the endpoints with each shape in the published
[OpenAPI schema](#openapi-schema) of this release.

| Shape | Query params | Response fields | Endpoints |
|---|---|---|---|
| Offset | `limit`, `offset` | `items`, `total`, `limit`, `offset` | 9 |
| Numbered (`page_size`) | `page`, `page_size` | `items`, `total`, `page`, `page_size` | 21 |
| Numbered (`size`) | `page`, `size` | `items`, `total`, `page`, `size` | 6 |
| Cursor | `limit`, `cursor` | `items`, `next_cursor` | 9 |
| Limit only | `limit` | `items` | 3 |

The cursor shape is used by the security results, exceptions, security check runs,
held-finding, source match, background task run, notification delivery and download
history lists. Send the `next_cursor` of one response as `cursor` of the
next request, and stop when it is `null`. The files of a source match take `limit` and
`offset` but answer with `files` and `total`.

Defaults and maxima vary within each shape as well, so do not hard-code them:

| Shape | Page size default | Maximum |
|---|---|---|
| Offset | `50`, except `100` on the files of a source match | `200` on the inventory endpoints, `500` on the per-project ones |
| Numbered (`page_size`) | `50`, except `20` on `/v1/notifications` | `200` |
| Numbered (`size`) | `20`, except `25` on search and `100` on the source tree | `100`, except `500` on the source tree |
| Cursor | `50` | `100`, except `200` on the held findings and the source match |

`page` is 1-based and capped. `offset` is a 0-based row count with no upper bound. A
`page` request past the cap is rejected rather than silently clamped.

`sort` is separate from pagination and is accepted by the component, license,
obligation, vulnerability, compliance and inventory lists, plus their CSV
exports. It takes one field name, and `order` (`asc` or `desc`) sets the
direction, for example `?sort=severity&order=desc`. The permitted fields are
per-endpoint, and any other value answers `422`. The security results list also
takes `sort`, with a fixed direction for each value and no `order`.

Response envelope, offset shape:

```json
{
  "items": [ … ],
  "total": 1273,
  "limit": 50,
  "offset": 0
}
```

Numbered shape. The response field is `page_size` for the `page` / `page_size`
endpoints and `size` for the `page` / `size` endpoints (for example
`GET /v1/projects` and `GET /v1/scans`):

```json
{
  "items": [ … ],
  "total": 1273,
  "page": 1,
  "page_size": 50
}
```

### Why several, and what happens next {#pagination-convergence}

They accumulated. Nothing forced a new endpoint to match an existing one, and
each was locally reasonable when written. That is a defect, not a design: a
client library or an export script needs a branch per shape, which is the cost
this section exists to make visible rather than to excuse.

New endpoints use one shared schema, so no further shape is added. The
existing endpoints are left alone deliberately. BomLens Portal is pre-1.0 and
[`SECURITY.md`](https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md)
says a minor release may change the HTTP API; converging them is a breaking
change that belongs at 1.0.0, where callers expect one, rather than spread
across minors as a series of smaller surprises. Adding a compatibility layer
that accepts both spellings was considered and rejected: it would promise more
stability than the project currently offers, and leave two code paths to keep
correct in the meantime. The convergence is tracked on the
[roadmap](https://github.com/bomlens/bomlens-portal/blob/main/ROADMAP.md).

## Batch endpoints

Onboarding an organization means creating a project per repository. Two
endpoints take a list so that does not become three hundred HTTP calls:

| Endpoint | Body | Creates |
|---|---|---|
| `POST /v1/projects:batch` | `{"projects": [ … ]}`, each entry the body `POST /v1/projects` takes | Projects |
| `POST /v1/scans:batch` | `{"project_ids": [ … ], "ref": "main"}` | One scan per project |

At most 200 rows per request. Rows are processed in order and independently: a
row that fails does not undo the rows before it, and the rows after it still
run. That is deliberate, and it is what makes a re-run safe.

### Reading the result

```json
{
  "all_succeeded": false,
  "total": 200,
  "created": 187,
  "already_existed": 8,
  "failed": 5,
  "failed_by_status": { "forbidden": 4, "rate_limited": 1 },
  "rows": [ { "index": 0, "status": "created", "project_id": "…" } ]
}
```

**Check the status code or `all_succeeded`, not the rows.** The endpoint
answers `201` when every row succeeded and `207 Multi-Status` when any did
not, so a script can branch on the status line alone. `200` is deliberately not
used for a partial failure: client libraries treat it as success, and a batch
that half-failed would be recorded as having worked.

Each row carries one of five statuses:

| Status | Counts as | Meaning | What to do |
|---|---|---|---|
| `created` | success | The project or scan was created. | Nothing. |
| `already_exists` | success | It was already there. For scans, one is already queued or running. | Nothing. This is the normal result of a re-run. |
| `forbidden` | failure | The caller is not a member of the target team. | Get access, then send those rows again. |
| `invalid` | failure | The row was rejected for another reason; `detail` says which. | Fix the row. |
| `rate_limited` | failure | The team's concurrent-scan cap was reached. `retry_after_seconds` estimates the wait. | Send the remaining rows again later. |

`already_exists` counts as success on purpose. Re-running a batch is how an
interrupted onboarding is finished, and on the second run most rows already
exist; counting those as failures would make every re-run report failure. A
re-run that changes nothing returns `created: 0` with `already_existed` equal
to `total`, which is how a caller knows the earlier run completed. Existing
rows carry their `project_id`, so a caller that lost the first response can
recover the ids.

### Scans and the concurrency cap

`POST /v1/scans:batch` does not bypass the per-team concurrent-scan cap, and is
not meant to: the cap protects the shared worker pool. The cap is re-counted
against the team's live active-scan total for every row, so a batch starts
scans up to the cap and reports the remainder as `rate_limited`. Queueing past
the cap would move the load rather than shed it, so the remainder is refused
rather than held; send it again once the earlier scans finish.

## Surface map

A selection of the backend's paths, as they are called on the portal's address. Redoc has the complete list:

```
POST   /auth/register                        anonymous
POST   /auth/login                           anonymous, bearer issue
POST   /auth/refresh                         anonymous, rotation
POST   /auth/logout
POST   /auth/forgot-password                 anonymous
POST   /auth/reset-password                  anonymous
GET    /auth/oauth/{provider}/authorize      anonymous
GET    /auth/oauth/{provider}/callback       anonymous

GET    /auth/me                              current user info (auth router)
GET    /v1/users/me/notification-prefs
PUT    /v1/users/me/notification-prefs
GET    /v1/users/me/oauth-identities
DELETE /v1/users/me/oauth-identities/{identity_id}   # gates last-OAuth + has-password
                                                     # 409 → urn:trustedoss:problem:oauth_unlink_blocks_login

GET    /v1/projects                          list (team-scoped); ?gate=blocked, ?kev_due=1, ?stale=1
                                             keep one action-queue bucket, before paging
GET    /v1/projects/export.csv               same rows as the list, unpaginated (D9)
POST   /v1/projects
GET    /v1/projects/{id}
PATCH  /v1/projects/{id}
DELETE /v1/projects/{id}
GET    /v1/projects/{id}/sbom?format=…
GET    /v1/projects/{id}/vex?format=…       openvex | cyclonedx; VEX from finding triage (?release=, ?scan_id=)
POST   /v1/projects/{id}/vex/import         consume a VEX doc (group_admin); multipart upload
GET    /v1/projects/{id}/notice
GET    /v1/projects/{id}/components
GET    /v1/projects/{id}/scans
POST   /v1/projects/{id}/scans               202 Accepted; queues a Celery task
GET    /v1/projects/{id}/vulnerabilities
GET    /v1/projects/{id}/licenses
GET    /v1/projects/{id}/licenses/export.csv  same rows as the list, unpaginated (D9)
GET    /v1/projects/{id}/obligations
GET    /v1/projects/{id}/obligations/{obligation_id}
PUT    /v1/projects/{id}/obligations/{obligation_id}/fulfilment   # If-Match optional
DELETE /v1/projects/{id}/obligations/{obligation_id}/fulfilment
GET    /v1/projects/{id}/obligation-fulfilments
GET    /v1/projects/{id}/gate-result          ?commit_sha= and checks[] with GATE_CHECKS_ENABLED
POST   /v1/projects/{id}/gate-verdicts        stores and posts a commit status, with GATE_VERDICTS_ENABLED
GET    /v1/projects/{id}/gate-verdicts        stored verdicts, newest first, with GATE_VERDICTS_ENABLED
GET    /v1/projects/{id}/gate-verdicts/{vid}  one stored verdict
POST   /v1/projects/{id}/gate-verdicts/{vid}/clear-refs  empties the refs of the commit and judges it again

GET    /v1/gate-policies/teams/{team_id}     returns ETag
PUT    /v1/gate-policies/teams/{team_id}     # If-Match / If-None-Match optional, 409 on mismatch
DELETE /v1/gate-policies/teams/{team_id}
PUT    /v1/gate-policies/org/{organization_id}   super_admin only; same preconditions
GET    /v1/gate-policies/effective/{project_id}

GET    /v1/scans                             list
GET    /v1/scans/{id}
POST   /v1/scans/{id}/post-pr-comment
POST   /v1/scans/{id}/cancel                 developer+ of the scan's own team

GET    /v1/components/{component_id}         optional ?project_id=, ?scan_id=

GET    /v1/license_findings/{finding_id}

GET    /v1/vulnerability_findings/{finding_id}
PATCH  /v1/vulnerability_findings/{finding_id}/status   # VEX state, optional `if_match` in the body

GET    /v1/approvals
GET    /v1/approvals/{id}
POST   /v1/approvals
PATCH  /v1/approvals/{id}/transition         # If-Match required
DELETE /v1/approvals/{id}

GET    /metrics                                       off by default; 404 when off or on a wrong token
GET    /v1/notification-rules/org/{organization_id}   who else hears, deployment-wide
POST   /v1/notification-rules/org/{organization_id}   super_admin only
GET    /v1/notification-rules/teams/{team_id}         includes the organization's own
POST   /v1/notification-rules/teams/{team_id}         group_admin
DELETE /v1/notification-rules/{rule_id}
GET    /v1/notifications
GET    /v1/notifications/unread-count
PATCH  /v1/notifications/read-all
PATCH  /v1/notifications/{id}/read

GET    /v1/api-keys
POST   /v1/api-keys
DELETE /v1/api-keys/{id}                     revoke

POST   /v1/webhooks/github                   anonymous, HMAC
POST   /v1/webhooks/gitlab                   anonymous, token

# /v1/admin/** — super_admin only (404-existence-hide for non-admins)
GET    /v1/admin/users
GET    /v1/admin/users/{id}
PATCH  /v1/admin/users/{id}/role
PATCH  /v1/admin/users/{id}/deactivate
PATCH  /v1/admin/users/{id}/activate
POST   /v1/admin/users/{id}/password-reset
POST   /v1/admin/users/{id}/clear-mfa
GET    /v1/admin/users/{id}/sessions         sign-ins that have not expired
POST   /v1/admin/users/{id}/sessions/revoke  sign out everywhere
GET    /v1/admin/teams
POST   /v1/admin/teams
GET    /v1/admin/teams/{id}
PATCH  /v1/admin/teams/{id}
DELETE /v1/admin/teams/{id}
POST   /v1/admin/teams/{id}/members
DELETE /v1/admin/teams/{id}/members/{user_id}
GET    /v1/admin/scans                       global queue
POST   /v1/admin/scans/{scan_id}/cancel      cancel a scan of any team
GET    /v1/admin/audit                       query the audit log
GET    /v1/admin/audit/export.csv            streaming CSV
GET    /v1/admin/health                      component liveness
GET    /v1/admin/database                    connections, long transactions, lock waits, tables
GET    /v1/admin/disk
GET    /v1/admin/diagnostics                 diagnostics file (JSON attachment)
GET    /v1/admin/sign-in-failures            failed sign-ins by period, address, account
GET    /v1/admin/backup                      list backups
POST   /v1/admin/backup                      trigger a manual backup
GET    /v1/admin/backup/{name}/download
POST   /v1/admin/backup/restore              upload + restore (typing-gated)
DELETE /v1/admin/backup/{name}
```

The full schema (request bodies, response shapes, validation rules) is in the [API reference](pathname:///reference/api).

Role names in this reference follow the portal's screens. Team Admin is the role value `group_admin` in API requests and responses, and Super Admin is `super_admin`.

### Optimistic concurrency

Two stateful endpoints guard against concurrent edits, and they do it differently.

- `PATCH /v1/approvals/{id}/transition` requires the `If-Match` request header carrying the row's current `version` integer. A missing or unparseable header returns `400`. A mismatch returns `412 Precondition Failed` with a Problem Details body; the current version appears only in the `detail` sentence.
- `PATCH /v1/vulnerability_findings/{finding_id}/status` does not read the `If-Match` header. It takes an optional `if_match` field in the JSON body, the `updated_at` timestamp of the finding as you last read it. When the stored `updated_at` differs, the request returns `409 Conflict`. When the field is omitted, the update goes through without a check and overwrites a concurrent change, so send it whenever more than one person can triage the same finding. A header alone gives no protection.

Build gate policies use an optional precondition instead, described in the next section.

### Build gate policies {#gate-policies}

A team's own build gate policy lives at `/v1/gate-policies/teams/{team_id}`, and the organization default at `/v1/gate-policies/org/{organization_id}`. A PUT replaces the whole row: a field you leave out is stored as `null`, which means the team stops overriding it. To change one field, read the row, change that field, and send every field back, including `name`.

`GET /v1/gate-policies/teams/{team_id}` and every successful PUT return an `ETag` header. Send it back as `If-Match` on the next PUT so that a save made by somebody else in between is not overwritten. When you read "no row yet", send `If-None-Match: *` instead, which creates the row only if nobody created it meanwhile. Both headers are optional. A PUT without either header replaces the row unconditionally, as it did before these headers were supported.

When the organization holds policy changes for approval (`policy_change_approval`), a PUT or DELETE that weakens the gate answers `202` with a change request instead of changing the row; see [gate policies, not applicable declarations and baseline keys](check-policies-api.md#other-writes).

| Request | Answer | Problem `type` |
|---|---|---|
| PUT, no precondition header | `200`, row replaced | |
| PUT, `If-Match` equal to the current `ETag` | `200`, row replaced, new `ETag` | |
| PUT, `If-Match` that no longer matches (another save, the row was deleted, or the value is malformed) | `409` | `https://docs.trustedoss.io/errors/gate-policy-conflict` |
| PUT, `If-None-Match: *` when a row already exists | `409` | `https://docs.trustedoss.io/errors/gate-policy-conflict` |
| GET, team you can see that has no row of its own | `404` | `https://docs.trustedoss.io/errors/gate-policy-not-set` |
| DELETE, team you administer that has no row of its own | `404` | `https://docs.trustedoss.io/errors/gate-policy-not-set` |
| GET, PUT or DELETE, team that does not exist | `404` | `about:blank` |
| GET, team you cannot see | `404` | `about:blank` |
| PUT or DELETE, existing team you do not administer | `403` | `about:blank` |

Only the `gate-policy-not-set` 404 means the team follows its organization. Treat any other 404 as a wrong or inaccessible team id, not as an empty policy. The `403` and `404` answers always come before the `409`, so a stale tag tells a caller nothing about a team it may not edit. On a `409`, read the policy again, reapply your change, and save with the new `ETag`. The policy editor in the portal does this for you: it shows a message that somebody else saved first and offers to reload.

## WebSockets

The portal exposes one WebSocket endpoint:

```
WSS  /ws/scans/{scan_id}
```

The full address is `wss://<your-portal>/ws/scans/{scan_id}`.

Authentication is handled by the **first message** the client sends, not by query string or headers:

```json
{ "type": "auth", "token": "<JWT access token>" }
```

A client that is not a browser, such as a command-line tool or a server program, must also send an `Origin` header whose value is in `CORS_ALLOWED_ORIGINS`. Outside a development environment a handshake without `Origin` is refused with HTTP `403`, the same answer an origin that is not in the list gets.

The gateway closes the connection with code `1008` / reason `auth_timeout` if the first frame does not arrive within `WEBSOCKET_AUTH_TIMEOUT_SECONDS` (default 1.0 s).

Reconnect with exponential backoff. Each reconnect receives one initial-sync frame from the current scan row before live events flow.

### Server frames

Two kinds of frame travel down this one socket, told apart by `type`.

**Progress** says where the pipeline is:

```json
{ "type": "progress", "percent": 70, "step": "scancode", "ts": "2026-05-10T12:34:56Z" }
```

A frame with no `type` at all is a progress frame. The discriminator was added after the envelope shipped, so clients written against `{percent, step, ts}` keep working.

**Log** carries one line of a scan tool's output:

```json
{ "type": "log", "stage": "scancode", "stream": "stderr", "line": "ERROR: no license detected in LICENSE.txt", "ts": "2026-05-10T12:34:56Z" }
```

`stage` names the pipeline step that produced the line, drawn from the same vocabulary as a progress frame's `step` (`cdxgen`, `scancode`, `scanoss`, `trivy`, …). `stream` is `stdout` or `stderr`, and nothing else: the publisher normalises any other value to `stdout`. It is what lets a client tint or filter a tool's error output without parsing the text.

Two limits shape what arrives. A line longer than `SCAN_LOG_LINE_MAX_LEN` (default 2000) is truncated, and once a scan has published `SCAN_LOG_MAX_LINES_PER_SCAN` lines (default 20000, shared across all its stages) no further log frames are sent. A client should not read the end of the log stream as the end of the scan; progress frames keep coming either way.

Treat an unrecognised `type` as a frame to skip rather than a protocol error. The portal's own client drops any frame it cannot read as one of these two shapes and leaves the socket open, which is what lets a new frame type ship without breaking older clients.

### Close codes

Every close the server sends, and what it means. The source is `apps/backend/api/v1/ws.py`, the only place the endpoint closes.

| Code | Reason | Cause |
|---|---|---|
| 1001 | `newer_connection` | Per-user connection cap (`WEBSOCKET_MAX_CONNECTIONS_PER_USER`, default 8) exceeded; the oldest socket is evicted. The count is kept in a Redis-backed registry shared by every backend process, so it is exact regardless of worker or pod count, the pre-W4 per-process count, and the "which worker a socket lands on decides" behavior it produced, are gone. One open scan page holds two connections, so a second tab can still evict a first tab's socket once the two tabs' four connections push the same user over the cap; it just no longer depends on luck. |
| 1008 | `auth_timeout` | No first frame within `WEBSOCKET_AUTH_TIMEOUT_SECONDS`. |
| 1008 | `auth_invalid` | The token did not decode, was not an access token, or its subject is not a user id. |
| 1008 | `auth_inactive` | The account is deactivated or gone, or the token was issued before the account's sessions were ended. |
| 1008 | `session_ended` | The sign-in ended while the connection was open: the account was deactivated or signed out everywhere, its password changed, or its second factor was cleared by an administrator. The server checks every 30 seconds, also while messages keep arriving. An access token that merely expires does not close the connection. |
| 1008 | `origin_rejected` | The `Origin` header is not in `CORS_ALLOWED_ORIGINS`. See the caveat below: a client never observes this code. |
| 1011 | `internal` | An error inside the event forward loop. The ASGI server also closes with 1011 and reason `keepalive ping timeout` when a client stops answering pings, so this code has two producers. |
| 4400 | `bad_message` | The first frame was not a valid `auth` message. |
| 4403 | `forbidden` | The caller is not in the team that owns the scan. Checked on connecting and every 30 seconds after that, so it also closes the open connection of somebody who has left the team. |
| 4404 | `scan_not_found` | The id in the URL is not a UUID, **or** no such scan exists. Both close the same way. A scan deleted while the connection is open closes it within 30 seconds. |
| 4429 | `capacity_at_limit` | Global connection cap (`WEBSOCKET_MAX_CONNECTIONS_GLOBAL`, default 500) reached. The new connection is refused outright; no existing connection (this user's or anyone else's) is evicted to make room for it. Deliberately not 1008, the client treats 1008 as an expired session and signs the reader out unless it can renew it, which would be wrong for a capacity refusal. |

After 1008, a client can renew its session once and connect again with the new token. If the renewal is refused, the person has to sign in.

Two things a client cannot learn from that table alone:

- **`origin_rejected` never reaches the client as 1008.** It is sent before the handshake is accepted, which the ASGI server turns into an HTTP 403 on the upgrade. The browser reports a close code of `1006` with an empty reason, indistinguishable from a network failure.
- **`1006` is not in the table because the server never sends it.** Browsers synthesise it whenever no close frame arrived: a dropped connection, a sleeping machine, a proxy idle timeout, or the origin rejection above. Client copy for 1006 should describe a connection that failed, not a decision the server made.

The endpoint sends no `1000`. A client that observes one closed the socket itself.

## OpenAPI download {#openapi-schema}

<!-- docs-uat: id=api-overview-openapi-download kind=shell ctx=host tier=manual waiver=downloads-the-published-schema -->
```bash
curl -sS https://bomlens.github.io/bomlens-portal/openapi.json > openapi.json
```

The schema is regenerated at startup. From 0.31.1, its `info.version` is the version the image was built as (`TRUSTEDOSS_VERSION`; `unknown` in a development build). The downloaded file names the latest release. Pin against a release tag if you generate clients (`openapi-generator-cli`, `openapi-typescript`).

## Rate limits

- Login (`/auth/login`): IP-keyed 5/minute. 429 with `Retry-After: 60`.
- Forgot password (`/auth/forgot-password`): IP-keyed 5/minute (configurable via `PASSWORD_RESET_RATE_LIMIT`). Every accepted request is answered with the same `204` before it is handled, with the per-address interval as `Retry-After`.
- Admin password reset (`/v1/admin/users/{id}/password-reset`), from 0.31.1: the same per-address interval, answered as `429` with `Retry-After`. The other refusals are `409` (deactivated account, or external sign-in with no password) and `503` (email not configured, or the queue unreachable). `204` means the email was queued. The `reason` field names the case.

The limits an integration meets first are these. They apply per key or per user unless noted, and each is read from the environment variable named in the table, except the row marked fixed:

| Limit | Default | Variable |
|---|---|---|
| Starting a scan | `20/minute` | `SCAN_TRIGGER_RATE_LIMIT` |
| Concurrent scans per team (`429`, type `urn:trustedoss:problem:concurrent_scan_limit`) | `10` | `SCAN_CONCURRENCY_CAP_PER_TEAM` |
| Reads on the polled endpoints, and `GET /v1/projects` with `gate`, `kev_due` or `stale` | `60/minute` | `API_READ_RATE_LIMIT` |
| Search | `20/minute` | `SEARCH_RATE_LIMIT` |
| CSV export | `5/minute` | `CSV_EXPORT_RATE_LIMIT` |
| Webhook receivers, per source IP | `120/minute` | `WEBHOOK_RATE_LIMIT` |
| Changing a security finding | `30/minute` | `SECURITY_FINDING_MUTATION_RATE_LIMIT` |
| Gate verdicts | `60/minute` | `GATE_VERDICT_RATE_LIMIT` |
| SARIF upload and deployment report | `60/minute`, each counted on its own | fixed |

A refused request answers `429` with `Retry-After`.

:::note
`Idempotency-Key` request handling and `X-RateLimit-*` response headers are on the roadmap and are not implemented in this release.
:::

## Cancelling scans

A user with the `developer` role or higher cancels a queued or running scan of their own team with `POST /v1/scans/{scan_id}/cancel`. A scan of another team answers `404`. A super admin cancels the scan of any team with `POST /v1/admin/scans/{scan_id}/cancel`.

## Observability

Set `X-Request-ID` on outbound calls; the portal echoes it in the response and logs it on every line for that request. Use 1 to 64 printable ASCII characters; any other value is replaced with a new one. Without the header, the portal generates a UUID and returns it.

## Versioning

The path includes `/v1`. From 1.0.0, breaking changes go to `/v2`. Until then a minor release may change the HTTP API, as [`SECURITY.md`](https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md) says. Within `/v1`:

- New optional fields on responses are not breaking.
- New required fields on requests are gated behind a new endpoint or behind a feature header.

## See also

- [SARIF upload API](./sarif-upload-api.md)
- **[API reference (Redoc)](pathname:///reference/api)** — full endpoint-by-endpoint schema, hosted with the docs.
- [Architecture](./architecture.md)
- [API keys](../admin-guide/api-keys.md)
- [Webhooks](../ci-integration/webhooks.md)
