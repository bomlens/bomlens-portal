---
id: api-keys
title: API keys
description: Issue, scope, and rotate API keys for service accounts and CI integrations in BomLens Portal.
sidebar_label: API keys
---

# API keys

API keys are credentials for **non-interactive** clients — CI runners, webhooks, scripts, and the GitHub Action. They authenticate machine-to-machine traffic without consuming a user's JWT session.

:::note Audience
`developer` (issues project-scoped keys for their own team's projects), `group_admin` (adds team-scoped keys) and `super_admin` (adds org-scoped keys).
:::

## Manage with the /integrations UI

Most users issue and revoke their own keys from the [Integrations page](../user-guide/integrations.md). The `/integrations` UI:

- Lists every key the signed-in user is permitted to manage.
- Opens a one-time reveal modal on **Create key**, with a copy-to-clipboard button and a hard warning that the full key is shown only once.
- Offers per-row **Revoke** with a confirmation dialog; a revoked key is refused from its next request.

![/integrations — API keys section that admins use to mint and revoke keys](/img/screenshots/user-integrations-keys.png)

The Create dialog is one surface for every role. Its scope dropdown lists only the scopes the signed-in user may issue, so a developer sees `project` on its own and a super-admin sees all three:

![/integrations — Create API key dialog with label and scope inputs](/img/screenshots/user-integrations-key-create.png)

This page covers the **server-side mechanics** — key shape, hashing, scope semantics, audit log, and rotation strategy. Users who only need to wire a key into CI can stop at the [Integrations user guide](../user-guide/integrations.md).

## Key shape

```
tos_<8-char-prefix>_<32-char-secret>
```

Example: `tos_a1b2c3d4_eaff8b91d36c5e0a2f1c4d7e8a9b0c2d`.

- **`tos_`** — fixed prefix.
- **`<8-char-prefix>`** — random, **public**. Used for lookup and as a display label. Visible in the audit log.
- **`<32-char-secret>`**: random, private. Stored only as an HMAC-SHA256 digest on the server, computed with the server secret `API_KEY_HMAC_SECRET`. The full key is shown to the operator once, at creation, and never again.

Lookups are constant-time across the prefix, and the digest comparison is constant-time to defeat timing attacks. Changing `API_KEY_HMAC_SECRET` invalidates every existing key, so treat it like `SECRET_KEY` (see [Environment variables](../reference/env-variables.md)).

## Service accounts {#service-accounts}

A service account is a non-person identity that owns keys, so a pipeline keeps working when the person who created it leaves. A direct Team Admin of the team (or a super admin) creates it and issues its keys. See [Integrations: service accounts](../user-guide/integrations.md#service-accounts) for the steps.

## Scope model

Each key carries a single **resource scope** that determines the authorization boundary:

- **`org`**: acts org-wide, wherever the issuing user may.
- **`team`**: acts on behalf of a specific team. With the permission cascade on (the default; see [Nested groups](./users-and-teams.md#nested-groups)), this also reaches every subgroup nested under that team, the same reach a direct membership there would have. Calls outside that reach are refused.
- **`project`**: bound to a specific project. Calls outside that project are refused.

The refusal is `403` when triggering a scan, uploading an SBOM or reading a scan, and `404`, the same answer as for a project that does not exist, on the other [endpoints that accept a key](../reference/api-overview.md#api-key-endpoints).

Who can issue each scope:

| Scope    | Who can issue       |
|----------|---------------------|
| `org`    | super-admin only    |
| `team`   | super-admin, team-admin |
| `project`| super-admin, team-admin, developer (within their team's projects) |

The key inherits the role of the issuing user at request time, narrowed by its own **permission breadth** (below).

A `team` or `project` key issued by a super-admin does not carry super-admin rights. Inside its scope, the team and its subgroups or the one project, a read-write key acts as a Team Admin and a read-only key as a viewer, whether or not the super-admin is a member of that team. Outside its scope it can do nothing. For a pipeline that works across teams, issue one key per team or project, or an `org` key.

This follows what the issuer is at the time of the request. When someone becomes a super-admin, the `team` and `project` keys they issued before also act as a Team Admin (read-only: a viewer) inside their scope.

A [deployment record](../reference/deployment-records-api.md) names a service, and a key sees the services a member of its team sees. For a service that a parent group owns, use a `team` key of that group or an `org` key; a key of a subgroup or of a project in it gets **404**.

There is no finer-grained "effective role" or per-action allow-list in this release. Permission checks fall through to the same RBAC code path as a JWT-authenticated request.

### Permission breadth

Each key is also either read-only (the default) or read-write. A read-only key is refused every request that changes something, including triggering a scan, so a pipeline that only polls results cannot start one. Breadth only narrows over a key's life, so a read-write key can become read-only but not the reverse (issue a new key instead). Pick read-write only when the caller genuinely needs to write; most CI scan triggers do, while a pipeline that only reads a prior scan's gate result does not.

Keys support an optional expiry (TTL). Pass `expires_in_days` (1-1825) when issuing and the key stops authenticating after that many days, so a leaked CI key (pipeline log, forked-PR runner) lapses on its own instead of living until manual revocation. Omit it for a non-expiring key (the legacy default). CI keys should set a TTL and rotate. A fine-grained `allowed_actions` taxonomy (`scan:trigger`, `scan:read`, `report:download`, and so on) narrower than the read-only/read-write split above is still on the roadmap.

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

<!-- docs-uat: id=apikeys-create-ttl kind=shell ctx=host tier=manual waiver=example-host-and-jwt-placeholder -->
```bash
curl -sS -X POST "https://<your-host>/v1/api-keys" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" -H "Content-Type: application/json" \
  -d '{"name": "ci-key", "scope": "project", "project_id": "<uuid>", "permission_breadth": "read_write", "expires_in_days": 90}'
```

## Issuing a key

### From the Integrations page

1. Open **/integrations** (top-level sidebar entry, available to every signed-in user).
2. Scroll to the **API keys** section.
3. Click **Create API key**. The button is absent only for a user who belongs to no team, since no scope is open to them.
4. Fill in:
   - **Name** (e.g. `github-action-checkout-service`)
   - **Scope**: `project` (default); `team` also appears if you administer a team
   - **Project**: required when scope is `project`; pick it by name from the list (type to search). **Team** when scope is `team`
   - **What this key may do**: Read only (the default, recommended) or Read and write; pick read-write for a key that will trigger scans
   - **Expiration**: **Never expires** (the default), or a 30 / 90 / 180 / 365-day preset, submitted as `expires_in_days`
5. **Create key**.

The full key is shown **once** in a modal. Copy it and store it in your CI's secret store (GitHub secrets, GitLab CI variables, Jenkins credentials). After you close the modal, only the prefix is visible from the UI; the full key is unrecoverable.

### As a super-admin

The same flow at **/integrations**, with the additional option to set the scope to `org` for keys that cross team boundaries (rare — most CI integrations should stay at `team` or `project` scope).

## Using an API key

Pass the key in the `Authorization` header as a Bearer token. Only the
[endpoints that accept an API key](../reference/api-overview.md#api-key-endpoints)
take one; the rest answer `401` and need a user's access token.

<!-- docs-uat: id=apikeys-use-curl kind=shell ctx=host tier=nightly waiver=example-host-and-placeholder-bearer-token -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -sS \
  https://<your-host>/v1/projects/<project-id>/gate-result
```

Use the key's last-used timestamp to trace activity.

## Rotation

### Why rotate

- **Compromise** — the key was committed to a public repo, or a CI runner was breached. **Revoke immediately.**
- **Personnel change** — the team admin who issued the key is leaving. Issue a fresh key, swap CI secrets, then revoke the old one.
- **Policy** — quarterly rotation as a defence-in-depth measure.

### How to rotate without downtime

1. **Issue a new key** with the same scope.
2. **Update CI secrets** to the new key.
3. **Wait** for one CI cycle to confirm the new key works.
4. **Revoke** the old key.

The old key is rejected from its next request after revocation; nothing caches the result.

## Revocation

1. **/integrations → API keys** → key row → **Revoke**.
2. Confirm.

Revocation is immediate and irreversible. To bring a key back, issue a new one.

## Listing keys

The UI shows: label, prefix, scope (`org` / `team` / `project`), permission breadth (read-only / read-write), creator, created timestamp, last-used timestamp, expiry (`expires_at`, null when non-expiring), and revocation status. There is no way to recover the secret of an existing key, by design. A last-used IP column and the finer-grained `allowed_actions` taxonomy above are on the roadmap.

The last-used timestamp is rounded to the nearest `API_KEY_LAST_USED_AT_UPDATE_INTERVAL_SECONDS` (15 minutes by default). Authentication no longer stamps the exact instant of every request: it means "used at some point within that interval," not "used at this exact second." A key polled dozens of times by one CI run over 20 minutes shows one or two timestamp updates, not one per poll. This is enough resolution to answer "is this key still in use," which is what the column is for; it is not a per-request audit trail, so use the structured backend logs (`api_key.auth_failed` / the domain audit rows a key's requests create) for that.

## Finding unused keys {#unused-keys}

<!-- docs-uat: id=apikeys-unused-api kind=api auth=admin url=/v1/api-keys?unused_days=90 expect=status:200 tier=nightly -->
The **Last used** filter on **/integrations** lists keys not used for 30, 90 or 180 days or more. The same list is `GET /v1/api-keys?unused_days=90`; `unused_days` takes 1 to 3650.

A key is listed when it was last used longer ago than that, or when it has never been used and was issued longer ago than that. Revoked and expired keys cannot be used any more, so they are left out, also when `include_revoked=true` is sent with it. A key whose issuer is deactivated no longer works either, but it is listed: a request presenting it is refused and still updates its last-used time, which takes it off the list. You see the same keys as without the filter, narrowed. The last-used time is stamped at intervals, as described above, which does not matter at a scale of days.

A key used less often than the period you chose is listed too. Check with its **Creator** before you revoke it. Nothing is revoked automatically.

## Audit log

Key lifecycle events log:

- `target_table=api_keys&action=create` — emitted by the ORM listener when a key row is inserted (actor, target prefix, scope).
- `api_key.revoked` — emitted by the API key service as a **structlog event only** on explicit revocation (actor, target prefix). It does **not** create an `audit_logs` row in this release. The ORM listener still records the underlying `api_keys.update` row when `revoked_at` flips, so the revocation is captured on the audit table — under `target_table=api_keys&action=update` rather than under the structlog event name.

Per-request audit rows are not emitted for API-key authentication in this release (an `api_key.use` event is on the roadmap). Audit rows that are produced by an API-key request still carry the resulting domain action (e.g. `target_table=scans&action=create`); the API key's prefix is captured by structured logs on the request, but the audit row's `actor_user_id` is the issuing user, not the key.

## Webhook secrets vs. API keys

These are not interchangeable. The portal distinguishes:

- **API keys** — outbound from a CI client to the portal API.
- **Webhook secrets** — used to verify inbound HMAC signatures on webhooks (GitHub `X-Hub-Signature-256`, GitLab `X-Gitlab-Token`).

See [Webhooks](../ci-integration/webhooks.md) for the webhook flow.

## Verify it worked

After issuing a key:

<!-- docs-uat: id=apikeys-verify-curl kind=manual tier=manual -->
1. `printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" | curl -q -K - -sS .../v1/projects/<project-id>/gate-result` returns 200 with the gate result.
<!-- docs-uat: id=apikeys-verify-audit-row kind=manual tier=manual -->
2. The audit log records a `target_table=api_keys&action=create` row with the prefix. Filter on it on `/admin/audit` (see [Audit log → Filters](./audit-log.md#filters)), or check with SQL:

   ```sql
   SELECT * FROM audit_logs
    WHERE target_table = 'api_keys'
      AND action = 'create'
      AND created_at > now() - interval '1 hour'
    ORDER BY created_at DESC;
   ```

<!-- docs-uat: id=apikeys-verify-ci-build kind=manual tier=manual -->
3. The CI build that consumes the key passes its first run.

## Troubleshooting

### 401 with a freshly created key

The two most common causes:

- The key value is malformed. Leading and trailing whitespace around the bearer value is stripped before authentication, so accidental surrounding whitespace is tolerated — but whitespace *inside* the key breaks it. Re-paste from the original modal: keys are exactly `tos_` + 8 + `_` + 32 chars.
- The portal distinguishes the two failure modes:
  - **401** = credential problem (no header, malformed Bearer, unknown
    prefix, signature mismatch, revoked, expired), or an endpoint that
    does not accept API keys.
  - **403** = credential is valid, but the key is read-only, its scope does
    not cover the resource, or its issuer's role is too low. Some endpoints
    answer **404** for a resource outside the scope.

### "Key prefix exists but secret does not match"

Someone tried to brute-force the secret, or a malformed key was sent. The portal logs every miss as an `api_key.auth_failed` event (with the key `key_prefix`, never the secret) in the structured backend log. Brute-force detection (a Slack alert when a single key crosses N misses per minute) is on the roadmap; until then, periodically grep the backend logs for repeated `api_key.auth_failed` lines:

<!-- docs-uat: id=apikeys-secret-mismatch-grep kind=shell ctx=host tier=nightly waiver=production-compose-log-grep-diagnostic -->
```bash
docker-compose -f docker-compose.yml logs --tail=2000 backend \
  | grep api_key.auth_failed | sort | uniq -c | sort -rn | head
```

If you see a single prefix repeating, revoke and rotate immediately.

### Key works locally but not from CI

Confirm:

- The CI secret is set on the right environment / branch.
- The runner's outbound IP is not blocked by your portal firewall (some installs whitelist office IPs only).
- The `Authorization` header is preserved through any reverse proxy your CI traffic transits.

## Roadmap

The following capabilities are referenced in early docs but are **not** shipped in this release:

- Per-key role override (`effective_role`) and a granular `allowed_actions` taxonomy (`scan:trigger`, `scan:read`, `report:download`, `webhook:receive`, `*`). Today the role follows the issuing user, as described under [Scope model](#scope-model).
- A free-form expiry value in the **Create API key** form. The form offers Never plus the 30 / 90 / 180 / 365-day presets; any other TTL inside the API's 1 to 1825 day range has to be issued through `expires_in_days` directly.
- Per-request `api_key.use` audit event with `actor_kind = api_key`. Today key lifecycle (the ORM-listener insert and the explicit `api_key.revoked` action) is audited but per-request use is captured only in structured logs.
- `last_used_ip` column in the listing.
- Brute-force secret-mismatch alerting (Slack notification when a single key crosses 5 misses / 60 s).

## See also

- [GitHub Actions](../ci-integration/github-actions.md)
- [GitLab CI](../ci-integration/gitlab-ci.md)
- [Webhooks](../ci-integration/webhooks.md)
- [Audit log](./audit-log.md)
- [Hardening](./hardening.md) - where API key issuance fits into a broader production checklist.
