---
id: audit-log
title: Audit log
description: Read, filter, and export the append-only audit log of data changes in BomLens Portal.
sidebar_label: Audit log
---

# Audit log

Changes to the portal's data are recorded in an **append-only** audit log, one entry for each changed row; [What gets logged](#what-gets-logged) lists the exceptions. The log is the source of truth for "who did what, when, and to what"; it is the first place to look when investigating an incident or fulfilling a compliance request.

The `/admin/audit` page shows the toolbar and the row table over the live data. The toolbar holds the actor filter and the diff search; **Add filter** adds the target table, action and time-range filters:

![Admin Audit log: the actor filter, the diff search, the Add filter menu and the row table](/img/screenshots/admin-audit-list.png)

:::note Audience
`super_admin` for org-wide reads; `group_admin` for team-scoped reads.
:::

## Schema

Each entry has:

| Field | Type | Description |
|---|---|---|
| `id` | UUID | Primary key. |
| `created_at` | timestamptz | When the action occurred (server clock, UTC). |
| `actor_user_id` | UUID | The user who performed the action. Signing up, signing in, renewing or ending a session and finishing a password reset name the account they belong to. A sign-in through an external provider names the account once the provider has confirmed it, also when the second factor is still to come. Null for system jobs, webhooks, and requests that do not show who made them, such as asking for a password reset. |
| `team_id` | UUID | Team scope of the action when applicable (null for org-wide writes). |
| `action` | text | `create`, `update`, `delete`, or one of the named actions in [Actions](#actions). The table is captured separately in `target_table`. Filter as `target_table=projects&action=create`. |
| `target_table` | text | Table the affected object lives in (`projects`, `groups`, `users`, `vulnerability_findings`, …). A few events use a name that is not a table, such as `backups`. |
| `target_id` | String(64) | The affected object's identifier. |
| `request_id` | text | Correlates with structured logs (`X-Request-ID`). |
| `diff` | jsonb | The new values of the columns that changed (not the old values). A status change adds `previous_status` and `new_status`; a finding verdict adds `verdict_status`. A [gate verdict](../reference/gate-verdicts-api.md#refs) adds the refs that were left out as deleted (`deleted_refs`) or cleared by a group admin (`cleared_refs`). PII is masked (`mask_pii`). |
| `ip` | inet | Source IP. |
| `user_agent` | text | Truncated UA string. |

The append-only contract is enforced **at two layers**:

1. **Application** — the audit listener only emits inserts and the API exposes no update / delete endpoints.
2. **Database** — two triggers (migration `0012`) raise `SQLSTATE 23000` (integrity_constraint_violation) on any mutation:
   - `audit_logs_immutable_trigger` — BEFORE UPDATE OR DELETE, FOR EACH ROW.
   - `audit_logs_immutable_truncate` — BEFORE TRUNCATE, FOR EACH STATEMENT (PostgreSQL fires row triggers only on UPDATE / DELETE; TRUNCATE bypasses BEFORE-row, so the table-wipe path needs its own statement-level guard).
   
   A super-admin running raw `psql` with `UPDATE audit_logs ...`, `DELETE FROM audit_logs ...`, or `TRUNCATE TABLE audit_logs` gets `ERROR: audit_logs is append-only (TG_OP=…)` and the transaction is aborted. INSERT is unaffected — the listener path stays functional.

**Known residual bypass**: in the default install the migration role and the runtime application role are the same PostgreSQL role (`trustedoss`). That role owns the function and the triggers, so it can drop a trigger, change rows and create the trigger again. To run the portal as a role that does not own these tables, set up [separate database roles](./hardening.md).

### The one exception, and its shape

Since migration `0080` there is exactly one UPDATE the trigger allows: clearing `ip` and `user_agent` on the rows of a user being anonymised (from 0.32.0 including [rows about them that name no actor](./user-anonymisation.md#rows-without-an-actor)). It is narrow by construction. The caller must be a member of the table's owner role; the two columns may only move toward NULL; every other column, `diff` included, must be unchanged; and the function that performs it refuses unless the request table holds an approved request for that subject.

**On a role-separated install the application role is not a member of the owner role, so none of this is reachable from the running portal. On a single-role install it is**, because there the runtime role and the owner are the same role: the membership check is trivially true, and the owner's implicit EXECUTE on the scrub function survives the REVOKE. The paragraph above about the same-role default applies here too. Role separation is what makes this exception a boundary rather than a formality; see [User anonymisation](./user-anonymisation.md).

The function's approval check is a check that a row exists, not proof that two people agreed. Anything that can write to `user_anonymisation_requests` can produce such a row. What stands behind it is the two-person flow in the product, an operator who can see and contact both named parties, and the fact that a request written directly to the database leaves no matching entries in this log.

`diff` is deliberately outside the exception. An exception wide enough to rewrite what a change contained would end the property that makes this table evidence. The consequence, that an old address can survive inside a `diff`, is stated in [User anonymisation](./user-anonymisation.md) rather than quietly resolved by widening the hole.

One thing worth knowing before testing this yourself: the trigger compares values, so an UPDATE that writes a column the value it already holds changes nothing and passes. Aim a forged scrub at a row whose `ip` is already NULL and Postgres answers `UPDATE 1`, which reads like a bypass and is not.

## Account names and links in `diff` {#account-names}

The account name of a registry, ticket tracker or code host connection
(`username`, `token_username`) is recorded as `{"sha256": "…"}`, so two rows can
still be matched. The profile picture link of a social sign-in (`avatar_url`)
and the id at the sign-in provider (`provider_user_id`) are recorded as `***`.
In an obligation's evidence link, a user name or token in front of the
host is recorded as `***`, and everything from the first `?` or `#` is left
out. A password that contains an unescaped `/` cannot be told apart from a
path and is recorded as entered, so do not put a credential in an evidence
link; the obligation itself always keeps the link as you typed it.

Rows written before your install had this masking can still hold these values
in plain text. Audit rows cannot be edited, so they stay as long as you keep
the log, and they are included in the CSV export, in
[continuous export](#continuous-export) (copies already sent stay at your
collector) and in database backups. This counts them without printing a value
(it includes evidence links with a harmless `?` or `#`, and misses a password
with an unescaped `/`);
replace `count(*)` with `id, target_table, created_at` to list the rows. A
token that was recorded this way is best revoked.

<!-- docs-uat: id=audit-plaintext-before-masking kind=sql ctx=postgres expect=rows:0 tier=nightly -->
```sql
SELECT count(*)
  FROM audit_logs
 WHERE (target_table IN ('registry_credentials', 'ticket_credentials')
        AND jsonb_typeof(diff -> 'username') = 'string')
    OR (target_table = 'vcs_connections'
        AND jsonb_typeof(diff -> 'token_username') = 'string')
    OR (target_table = 'oauth_identities'
        AND (diff ->> 'avatar_url' <> '***'
             OR diff ->> 'provider_user_id' <> '***'))
    OR (target_table = 'obligation_fulfilments'
        AND (diff ->> 'evidence_url' ~ '[?#]'
             OR diff ->> 'evidence_url' ~ '^([^/@]*:/+)?[^/@]*[^/@*][^/@]*@'));
```

## What gets logged

An authenticated `POST`, `PATCH`, `PUT` or `DELETE` produces one entry for each database row it changes: several rows give several entries, and a request that changes nothing gives none. Reading (`GET`) normally gives none. Making a [diagnostics file](./disk-and-health.md#diagnostics) on the screen does: it writes `diagnostics.exported`, with the names of its sections. Eleven tables are left out, among them `security_check_results`, `report_downloads` and `audit_export_cursors`. SBOM exports emit a structlog `sbom_exported` event but **do not** create an `audit_logs` row in this release; integrating exports into the audit table is on the roadmap.

:::note What is not audited
The following user-visible operations emit a `structlog` event but
do **not** create an `audit_logs` row in this release:

- SBOM export (`sbom_exported`)
- NOTICE file download
- API-key revocation explicit event (`api_key.revoked`; the
  underlying `api_keys.update` ORM row IS in `audit_logs`)

For compliance audits of "who downloaded what when", use
[Download history](./download-history.md), which lists SBOM, NOTICE,
vulnerability report and VEX downloads across every project. One project's own
downloads are under **Recent activity** on its **Reports** tab.
:::

Background jobs (Celery) are different: the automatic recorder is attached to the API process only, so a worker leaves a row only where its code writes one on purpose (backups, anonymisation, automatic approval enrolment and similar, listed below).

### Actions {#actions}

Besides the verbs `create`, `update` and `delete`, these actions are written:

| Action | When | Target table |
|---|---|---|
| `archive`, `unarchive` | A project is archived or restored | `projects` |
| `anonymise` | A user is anonymised | `users` |
| `approvals.auto_enrolled` | A scan enrols a component for approval | `component_approvals` |
| `backup.requested`, `backup.completed`, `backup.failed`, `backup.deleted`, `backup.pruned` | Backup lifecycle | `backups` |
| `backup.restore_requested`, `backup.restored`, `backup.restore_failed` | Restore lifecycle | `backups` |
| `commit_status.forged` | The forgery check found a status the portal did not post | `commit_statuses` |
| `diagnostics.exported` | A diagnostics file is made on the health screen; `diff` holds the names of its sections | `diagnostics` |
| `oauth.identity.unlinked` | A sign-in identity is unlinked | `oauth_identities` |
| `sca_pr_comment.posted`, `sca_pr_comment.updated` | The scan comment on a pull request or merge request | `projects` |
| `service.moved_in` | A project is moved into a service | `services` |
| `source_archive.uploaded` | A source `.zip` is uploaded | `projects` |
| `source_match.connection_tested` | A super admin [tests the connection](./source-matching.md#register) to the match service; `diff` holds the generation of the registration and the outcome | `source_match_registrations` |
| `source_match.evidence_released` | The evidence of an earlier [source match](./source-matching.md#off) is released; `diff` holds what was released and how many finished scans it reached | `source_match_evidence` |
| `source_match.ref_deleted` | The code host reports that a branch or tag was deleted that the project has a scan of; `diff` holds its name, the time and what ended with it | `source_match_bundles` |
| `source_match.decided` | Somebody [decides about matches](../user-guide/components-and-licenses.md#source-match-decide) of a scan; `diff` holds the review, its branch and each decision with its match, but not the reasons | `source_match_decisions` |
| `source_match.confirmed` | A preview of those decisions comes into force, confirmed by one person or approved by a second; `diff` holds the branch, the numbers and the change request, if there was one | `source_match_bundles` |
| `source_match.request_replaced` | An open request to use such decisions is withdrawn for a newer preview; `diff` holds the branch, both previews and who had asked | `change_requests` |
| `user.mfa_cleared` | A second factor is cleared by an administrator | `users` |
| `user.sessions_revoked` | An administrator signs a user out everywhere; `diff` holds the number of sessions | `users` |
| `user.sign_in_unlocked` | A locked sign-in is unlocked | `users` |

Examples of query strings:

- `target_table=scans&action=create` (a scan is started from the portal, the API or a webhook)
- `target_table=backups&action=backup.completed`
- `target_table=notifications&action=update` (one notification is marked read)

:::note Which `target_table` values can be filtered
The filter accepts every name the portal writes: each audited table, the events
written without a table of their own (`backups`, `diagnostics`), and `teams`, the name of
`groups` before the rename. `target_table=groups` and `target_table=teams`
both return the rows of either name, because rows written before the upgrade
cannot be changed. Any other value returns `422`. Rows that an older release
wrote under a name no longer on the list are found with `action`, the date range
and `q`.
:::

## The audit log page

**/admin/audit** is a paginated, filterable view.

### Filters {#filters}

The inline filter bar in this release:

- **Actor**: a user picker. Type part of a name or email and choose the person; deactivated accounts are listed too. The URL carries the user's id (`actor=<uuid>`), so a shared link selects the same person. Choose **All actors** to clear it.
- **Target table**: a searchable list of every name in `target_table`. A URL that names a value the portal does not know shows an error instead of every row.
- **Target ID**: the exact `target_id`. It needs a target table, and is unavailable until you pick one.
- **Request ID**: the exact `request_id`, which returns every row one request wrote. The caller can set this value with the `X-Request-ID` header, so check the actor and time of the rows too.
- A target ID or request ID that is longer than 64 characters or only spaces is refused (`422`) rather than cut or ignored.
- **Action**: a select over every action the portal writes: the generic verbs `create`, `update`, `delete`, `archive` and `unarchive`, followed by named events such as `backup.restore_requested`, `user.mfa_cleared` or `sca_pr_comment.posted`. The page asks for an exact match (`action_match=exact`, case-insensitive), so `archive` returns only `archive` rows, not `unarchive`, and `update` does not return `sca_pr_comment.updated`. The CSV export uses the same match. The API keeps a substring match as its default; see [Filtering by action over the API](#action-match).
- **Date range** — `from` and `to` (custom).
- **Search** — free-text query (`q`). Performs an `ilike` match against the JSON-encoded `diff` column. `action` and `target_table` are separate filter parameters (`action=`, `target_table=`); `q` does not match those columns.

Filters compose. The URL updates so you can share a filtered view with a teammate. Opening a row shows links to the other rows of the same request and of the same object. Multi-select dropdowns and preset date ranges are on the roadmap (see below).

### Table

Default columns: time, actor, target table, action, target ID and request ID. Click a row to expand the diff.

The table is virtualized; 10k entries scroll smoothly.

![Audit log drawer: full diff JSON panel for a single row, with the request ID](/img/screenshots/admin-audit-row-diff.png)

## Export to CSV

The **Export CSV** button at the right of the page header exports the **currently filtered** result set, up to 100,000 rows per export; a larger result is refused with `413` and no file is made. The CSV is UTF-8 with a leading byte-order mark (`EF BB BF`) so Excel on Korean / Japanese / Chinese locales auto-detects the encoding instead of falling back to CP949 / SJIS / GB18030 and rendering non-ASCII actor emails or audit row diffs as mojibake. Tools that already auto-detect UTF-8 (LibreOffice, awk, Python's `csv` / `utf-8-sig` codecs) silently strip the BOM.

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

For larger windows, paginate via the API:

<!-- docs-uat: id=audit-api-paginate kind=api auth=admin url=/v1/admin/audit?page=1&page_size=10 expect=status:200 tier=nightly -->
```bash
curl -sS \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  "https://<your-host>/v1/admin/audit?from=2026-01-01&to=2026-01-31&page=1&page_size=200"
```

The response is paginated by `page` + `page_size`. `page_size` is capped at
**200** (values above that return `422`); for larger windows, increment `page`.

### Filtering by action over the API {#action-match}

`GET /v1/admin/audit`, `GET /v1/admin/audit/export.csv` and the team-scoped
`GET /v1/audit` take `action` together with `action_match`:

- `action_match=contains` (the default when omitted) matches `action` as a
  case-insensitive substring (`ilike`). `action=archive` returns both
  `archive` and `unarchive` rows, `action=backup.` returns every backup
  event, and `%` and `_` in the value act as wildcards. Scripts written
  before `action_match` existed keep their results.
- `action_match=exact` matches the whole value, ignoring case:
  `action=archive&action_match=exact` returns only `archive` rows and
  `action=CREATE&action_match=exact` returns `create` rows. This is what the
  admin page sends.

Any other `action_match` value returns `422`.

<!-- docs-uat: id=audit-api-action-match-422 kind=api auth=admin url=/v1/admin/audit?action=archive&action_match=prefix expect=status:422 tier=nightly -->
```bash
curl -sS \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  "https://<your-host>/v1/admin/audit?target_table=projects&action=archive&action_match=exact"
```

## Common queries

### "Who deleted project X?"

Filter: `target_table=projects&action=archive&action_match=exact` (the admin page adds `action_match=exact` for you; without it `archive` also matches `unarchive`). To find one project, add `target_id=<project-uuid>` (**Target ID** on the admin page); without it the filter lists every archived project. Project deletion is a *soft delete* (the row's `archived_at` is filled, nothing is physically removed), so the audit verb is `archive`; `action=delete` only matches physically deleted rows (memberships, teams' hard deletes, …). Restoring an archived project writes a matching `action=unarchive` row.

### "What did user Y do last week?"

Filter: pick Y in **Actor** by their email, date range last 7 days. The actions list summarizes the activity.

### "Who suppressed CVE-2024-12345 across all projects?"

`target_table=security_findings` narrows the list to verdict changes, but there is no filter on a value inside `diff`, so use SQL: `SELECT created_at, actor_user_id, target_id FROM audit_logs WHERE target_table = 'security_findings' AND diff->>'verdict_status' = 'suppressed';`. Those rows are suppressions. The diff does not name the CVE: the row's `target_id` is the finding, which you open in its project with `?finding=<target_id>` on the [findings list](../user-guide/devsecops-findings.md#drawer). Changes made before the project's verdicts moved to the findings layer are under `target_table=vulnerability_findings`, with `diff.status`. (A first-class CVE filter is on the roadmap.)

### "Trace one request end-to-end"

When a user reports an error, ask them for the `X-Request-ID` shown on the error page. Filter: `request_id=<request-id>` (or **Request ID** on the admin page). You get the record of every audited write the request triggered. Cross-reference with structured logs:

<!-- docs-uat: id=audit-log-correlate kind=shell ctx=host tier=nightly waiver=illustrative-log-grep-no-deterministic-assertion -->
```bash
docker-compose -f docker-compose.yml logs backend \
  | jq -c "select(.request_id == \"$REQ\")"
```

## Continuous export to your log collector {#continuous-export}

The CSV export above is something a person clicks. If you collect logs
centrally, `AUDIT_EXPORT_URL` hands the trail over on its own: a background
task runs every five minutes and posts batches of rows to a URL you own. Each
run keeps posting until it is caught up or has run for four minutes, so an
existing trail of a few hundred thousand rows is handed over within the first
runs rather than over weeks.

Off by default, and the audit page and its CSV export are unchanged either
way. This adds a way to push the trail somewhere; it takes nothing away.

Each batch carries the same columns the page shows, including `diff`, which
was already masked when it was written: passwords, tokens and API keys never
reach the column, so they cannot reach your collector.

```json
{
  "version": 1,
  "source": "bomlens-portal",
  "destination": "https://logs.example.com/ingest/bomlens-portal-audit",
  "count": 500,
  "rows": [
    {
      "id": "…", "created_at": "2026-08-20T02:11:44.912+00:00",
      "actor_user_id": "…", "team_id": "…",
      "action": "update", "target_table": "projects", "target_id": "…",
      "request_id": "…", "ip": "10.0.0.4", "user_agent": "…",
      "diff": {"name": "payments-api"}
    }
  ]
}
```

Three behaviours are worth knowing before you switch it on.

**It starts at the beginning.** A newly configured destination is handed the
trail you already have, not just what happens next. An export that quietly
began at the moment it was configured would leave a hole nobody would think to
look for.

**It stalls rather than skips.** The position moves only after your collector
accepts a batch. A collector that is down, or that rejects the document, makes
the export retry and then stop making progress until somebody fixes it. That
is deliberate: the alternative to retrying is skipping rows, which is the one
outcome this feature exists to prevent. `rows_exported` and `last_run_at` on
the cursor row say how far it got.

**It is delivered at least once, and one run at a time.** Only one run works a
destination at a time; a retry that lands on top of the next scheduled run
finds the first still going and steps aside, so the two never send the same
batch. A batch can still arrive twice when your collector accepted it but the
portal never learned that: the response was lost or arrived after
`NOTIFICATION_HTTP_TIMEOUT_SECONDS`, so the task retries and sends it again, or
the worker stopped before recording the delivery. Deduplicate on the row `id`
if your collector cares.

**It waits for open transactions.** A row's `created_at` is the moment its
transaction began, not the moment it committed, so a transaction that stays
open writes rows dated behind the present. If the export read past such a
transaction it could move its position beyond rows that only appear later,
and those rows would never be sent. Each run therefore reads only rows dated
before the oldest transaction still open on the database, however long that
transaction has been open, and at least `AUDIT_EXPORT_LAG_SECONDS` (thirty
seconds by default) behind the present.

When the export's database role cannot see when a transaction began, it reads
nothing at all until that transaction ends. That is the normal case in a
role-separated deployment for sessions of the owner role or a superuser, such
as the anonymisation script or an administrator's `psql` session with a
transaction open. A role with `pg_read_all_stats` sees every start time and
is held back only by the transactions that are actually older.

What this guarantees: every audit row written by a session on the database is
sent once its transaction has committed. It does not cover two things. A
prepared (two-phase) transaction is not attached to a session; the portal
never prepares one, so this matters only if something else writes audit rows
that way. And with `track_activities` turned off the database publishes no
start times, so the export reads only at moments when no transaction at all is
open, and the worker logs `audit_export_activity_tracking_off` at WARNING.

A session left open in a transaction holds the export back for as long as it
stays open. The run then finishes with status `held_back` instead of `idle`,
and the worker logs `audit_export_held_back_by_open_transaction` at WARNING
with `held_back_seconds` (or `hidden_transactions` for a transaction whose
start it cannot see). Nothing is logged when no rows are waiting. A value that
grows run after run points to a connection that never finishes its
transaction; find it in `pg_stat_activity` (state `idle in transaction`,
oldest `xact_start`). Setting `idle_in_transaction_session_timeout` on the
database ends such sessions on its own. A worker or API host that disappears
without closing its connections is noticed by the database in about two
minutes, because portal connections turn on server-side TCP keepalives;
behind a connection pooler the database sees the pooler rather than the host,
so the pooler's own keepalive settings decide this instead.

:::note The trail itself does not change
Nothing about the export marks rows in `audit_logs`. That table is append-only
and a trigger enforces it, so an `exported_at` column would mean carving an
exception into the property that makes the trail worth having. The position
lives in its own table.
:::

## Retention

The audit log is **never auto-pruned**. Storage is cheap relative to its compliance value (a typical install grows by ~50 MB / year per active user). If you need to reduce the table size, the recommended path is **archive then truncate** with operator confirmation:

:::tip Know when a purge is due
The daily `trustedoss.audit_log_retention_report` beat counts rows that are both already handed to your log collector (past the [continuous export](#continuous-export) cursor) and older than `AUDIT_LOG_RETENTION_DAYS`, a read-only signal, never a delete. See [Data retention → Audit log retention: why this one stays manual](./data-retention.md#audit-log-retention-why-this-one-stays-manual).
:::

<!-- docs-uat: id=audit-archive-truncate kind=shell ctx=host tier=nightly waiver=destructive-retention-archive-on-production-compose -->
```bash
# 1. Write the archive. -T keeps Compose from allocating a terminal, which
#    would rewrite line endings in the dump.
docker-compose -f docker-compose.yml exec -T postgres \
  pg_dump -U trustedoss -t audit_logs trustedoss | gzip > audit-archive-2024.sql.gz

# 2. Check the archive before anything is deleted. The first two commands must
#    succeed; the third prints the number of rows in the archive.
gzip -t audit-archive-2024.sql.gz
zcat audit-archive-2024.sql.gz | grep -q '^-- PostgreSQL database dump complete$'
zcat audit-archive-2024.sql.gz | awk '/^COPY /{f=1;next} /^\\\.$/{f=0} f' | wc -l

# 3. Count the rows the purge will remove. The archive holds the whole table,
#    so the number in step 2 must be at least this large.
docker-compose -f docker-compose.yml exec -T postgres \
  psql -U trustedoss -d trustedoss -tA \
  -c "SELECT count(*) FROM audit_logs WHERE created_at < '2025-01-01';"
```

Do not go on if `gzip -t` or the `grep` fails, or if the archive holds fewer rows than the count in step 3. Keep the archive somewhere other than the host that holds the database. If you can, restore it into a scratch database and look at it once.

There is no UI for the delete; it requires a manual SQL session by design. The `DELETE` is **blocked at the DB layer** by the immutability triggers ([Schema](#schema)). For a deliberate retention purge, open a `psql` session on the database as the owner role and, inside one maintenance transaction, drop both triggers, run the `DELETE`, and re-create the triggers before commit:

<!-- docs-uat: id=audit-retention-purge kind=sql ctx=postgres tier=nightly waiver=destructive-drops-triggers-and-deletes-rows -->
```sql
BEGIN;
DROP TRIGGER audit_logs_immutable_truncate ON audit_logs;
DROP TRIGGER audit_logs_immutable_trigger ON audit_logs;
DELETE FROM audit_logs WHERE created_at < '2025-01-01';
CREATE TRIGGER audit_logs_immutable_trigger
  BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION audit_logs_prevent_mutation();
CREATE TRIGGER audit_logs_immutable_truncate
  BEFORE TRUNCATE ON audit_logs
  FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_prevent_mutation();
COMMIT;

-- Verify both triggers are restored before exiting the maintenance window.
SELECT tgname FROM pg_trigger
 WHERE tgrelid = 'audit_logs'::regclass AND NOT tgisinternal;
-- expect exactly two rows:
--   audit_logs_immutable_trigger
--   audit_logs_immutable_truncate
```

Capture the operator action separately (the trigger DDL itself does not emit an audit row). Run with two operators present; the second operator runs the `pg_trigger` verification query above and confirms both triggers are listed before the session is closed.

## Verify it worked

After any privileged action, for example creating a team on the demo stack:

<!-- docs-uat: id=audit-verify-action kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
SLUG=audit-verify-probe-$(date +%s)
ACCESS_TOKEN=$(curl -fsS -X POST http://localhost:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@demo.trustedoss.dev","password":"DemoTest2026!"}' | jq -r .access_token)
curl -fsS -X POST http://localhost:8000/v1/admin/teams \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"name\":\"$SLUG\",\"slug\":\"$SLUG\"}"
```

<!-- docs-uat: id=audit-verify-new-row kind=sql ctx=postgres expect=rows:>0 tier=nightly -->
1. **/admin/audit** shows a new row at the top within ~1 second.

   ```sql
   SELECT count(*) FROM audit_logs
    WHERE target_table = 'groups'
      AND action = 'create'
      AND diff ->> 'slug' LIKE 'audit-verify-probe-%'
      AND created_at > now() - interval '1 hour';
   ```

<!-- docs-uat: id=audit-verify-request-id kind=sql ctx=postgres expect=rows:>0 tier=nightly -->
2. The `request_id` matches the `X-Request-ID` response header from the originating request.

   ```sql
   SELECT count(*) FROM audit_logs
    WHERE request_id IS NOT NULL
      AND created_at > now() - interval '1 hour';
   ```

<!-- docs-uat: id=audit-verify-diff-masked kind=sql ctx=postgres expect=rows:0 tier=nightly -->
3. The `diff` matches your expectation. PII fields (email, password hash, API keys) appear masked.

   ```sql
   -- credential columns must be masked to '***' on every fresh audit row.
   -- 0 means all are masked; -1 means a sign-in left no row to look at.
   SELECT CASE WHEN count(*) = 0 THEN -1
               ELSE count(*) FILTER (WHERE diff ->> 'token_hash' IS DISTINCT FROM '***'
                                        OR diff ->> 'jti' IS DISTINCT FROM '***') END
     FROM audit_logs
    WHERE target_table = 'refresh_tokens'
      AND action = 'create'
      AND created_at > now() - interval '1 hour';
   ```

## Troubleshooting

### Expected entry is missing

Three possibilities:

- The action is read-only (no audit row).
- The action failed before the audit hook fired (a 500 before commit). Check the structured logs by `request_id`.
- The actor does not have permission to read this row (team-admin scope hides cross-team rows). Use a super-admin session. A Team Admin reads the rows of their own team with `GET /v1/audit`; there is no screen for it.

<span id="csv-export-truncated"></span>

### CSV export refused (413)

The export is capped at 100,000 rows and a larger one is refused, not cut. Narrow the filter, use the API with pagination, the continuous export below, or SQL. The CSV has no `diff`, `ip` or `user_agent` column; read those from the API or SQL.

### Cannot grep payloads

The `diff` column is `jsonb`. SQL queries against it are fast with the GIN index the migrations create:

<!-- docs-uat: id=audit-diff-query kind=sql ctx=postgres expect=ok tier=nightly -->
```sql
SELECT * FROM audit_logs
 WHERE diff @> '{"verdict_status": "suppressed"}'::jsonb
 ORDER BY created_at DESC LIMIT 100;
```

This requires a `super_admin` SQL session (no UI).

## Roadmap

The following capabilities are referenced in early docs but are **not** shipped in this release:

- Multi-select filters (Action multi-select, Target table multi-select) and preset date ranges (last hour / today / last 7 days) on `/admin/audit`.
- An `actor_kind` column / filter (today the audit row's actor is identified by `actor_user_id`; API-key actors are inferred from the action context).
- Promote SBOM export (`sbom_exported`), NOTICE file download, and API-key revocation events from `structlog`-only into `audit_logs` rows — planned.

## See also

- [Users & teams](./users-and-teams.md)
- [Backup & restore](./backup-and-restore.md)
- [API overview](../reference/api-overview.md)
