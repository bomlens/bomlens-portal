---
id: user-anonymisation
title: Erasing a user's personal data
description: How to request, approve and carry out the anonymisation of a user account, what the operation erases, what it deliberately leaves behind, and how a user takes a copy of their own data.
sidebar_label: User anonymisation
---

# Erasing a user's personal data

Anonymising a user strips their name and address from the account, removes their sign-in links and sessions, and clears the client details recorded with their audit rows and report downloads. It cannot be undone, and it is asked for by one person about another.

This page is the procedure. It also states plainly what the operation does not erase, because an erasure that quietly leaves something behind while reporting success is worse than one that says what it kept.

:::note Audience
`super_admin` for the request and the approval; an operator with the database owner credential for the execution. The two are different people doing different things, and that is deliberate.
:::

## Why it is not one button

The account row cannot simply be deleted. Audit rows reference it, and the reference is what makes them evidence of who did what. Deleting the user would either take those rows with it or leave the trail saying "somebody" where it used to say a name. So the account survives, stripped.

The audit rows themselves are append-only, enforced by a database trigger. Clearing the client details on them needs an exception to that rule, and the exception is a `SECURITY DEFINER` function that only the database owner may execute. On an install with separated database roles (a `POSTGRES_APP_PASSWORD` set), the application never holds that credential: `docker-compose.yml` withholds it so a compromise of the running portal cannot rewrite the record of its own actions. An install without it, the default, runs the application as the database owner. There that boundary does not exist and only the two-person procedure protects the record; see [The one exception, and its shape](./audit-log.md#the-one-exception-and-its-shape). Separate the roles before you rely on this process.

Two consequences follow, and both are the point rather than an inconvenience:

- Approval happens in the product; execution happens on a server, by hand.
- Between the two, nothing is broken and somebody is still waiting.

## The three steps

### 1. Open a request

Any super admin opens a request against the subject. Nothing is erased. Opening and approving are API only (there is no screen for them); the only screen is the *Anonymization awaiting execution* panel described under "Watching the gap".

```bash
curl -sS -X POST "https://trustedoss.example.com/v1/user-anonymisation" \
  -H "Authorization: Bearer ${JWT}" -H "Content-Type: application/json" \
  -d '{"subject_user_id": "<user-uuid>", "reason": "<reason>"}'
```

`JWT` is the access token of the super admin making the call ([how to get one](../reference/api-overview.md#authentication)); an API key is not accepted. The answer is `201`, and its `id` is the request id the approval needs.

A super admin cannot open a request against themselves: the control is that two different people agree, and a self-request leaves only one person to convince. Put no contact details in `reason`; it is stored as written.

**A request stays approvable for seven days.** Nothing warns you before it lapses. After seven days the daily job at 04:00 UTC marks it expired and sends an in-app notification (kind `approval_pending`) to the person who opened it and to every active super admin. Until then, check undecided requests yourself. A request that was approved never expires: it waits for the operator, or somebody cancels it.

Opening a fresh request for the same subject retires the lapsed one, so a subject is never permanently blocked by a request nobody decided.

### 2. A second super admin approves

```bash
curl -sS -X POST "https://trustedoss.example.com/v1/user-anonymisation/<request-id>/approval" \
  -H "Authorization: Bearer ${JWT}"
```

Here `JWT` is the second super admin's own access token. The answer is `200` with `state` set to `approved`.

The approver must be someone other than the requester and other than the subject. This is checked in the service and again by a database constraint, so a future second call site cannot skip it by forgetting to.

Approving still erases nothing.

An approval and a cancellation of the same request take turns: the second one sees what the first decided, so a cancelled request is never approved afterwards (`409`, reason `request_not_found`). If the other decision holds the request for more than ten seconds, the call answers `503` with reason `request_busy` and a `Retry-After` header; try again then.

### 3. An operator runs the command

**Approval does not schedule anything. The erasure runs only when a person runs this command, and nothing runs it for them.** Add this step to your own operational procedure; the portal will not do it on a timer.

```bash
docker-compose -f docker-compose.yml exec -T \
  -e DATABASE_URL_OWNER="$(grep ^DATABASE_URL_OWNER= .env | cut -d= -f2-)" \
  -e SUBJECT_USER_ID=... \
  -e CONFIRM=yes \
  backend python -m scripts.anonymise_user
```

The command refuses unless an approved request exists, and the database refuses too, independently. `CONFIRM=yes` is required because two people agreeing about a subject is not the same as an operator meaning to run it now, against this id, on this deployment.

Everything the command does runs in one transaction. A refusal leaves nothing half-done.

An approval covers what the command erased when it was given. 0.32.0 clears [more audit rows](#rows-without-an-actor), so a request approved before that upgrade and not run yet is refused: the command changes nothing and exits with `1`. [Cancel it](#cancelling), open a new request, have it approved and run the command again. A request that was still undecided at the upgrade can be approved and run as usual.

The value of `DATABASE_URL_OWNER` can be in quotes in `.env`. If it is not a valid URL, the command names the variable and exits with `2`. The usual reason is an `@` in the password: write it as `%40`.

On Kubernetes the command runs inside the backend pod. The pod does not carry the owner credential, so pass it in from the secret that holds `DATABASE_URL_OWNER`. Replace the names with yours:

```bash
kubectl exec deploy/<release>-trustedoss-backend -- env \
  DATABASE_URL_OWNER="$(kubectl get secret <secret-name> -o jsonpath='{.data.DATABASE_URL_OWNER}' | base64 -d)" \
  SUBJECT_USER_ID=<user-uuid> CONFIRM=yes \
  python -m scripts.anonymise_user
```

### Cancelling a request {#cancelling}

A super admin withdraws a request that has not run, approved or not:

```bash
curl -sS -X DELETE "https://trustedoss.example.com/v1/user-anonymisation/<request-id>" \
  -H "Authorization: Bearer ${JWT}"
```

The answer is `200` with `state` set to `cancelled`, and a new request can be opened for the same person right away. A request that was already executed, or does not exist, answers `409`. `GET /v1/user-anonymisation/awaiting-execution` lists the approved requests no operator has run.

### Watching the gap

**Administration → System health** carries an *Anonymization awaiting execution* panel listing every approved request no operator has run, oldest first, with how long each has waited. A request past seven days is marked overdue: at that point it has spent longer waiting for an operator than it was ever allowed to spend waiting for a decision.

The panel is neutral when empty rather than green. Nothing has been verified; there is simply nothing owed.

## What the two-person rule does and does not stop

Worth being exact, because the wording elsewhere could be read as a stronger promise than the design makes.

The request row is checked by the database, which refuses the scrub unless an approved request exists for that subject. That is a check that a row exists. It is not proof that two people agreed, because the application has to be able to write to that table for the flow to work at all, so anything that reaches SQL through the portal can insert a row saying `approved` and name two real super admins on it.

Three things stand behind it. Requests made through the product leave a `create` and an `update` in the append-only audit log, and the operator command refuses a request that has neither, so a row conjured by direct SQL does not execute. The backlog names the requester and the approver, so an operator has two people to ask before doing something irreversible. And the command is run by a person holding a credential the running portal never receives.

Signing the request row with an application secret was considered and not done. The threat it addresses is an attacker who can write to the database but cannot reach application configuration, and the operator command needs that same key on the same host, so the key ends up on the boundary it is meant to draw. It would also raise the cost of forging a row without changing what the row means, and it would add a failure mode this feature exists to prevent: rotate the key and previously approved erasures stop executing, sitting in the backlog past whatever deadline applies to them.

## What is erased

| Where | What goes |
|---|---|
| `users` | Email (replaced with a non-routable placeholder), full name, password hash, and the second factor (secret and last used code). The account is deactivated. |
| `user_recovery_codes` | All of them, used or not. |
| `oauth_identities` | Every linked provider, including the provider's own copy of the address. |
| `refresh_tokens`, `password_reset_tokens` | All of them. Live sessions stop working. |
| `saved_searches` | The subject's saved queries, which are free text they wrote. |
| `sign_in_failure_counts` | The hourly counts of failed sign-ins on the account. The totals of those hours keep the number. |
| `notifications` | The subject's own in-app notifications. |
| `audit_logs` | `ip` and `user_agent` on rows where the subject is the actor. From 0.32.0, also on [rows without an actor](#rows-without-an-actor) that are about the subject's own sign-up, sessions, provider links and password resets. |
| `report_downloads` | `client_ip` and `user_agent` on the subject's downloads. The row stays: who downloaded which report, and when. |
| Personal team | Renamed to `Personal team (<id prefix>)` and its description cleared, only for a team under an organisation flagged personal in which the subject is the sole member. |

### Audit rows without an actor {#rows-without-an-actor}

Some audit rows name no actor, because the request does not show who made it (asking for a password reset, for example) or because an earlier version recorded none. From 0.32.0 the command clears `ip` and `user_agent` on those that the log itself ties to the subject:

- rows about a session, a password reset or a provider link, when the row that created it names the subject as its owner;
- rows about the account itself, when it was created or when only its last sign-in time or its password changed;
- the team and membership created together with the account at sign-up, and the personal organization when the sign-up created one.

A row that names another actor is not changed, whoever it is about. Everything else on a cleared row stays, `diff` included. When an administrator created the account, ended its sessions by deactivating it or clearing its second factor, or sent it a reset link, and that administrator's own account was deleted since, the row names nobody any more, so the administrator's address on it is cleared too.

:::warning Before you run the command
Anybody can ask for a password reset of an address, and an expired session can be presented by somebody else. The rows of such requests are cleared as well, so another person's address can go with them. If an investigation is under way, copy the rows it needs out of the `audit_logs` table first. The CSV export does not contain `ip` and `user_agent`; [continuous export](./audit-log.md#continuous-export) does.
:::

## Accounts that are already anonymised {#already-anonymised}

Run this once after upgrading to 0.31.1 or later. It clears the second factor, the recovery codes, the in-app notifications and the client details of report downloads for every account that is already anonymised:

```bash
docker-compose -f docker-compose.yml exec -T \
  -e DATABASE_URL_OWNER="$(grep ^DATABASE_URL_OWNER= .env | cut -d= -f2-)" \
  -e CLEAN_ALREADY_ANONYMISED=yes \
  -e CONFIRM=yes \
  backend python -m scripts.anonymise_user
```

It needs no new request, because it completes an erasure two people already approved. It handles an account only when all of these hold, and skips it otherwise:

- there is an executed request for it, with the audit rows of being opened and approved in the portal;
- the account is deactivated;
- its email is the placeholder this command writes.

It runs as the database owner and refuses any other role. It does not touch the email, the password or the team name again. Each account is one transaction, so a skipped or failed account does not hold up the others. The output gives the number of accounts cleaned, unchanged, skipped and failed, what was cleared, and the user id and reason for each one skipped. The exit code is `1` when an account failed. Running it again is safe: an account with nothing left is not changed and gets no new audit row.

An account is also skipped when the audit rows of its request were [purged](./audit-log.md#retention). Open a new request for it, have it approved and run the command with `SUBJECT_USER_ID`; that clears the same things.

### Their audit rows without an actor {#already-anonymised-audit-rows}

`CLEAN_ALREADY_ANONYMISED` does not touch the audit log. The database clears audit rows only under an approved request that has not run yet. For an account anonymised before 0.32.0, [open a new request](#1-open-a-request), have a second super admin approve it, and [run the command](#3-an-operator-runs-the-command) with its `SUBJECT_USER_ID`. A deactivated, anonymised account is accepted. If you no longer have its user id, the `subject_user_id` of its executed row in the `user_anonymisation_requests` table is that id. `audit_rows_scrubbed` in the output is the number of rows cleared; running it again under another request gives `0`.

## The account survives; the login does not

The row stays because audit entries reference it, and that reference is what keeps the trail saying who rather than somebody. **It stays as a record, not as a way in.** No route authenticates it:

- **Password.** The hash is rotated through the same choke point a password change uses, to a value nobody holds, and the account is deactivated. Whoever knew the old password knows nothing useful.
- **Password reset.** The old address no longer resolves to any account, so a reset request for it is treated exactly like one for an address that was never registered. No token is issued and no mail is sent.
- **OAuth.** The provider links are deleted, so a returning provider cannot find the account by identity. It cannot find it by address either: the address it would match on is no longer stored. Signing in again with the same provider and the same address creates a new, empty account rather than reopening the old one.

## What is retained

Read this section before telling anyone their data has been erased.

**Audit `diff` contents.** An audit row records what a change contained, and the trigger exception this operation relies on forbids touching `diff` at all. That is deliberate: an exception wide enough to rewrite diffs would end the immutability of the audit trail, which is the property that makes it evidence. What a `diff` can hold about the subject:

- **Addresses and names as a hash.** Values in columns such as `email`, `full_name`, `username`, `owner_contact`, `email_recipients` and `token_username` are recorded as a one-way hash. A hash prevents reading an address out of the record while still allowing a specific address to be confirmed by comparison, which is pseudonymisation rather than anonymisation and should be described that way.
- **Text as it was written.** Masking goes by column name, so everything else is recorded as it was: the title and body of a notification (the deleted ones included), a team's name and description, justifications and notes, and branch names. Do not enter contact details in free-text fields.
- **Code host account names.** Scan metadata names the account whose push started a scan, and a `commit_status.forged` row names the account that wrote the status.
- **Rows written before the masking** can hold the address or the name itself.

**Audit rows that nothing ties to the subject.** A [row without an actor](#rows-without-an-actor) keeps `ip` and `user_agent` when the log does not show whose it is: a later change to a session, reset or provider link whose creating row has no `target_id` (an early version left it empty) or was purged, a record that two creating rows give to different people, an old sign-up row with no `target_id`, or the organization, team and membership made at a sign-up when retention has already purged the row that created the account. A change to the account other than a sign-in or a password reset is kept too, because the administrator who made it may have been deleted since. So are the rows `user.sessions_revoked`, `user.mfa_cleared` and `user.sign_in_unlocked`, which record what an administrator did. Its `diff` or `target_id` can still hold the account's id.

**Client addresses of failed sign-ins.** The hourly counts per client address do not say which account was tried, so the erasure cannot pick out the subject's. In an hour with few failures, an address can still be matched to an account by its count. They are deleted after 90 days, see [Sign-in failures](./users-and-teams.md#sign-in-failures).

**Shared team names and descriptions.** If someone put the subject's address into a shared team's name or description, it stays. Other people navigate by that name, and an erasure about one person is not a license to rewrite a record a group depends on. Change it deliberately, by hand, if you decide it should change.

**Free text and account names in shared records.** Justifications, decision notes and evidence notes are part of the record of a decision and can mention anybody. A project's owner contact, a service's owning team and the account name of a stored registry, ticket or code host credential are settings other people use. Scan metadata can hold the code host account whose push started the scan, and an imported SBOM or VEX document the author it names. None of these is changed. Search for the person's name and address, and edit by hand what should change. Branch names on projects, scans and security check runs stay too.

**Service accounts.** A service account is an account of its own and keeps its display name, also when it was named after the subject. If the name should go, create a service account with another name, issue its keys again and deactivate the old one.

**Other people's notifications.** A notification somebody else received can name a code host account or an API key. It stays until [notification retention](./data-retention.md) removes it.

**What describes activity without an address.** Team memberships, notification switches, the time of the last sign-in, and the rows that say this account requested, approved, uploaded or downloaded something. They point at the stripped account, some of them by its id alone. The address (slug) of a personal team created by a provider sign-in keeps a short hash of the provider's account id.

**Copies outside the database.** Audit rows already sent to a log collector by [continuous export](./audit-log.md#continuous-export) carry the `ip` and `user_agent` they had then, and container logs keep what was logged. Apply the retention rules of those systems.

**Notification routing rules.** Email recipients configured in routing rules are addresses somebody entered as a destination, not attributes of an account, and they are not touched here. Review them separately.

**Personal teams created before this version.** Those were named after the person. Only the subject's own is renamed by this operation; others keep whatever they were called until the person they belong to is anonymised.

**Backups taken before the erasure.** A backup contains the account as it was, and restoring one brings the email, the name and everything else in the table above back. The nightly automated backups are kept for 7 days, and backups made with `scripts/backup.sh` for `BACKUP_RETENTION_DAYS` (7 by default); off-site copies and any point-in-time recovery window are governed separately. Decide, as part of your procedure, whether to discard the affected backups or to redo the erasure after a restore. Keep your own list of who was anonymised and when, because the restored database does not know about an erasure made after the backup. What to do after a restore depends on what the backup held:

- **The request was approved but not run yet.** It is back on the *Anonymization awaiting execution* panel. Run [the command](#3-an-operator-runs-the-command) for that user again. If the backup is from before 0.32.0, [cancel the request](#cancelling) and ask again first.
- **There was no approved request yet.** Open a request and have it approved, as the first time.
- **The account was already anonymised.** Run [the command for already anonymised accounts](#already-anonymised) in case the backup still holds what it clears. It does not touch the audit log: if you had cleared [audit rows without an actor](#already-anonymised-audit-rows) after the backup was made, do that again too, under a new approved request.

An executed request is never run a second time. It does not hold the subject's slot, so a new one can be opened for the same person at any time.

A restore is not the only way the old values come back. They persist in the database's own pages until Postgres reclaims them. See [Backup and restore](./backup-and-restore.md).

**API keys the subject created.** Not retained but worth planning for: they stop authenticating the moment the account is deactivated, because key authentication resolves the creating user and refuses an inactive one. A departing person's CI keys therefore die with the erasure. Reissue anything a pipeline depends on under a different creator first.

**The audit rows themselves.** Who did what and when survives. That is the record the operation is careful not to destroy.

## Taking a copy of your own data

Any signed-in user can export what is held about them:

```
GET /v1/users/me/export
```

The response is keyed off the caller's token; there is no user id anywhere in the route, so it cannot be pointed at somebody else.

It contains the account, notification preferences, sign-in methods, team memberships, saved searches, and the caller's own activity record. It does not contain work product: projects, scans, findings and policies are the organisation's records of work done on its behalf, not personal data about the person who did it.

It also leaves out two records about the person: the reports they downloaded, with the client address, and the hourly count of [failed sign-ins](./users-and-teams.md#sign-in-failures) on their account. A super admin reads those on [Download history](./download-history.md) and Sign-in failures; the address is only in the `report_downloads` table. Add them when you answer a request for everything that is held.

Two limits are stated in the payload rather than hidden:

- **Change contents are omitted from the activity record.** An entry recording a change the caller made to another user would carry that other user's data, and handing it over in the name of one person's rights would breach another's.
- **The activity record is capped at 5,000 entries**, newest first. When it is capped, `activity.truncated` is `true` and `activity.total` gives the real number. If a request needs the complete record, a super admin can extract it from the audit log directly; see [Audit log](./audit-log.md) for the export path and its filters.
