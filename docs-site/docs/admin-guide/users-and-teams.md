---
id: users-and-teams
title: Users & teams
description: "Manage BomLens Portal users and teams: RBAC roles, last-super-admin protection, invitations, and the org-vs-team model."
sidebar_label: Users & teams
---

# Users & teams

The portal models authorization as one **Organization**, many **Teams**, and four **Roles** (Super Admin, Team Admin, Developer, Viewer). A user can belong to several teams, and a super admin may belong to none. Projects belong to teams. There is exactly one organization per deployment.

:::note Audience
Super admins setting up the deployment and managing teams and their members; team admins who want to know what their role allows.
:::

## The model

```
Organization (one per deployment)
├── Super Admin            — system-wide admin (you, after install.sh)
├── Team A
│   ├── Team Admin         - runs the team's projects and approvals
│   └── Developer          — runs scans, triages findings
└── Team B
    └── ...
```

- **Organization** — the boundary of the deployment. Super-admins are scoped to the org.
- **Team** — projects, scans, and findings live inside a team.
- **User** — a person with an email + password (or OAuth identity for the demo SaaS).

## Roles {#roles}

| Role in the UI | Value in CSV, API and `.env` | Scope | Capabilities |
|---|---|---|---|
| **Super Admin** | **`super_admin`** | Org-wide | All admin screens (`/admin/**`). Can create / delete teams. Can edit any project. Can read every audit log. |
| **Team Admin** | **`group_admin`** | Per team | Edit any project owned by the team. Set the team's license policy, gate policy and notification routing. Dispose approvals. Manage API keys and service accounts for the team. Adding or removing people and changing the team's name, slug or description is done by a super admin. |
| **Developer** | **`developer`** | Per team | Read team projects. Create / edit projects. Run and cancel scans. Triage findings (VEX state). Cannot manage members or settings. |
| **Viewer** | **`viewer`** | Per team | Read-only across the portal: projects, components, vulnerabilities, licenses, obligations, SBOMs, reports, search, the approval queue, and license policy. Cannot run scans, edit anything, or reach the source tree, credentials, or the audit log. |

Roles are **additive across teams**: a user can be `group_admin` in one team and `developer` in another. The role is evaluated per project based on the project's owning team. Every write action checks rank rather than an exact role match, so `viewer` is the floor below `developer` rather than a separate permission set.

The value in the second column is the only spelling the CSV import, the API and the settings `DEFAULT_MEMBER_ROLE` and `OIDC_GROUP_ROLE_MAP` accept. The Team Admin value is `group_admin`; `team_admin`, as documentation before 0.31.0 wrote it, is not accepted. The import screen refuses a CSV with that value, and the API rejects the whole request with `422`. `DEFAULT_MEMBER_ROLE=team_admin` only logs a warning and resolves to `viewer`. An `OIDC_GROUP_ROLE_MAP` pair that uses it is dropped, so that person falls back to `viewer` at the next sign-in.

`super_admin` is **not** a per-team role; it grants org-wide access regardless of team membership.

## The Users page

<!-- docs-uat: id=users-list-api kind=api auth=admin url=/v1/admin/users expect=status:200 tier=nightly -->
The `/admin/users` page lists every account in the deployment with role badges, activation status, last-sign-in timestamp, and team membership counts. Search by email or name; filter by role and status. Filters in force show as chips under the bar. **Export** sits at the right end of the bar and **Import** in the page header; both are secondary buttons. The page size and paging sit under the table.

![Admin Users page — search/filter toolbar and the user table with role + status columns](/img/screenshots/admin-users-list.png)

<!-- docs-uat: id=teams-list-api kind=api auth=admin url=/v1/admin/teams expect=status:200 tier=nightly -->
The companion `/admin/teams` page enumerates teams and the projects + members each owns:

![Admin Teams page — per-team rows with member and project counts](/img/screenshots/admin-teams-list.png)

## Adding people in bulk {#bulk-onboarding}

**/admin/users → Import** takes a CSV and adds everyone in it, reporting what
happened to each row. The first line names the columns:

```csv
email,full_name,team_id,role
ada@example.com,Ada Lovelace,3f1c...,developer
grace@example.com,Grace Hopper,3f1c...,viewer
```

Only `email` is required. `role` must be `group_admin` (Team Admin), `developer` or
`viewer`; a row that leaves it empty follows the deployment's
`DEFAULT_MEMBER_ROLE`, which is `developer` unless you set it. `super_admin`
cannot be granted here.

<!-- docs-uat: id=users-export-api kind=api auth=admin url=/v1/admin/users/export expect=status:200 tier=nightly -->
**Export** writes the same columns, so the file you download can be edited and
fed straight back in. It carries no passwords in either direction.

A password column is accepted but rarely wanted. On a deployment where people
sign in through your identity provider, leave it out: the account is created
with no password set. That person signs in through the provider, or sets a
password from **Forgot your password?** on the sign-in page. A password that is
present is held to the same policy as one chosen at signup.

A row with a malformed value (an unknown role, for example) makes the whole request fail: the screen refuses to send the file (`unknown_role`) and the API answers `422` for the whole request. Failures at the service step are independent: one address that already has an account does not stop the rows around it, and the result table lists every row. One request takes at most 500 rows, so split larger files. **Export** adds `is_active` and `last_login_at`, writes one team per person, and answers `413` above 50,000 rows.

**Deactivating in bulk** is API only (`POST /v1/admin/users/bulk-deactivate`, body `{"user_ids": ["<uuid>", ...]}`), with no screen. It keeps the same protections:
you cannot deactivate your own account or the last active administrator, and
either arriving in a list comes back as one failed row rather than refusing
the batch. Somebody already inactive is reported as unchanged. Deactivating
revokes their live sessions, and it stops any API key they issued unless that
key belongs to a [service account](./api-keys.md).

:::note Automation stops with the person
API key authentication checks that the issuer is still active. Deactivating
somebody therefore stops the pipelines using keys they issued. Move those keys
to a service account before the person leaves.
:::

## Onboarding a new user

In this release the portal does not send invitation emails. New users join by **self-registering** at `/register` with their corporate email; the password policy is enforced at registration (at least 8 characters, bcrypt cost 12, no commonly used passwords).

After they register, a `super_admin` adds them to the right team and assigns the role:

1. Ask the user to register at `/register`.
2. Once they appear under **/admin/users**, open the user drawer.
3. Grant team membership at the chosen role as described in [Onboarding teammates](#onboarding-teammates).

## Onboarding teammates {#onboarding-teammates}

Replace `<your-host>` with the address of your portal.

Only a super admin changes team membership; there is no way to delegate it to a Team Admin. The flow is:

1. Create the team at `/admin/teams` with **New team**.
2. The teammate self-registers at `https://<your-host>/register`.
3. Get the UUID the form asks for from the API: `GET /v1/admin/teams` for the team, `GET /v1/admin/users` for the user (the `id` field). The screens do not show them.
4. Either open the user's drawer, type the **Team UUID** and a role, and choose **Change role**. The drawer's membership list is read-only. Or open the team's drawer, enter the **User UUID**, choose a role (`developer` is the safe default) and choose **Add member**.

Result: the teammate sees the team's projects on next sign-in. Scripted mass onboarding uses `POST /v1/admin/teams/{team_id}/members {user_id, role}`.

## First sign-in through your identity provider {#auto-registration}

When the portal is pointed at your own identity provider, somebody who has
never signed in before is refused by default rather than given an account.
Everybody in the company can authenticate against the directory, and only some
of them are meant to have a portal account, so the roster is one you maintain.

Set `AUTH_AUTO_REGISTER=true` to admit them instead. What they get on arrival:

- An account, and a personal team of their own.
- The grade `OIDC_GROUP_ROLE_MAP` names for their groups, if you mapped any.
- If you mapped groups and theirs match none, the lowest grade, because a
  deployment that has mapped its groups has said what matching none means.
- With no group map at all, `DEFAULT_MEMBER_ROLE`, the same setting a bulk
  import follows.

:::caution Closing the roster takes two settings
`AUTH_AUTO_REGISTER=false` closes the provider door only. The sign-up form at
`/register` is a second one, and it is open by default: somebody signs up
under their work address, signs in through your provider, and the callback
links the provider identity to the account they just made for themselves.
They end up holding exactly the account the first setting was withholding.

Set `AUTH_SELF_REGISTRATION=false` as well. Both off means the roster is the
one your administrators maintain.
:::

The refusal is deliberately indistinguishable from any other failed sign-in.
Anyone in the directory can reach the login page, so a message saying "you
authenticated but have no account" would let them check which addresses are
registered.

The hosted providers (GitHub, Google) are unaffected and keep creating an
account on first sign-in, which is what a signup is.

## When a change to somebody's access takes effect {#permission-cache}

On the next request, unless you have asked otherwise. Every authenticated request
reads the user and their team memberships, so a demotion, a deactivation or a
removal from a team is in force on the next one. A scan progress connection that
is already open is checked every 30 seconds, so it closes within 30 seconds of
the account being deactivated or signed out, or losing access to the project the
scan belongs to. The permission cache below does not delay this check.

`PERMISSION_CACHE_TTL_SECONDS` trades some of that for fewer database reads. It
is off by default. Whatever you set it to is the longest a revocation can go
unfelt: for up to that many seconds, a worker may still be answering with the
grade somebody had before you changed it. The actions that need `developer` in
the project's own group, such as creating or archiving a project, starting a
scan or uploading an SBOM, read the role again each time, so a demotion to
`viewer` or a removal from the group stops those at once. Issuing a project's
webhook secret reads the `group_admin` role again in the same way. Two changes can
still take up to the lifetime: taking `super_admin` away from somebody, and a
demotion from `group_admin` for the other actions that need that role.

A change made through the portal does drop the cached answer, but only in the
worker that handled the request. The shipped deployments run four workers
(Docker Compose) or two pods of four (Helm), so most requests after a demotion
still land on a worker holding the old answer. Treat that drop as an
optimisation, not a second guarantee: the lifetime is the only number that
describes every worker.

Values above 300 seconds are clamped to 300. Reach for the database connection
pool first (`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`); this setting is worth turning
on when you have measured that permission reads are the cost, not before.

### When it is worth turning on {#permission-cache-criteria}

Turn it on only when all three of these hold at the same time. If any one of
them is not true, leave it at `0`.

1. The authenticated-read p95 is over your target.
2. The connection pool is already sized to this deployment (`DB_POOL_SIZE`,
   `DB_MAX_OVERFLOW`); see the connection budget guidance in
   [`.env.example`](https://github.com/bomlens/bomlens-portal/blob/main/.env.example).
3. Your organisation has accepted the revocation-delay ceiling above as
   policy, not as an accident.

And when all three hold, the ceiling on what it buys is modest. An
authenticated read costs 5 SQL statements measured today, one query per
request rebuilding the signed-in user's roles and team memberships (down
from 6 before a prior optimisation removed a redundant statement from that
same rebuild). This cache can remove at most that one remaining statement,
roughly 20% of the request's SQL, in exchange for the revocation-delay
window above. Weigh that fifth against the ceiling before you turn it on.

:::caution Deactivation is the case to think about
A demoted person can still read. A deactivated one is supposed to be gone, and
with a lifetime set they are not gone everywhere until it expires. If you need
a revocation to take effect the moment you make it, leave this at `0`. That is
the only setting under which "deactivated" and "cannot reach anything" are the
same instant.
:::

## Adding an existing user to a team

Users can belong to many teams. To add an existing user:

1. As a super admin, open **/admin/teams** → the team → **Members**.
2. **Add member** → enter the **User UUID** (see [Onboarding teammates](#onboarding-teammates)) → choose a role.

The user is added immediately; no email confirmation step is sent (they already have an account).

## Changing a user's role

The drawer at **/admin/users → user** shows the user's memberships (read-only) and a role form. A user can hold a different role in each team. To set the role in one team, enter that team's UUID, choose the role and choose **Change role**. `super_admin` is global and needs no team.

The audit log records the change as a `users` write with the role diff under `diff` (the audit row's `target_table` is `users`).

## Removing a user from a team

1. As a super admin, open **/admin/teams** → the team → **Members** → user → **Remove**.

The user loses access to the team's projects but their account remains. To deactivate the account entirely, see [deactivation](#deactivating-a-user).

## Last-super-admin protection

The portal **refuses** to demote or deactivate the last active `super_admin` in the organization. The pre-flight check runs inside a `SELECT … FOR UPDATE` transaction, so concurrent demote attempts are serialized rather than racing. If you try, the API returns:

```json
{
  "type": "about:blank",
  "title": "Last Super Admin Protected",
  "status": 422,
  "detail": "At least one active super_admin must remain in the organization.",
  "instance": "/v1/admin/users/01H…/role",
  "last_super_admin_protected": true
}
```

The `last_super_admin_protected: true` extension lets clients distinguish this guard from generic 422 validation failures.

To replace the last super-admin:

1. Promote a second user to `super_admin` first.
2. Then demote / deactivate the original.

The guard is enforced in two layers:

1. **API layer** — a `SELECT … FOR UPDATE` row-locked count inside `admin_user_service` rejects the demote / deactivate before commit.
2. **DB layer** — a PostgreSQL trigger (`trg_last_super_admin`, migration `0013`) raises `SQLSTATE 23514` for any `UPDATE`/`DELETE` on the `users` table that would leave zero active super-admins, including direct `psql` writes that bypass the API. The same `last_super_admin_protected` Problem Details extension is surfaced regardless of which layer caught the bypass.

## Recovering a deactivated super-admin {#recovering-a-deactivated-super-admin}

If the **last** super-admin row gets flipped to `is_active=false` despite the [last-super-admin protection](#last-super-admin-protection) — for example, an integration test against the deployment's database tripped `deactivate_user`, or another super-admin demoted you before promoting a replacement — re-run the same bootstrap script `scripts/install.sh` used at install time. It detects the existing row and lifts `is_active` back to `true` without touching the stored password.

<!-- docs-uat: id=users-recover-superadmin kind=shell ctx=host tier=nightly waiver=production-compose-operator-recovery-with-placeholder-creds -->
```bash
docker-compose -f docker-compose.yml exec -T \
  -e ADMIN_EMAIL="admin@example.com" \
  -e ADMIN_PASSWORD="<existing password — 12+ chars>" \
  backend python -m scripts.create_super_admin
```

What the script does, in order:

1. Looks up the row by `ADMIN_EMAIL`.
2. If the row exists **and** is a `super_admin` **and** is inactive → flips `is_active` back to `true`, commits, and prints `super admin <email> reactivated`. The stored password hash is **not** rewritten (a re-run stays non-destructive when you simply forgot the row was disabled).
3. If the row exists and is already active → prints `super admin <email> already exists — noop` and exits 0.
4. If the row exists but is **not** a `super_admin` → prints an error and exits non-zero. Promote or replace the row manually before re-running.
5. If no row matches → creates a fresh super-admin with the supplied password.

:::caution Password is left intact on reactivation
The `ADMIN_PASSWORD` value is **only** used when the row is being created. On the reactivation path the password hash stays as it was, so supply the current password, not a new one. If you have lost the password too, follow [Reset your password](../user-guide/auth-and-profile.md#reset-your-password) **after** reactivation lifts `is_active`, or, from 0.31.1, have a second super admin [send you a reset link](#send-a-password-reset-link).
:::

:::note Why a re-run, not a UI button?
Reactivating the *last* admin from the UI would be a bootstrap paradox — there is no admin available to click the button. The script runs inside the backend container with database credentials, so it is the safe recovery hatch even when no super-admin can sign in. The action is idempotent: running it on an already-active row is a no-op.
:::

## Helping somebody who cannot sign in {#sign-in-recovery}

The user drawer at **/admin/users → user** carries three actions for this, and
they answer different problems. All are recorded in the audit log.

### A forgotten password {#send-a-password-reset-link}

From 0.31.1, **Reset password** emails the user a link to choose a new password.
On any release, users can ask for the same link themselves with
**Forgot your password?** on the sign-in page.

1. **/admin/users** → user → **Reset password**.
2. Confirm. A link the user already received stops working once the new email is
   queued.

The link goes only to the email address on the account. It is the same link the
sign-in page sends: valid for one hour, for one use. You do not see it, and it
is not written to the logs or the audit log.

The confirmation means the email was queued, not that it arrived. If the user
does not receive it, look at the worker that sends it:

<!-- docs-uat: id=password-reset-mail-worker-logs kind=shell ctx=host tier=nightly waiver=production-compose-log-grep-diagnostic -->
```bash
docker-compose -f docker-compose.yml logs --tail=500 worker-default \
  | grep -E 'email_|notification_channel_'
```

`email_send_failed` means the mail server could not be reached or refused the
message for now, and the worker retries. `notification_channel_skipped` means
the worker itself has no `SMTP_HOST`.

When no email is sent, the portal says why, and a link the user already has
keeps working:

| Reason | What to do |
|---|---|
| The account is deactivated | Activate it first. |
| The user signs in through an external provider and has no password | Nothing, if they can sign in there. To set a password, they can use **Forgot your password?** on the sign-in page. |
| A link was issued recently and still works | Ask the user to check their inbox, or wait. The interval is `PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS`, five minutes by default, and links the user requested count too. |
| Email is not configured | Set the [SMTP variables](../reference/env-variables.md) for the backend and the workers. |
| The email could not be queued | Check that Redis is running, then try again. It can take up to 10 seconds before the portal reports this. If Redis answered late, the user may still receive an email whose link does not work. A link the user already had, and the next one you send, do. |

### Sign-in is refused before the password is even checked

Failed attempts are counted per email address, so an address can be refused
because of guesses that were never the account holder's. **Unlock sign-in**
clears that count.

1. **/admin/users** → user → **Unlock sign-in**.
2. Confirm.

Finishing a password reset clears the count too, and it needs the inbox rather
than the password, so this action is for somebody who has lost access to that
as well. It changes nothing else: the password, the sessions and the second
factor are all left as they were.

[Sign-in failures](#sign-in-failures) shows whether there were such guesses.

### A lost authenticator

**Clear second factor** appears only on an account that has one. It removes the
flag, the stored secret and every unused recovery code, and ends the sessions
that are open.

1. **/admin/users** → user → **Clear second factor**.
2. Confirm.

The user is notified in the portal that it happened. That notice is the point
of the action being reviewable: somebody who did not ask for their factor to be
cleared finds out that it was.

Do this only after you are satisfied the request came from the account holder,
by some channel other than their portal account. The action removes the control
that a stolen password would otherwise still run into, and a request to remove
it is exactly what somebody holding a stolen password would send.

A user who still has a recovery code does not need you: entering one where the
six digits are asked for signs them in, and `/profile` then issues a fresh set.

## Finding unused accounts {#unused-accounts}

<!-- docs-uat: id=users-unused-api kind=api auth=admin url=/v1/admin/users?activity=unused&unused_days=90 expect=status:200 tier=nightly -->
The **Activity** filter on **/admin/users** lists accounts that have not been used for 30, 90 or 180 days or more, longest unused first. The same list is `GET /v1/admin/users?activity=unused&unused_days=90`; `unused_days` takes 1 to 3650 and defaults to 90.

An account's last activity is the latest of these:

- the last sign-in
- the last session refresh (a browser left signed in refreshes without signing in again)
- the last change the person made that the audit log records
- the last use of an API key the person issued

The table shows it in **Last activity**, next to **Last sign-in**, and so does the account's drawer. What an administrator does to an account, such as deactivating it, does not count as that account's activity. A refused refresh does not count either, and neither does a sign-in that stops at the second factor.

<!-- docs-uat: id=users-never-api kind=api auth=admin url=/v1/admin/users?activity=never expect=status:200 tier=nightly -->
**No activity on record** (`activity=never`) lists accounts with none of the four. It includes accounts created recently, so the list shows the creation date. These accounts are not part of the unused list.

<!-- docs-uat: id=users-unused-days-needs-activity kind=api auth=admin url=/v1/admin/users?unused_days=30 expect=status:422 tier=nightly -->
`unused_days` without `activity=unused` is refused with 422. Service accounts are not listed; manage them on **/integrations**.

The result is an estimate from records, so check before you act:

- Session refreshes are recorded in the audit log under the person's name from 0.31.1 on. An earlier refresh shows only while its token record still exists, about a week, so just after upgrading somebody who has only been refreshing for months can look unused.
- Purging old audit log rows removes activity older than the purge. Keep the audit retention longer than the period you filter by.
- Deactivating a person also stops the API keys they issued. Before you deactivate, look for their address in the **Creator** column on **/integrations** and replace any key a pipeline still needs. A key used less often than the period you chose, for a yearly release for example, does not keep its issuer off the list.
- A request that presents a deactivated person's key is refused, but still updates the key's last-used time, which renews that person's last activity.

Nothing is deactivated automatically.

## Sign-in failures {#sign-in-failures}

**Administration > Sign-in failures** (`/admin/sign-in-failures`) shows how many
sign-ins failed over the last 24 hours up to 90 days, from which client
addresses, and against which accounts. The same data is at
<!-- docs-uat: id=sign-in-failures-api kind=api auth=admin url=/v1/admin/sign-in-failures?days=7 expect=status:200 tier=nightly -->
`GET /v1/admin/sign-in-failures?days=7`. Only a `super_admin` can read either;
anybody else gets a 404.

| Column | What it counts |
|---|---|
| Wrong password | The email and password did not match an account that can sign in. An unknown email, a deactivated account and an account without a password count here too |
| Wrong code | The password was right, the second-factor or recovery code was not |
| Sign-in locked | Refused before the password or the code was checked, because too many attempts on that email had failed |
| Too many requests | Refused by the limit per client address on the two sign-in steps. The account is not known |

The failure that starts a lock is counted once, as a wrong password or a wrong
code. These are not counted: a sign-in step that expired or was already used, a
wrong password that a signed-in user enters to confirm a change, a sign-in
through an identity provider that the provider or the portal refuses (the
portal does so for a deactivated account), and a request that is not well
formed. A wrong code after a sign-in through a provider is counted. The
second of these does add to the count that locks the sign-in, so an account can
show locked attempts and no others.

**What the numbers can leave out.** The totals by period count every attempt.
Addresses and accounts are kept one by one up to a limit per hour, those with
the most attempts first: 500 of each once the hour is over. The line below each
list says how many attempts have no address or account of their own. For
accounts, that line includes accounts that were deleted or
[erased](./user-anonymisation.md) since. An address that is dropped and comes
back within the hour is counted from then on.

**Emails that belong to nobody** are only counted. These counts do not store or
log what was typed, because people type passwords into that field by mistake.

**Client addresses.** An IPv6 address is counted as its /64 network. The address
is the one the [audit log](./audit-log.md) records, taken from
`X-Forwarded-For`. When every line shows the same address, the portal sees only
the proxy in front of it. A proxy that adds the client address to the header it
received, instead of replacing the header, can also show a value the sender
wrote. Set yours to replace it before you block an address you read here.

**Timing.** A failure shows up within about 15 seconds, under the hour it
happened in. While the database cannot be written, the counts wait in memory
for up to 24 hours, and the sign-in itself is not affected. A process that is
stopped normally saves what it has; one that is killed loses up to 15 seconds.
If the database cannot be written at that moment, all counts still waiting are
lost.
Counts are kept for 90 days, see [Data retention](./data-retention.md).

To be told about a rise, use the
[metric and its example alert](./disk-and-health.md#metrics).

## Deactivating a user

Deactivation revokes all refresh tokens and refuses the access tokens that are left (see [when a change takes effect](#permission-cache)). The user cannot sign in. Their audit-log entries persist (rows are append-only).

1. **/admin/users** → user → **Deactivate**.
2. Confirm.

Reactivation is a single click on the same screen.

Deactivation is the off-boarding action; erasing personal data is a separate, two-person [anonymisation](./user-anonymisation.md). To handle an erasure request, deactivate the user and follow the anonymisation procedure.

## Signing a user out everywhere {#sign-out-everywhere}

A user's drawer on **/admin/users** has a **Sign-in sessions** section
(`super_admin` only). It lists the sign-ins that have not expired yet: when each
started, when it was last renewed and when it expires. A session in use renews
itself, and each renewal moves the expiry. A session opened before the start was
recorded shows **Not recorded**. The list holds the 100 most recently renewed,
and says so when there are more. It has no address or browser, because the
portal does not store them with a session.

**Sign out all sessions** ends every one of them. It works on your own account,
on a deactivated one and when the list is empty: an access token stays valid for
up to `ACCESS_TOKEN_EXPIRE_MINUTES` after its session was signed out, and this
ends that too. A sign-in that is waiting for its second factor has to start
again.

| What | Ends |
|---|---|
| Requests with a token issued before the sign-out | On the next request. With `PERMISSION_CACHE_TTL_SECONDS` set, up to that many seconds later on the other workers (300 at most). |
| An open scan progress connection | Within 30 seconds. |
| Renewing a session | At once. |

The screen names the longer of the two delays after you confirm. Keep the clocks
of the backend hosts synchronised (NTP). The sign-out compares its own time with
the time in each token, so a token issued by a host whose clock runs ahead can
outlast the sign-out by that difference, or until it expires.

These are not ended:

- API keys, including the ones issued during one of these sessions. Revoke them
  on the [Integrations page](../user-guide/integrations.md).
- Password reset links already sent. They work for one hour.
- The user's session at an external sign-in provider.
- A download that has already started.

Somebody who knows the password, or can sign in at the external provider, can
sign in again. Signing in within the same second as the sign-out needs one
renewal, which the browser does by itself.

Over the API, `GET /v1/admin/users/{user_id}/sessions` returns the list and
`POST /v1/admin/users/{user_id}/sessions/revoke` ends the sessions and returns
how many were live. Repeating it succeeds. The audit log records it as
`user.sessions_revoked`, with the administrator as the actor.

### When an account may be stolen {#suspected-account-theft}

1. Deactivate the user if you need time to look into it. Nobody can then sign
   in, and the API keys they issued stop working, except those of a
   [service account](./api-keys.md). Activate the user again before step 3: a
   password reset email needs an active account.
2. **Sign out all sessions**.
3. **Reset password**. The email goes to the account's own address, so make sure
   first that the mailbox is not taken over too. Finishing the reset ends the
   sessions opened in the meantime. For somebody who signs in through an external
   provider, end the sessions and change the password there, then sign out all
   sessions here again.
4. If the second factor may be known as well, **Clear second factor** and have
   the user set it up again.
5. Revoke the API keys the user issued.
6. Read the [audit log](./audit-log.md) with the user as the actor.

## Creating a team

`super_admin` only.

1. On **/admin/teams**, click **New team** at the right of the page header. The create form opens above the list.
2. Enter a name, a slug and an optional description.
3. Click **Create team**.

The first member of the team is whoever you assign on the next screen.

## Nested groups {#nested-groups}

A team can have other teams nested under it, to any depth: a group hierarchy, not just one extra level. "Team" and "group" name the same underlying object in this product; this page says **team** when talking about membership and roles, and **group** when talking about where something sits in that hierarchy (its parent, its children, the whole branch under it). A group with no parent sits at the root of the organization, exactly like every team did before nesting existed.

Both actions below are `super_admin` only, from a group's detail drawer at **/admin/teams**.

### Moving a group

1. **/admin/teams** → open the group → **Move**.
2. **New parent** → pick a group, or **Root of organization (no parent)** to detach it from any parent.
3. **Move**.

<!-- docs-uat: id=groups-move-atomic-subtree kind=manual tier=manual -->
The whole subtree moves in one operation: every descendant of the moved group keeps its place under it, just with a new ancestor chain above the move point.

The **New parent** list only offers groups that already satisfy both guardrails below, so the form itself refuses to construct an invalid move:

- **Same organization only.** A group can only move under a group in its own organization.
- **Not under its own subtree.** A group cannot move under itself or under any of its own descendants: that would make it its own ancestor.

<!-- docs-uat: id=groups-move-cycle-409 kind=manual tier=manual -->
If either guardrail is somehow bypassed and the request reaches the API directly anyway, the server still refuses it: moving a group under itself or under its own descendant returns `409` (`Group Cycle Detected`, extension `cycle_detected: true`).

<!-- docs-uat: id=groups-move-cross-org-422 kind=manual tier=manual -->
Moving a group under a group in a different organization returns `422` (`Cross-Organization Move Not Allowed`, extension `cross_organization_move: true`). A standard deployment has exactly one organization, so there is nowhere else for a target group to belong; this check is a structural safety net, not something a normal admin workflow can trigger.

A move waits while a check policy change or a change request decision in the same organization is being written, because a move changes which policies the subtree resolves to. If that wait runs past 10 seconds, the move returns `503` (`Group Hierarchy Busy`) and nothing moves; try again.

A move can put projects under a weaker build gate or check policy, since they resolve along their new chain. The move is not held for approval, but its audit row records how many projects it loosens and which ones, archived projects included. `GET /v1/admin/teams/{group_id}/reparent-preview?new_parent_id=...` shows the same before you move ([details](../reference/check-policies-api.md#other-writes)).

A move can also lower a project's service tier, by leaving a link to a service outside that service's owner group's tree. While the organization asks for change approval (`loosening_only` or `all`), such a move is refused with `409` (`group-move-lowers-service-tier`), naming the services and counting the projects (archived ones too), and nothing moves; the preview reports it as `refused`. Unlink the project through a change request first ([services](../reference/services-api.md#link-approval)). Under `off` the move goes ahead.

### Creating a subgroup

1. **/admin/teams** → open the parent group → **Add subgroup**.
2. Name, slug, optional description.
3. **Create subgroup**.

<!-- docs-uat: id=groups-subgroup-inherits-org kind=manual tier=manual -->
The new group inherits its parent's organization automatically: there is no organization picker here, unlike creating a root team.

<!-- docs-uat: id=groups-subgroup-slug-conflict-409 kind=manual tier=manual -->
A slug already used by one of the parent's other direct children is refused with `409` (`Group Slug Conflict`) before anything is written.

### The permission cascade

Whether a group's contents are visible beyond its own direct-membership list is controlled by `GROUP_CASCADE_ENABLED`, on by default; the setting itself, including how to turn it off, is documented in [`.env.example`](https://github.com/bomlens/bomlens-portal/blob/main/.env.example). What turning it on changes, day to day:

<!-- docs-uat: id=groups-cascade-nearest-wins kind=manual tier=manual -->
- **Nearest membership wins.** A user's effective role at a group is the role of their nearest direct membership, walking up from that group toward the root. A `developer` who also holds `group_admin` two levels up still gets `developer` at the group closer to them: a demotion at a child always overrides a promotion at a parent, never the other way round.
<!-- docs-uat: id=groups-cascade-sibling-isolation kind=manual tier=manual -->
- **Sibling branches stay isolated.** A membership in one group says nothing about a sibling branch, however deep. Access only ever flows down a single ancestor line, never sideways.
<!-- docs-uat: id=groups-cascade-subtree-widening kind=manual tier=manual -->
- **The accessible set widens to the subtree.** Someone with a direct membership in a group can see and reach everything under it: the dashboard, search, inventory, and every scan/project/license-policy/component-approval list widens to the whole subtree, not just that one group.
<!-- docs-uat: id=groups-cascade-existence-hiding kind=manual tier=manual -->
- **Existence-hiding still applies.** A group outside a user's accessible set 404s, not 403s, exactly like the flat model always has. The one visible exception is the ancestor breadcrumb on a group's detail page: it names every ancestor up to the root, even one the viewer cannot otherwise open, purely so they know where they are in the tree; it does not let them open that ancestor or learn anything else about it.
<!-- docs-uat: id=groups-cascade-superadmin-bypass kind=manual tier=manual -->
- **`super_admin` is unaffected either way.** It bypasses both the flat and the cascaded checks at the gate layer regardless of this setting.

Turning `GROUP_CASCADE_ENABLED` off returns every check to exactly the flat behavior teams had before nesting existed: a user's role and accessible set are their direct memberships only, regardless of any parent a group carries.

:::note A separate mechanism resolves license and gate policy
A project's effective license/gate policy already walks up its group's ancestors to the nearest one with a policy set (the same nearest-wins shape as the cascade above), but that resolution is unconditional and does not depend on `GROUP_CASCADE_ENABLED`. Turning the flag off changes who can see a group's contents; it does not change which policy applies to a project. See [Policy design](../best-practices/policy-design.md).
:::

:::caution Per-gate check policies do follow the setting
The per-gate [check policies](../reference/check-policies-api.md) are the exception: while `GROUP_CASCADE_ENABLED` is off, a group's check policy row applies to that group only, and a change to it is judged, and approved where approval is required, for that group alone. Turning the setting on makes every such row apply to the group's subgroups too, including rows approved while it was off, without a new approval. Before turning it on, read the effective policy of the subgroups (`GET /v1/check-policies/groups/{group_id}` or `GET /v1/check-policies/projects/{project_id}`) and review the group rows that would spread. A change request worked out while the setting was the other way is not applied after the change: its approval answers 409 `apply_unavailable`, and the requester asks again.
:::

### Where /groups fits

**/admin/teams** is the admin management surface: `super_admin` only, and the only place to move a group or create a subgroup. **/groups** is a separate, read-only surface any authenticated member reaches from the main navigation; it lists the groups their membership (direct or cascade-inherited) lets them see, with drill-down navigation and a flat, whole-tree name search.

<!-- docs-uat: id=groups-list-api kind=api auth=user url=/v1/groups expect=status:200 tier=nightly -->
A group's detail page on /groups shows its ancestor breadcrumb, its direct members and its cascade-inherited members in two separate sections, its subgroups, and its projects. There is no move or create action here: those stay `/admin/teams`-only.

<!-- docs-uat: id=groups-detail-404-hidden kind=api auth=user url=/v1/groups/00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
A group that does not exist, or one the caller cannot reach, returns the same `404` either way.

:::note "New project" from a group you only reach through the cascade
A single active-team selector in the top bar decides which team a new project is created under. Clicking **New project** from a group's detail page on /groups can point that selector at a group you can see through the cascade but do not hold a direct membership in; the project-creation form cannot submit into a group you are not a direct member of, so it shows an explicit **Active team needs attention** control instead of silently guessing a different team for you. Use the team switcher to pick a team you belong to directly, then create the project. This is expected behavior, not a bug.
:::

## Renaming a team

Only a `super_admin` can rename a team; anyone else gets `404`. The team's `name`, `slug`, and `description` are mutable via `PATCH /v1/admin/teams/{team_id}`.

Team archiving (a hidden state that disables new project creation while keeping existing projects readable) is on the roadmap. In this release a team can only be renamed or deleted by a `super_admin`.

Deleting a team is **guarded**: `DELETE /v1/admin/teams/{team_id}` is refused with `409` (RFC 7807 body carries `team_has_projects: true` and `project_count`) while the team still owns any **non-archived** project, and with `422` (`team_has_active_scans: true`) while any project has a queued/running scan. Archive every project first (Project Settings → Archive), then delete the team. A team that has child groups is refused with `409` (`Team Has Children`): delete or move the child groups first. Removing or demoting a team's last Team Admin is refused with `422` (`last_team_admin_protected`) while other members remain: name another Team Admin first. `GET /v1/admin/teams/{team_id}/delete-preview` lists the projects whose policy the delete would loosen. Archived projects do not block the delete: the team delete CASCADE-removes them (and their scans/findings) once no live project remains. A delete waits while a policy change, a change request decision or a group move in the same organization is being written; past 10 seconds it returns `503` (`Group Hierarchy Busy`) and nothing is deleted.

## Sessions

| Token | Lifetime | Storage |
|---|---|---|
| **Access token (JWT)** | 30 minutes | Memory (in-app), `Authorization: Bearer …`. |
| **Refresh token** | 7 days, with rotation + reuse detection. | HttpOnly + Secure cookie, SameSite=Lax. |

Reuse detection: if a refresh token is presented twice, the entire token family is invalidated and the user is forced to re-authenticate on every device. This catches refresh-token theft.

## Verify it worked

After onboarding a user:

<!-- docs-uat: id=users-verify-signin kind=api auth=user url=/auth/me expect=status:200 fixture=seed_demo tier=nightly -->
1. The user can sign in at `/login` with the password they set during registration.
<!-- docs-uat: id=users-verify-active kind=sql ctx=postgres expect=rows:1 fixture=seed_demo tier=nightly -->
2. **/admin/users** lists the user with `is_active = true`.

   ```sql
   SELECT count(*) FROM users
    WHERE email = 'dev@demo.trustedoss.dev' AND is_active;
   ```

<!-- docs-uat: id=users-verify-membership-audit kind=manual tier=manual -->
3. The audit log records the team-add as a `memberships` insert.
<!-- docs-uat: id=users-verify-member-role kind=sql ctx=postgres expect=rows:>0 fixture=seed_demo tier=nightly -->
4. The user appears in the team's member list with the assigned role.

   ```sql
   SELECT count(*) FROM memberships m
     JOIN users u ON u.id = m.user_id
    WHERE u.email = 'dev@demo.trustedoss.dev'
      AND m.role = 'developer';
   ```

## Troubleshooting

### A new user cannot register

Self-registration is open by default. Check that the user is hitting the correct URL (`/register`), the email passes basic format validation, and the chosen password meets the policy (at least 8 characters, not in the NIST-banned list).

### Cannot promote my own role

Self-elevation is blocked. Ask another `super_admin` to do it. If you are the only super admin, the change has to be made by a second super admin, so keep at least two.

### "User already exists" when adding to a team

The email is already a portal account (possibly already a member of a different team). Use [Onboarding teammates](#onboarding-teammates) with that user's UUID, which only attaches the membership.

## Roadmap

The following capabilities are described elsewhere in early docs but are **not** shipped in this release. They are tracked for upcoming minor releases:

- Email-based invitation flow with one-time 24-hour activation links and a `pending` user status.
- Team archive state (hide-and-disable while preserving read access).

## See also

- [API keys](./api-keys.md) — service-account credentials
- [Audit log](./audit-log.md)
- [Approvals](../user-guide/approvals.md)
- [Team structure](../best-practices/team-structure.md) - when to split a team versus nest a subgroup
