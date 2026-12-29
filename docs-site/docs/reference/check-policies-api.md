---
id: check-policies-api
title: Check policies API
description: Read and write how each security check gate is enforced, per group and for the organization, and which changes wait for a second person.
sidebar_label: Check policies API
---

# Check policies API

:::note Switched by a setting
The check policies API is on by default since 0.32.0. `CHECK_POLICIES_WRITE_ENABLED=false`
(`env.checkPoliciesWrite=false` for Helm) turns it off. While the setting is off,
every path below answers 404 exactly as a path that does not exist, and the
OpenAPI document (`/openapi.json`) leaves the paths out. These policies are
read by the [per-gate checks](gate-result-checks.md) and the
[gate verdicts](gate-verdicts-api.md); the `gate` field of `gate-result`, which
the exit code CI jobs use, does not read them.
:::

A check policy says how one gate (`sca`, `sast`, `secret_detection`, `iac`,
`container`, `dast`) is enforced: from which severity it blocks
(`block_severity`: `critical`, `high`, `medium`, `low` or `info`), optionally from which stored priority
([`block_priority`](#block-priority)), whether it blocks, warns or only
observes (`enforcement_mode`), and what it reports when the run it needs is
missing (`missing_run_mode`). The organization and each group can set a row per gate.

```
GET    /v1/check-policies/projects/{project_id}
GET    /v1/check-policies/groups/{group_id}
PUT    /v1/check-policies/groups/{group_id}/gates/{check_type}
DELETE /v1/check-policies/groups/{group_id}/gates/{check_type}
GET    /v1/check-policies/organizations/{organization_id}
PUT    /v1/check-policies/organizations/{organization_id}/gates/{check_type}
DELETE /v1/check-policies/organizations/{organization_id}/gates/{check_type}
PUT    /v1/check-policies/organizations/{organization_id}/settings
```

Every endpoint needs a signed-in user. Errors are Problem Details
(`application/problem+json`) with a `reason` token.

## How a project's policy is worked out {#resolution}

Each field is resolved on its own. The group value is the nearest group along
the project's group chain that set the field (only the project's own group
while nested groups do not inherit, `GROUP_CASCADE_ENABLED=false`; turning
it on later spreads group rows to subgroups without a new approval, see
[Users and teams](../admin-guide/users-and-teams.md)). The organization row is
a floor: the effective value is the stricter of the group value and the
organization's. Where the organization set nothing, the
built-in default is the floor: SCA blocks at `critical`, every other gate
observes, and a missing run is `failed`.

`GET /v1/check-policies/projects/{project_id}` returns the effective policy of
every gate and, per field, where it came from (`origin`: `group`,
`organization` or `default`). `floored_group_id` names a group whose looser
value the floor overrode. `GET .../groups/{group_id}` returns the group's own
rows (`rows`) and what a project in that group resolves to (`effective`).
`GET .../organizations/{organization_id}` returns the organization's rows, its
floor per gate (`floors`), its change settings and its `policy_revision`.

## Priority threshold {#block-priority}

:::note Switched by a setting
`block_priority` exists only while `BLOCK_PRIORITY_ENABLED=true`
(`env.blockPriority=true` for Helm). While the setting is off, a write that
names `block_priority`, even as `null`, is refused with 422 as an unknown field
is, a write keeps the value the row already has, the answers and the OpenAPI
document leave the field out, and the per-gate checks count findings by
severity only.
:::

`block_priority` is a second threshold beside `block_severity`: the stored
finding [priority](../user-guide/devsecops-findings.md#priority-storage)
(`urgent`, `high`, `medium`, `low`) at or above which a finding also counts
against the gate. A finding counts when either threshold says so, so setting
both can only block more. `urgent` counts the fewest findings and `low` the
most. `null` means no priority threshold, which is also what a gate resolves
to when no row sets it: there is no built-in priority default.

It is resolved like every other field: the nearest group value, with the
organization's value as a floor, keeping the stricter of the two. Removing it,
or moving it towards `urgent`, is a loosening and goes through
[approval](#approval) like any other.

A threshold that cannot be judged never passes silently. While an open finding
below `block_severity`, not released by an exception, has no stored priority,
or only one from before a change, and nothing else blocks:

- with stored priorities on (`PRIORITY_STORAGE_ENABLED=true`), the gate is
  `processing` with reason `priority_pending`. See
  [what ends the wait](#priority-wait).
- with them off, nothing will compute the priority: the gate is `no_run` with
  reason `priority_unavailable` and follows the policy's `missing_run_mode`.
  Turn stored priorities on before setting a threshold.

`priority_unjudged_count` in the [gate result](gate-result-checks.md) says how
many findings that is.

### What ends the wait {#priority-wait}

When something a priority is computed from changes, the change also records
that the project and gate owe a new computation, unless it computed the new
priorities itself. Until one of every finding of that gate is done, the
stored priorities are not used, so a finding whose severity rose is never
judged by its old tier. A computation is owed after:

- an upload that touched more than 1000 findings, or whose own computation
  failed;
- a reachability result, a removed scan, or a KEV listing or an EPSS
  percentile that can move a tier;
- a change made while stored priorities were off, once they are on again;
- the first time stored priorities are on, and after turning deployment
  records on or off;
- with deployment records on, a production deployment, a service link, or a
  group move that changes which production deployments count.

The change asks the recompute task for it. If that request is lost, fails or
finds the findings locked, a catch-up task
(`trustedoss.finding_priority_catch_up`) tries again. While
`BLOCK_PRIORITY_ENABLED` and `PRIORITY_STORAGE_ENABLED` are on, it runs every
five minutes, whether or not gate verdicts are on. One run starts at most 200
computations and starts none after 60 seconds, the one tried longest ago
first, so a project whose computation fails every time does not hold up the
others. With many projects waiting, such as right after you turn stored
priorities on, this can take several runs. The daily pass at 03:35 UTC computes
all of them, and an administrator can start that pass by hand
([Turning on prioritisation](../admin-guide/prioritisation.md)).

While the worker is down nothing is computed, so the gate keeps waiting until
it is back. A CI job does not wait with it: the job stops, without passing,
after `TRUSTEDOSS_VERDICT_TIMEOUT` seconds (`verdict-timeout-seconds` in the
GitHub Action, 600 by default; see [Gate mode](../ci-integration/gate-mode.md)).
The findings of an archived project are not computed again until it is restored.

A stored priority is recomputed when its inputs change (EPSS, KEV, the
services a project serves), so with a threshold set the
[gate result](gate-result-checks.md) for the same commit can change between
two calls. A stored [gate verdict](gate-verdicts-api.md#reevaluation) is judged
again when a priority moves to another tier.

Findings of [excluded](../user-guide/components-and-licenses.md#excluded-scope)
components do not count by priority either. The policy screen has no control
for this field yet; saving another field there keeps the stored value.

While the setting is off a stored value is kept, never dropped unseen, for the
policy screen and API clients alike:

- `DELETE` of a row that holds one clears the other fields and keeps the row
  with that value; the answer returns the row. Repeating it changes nothing
  and leaves `policy_revision` as it is. With the setting on, `DELETE`
  removes the row, and losing the threshold is a loosening like any other.
- A change request made meanwhile carries the value in `payload.values` (and
  `payload.previous`), so that approving the request does not clear it.
- Moving a group counts a threshold it loses as a loosening, since the value
  is in force again once the setting is on.

## Writing {#write}

<!-- docs-uat: id=check-policy-put kind=manual tier=manual -->
```http
PUT /v1/check-policies/groups/{group_id}/gates/sast
Content-Type: application/json

{"enforcement_mode": "warn", "justification": "Rolling out SAST to this group"}
```

A field you leave out is stored as null, so the group stops deciding it and
inherits it again. `DELETE` removes the row (one that holds a
[priority threshold](#block-priority) the setting hides keeps it); an optional body carries a
`justification`.

Group rows are written by administrators of that group, or of a group above
it while nested groups inherit, and by super admins. Organization rows and
settings are written by super admins. A row on a group reaches its subgroups,
so a write that changes the value of other groups also needs administration
of each of them: an administrator of a parent who is a direct viewer of a
subgroup (the nearest membership decides the role) gets 403
`not_group_admin` for a parent write that changes that subgroup, whether it
would apply at once or open a change request.

Visibility and authority are checked again once the write holds the
organization's lock. A group moved, or a membership removed, while the write
waited is answered as it is now: 404 for a group you no longer see, 403 for
one you no longer administer, and nothing is written or requested.

A write answers in one of two ways:

| Status | `outcome` | Meaning |
|---|---|---|
| 200 | `applied` | The change is in force. `policy_revision` is the organization's new revision. |
| 202 | `requested` | Nothing changed yet. A [change request](change-requests-api.md) (`change_request_id`) waits for a second person to approve it. |

Both answers carry `classification` (`loosening` or `other`), `loosened` (the
fields that would resolve weaker, per group, at most 100), `loosened_count`,
`affected_project_count` and `loosened_project_count`.

## Which writes wait for approval {#approval}

A write loosens when any field of any group of the organization would resolve
weaker afterwards: a lower blocking severity (`critical` blocks less than
`high`), a priority threshold removed or moved towards `urgent`, a weaker mode (`observe` is weaker than `warn`, which is weaker than
`block`), or `pending` instead of `failed`. Every group is compared, including
groups without projects yet, so a project created later does not inherit an
unapproved loosening. A write to an organization row also loosens when the
organization's floor itself goes down, for example below the built-in SCA
default.

A group's own value counts even when it does not decide the result today. A
group value that goes weaker, or is removed, is a loosening although the
organization floor or the built-in default keeps the effective value where it
is (its entry in `loosened` has `hidden: true`): a later lower floor would
otherwise bring the weaker value into force without anybody approving it.

The organization setting `policy_change_approval` decides what happens:

| Value | A write that loosens | Any other write |
|---|---|---|
| `off` | applied | applied |
| `loosening_only` (default of an organization created on 0.32.0 or later) | change request | applied |
| `all` | change request | change request |

An organization created before 0.32.0 keeps the value it had, `off` unless
somebody changed it ([upgrade notes](../installation/upgrade.md#policy-change-approval)).

Change requests need `CHANGE_REQUESTS_ENABLED`, which is on by default. While
it is off, a write that needs a request answers 409 `change_requests_disabled`
and changes nothing. Lowering `policy_change_approval` needs a request too, and
goes through this API, so both `CHANGE_REQUESTS_ENABLED` and
`CHECK_POLICIES_WRITE_ENABLED` have to be on for it. The way out is to turn them
on again and restart the portal.

Every applied change, direct or approved, raises the organization's
`policy_revision` by one. A direct write that leaves every value as it was does
not. A request records the revision it was worked out
against, so a direct change that lands before the approval makes the approval
answer 409 `revision_conflict`. Moving a group under another parent raises the
revision too, because it changes the chain its projects resolve along.

A request also records whether nested groups inherited
(`GROUP_CASCADE_ENABLED`) when it was worked out. If the setting is different
when the request is approved, the approval answers 409 `apply_unavailable`
and the request stays pending, so a change reviewed for one group never
applies to subgroups nobody reviewed. Cancel it and ask again.

While `CHECK_POLICIES_WRITE_ENABLED` is off, approving a pending check policy
or settings request answers 409 `apply_unavailable`, nothing changes, and the
request stays pending. Once the setting is on again it can be approved, or
the requester cancels it, or it expires.

## Change settings {#settings}

<!-- docs-uat: id=check-policy-settings-put kind=manual tier=manual -->
```http
PUT /v1/check-policies/organizations/{organization_id}/settings
Content-Type: application/json

{"policy_change_approval": "loosening_only"}
```

`policy_change_approval` is `off`, `loosening_only` or `all`.
`gate_policy_floor` (boolean, off by default) is stored for the gate policy
floor of a later release. `gate_reflects_exceptions` (boolean) makes the
[build gate](gate-result-checks.md#exceptions-in-gate) leave out critical
findings an approved exception released. It is on for an organization created on
0.32.0 or later and off for an older one. While the deployment sets
`GATE_FIELD_REFLECTS_EXCEPTIONS`, that value applies to every organization and
this one has no effect. Lowering `policy_change_approval`, turning
`gate_policy_floor` off and turning `gate_reflects_exceptions` on are loosening
changes: under `loosening_only` or `all`
they become a change request that another super admin decides. The rule uses
the setting as it is before the write.

### Let the build gate read exceptions {#turn-on-gate-exceptions}

There is no screen for this setting. A super admin turns it on with the API,
using the organization's UUID from `GET /v1/admin/organizations` and
[an access token](api-overview.md#get-a-token-and-ids):

<!-- docs-uat: id=gate-reflects-exceptions-put kind=shell ctx=host tier=manual waiver=example-host-and-jwt-placeholder -->
```bash
curl -sS -X PUT "https://<your-host>/v1/check-policies/organizations/<organization-uuid>/settings" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" -H "Content-Type: application/json" \
  -d '{"gate_reflects_exceptions": true}'
```

`200` means it is in force. `202` means a change request waits for another super
admin to approve it. Both answers give the number of the organization's projects
(`affected_project_count`) and of those whose gate would go from `fail` to
`pass` on their current scan (`gate_passing_project_count`, null when that took
too long to work out or more than 5,000 projects have an exception). Where the
setting is on already nothing changes: the answer has `affected_project_count` 0
and no `gate_passing_project_count`. A change request keeps the numbers of the moment it was made.
If `GATE_FIELD_REFLECTS_EXCEPTIONS` is set, changed or removed after that,
approving the request is refused with 409: reject it and ask again.

`GET` on the same path without `/settings` shows the stored value
(`gate_reflects_exceptions`), what the gate does now
(`gate_reflects_exceptions_in_force`) and who decides it
(`gate_reflects_exceptions_decided_by`: `organization`, or `deployment` while
`GATE_FIELD_REFLECTS_EXCEPTIONS` is set).

## Gate policies, not applicable declarations and baseline keys {#other-writes}

`policy_change_approval` also governs three older writes. Under `off` they
answer exactly as they always have. Under `loosening_only` or `all` they follow
the table above, answer with the same 200 or 202 body as a check policy write,
and every write that applies directly and changes something (for a build gate
policy, its name counts) raises `policy_revision` by one. A 202
answer carries no `ETag`, because the row has not changed.

- Build gate policies (`PUT` and `DELETE /v1/gate-policies/teams/{team_id}`,
  `PUT /v1/gate-policies/org/{organization_id}`). A write loosens when a group
  the row reaches would be gated more weakly: `epss_threshold` higher or
  removed, `reachable_critical_only` turned on, `malicious_blocks` turned off,
  or a status left out of `approval_required_statuses`. The build gate reads
  the whole group chain whatever `GROUP_CASCADE_ENABLED` says, so a group row
  always reaches its subgroups. A `PUT` takes an optional `justification`,
  which goes on the change request and not on the row. `If-Match` and
  `If-None-Match` are checked before the write is judged.
- Declaring a check not applicable (`PUT
  /v1/projects/{project_id}/security-checks/{check_type}/settings`) when the
  project's policy for that check is `block`. Withdrawing a declaration, or
  changing only its reason, is not a loosening, and a write that changes
  nothing opens no request.
- Designating, replacing and revoking a baseline upload key
  (`.../security-checks/{check_type}/baseline-keys`) when the project's policy
  for that check is `block`. Each of the three changes which uploads count as
  evidence for a blocking gate, so each is a loosening.

A service's exposure and environment follow the same setting; the
[services API](services-api.md#approval) describes how.

Under `loosening_only` or `all` a gate policy write also needs administration
of every group whose gate it changes (403 `not_group_admin`), and both kinds
of writes check visibility and role again once they hold the organization's
lock. Approving applies the change as the requester: the declaration, the
designation or the revocation records the requester as its author. Approval
answers 409 `apply_unavailable` when the change can no longer be made, for
example when the key was narrowed to read-only after the request. Under `off`
none of this applies and the writes keep their old checks.

A declaration or designation made while its gate observes or warns applies
directly, since it loosens nothing then. So that it cannot neutralise a later
block unapproved, a check policy write that makes a gate block (on a group or
the organization) is a loosening under `loosening_only` or `all` for every
project that has such an exemption no change request approved. Archived
projects count, because the exemption is back when the project is restored;
their entry adds `project_archived: true`. Each of
those projects is listed in `loosened` with its `project_id`, `field`
`enforcement_mode` and `after` `block`. A declaration or designation records
the request that approved it; one made directly, or made before this rule
existed, counts as unapproved, and withdrawing a declaration drops its
approval. A group move preview names these projects too. The rule applies
only when a write makes a gate block: when an organization switches from
`off` to `loosening_only`, exemptions already under a gate that blocks are
not counted, because they predate approval.

Narrowing an API key to read-only or revoking it always takes effect at once,
in every mode: a key that may be compromised does not wait for approval. Its
designations stop counting, and the gate fails closed: no upload counts as
baseline evidence for that gate until another key is designated, so its open
findings stay open. On a blocking gate that new designation is itself a
loosening change.

Moving a group or deleting one is not held for approval. The audit row of a
move or a delete records how many projects, archived ones included, would be
gated more weakly
(`policy_loosened_project_count`) and their ids (`policy_loosened_project_ids`,
at most 100). Only the build gate policy and the per-gate check policies are
compared: a license policy that changes with the move is not counted. Super admins
can see the same numbers before acting:

```
GET /v1/admin/teams/{group_id}/reparent-preview?new_parent_id={parent_id}
GET /v1/admin/teams/{team_id}/delete-preview
```

Both answer `affected_project_count`, `loosened_project_count` and
`loosened_project_ids`, and refuse what the move or the delete would refuse
(404, 409 for a cycle, 422 across organizations). While the organization asks
for approval (`loosening_only` or `all`) the move preview also answers `service_tier_lowered_project_count`, `service_tier_lowered_services`
and `refused`, which is true when the move would be refused because it lowers
a service tier ([services](services-api.md#link-approval)). Under `off` it
answers the three fields above only. Leave `new_parent_id` out
to preview a move to the top of the organization. A group can only be deleted
once it has no live project and no subgroup, so its delete preview is empty
today.

## Errors {#errors}

The answers come in this order: whether you can see the group or
organization, then whether you may write it, then the state.

| Status | `reason` | When |
|---|---|---|
| 404 | `not_found` | No such group, organization or project, or you cannot see it. |
| 403 | `not_group_admin` | You can see the group but do not administer it, or the write changes another group you do not administer. |
| 403 | `not_super_admin` | Only a super admin writes organization rows and settings. |
| 404 | `not_set` | `DELETE` of a gate that has no row here. |
| 409 | `already_open` | A change request on the same row (or the settings) is already pending. |
| 409 | `change_requests_disabled` | The write needs a change request and `CHANGE_REQUESTS_ENABLED` is off. |
| 422 | | An unknown gate, field or value. |
| 429 | | Too many changes in a short time (`SECURITY_FINDING_MUTATION_RATE_LIMIT`). |
| 503 | `busy` | Another policy change holds the organization. Retry after `Retry-After`. |
