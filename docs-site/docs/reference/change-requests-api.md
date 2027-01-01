---
id: change-requests-api
title: Change requests API
description: Read policy change requests, apply or reject one somebody else asked for, and withdraw your own.
sidebar_label: Change requests API
---

# Change requests API

:::note Switched by a setting
Change requests are on by default since 0.32.0. `CHANGE_REQUESTS_ENABLED=false`
(`env.changeRequests=false` for Helm) turns them off. While the setting is off,
every path below answers 404 exactly as a path that does not exist, and the
approvals queue (`GET /v1/transition-approvals`) has no `change_requests` or
`change_requests_total` field. The OpenAPI document (`/openapi.json`) leaves out
the paths and the fields too.
:::

A change request is a policy change that waits for a second person. When one of
the [changes below](#what-waits) would weaken enforcement, the write records a
request instead of changing the policy, and an administrator other than the
requester applies or rejects it. The [check policies API](check-policies-api.md) opens requests
for per-gate policies and the organization's change settings, and the build
gate policy, not applicable and baseline key writes open them too
([details](check-policies-api.md#other-writes)), and so does lowering a
service's exposure or environment, or linking or unlinking a project in a way
that lowers its service tier ([details](services-api.md#approval)).
This page covers reading and deciding them.

```
GET   /v1/change-requests
GET   /v1/change-requests/{change_request_id}
POST  /v1/change-requests/{change_request_id}/decision
POST  /v1/change-requests/{change_request_id}/cancel
```

Every endpoint needs a signed-in user. Errors are Problem Details
(`application/problem+json`) with a `reason` token.

`GET /v1/change-requests` takes `state` as a filter, and the parameter can be
repeated (`?state=pending&state=applied`). The answer is one page, oldest first:
`{"items": [...], "total": N, "page": 1, "page_size": 50}`. `total` counts every
request you can see that matches, so there is more to read while
`page * page_size` is below it. `page` starts at 1, and `page_size` is 50 unless
you ask for another size, up to 200; a value outside the bounds is a 422. A
decided request leaves `state=pending` and the later ones move up, so after a
decision read the same page again instead of the next one.

## What waits for approval, and what does not {#what-waits}

While the organization asks for approval
([`policy_change_approval`](check-policies-api.md#approval)), these wait when
they weaken enforcement:

- the per-gate check policies of a group or the organization;
- the build gate policy of a group or the organization;
- declaring a check not applicable, and designating, replacing or revoking a
  baseline key, where that gate blocks;
- lowering a service's exposure or environment, and linking or unlinking a
  project in a way that lowers its service tier;
- releasing the [evidence of an earlier source match](../admin-guide/source-matching.md#off);
- using [decisions about a source match](../user-guide/components-and-licenses.md#source-match-decide)
  that take something away that is held against the project;
- the organization's [change settings](check-policies-api.md#settings):
  lowering `policy_change_approval`, turning `gate_policy_floor` off or turning
  `gate_reflects_exceptions` on.

That is the list under `loosening_only`. Under `all`, a change to any of these
that weakens nothing waits too, whether or not the gate blocks. The one
exception is linking or unlinking a project without lowering its service tier,
which still applies at once.

These apply at once, whatever the setting says:

- [license policies](license-policies.md): category overrides, license
  exceptions and `malicious_exceptions`. One can let a build pass that failed
  before;
- moving a group under another parent. The audit entry of the move counts the
  projects whose build gate policy or per-gate check policy it loosens and names
  at most 100 of them. It does not count a license policy that changes with the
  move, or an [exception](gate-result-checks.md#exceptions-in-gate) of a group
  that starts or stops reaching the projects. A move that would lower a service tier is refused instead;
- choosing the [baseline source](../admin-guide/security-check-uploads.md#baseline-source)
  of the `sca` or `container` check. The project's Team Admins are notified of it.

## What a request records {#fields}

| Field | Meaning |
|---|---|
| `target_kind` | What the change is about: `gate_policy`, `check_policy`, `not_applicable`, `baseline_key`, `org_setting`, `service_attribute`, `service_link` or `source_match`. |
| `target_id`, `target_key` | The group, project, service or organization the change is on, and the part of it (a check type, a setting) when one target has several. |
| `group_id` | The group whose administrators decide. Null for an organization-wide change, which super admins decide. |
| `payload` | The requested change. |
| `base_revision` | The organization's policy revision the change was worked out against. If another policy change lands in between, approving the request answers 409 (`revision_conflict`). |
| `classification` | `loosening` when the change weakens enforcement anywhere, otherwise `other`. |
| `state` | `pending`, `applied`, `rejected`, `cancelled` or `expired`. |
| `justification` | The reason the requester gave, or null. |
| `requested_by_user_id` | Who opened the request; null when that account was deleted. |
| `target_name`, `target_project_name` | The name of the target and, for `service_link`, of the project. Null when you cannot read that group, project or service yourself, and for an organization-wide request. The answers of a decision and a withdrawal leave them null. |
| `requested_by_name` | The requester's name, or their address without one. Null when you cannot read the member list of `group_id`, or when they are not on it. |
| `decided_by_user_id`, `decision_note` | Who decided it and the note they gave; null while pending. |
| `created_at`, `closed_at` | When the request was opened and when it left `pending` (null while pending). |
| `expires_at` | 14 days after the request. A pending request past this time is closed as `expired` within the hour and cannot be decided. |

Only one request per target can be pending. Opening another while one waits
answers 409 (`already_open`).

A `source_match` request has one of two actions in its `payload`. Without an `action` it
releases the evidence of the project. With `apply_bundle` it uses the decisions of one preview
on one branch: `bundle_id`, `ref`, `decision_count`, `recheck_count` (decisions that are not
used), `allowed` (what is no longer held against the project) and `newly_blocking`, each with a
count and at most 200 entries. The decisions themselves are at
[`GET /v1/projects/{project_id}/source-match/bundles/{bundle_id}`](../admin-guide/source-matching.md#api).
Confirming a newer preview with `"replace": true` cancels the pending request of that branch,
keeps the justification as its `decision_note` and notifies its requester.

## Who sees and who decides {#who-decides}

A request is visible to members of its group, members of the groups above it
when nested groups reach down, and super admins. Team Admins of the
request's group decide it, and so do super admins. When the only Team
Admin is the requester, a super admin decides.

When the target of a request moves to another group (a project moved under
another group, say), the request follows it. The next decision or withdrawal
checks the caller against the group the target is in now and records the new
group on the request, so the lists and the approvals queue show it to that
group from then on. This holds for a move to or from organization-wide too: a
Team Admin gets 404 for a request whose target has become
organization-wide, as for a request in a group they cannot see.

### A deployment with one administrator {#one-administrator}

The requester never decides their own request, a super admin included (403
`self_decision`). The rule tells accounts apart, not people: it does not notice
one person using two accounts. A new installation has one super admin and asks for approval
of a loosening, so that person cannot loosen a policy alone. Let a second
person decide:

- For a group's policy, add a second Team Admin to the group, or a second super
  admin.
- For the organization's policy or its approval setting, add a second super
  admin: promote somebody under **/admin/users**, or run
  [`create_super_admin`](../admin-guide/users-and-teams.md#recovering-a-deactivated-super-admin)
  ([on Helm](../installation/helm.md#first-admin)) again with another person's
  `ADMIN_EMAIL`.

The request waits 14 days, so the second person can be added after it was
opened. If another policy of the organization changes in the meantime, approving
it answers 409 `revision_conflict` and the change has to be requested again. The
requester can also withdraw it. Turning approval off (`policy_change_approval`
`off`) is a loosening too: it needs the same second super admin, and both
`CHANGE_REQUESTS_ENABLED` and `CHECK_POLICIES_WRITE_ENABLED` on.

The first [baseline upload key](../admin-guide/security-check-uploads.md#baseline-keys)
of a project's `sca` check needs the second person as well. That gate blocks
unless a policy says otherwise, and designating a key on a blocking gate waits for
approval. The other checks observe until a policy makes them block, so a first
key there applies at once.

## Deciding {#decide}

```http
POST /v1/change-requests/{change_request_id}/decision
Content-Type: application/json

{"approve": true, "note": "Agreed for the release freeze"}
```

The `note` is optional, at most 2000 characters.

On approval the change is applied in the same transaction, the organization's
policy revision goes up by one, the request becomes `applied`, and the
requester gets a notification. A rejection changes only the request.

Approving a policy change needs the decider to administer every group whose
value it changes, not only the request's group (403 `not_group_admin`). The
requester must still administer them too when the request is approved; if
they no longer do, the approval answers 409 `requester_not_authorized` and the
request stays pending until the requester cancels it or it expires. Both are
checked on the groups and memberships as they are when the decision holds the
organization's lock, so a group moved or a membership removed while the
decision waited is answered as it is now.

The answers come in this order: whether you can see the request, then whether
you may decide it, then its state.

| Status | `reason` | When |
|---|---|---|
| 404 | `not_found` | No such request, or you cannot see its group. |
| 403 | `not_group_admin` | You can see the request but do not administer its group, or, approving, every group the change reaches. |
| 403 | `self_decision` | You asked for the change. |
| 409 | `already_closed` | The request is no longer pending. |
| 409 | `expired` | The request is past `expires_at`. |
| 409 | `requester_gone` | The requester's account was deleted. Ask again. |
| 409 | `revision_conflict` | The policy changed after the request was made. The request stays pending; cancel it and ask again against the current policy. |
| 409 | `requester_not_authorized` | The requester no longer administers every group the change reaches. The request stays pending; nothing changes. |
| 409 | `apply_unavailable` | This kind of request cannot be applied yet, the [check policies API](check-policies-api.md) is switched off, the group cascade setting changed since the request was made, or the requested change can no longer be made (a baseline key that became read-only, a project or service that is gone, a service moved to another organization, a service or project that no longer has the values the request recorded in `previous`, a service whose linked projects changed since the request, a link that no longer fits), or services are switched off for a `service_attribute` or `service_link` request. The request stays pending; nothing changes. |
| 429 | | Too many decisions and withdrawals in a short time. They share the budget of the other approval and finding changes (`SECURITY_FINDING_MUTATION_RATE_LIMIT`). |
| 503 | `busy` | Another decision holds the request. Retry after `Retry-After`. |

## Withdrawing {#cancel}

`POST /v1/change-requests/{change_request_id}/cancel` withdraws a pending
request. Only the requester can withdraw (403 `not_requester` for anybody
else). A closed or expired request answers 409. The requester can withdraw
their own organization-wide request without being a super admin, although
they cannot read or decide it. A requester who can no longer see the group the
target is in gets 404.

## In the approvals queue {#queue}

While change requests are on, `GET /v1/transition-approvals` also returns the
oldest 50 pending change requests you can see in a `change_requests` list, and how
many there are in `change_requests_total`. `page` and `page_size` move `items`
only, and `total` still counts the status requests only; to read every change
request, page through `GET /v1/change-requests?state=pending`.
