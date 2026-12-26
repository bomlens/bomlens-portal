---
id: change-requests-api
title: Change requests API
description: Read policy change requests, apply or reject one somebody else asked for, and withdraw your own.
sidebar_label: Change requests API
---

# Change requests API

:::note Switched by a setting
Change requests are off by default. `CHANGE_REQUESTS_ENABLED=true`
(`env.changeRequests=true` for Helm) turns them on. While the setting is off,
every path below answers 404 exactly as a path that does not exist, and the
approvals queue (`GET /v1/transition-approvals`) has no `change_requests`
field. The OpenAPI document (`/openapi.json`) leaves out both the paths and the
field too.
:::

A change request is a policy change that waits for a second person. When a
change would weaken enforcement, the policy write records a request instead of
changing the policy, and an administrator other than the requester applies or
rejects it. The [check policies API](check-policies-api.md) opens requests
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
repeated (`?state=pending&state=applied`). It answers `{"items": [...], "total": N}`
with every visible request in one answer: the list is not paged, and `total` is
the number of items returned.

## What a request records {#fields}

| Field | Meaning |
|---|---|
| `target_kind` | What the change is about: `gate_policy`, `check_policy`, `not_applicable`, `baseline_key`, `org_setting`, `service_attribute` or `service_link`. |
| `target_id`, `target_key` | The group, project, service or organization the change is on, and the part of it (a check type, a setting) when one target has several. |
| `group_id` | The group whose administrators decide. Null for an organization-wide change, which super admins decide. |
| `payload` | The requested change. |
| `base_revision` | The organization's policy revision the change was worked out against. If another policy change lands in between, approving the request answers 409 (`revision_conflict`). |
| `classification` | `loosening` when the change weakens enforcement anywhere, otherwise `other`. |
| `state` | `pending`, `applied`, `rejected`, `cancelled` or `expired`. |
| `justification` | The reason the requester gave, or null. |
| `requested_by_user_id` | Who opened the request; null when that account was deleted. |
| `decided_by_user_id`, `decision_note` | Who decided it and the note they gave; null while pending. |
| `created_at`, `closed_at` | When the request was opened and when it left `pending` (null while pending). |
| `expires_at` | 14 days after the request. A pending request past this time is closed as `expired` within the hour and cannot be decided. |

Only one request per target can be pending. Opening another while one waits
answers 409 (`already_open`).

## Who sees and who decides {#who-decides}

A request is visible to members of its group, members of the groups above it
when nested groups reach down, and super admins. Group administrators of the
request's group decide it, and so do super admins. When the only group
administrator is the requester, a super admin decides.

When the target of a request moves to another group (a project moved under
another group, say), the request follows it. The next decision or withdrawal
checks the caller against the group the target is in now and records the new
group on the request, so the lists and the approvals queue show it to that
group from then on. This holds for a move to or from organization-wide too: a
group administrator gets 404 for a request whose target has become
organization-wide, as for a request in a group they cannot see.

The requester never decides their own request, a super admin included. A
deployment whose only administrator is one super admin therefore cannot
loosen a policy alone. Add a second administrator to the group, or a second
super admin, and let that person decide.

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
pending change requests you can see in a `change_requests` list, oldest first.
`total` still counts the status requests in `items` only.
