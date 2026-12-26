---
id: services-api
title: Services API
description: Group projects into services, declare where each service runs, and read the history of its exposure and environment.
sidebar_label: Services API
---

# Services API

:::note Off by default
These endpoints are turned on by `SERVICES_ENABLED` (Helm: `env.services`),
which is off by default and not supported before 0.31.0. While it is off,
every route below answers 404 with the same body as a route that does not
exist, for every caller, before authentication. That holds with a trailing
slash too (no redirect), and the routes are left out of the OpenAPI schema.
:::

<!-- docs-uat: id=services-off-404 kind=api url=/v1/services expect=status:404 tier=nightly -->
With the setting off, `GET /v1/services` answers 404 even without a token.

A service is a deployable unit: something you run, such as a web shop or a
payments backend. It belongs to one owner group and bundles projects of that
group's tree. A project may belong to several services, for example a shared
library. A service carries three declared attributes, each `unknown` until
somebody sets it:

| Attribute | Values |
|---|---|
| `exposure` | `internet`, `internal`, `unknown` |
| `environment` | `production`, `non_production`, `unknown` |
| `data_classification` | `public`, `internal`, `confidential`, `restricted`, `unknown` |

The finding priority model reads exposure and environment. An `unknown` value
counts like an exposed production service, so leaving a value unknown never
lowers a priority.
The findings list shows each finding's tier for every service of its project
you can see, computed from these two values when the list is read
(`service_priorities`, see
[Ordering by priority](./security-findings-api.md#priority)).
Which scan or release of a project a service runs is reported separately,
as a [deployment record](./deployment-records-api.md); it does not change
the declared attributes.

```
GET    /v1/services
POST   /v1/services
GET    /v1/services/{service_id}
PATCH  /v1/services/{service_id}
GET    /v1/services/{service_id}/history
GET    /v1/services/{service_id}/link-suggestions
POST   /v1/services/{service_id}/projects
DELETE /v1/services/{service_id}/projects/{project_id}
```

All of them need a signed-in session. API keys are not accepted and get 401.
Errors are `application/problem+json`.

## Who sees what {#visibility}

You see a service when you can reach its owner group, the same rule as for the
group's projects (with `GROUP_CASCADE_ENABLED` on, a membership of a parent
group reaches the groups below it). A service you cannot see answers 404, the
same as one that does not exist.

The linked projects of a service are filtered again on every read. A linked
project is shown, and counted in `linked_project_count`, only when all of these
hold now:

- you can read the project;
- the project's group is the owner group or below it, in the same organization;
- the project is not archived.

A link is checked when it is made, but moving a group to another parent, moving
a project to another group, or turning `GROUP_CASCADE_ENABLED` off can leave an
existing link pointing outside the owner group's tree. Such a link is not shown
or counted anywhere until the project is back inside the tree, and unlinking it
answers 404 like a link that is not there. Moving the service to another owner
group removes such links (see below). A link survives archiving and restoring
the project.

## Changing a service {#changes}

Every change needs Team Admin of the owner group, or a super admin. That covers
creating a service, renaming it, setting its owner team label, its exposure,
environment and data classification, and linking and unlinking projects.
Services are not deleted.

`POST /v1/services` takes `owner_group_id`, `name` (unique within the owner
group) and optionally `owner_team`, `exposure`, `environment` and
`data_classification`. The organization is always the owner group's; the body
cannot name one.

`PATCH /v1/services/{service_id}` changes only the fields sent. `owner_team:
null` clears the label. Sending `owner_group_id` moves the service to another
group, which needs Team Admin of both the current and the new group. Links that
are already outside the current owner group's tree or organization are removed
as part of the move, each recorded in the audit trail of the current owner
group. The move is refused with 409 while a link that is still inside would be
outside the new group's tree; unlink it first. The move is also recorded in the
new group's audit trail, and the old group's record of it stays.

`POST /v1/services/{service_id}/projects` with `{"project_id": "..."}` links a
project, and `DELETE /v1/services/{service_id}/projects/{project_id}` removes
the link.

The answers come in a fixed order, so a refusal never tells you about something
you cannot see:

1. 404 when you cannot see the service, the group to move it to, or the
   project to link. A project you can see that is outside the owner group's
   tree or organization also answers 404, the same answer.
2. 403 when you can see everything but are not Team Admin of the group. For
   unlinking, this is checked before the link is looked up, so a 403 says
   nothing about which links exist.
3. 409 for the state: a taken name (`service-name-taken`), an archived project
   (`service-project-archived`, restore it first), a project already linked
   (`service-project-already-linked`), a move that would leave a link outside
   (`service-owner-move-leaves-link`), a move that would lower the service tier of a
   linked project (`service-owner-move-lowers-service-tier`, see [below](#approval)), or a move to another organization that
   change approval holds back (`service-organization-move-refused`, see
   [below](#approval)).

A change waits for any other change to the same service, or to the project
being linked, that has not finished yet, and is checked again against the
result. A service moved out of your reach in the meantime answers 404, and a
project archived in the meantime answers 409.

### Exposure and environment under change approval {#approval}

The organization's `policy_change_approval` setting (see the
[check policies API](check-policies-api.md)) also covers exposure and
environment, because lowering one lowers the priority of every finding of the
service's projects. Under `off`, the default, a `PATCH` answers exactly as
described above. Under the other values:

- `loosening_only`: a change that lowers exposure or environment (to
  `internal` from `internet` or `unknown`, or to `non_production` from
  `production` or `unknown`) changes nothing and opens a
  [change request](change-requests-api.md) of kind `service_attribute`
  instead. The answer is 202 with the same body as a check policy write:
  `outcome` `requested`, `change_request_id`, and the lowered fields in
  `loosened`. A raise, or a change between `internet` and `unknown` (or
  `production` and `unknown`), applies directly with 200.
- `all`: every change of exposure or environment opens a request
  (`classification` `other` when it does not lower anything). Changes of the
  other fields apply directly.

A change that opens a request must come on its own: the same `PATCH` renaming
the service, changing its data classification or owner team, or moving it
answers 422 (`reason` `attribute_change_alone`) and changes nothing. The body
takes an optional `justification`, recorded on the request and not on the
service. A second request on the same service while one is pending answers
409 (`already_open`), and with `CHANGE_REQUESTS_ENABLED` off a change that
would need one answers 409 (`change_requests_disabled`) rather than applying.

Another Team Admin of the owner group, or a super admin, approves the
request. Approval applies the change with the same audit row and history
entry a direct change writes, and the service's tier shows the new value on
the next read. Approval answers 409 when the policy changed after the request
(`revision_conflict`: every change of exposure or environment that applies,
directly or approved, raises the organization's `policy_revision`), when the
requester is no longer Team Admin of the owner group
(`requester_not_authorized`, the request stays pending), and when the service
is gone, no longer has the values the request recorded in `previous`, is in
another organization, or services are switched off (`apply_unavailable`).
It answers `apply_unavailable` too when the service's linked projects changed
after the request: the request records them in `linked_projects` as a count
and a SHA-256 of the sorted project ids, never the ids, so a project linked or
unlinked since, even one that raised its tier, does not widen or narrow what
the decider approved.
Requester and decider are judged as they are when the service is locked for
the decision, on the group that owns it then.

The request's `affected_project_count` counts every project linked to the
service, including those the requester cannot see; it is a number only.

A service moved to another group in its organization takes its pending
requests with it in the same change: from then on that group's administrators
read and decide them, and the previous group's members no longer see them.
Moving a service to another organization is refused with 409
(`service-organization-move-refused`) while the organization asks for
approval (`loosening_only` or `all`), and under `off` while any request on
the service is pending. A deployment normally has one organization, so this
rarely comes up.

#### Linking and unlinking under change approval {#link-approval}

Under `loosening_only` or `all`, linking or unlinking a project can lower its
priority too. A project's effective service tier is the most urgent tier the
findings list shows for it, one per linked service, or the stored tier
(computed as if exposed) when no service is linked. A link or unlink that
lowers it changes nothing and opens a change request of kind `service_link`
(202, the same body; `loosened` names the project and its service contexts
before and after as `exposure/environment` labels). Examples: unlinking a
project from its only exposed service while it stays linked to an internal,
non-production one, or linking a project that has no service to such a
service. A link or unlink that lowers nothing applies directly, under `all`
too, and creating a service changes no project. Under `off` links and unlinks
answer as described above. A link counts here exactly as it does for the
findings list: the project must be in the owner group's tree, and with
`GROUP_CASCADE_ENABLED=false` that means the owner group itself.

`POST .../projects` takes an optional `justification`, and `DELETE
.../projects/{project_id}` an optional `justification` query parameter. A
query parameter is part of the URL, so access logs and proxies along the way
record it: do not put anything sensitive in an unlink's justification. One
request may wait per service and project. The rules of a `service_attribute`
request apply: another Team Admin of the owner group or a super admin
approves, the requester does not decide, the revision is checked, and the
link is checked again when it is applied: 409 `apply_unavailable` when the
project's services are no longer those recorded in `previous`, the project
was archived or moved out of the owner group's tree, or the link is gone.

A group move can lower a tier as well: moving a group can leave a project's
link outside its service's owner tree, so the findings list stops counting it,
or bring a stale link back in. Under `loosening_only` or `all` such a move is
refused with 409 `group-move-lowers-service-tier` (`reason`
`service_tier_lowered`, the services by name in `lowered_services`, and
`lowered_project_count`, archived projects included). `lowered_projects` names
up to 100 of them (`project_id`, `archived`). Unlink through a request
first, which works for an archived project too. The move preview
reports the same before you move ([group moves](../admin-guide/users-and-teams.md#moving-a-group)).

Moving a service to another owner group can do the same: with
`GROUP_CASCADE_ENABLED=false`, moving it to a parent group is allowed by the
tree, but the findings list stops counting its links to projects of the old
owner group. Under `loosening_only` or `all` an owner move that lowers a linked
project's tier is refused with 409 `service-owner-move-lowers-service-tier`,
with the same `reason`, `lowered_services` and `lowered_project_count`; its
`lowered_projects` names only the projects you can read.

Changing `GROUP_CASCADE_ENABLED` itself changes which links count, so it can
raise or lower effective service tiers at once, with no request and no audit
row. Change it deliberately, and review the services' tiers afterwards.

#### What changes under `off` {#approval-off}

A `PATCH` that sets exposure or environment or names an owner group, and
every link and unlink, takes the organization's lock first in every mode and
reads the setting under it, so under contention with another policy change it
can answer 503 (`reason` `busy`); try again. Every exposure
or environment change that applies directly raises `policy_revision`, which
makes every request pending in the organization answer `revision_conflict`
at approval, whatever it is about.

## History of exposure and environment {#history}

`GET /v1/services/{service_id}/history` lists the values the service started
with and every later change of exposure or environment, newest first, read from
the audit trail. Anyone who can see the service can read it. Each entry has the
new value and the previous one for the attribute that changed.
`actor_user_id`, who made the change, is filled in only for Team Admin of the
owner group and super admins; for everyone else it is `null`.

An entry is kept with the group that owned the service when it was made. After
an owner move, entries made under an earlier owner group are listed, and
counted in `total`, only for callers who can reach that group.

A change is marked `lowered` when it can lower the priority of a finding
under the current priority model: moving to `internal` from `internet` or
`unknown`, or to `non_production` from `production` or `unknown`. Moving to
`unknown` never lowers, because an unknown value counts as exposed.
`exposure_lowered` and `environment_lowered` say which attribute did it. The
same fields are in the service's audit row (`previous_exposure`,
`exposure_lowered`, `lowered` and the environment equivalents).

Both lists take `page` and `page_size` (default 50, at most 200) and return
`items`, `total`, `page` and `page_size`. `GET /v1/services` also takes
`owner_group_id` to list one group's services.

## Link suggestions {#link-suggestions}

`GET /v1/services/{service_id}/link-suggestions` lists projects whose CI
reported this service in a security check upload
([reported service and environment](sarif-upload-api.md#reported-service)) and
that are not linked to it yet. It needs `SECURITY_CHECK_REPORTED_SERVICE_ENABLED`
as well as `SERVICES_ENABLED`; with either off it answers 404 like a path that
does not exist, and it is left out of the OpenAPI schema.

It answers in the order of a link: 404 when you cannot see the service, then
403 when you are not Team Admin of the owner group (or a super admin). A
project is listed when all of these hold:

- you could link it: you may read it, it is in the owner group's organization
  and tree now, and it is not archived;
- the newest upload of the project that reported a service names this
  service. Both sides are compared after the same Unicode normalization
  (NFKC) and case folding, so `ＰＡＹ` matches a service named `pay`. A newer
  report naming another service replaces an older one;
- no other service of the organization compares equal to this one while its
  owner group's tree also holds the project. Such a report is ambiguous and is
  suggested to neither service, including when the other service is one you
  cannot see.

Each item has `project_id`, `project_name`, `project_slug`, `group_id`,
`reported_service`, `reported_environment` (from the same upload, or `null`)
and `reported_at`, when the server received that upload. It also names the
source: `run_id`, the run that carried the report, `api_key_prefix`, the
prefix of the key that uploaded it (`null` for a signed-in upload or a deleted
key), and `uploaded_by_user_id`. The source is what the holder of that key
sent, not something the server checked. A replay of a `run_key` keeps the
first upload's values, so `run_id` is the first run. Newest report first, with
`page` and `page_size` as above.

The values are reported by whoever holds the upload key. The list links
nothing: linking is the `POST /v1/services/{service_id}/projects` request, by a
person. A report never changes the service's exposure or environment, and
`reported_environment` is shown next to the service's own environment, not
instead of it.

## See also

- [Environment variables](env-variables.md): `SERVICES_ENABLED`, `SECURITY_CHECK_REPORTED_SERVICE_ENABLED`
- [API overview](api-overview.md)
- [Services](../user-guide/services.md): the screens
