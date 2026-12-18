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
exist, for every caller, before authentication.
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

```
GET    /v1/services
POST   /v1/services
GET    /v1/services/{service_id}
PATCH  /v1/services/{service_id}
GET    /v1/services/{service_id}/history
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
or counted anywhere until the project is back inside the tree. It can still be
removed. A link survives archiving and restoring the project.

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
group, which needs Team Admin of both the current and the new group. The move is
refused with 409 while a linked project would be outside the new group's tree;
unlink it first.

`POST /v1/services/{service_id}/projects` with `{"project_id": "..."}` links a
project, and `DELETE /v1/services/{service_id}/projects/{project_id}` removes
the link.

The answers come in a fixed order, so a refusal never tells you about something
you cannot see:

1. 404 when you cannot see the service, the group to move it to, or the
   project to link. A project you can see that is outside the owner group's
   tree or organization also answers 404, the same answer.
2. 403 when you can see everything but are not Team Admin of the group.
3. 409 for the state: a taken name (`service-name-taken`), an archived project
   (`service-project-archived`, restore it first), a project already linked
   (`service-project-already-linked`), or a move that would leave a link outside
   (`service-owner-move-leaves-link`).

## History of exposure and environment {#history}

`GET /v1/services/{service_id}/history` lists the values the service started
with and every later change of exposure or environment, newest first, read from
the audit trail. Anyone who can see the service can read it. Each entry has the
new value, the previous one for the attribute that changed, and who made the
change.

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

## See also

- [Environment variables](env-variables.md): `SERVICES_ENABLED`
- [API overview](api-overview.md)
