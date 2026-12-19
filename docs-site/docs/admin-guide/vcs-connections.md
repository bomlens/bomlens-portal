---
id: vcs-connections
title: Code host connections
description: Access tokens a super_admin registers for a GitHub or GitLab host and binds to groups, and the switch that lets a GitHub App credential post commit statuses.
sidebar_label: Code host connections
---

# Code host connections

A code host connection is one access token for one GitHub or GitLab host. A
super_admin registers it and binds it to the groups whose projects may use it.
The portal uses a connection to write to that host on a project's behalf:
commit statuses for the build gate, and later the pull request comment.

Off by default. Set `VCS_CONNECTIONS_ENABLED=true` on the backend to turn it
on. While it is off every route on this page answers 404 and nothing uses a
connection. There is no screen yet; the routes below are the interface.

## Who can manage connections {#who}

Only a super_admin. A host token usually reaches far more repositories than
one group owns, so attaching one is not a group admin's decision. Every route
below is under `/v1/admin` and answers 404 to anyone else, the same answer as
a path that does not exist.

## Which projects use a connection {#matching}

A project uses a connection only when all of these hold:

- the connection is bound to the project's group or, with group inheritance
  on, to the nearest group above it that has a binding;
- the host of the project's `git_url` is the connection's host. For an
  `https` `git_url` the port must match too, and a path prefix in the
  connection's address (a GitLab served under `/gitlab`) must be present.

The repository the portal writes to is derived from the project's `git_url`
(`https://gitlab.example.com/platform/api.git` gives `platform/api`). It is
never taken from a request. A project whose `git_url` is on another host, or
that has no `git_url`, uses no connection.

A group can be bound to only one connection per host address, so the nearest
binding is never ambiguous. Binding a group that already has a connection for
the same address answers 409.

## Create a connection {#create}

```http
POST /v1/admin/vcs-connections
Content-Type: application/json

{
  "host_kind": "gitlab",
  "name": "Platform GitLab",
  "base_url": "https://gitlab.example.com",
  "token": "<access token>",
  "group_ids": ["<group id>"]
}
```

- `host_kind` is `github` or `gitlab`.
- `base_url` is the host's web address, not its API address. The API address
  is derived from it: `https://api.github.com` for `https://github.com`,
  `<base_url>/api/v3` for a GitHub Enterprise Server, `<base_url>/api/v4` for
  GitLab. The response shows it as `api_base_url`. Only `https` is accepted in
  production.
- `token` is checked before it is stored: the portal asks the host which
  account the token belongs to and records that account as `token_user_id`
  and `token_username`. A token the host refuses, or a host the portal cannot
  reach, answers 422 and nothing is stored.

The token is stored encrypted with the same key as other stored credentials
(see [Encryption key rotation](./encryption-key-rotation.md)) and no route
returns it. The response carries the connection's id, address, posting
account and bound groups.

What the token needs: on GitLab, the `api` scope and at least the Developer
role on the projects it posts to. On GitHub, write access to commit statuses
on the repositories.

## Change, rotate and delete {#manage}

| Route | What it does |
|---|---|
| `GET /v1/admin/vcs-connections` | List connections, never the tokens. |
| `GET /v1/admin/vcs-connections/{connection_id}` | One connection. |
| `PATCH /v1/admin/vcs-connections/{connection_id}` | Rename it (`name`) or replace its bound groups (`group_ids`). The token and address do not change. |
| `PUT /v1/admin/vcs-connections/{connection_id}/token` | Replace the token (`{"token": "..."}`). The host is asked again, and `token_user_id` follows the new token. |
| `DELETE /v1/admin/vcs-connections/{connection_id}` | Delete the connection and its group bindings. |

To move a connection to another host, delete it and create a new one. The
address is not editable, so a token is never sent to an address it was not
checked against.

## GitHub App credentials and commit statuses {#github-app}

A [GitHub App](./github-app.md) credential that a group admin registered can
also post commit statuses, but only after a super_admin allows it:

```http
PUT /v1/admin/github-app-credentials/{credential_id}/commit-statuses
Content-Type: application/json

{"enabled": true}
```

The permission belongs to that credential. Re-registering the app (a new
credential) starts with it off, and revoking the credential turns it off. The
repository still comes from the project's `git_url`, and the installation
linked to the project must cover it. When a project has both an allowed app
installation and a token connection, the app installation is used.

## What is recorded {#audit}

Creating, changing, rotating and deleting a connection, binding or unbinding
a group, and turning the app switch on or off each write an audit row. The
token column appears in the audit diff as `***`. Log lines name the
connection id and host, never the token, and an error from the host is
reported by its status code only.

## Outbound calls {#outbound}

- Requests go only to the connection's API address. A redirect is never
  followed.
- Each request has a 10 second timeout.
- The host is resolved when the connection is stored and again whenever it is
  used. An address that is loopback, link-local (including the cloud metadata
  address), multicast or reserved is refused. Private network addresses are
  allowed, because a self-hosted GitLab on the company network is the usual
  case and only a super_admin can enter the address.
- A private certificate authority on the host is configured as for every
  other outbound call; see [Private certificate authority](./private-ca.md).

## The deployment default connection {#deployment-default}

`GITHUB_TOKEN` and `GITLAB_TOKEN` (with `GITLAB_API_BASE`) keep working as
before. They are the deployment default connection: the pull request comment
endpoint uses them whether `VCS_CONNECTIONS_ENABLED` is on or off, and its
output does not change. They are not used for commit statuses, because the
portal has no recorded posting account for them.
