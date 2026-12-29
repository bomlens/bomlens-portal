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

On by default since 0.32.0. `VCS_CONNECTIONS_ENABLED=false` on the backend (Helm:
`env.vcsConnections`) turns it off. While it is off every route on this page
answers 404, nothing uses a connection, and the screen described next is not
shown.

A connection alone posts nothing. To post commit statuses you also need:

- `GATE_VERDICTS_ENABLED`, which is off by default, and the Celery beat process
  running its repost task ([Gate verdicts](../reference/gate-verdicts-api.md));
- for GitLab, the `pipeline_id` in each verdict request;
- on a production install, `GITHUB_APP_ENCRYPTION_KEY`. Without it no token can
  be stored.

## Manage connections on screen {#screen}

A super_admin finds **Code connections** in the Administration group of the
sidebar (`/admin/connections`).

- **Add connection** asks for the host kind, a name, the web address, the
  access token and the groups with their allowed namespaces. The token field
  is write-only: after you submit, the screen shows only that a token is set,
  when it was set and the account it belongs to.
- Each row has **Edit** (name, groups and namespaces), **Rotate token** and
  **Delete**, which asks for confirmation.
- **GitHub App credentials** below the list holds the "Post commit statuses"
  switch of each live credential and the namespaces for its account-wide
  installations. Nothing changes until you press **Save** on that credential.

While `GATE_VERDICTS_ENABLED` is on, a read-only notice on a project's
**Settings** tab says which connection would post commit statuses for the
project, or why none would: no Git URL, no connection bound to the group, a
different host, or a repository outside the allowed namespaces. It reads the
configuration only and does not contact the host, so a token the host has
since refused does not show there. It also does not yet say whether the host's
merge settings require the status. A viewer sees only whether statuses would
be posted and, if not, why. The connection's name, address and posting account
are shown to developers and above.

The same operations are available over the API, described below.

## Who can manage connections {#who}

Only a super_admin. A host token usually reaches far more repositories than
one group owns, so attaching one is not a Team Admin's decision. Every route
below is under `/v1/admin` and answers 404 to anyone else, the same answer as
a path that does not exist.

## Which projects use a connection {#matching}

A project uses a connection only when all of these hold:

- the connection is bound to the project's group or, with group inheritance
  on, to the nearest group above it that has a binding;
- the host of the project's `git_url` is the connection's host. For an
  `https` `git_url` the port must match too, and a path prefix in the
  connection's address (a GitLab served under `/gitlab`) must be present;
- the binding's `allowed_namespaces` is empty, or the repository equals one
  of the listed namespaces or sits under one.

The repository the portal writes to is derived from the project's `git_url`
(`https://gitlab.example.com/platform/api.git` gives `platform/api`). It is
never taken from a request. A project whose `git_url` is on another host, or
that has no `git_url`, uses no connection.

### Limit a binding to its namespaces {#namespaces}

The repository a project may write to follows its `git_url`. Set `allowed_namespaces` on every binding whose token reaches repositories beyond the group's own.

Namespaces are compared case-insensitively by whole path segments: `team-a`
covers `team-a/api` and `team-a/sub/api`, but not `team-ab/api` or
`team-a-tools/api`. `team-a/api` covers that one repository. An empty list
serves every repository the token reaches on the host.

The nearest binding for the host decides. When it has a list that does not
cover the repository, the project uses no connection, even if a group further
up has a binding without a list.

A group can be bound to only one connection per host, whatever the scheme,
port or path of the connection's address, so the nearest binding is never
ambiguous. Binding a group that already has a connection on the same host
answers 409.

## Create a connection {#create}

```http
POST /v1/admin/vcs-connections
Content-Type: application/json

{
  "host_kind": "gitlab",
  "name": "Platform GitLab",
  "base_url": "https://gitlab.example.com",
  "token": "<access token>",
  "bindings": [
    {"group_id": "<group id>", "allowed_namespaces": ["platform"]}
  ]
}
```

- `host_kind` is `github` or `gitlab`.
- `base_url` is the host's web address, not its API address. The API address
  is derived from it: `https://api.github.com` for `https://github.com`,
  `<base_url>/api/v3` for a GitHub Enterprise Server, `<base_url>/api/v4` for
  GitLab. The response shows it as `api_base_url`. Only `https` is accepted,
  except when `APP_ENV` is `dev` or `test` (not `staging`).
- `bindings` lists the groups and their namespace lists. `group_ids` is the
  short form for groups without a list; a request gives one or the other.
- `token` is checked before it is stored: the portal asks the host which
  account the token belongs to and records that account as `token_user_id`
  and `token_username`. A token the host refuses, or a host the portal cannot
  reach, answers 422 and nothing is stored.

The token is stored encrypted with the same key as other stored credentials
(see [Encryption key rotation](./encryption-key-rotation.md)) and no route
returns it. A production install refuses to
store it until `GITHUB_APP_ENCRYPTION_KEY` is set. The response carries the connection's id, address, posting
account and bound groups.

### Code hosts behind a proxy {#proxy}

Air-gapped and enterprise installs often reach a code host only through a
proxy. Connections and app installations that post statuses follow the
backend's environment:

- When the environment proxy applies to the host, the request goes through
  the proxy. It applies when `HTTPS_PROXY` (or `HTTP_PROXY` for an `http`
  address) or `ALL_PROXY` is set and `NO_PROXY` does not match the host.
  `NO_PROXY` takes host names, domain suffixes such as `.corp.example`, an
  optional `:port`, or `*` for every host.
- Through a proxy the portal does not resolve the host itself and does not
  pin an address: the proxy resolves the name and owns egress policy. The
  portal still refuses `localhost`, cloud metadata names and loopback,
  link-local or metadata addresses written as the host.
- On this path the portal does no DNS screening, so a name that resolves to
  a private or metadata address is not caught by the portal. The proxy must
  refuse connections to cloud metadata endpoints (such as `169.254.169.254`),
  loopback and other internal destinations the backend must not reach.
- When the proxy does not apply, for example a self-hosted GitLab listed in
  `NO_PROXY`, the portal resolves the host, checks the address and connects
  to it directly, as described under [Outbound calls](#outbound).

Only the environment variables are read, not the operating system's proxy
settings. The pull request comment with `GITHUB_TOKEN` or `GITLAB_TOKEN`,
GitHub App token requests and repository clones keep their existing proxy
behaviour.

What the token needs: on GitLab, the `api` scope and at least the Developer
role on the projects it posts to. On GitHub, write access to commit statuses
on the repositories.

## Change, rotate and delete {#manage}

| Route | What it does |
|---|---|
| `GET /v1/admin/vcs-connections` | List connections, never the tokens. |
| `GET /v1/admin/vcs-connections/{connection_id}` | One connection. |
| `PATCH /v1/admin/vcs-connections/{connection_id}` | Rename it (`name`) or replace its bindings (`bindings`, or `group_ids` for groups without a namespace list). The token and address do not change. |
| `PUT /v1/admin/vcs-connections/{connection_id}/token` | Replace the token (`{"token": "..."}`). The host is asked again, and `token_user_id` follows the new token. |
| `DELETE /v1/admin/vcs-connections/{connection_id}` | Delete the connection and its group bindings. |
| `GET /v1/admin/github-app-credentials/commit-statuses` | List the live app credentials with their switch and namespaces. |
| `GET /v1/projects/{project_id}/status-publisher` | For anyone who can read the project: whether statuses would post, and if not why. Developers and above also get the connection; a viewer does not. No secret. |

Deleting a connection, or turning the setting off, stops new statuses. It does
not remove the ones already on the host: each commit keeps the last status it
got, and the portal no longer updates it. If a branch rule requires the portal's
status, remove the rule on the host too, or open merge requests stay blocked.

To move a connection to another host, delete it and create a new one. The
address is not editable, so a token is never sent to an address it was not
checked against.

## GitHub App credentials and commit statuses {#github-app}

The screen described in [Manage connections on screen](#screen) lists these
credentials and sets the same two values.

A [GitHub App](./github-app.md) credential that a Team Admin registered can
also post commit statuses, but only after a super_admin allows it:

```http
PUT /v1/admin/github-app-credentials/{credential_id}/commit-statuses
Content-Type: application/json

{"enabled": true}
```

The permission belongs to that credential. Re-registering the app (a new
credential) starts with it off, and replacing the private key, changing the
app id or revoking the credential turns it off. The repository still comes
from the project's `git_url`, and the installation linked to the project must
cover it:

- an installation for one repository must name that repository;
- an installation for a whole account serves a repository only when the
  repository is in the installation's repository list (linked to the same
  installation by name) or under one of the credential's namespaces. With
  neither, it serves nothing.

Set the credential's namespaces in the same request. They are compared like
a binding's `allowed_namespaces`; omit the field to keep the stored list:

```http
PUT /v1/admin/github-app-credentials/{credential_id}/commit-statuses
Content-Type: application/json

{"enabled": true, "namespaces": ["acme/payments", "acme-tools"]}
```

When a project has both an allowed app installation and a token connection,
the app installation is used.

## What is recorded {#audit}

Creating, changing, rotating and deleting a connection, binding or unbinding
a group, changing a namespace list, and turning the app switch on or off or
changing its namespaces each write an audit row. The token column appears in
the audit diff as `***` and the token's account name as a hash. Log lines name
the connection id and host, never the token. An error from the host is reported by its status code, and a network
error by its type only.

## Outbound calls {#outbound}

- Requests go only to the connection's API address. A redirect is never
  followed.
- Each request has a 10 second timeout.
- The host is resolved when the connection is stored and again whenever it is
  used. An address that is loopback, link-local (including the cloud metadata
  address), multicast or reserved is refused. Private network addresses are
  allowed, because a self-hosted GitLab on the company network is the usual
  case and only a super_admin can enter the address.
- Without a proxy, each use resolves the host name once. The portal connects
  to the address it checked and does not resolve the name again, so a name
  that changes its answer between the check and the request cannot redirect
  it. The request still carries the host name for the `Host` header and for
  TLS.
- Through a proxy, the request is sent to the proxy and nothing is pinned;
  see [Code hosts behind a proxy](#proxy).
- A private certificate authority on the host is configured as for every
  other outbound call; see [Private certificate authority](./private-ca.md).

When the portal later writes a pull request note through a connection, it
treats an existing note as its own only when the note's author is the
connection's `token_user_id`. A note somebody else wrote with the portal's
marker is left alone and a new note is posted.

## The deployment default connection {#deployment-default}

`GITHUB_TOKEN` and `GITLAB_TOKEN` (with `GITLAB_API_BASE`) are the deployment
default connection: the pull request comment endpoint uses them whether
`VCS_CONNECTIONS_ENABLED` is on or off. They are not used for commit statuses, because the
portal has no recorded posting account for them.

### Repositories the tokens may comment on {#comment-repositories}

`PR_COMMENT_REPOSITORIES` pairs repositories with the groups whose projects may
comment there. While it is empty, no pull request or merge request comment is
posted.

```bash
PR_COMMENT_REPOSITORIES=github:acme/shop=11111111-2222-4333-8444-555555555555,gitlab:platform=66666666-7777-4888-9999-aaaaaaaaaaaa
```

Separate the entries with commas. Each one has three parts:

- `github:` or `gitlab:`, the host the matching token belongs to. `github:` is
  github.com only: the portal posts no comment to a GitHub Enterprise Server.
  `gitlab:` is the server in `GITLAB_API_BASE`.
- A repository (`acme/shop`), or an owner or group above it (`acme`), which
  covers every repository under it. Whole names are compared, so `acme` does not
  cover `acme-labs/shop`. Letter case does not matter. Leave out `.git` and the
  host name: write `gitlab:platform`, not `gitlab:git.example.com/platform`.
- After `=`, the id of a portal group: the project's own group or, while
  [permission inheritance](./users-and-teams.md#nested-groups) is on, any group
  above it. `*` allows every group. Use it only for a repository every project
  may write to.

A pull request or merge request has one portal comment. All projects an entry
allows on the same repository rewrite that comment, so it shows the result of
the last one that posted.

The screens do not show group ids. A super_admin reads them from the `id` field
of `GET /v1/admin/teams?search=<group name>`. Without `search` the list comes 50
groups a page; `page_size` takes up to 200. The `422` a refused comment gets,
which the CI job log prints, names the id of the project's group too.

After a change in `.env`, create the backend container again with
`docker-compose stop backend`, `docker-compose rm -f backend` and
`docker-compose up -d backend`. On Helm, set the variable in `env.extraEnv`.

An entry that is written wrongly, or whose group does not exist, allows nothing.
`install.sh`, `upgrade.sh` and the Helm configuration check print the positions
of wrongly written entries, and a notice for each token that is set without a
usable entry for its host. The backend logs the same at startup as `pr_comment_repositories`, with
the entries whose group does not exist.

:::warning Deprecated from 0.32.0
The deployment default connection is deprecated, announced with the 0.32.0
release. A later minor release moves the pull request comment to the stored
connections and removes `GITHUB_TOKEN`, `GITLAB_TOKEN` and their
`TRUSTEDOSS_` spellings; its release notes will say which one. Until then
the comment needs the variable, so keep it set.

To prepare, register a connection for each host the variables point at (the
public GitHub API for `GITHUB_TOKEN`, `GITLAB_API_BASE` for `GITLAB_TOKEN`)
and bind it to the groups that use it. From
0.32.0, while `VCS_CONNECTIONS_ENABLED` is on, the backend logs
`vcs.deployment_default_token_deprecated` at startup for each variable whose
host already has a stored connection. A deployment with only the variable
gets no warning.
:::
