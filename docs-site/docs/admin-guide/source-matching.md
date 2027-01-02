---
id: source-matching
title: Source matching
description: Register the service that recognizes open-source files copied into a repository, what is sent to it, and how to turn it off and release its evidence.
sidebar_label: Source matching
---

# Source matching

Some repositories hold open source that no package manager declared: a copied
`zlib` folder, a single header file. Source matching asks a match service about
the hashes of a project's files and adds the libraries it recognizes to the SBOM,
with their licenses.

It is off until a super admin registers a service. The super admin also chooses whether it
runs only in projects where a group administrator turns it on, or in every project with a
default branch. It works for source scans on the [BomLens engine](./scan-engine.md).
Container scans, SBOM uploads and the public demo are never matched. The older
[`SCANOSS_ENABLED`](../user-guide/components-and-licenses.md#vendored-oss) step
belongs to the in-process engine and has nothing to do with this page.

## What is sent {#sent}

Each source scan of a matched project sends this about its files:

| Item | Detail |
|---|---|
| Path | The relative path and name, as they are |
| Hashes | The size and MD5 hash, and for a text file a second hash with other line endings |
| Key | In two request headers, if you registered one |
| Client | The name, version and build date of the client in the engine, and a random request number |

The contents of the files are not sent. Paths and names can still tell the name of a
product, a customer or an unreleased feature, and there is no option to hide them.
Files smaller than 256 bytes and folders such as `node_modules`, `vendor` and `dist`
are left out. Hidden files are not: a `.env` committed to the repository is sent by
name and hash.

Before a match, the portal sends one request without a key and without scan data to
see whether the service answers.

## Register a service {#register}

A super admin registers the service under **Administration > Source matching**
(`/admin/source-match`). The menu entry is there when source scans run on the BomLens
engine. How it is done depends on where the engine runs.

### With Docker Compose {#docker-compose}

1. For a service with a key, set
   [`GITHUB_APP_ENCRYPTION_KEY`](../installation/docker-compose.md#after-the-wizard) in `.env`
   first, and [create the containers again](../installation/docker-compose.md#apply-env-changes)
   so that they read it. The key of the
   service is stored encrypted with it, and saving one is refused with 409 as long as it is
   missing. A service without a key does not need it.
2. Check that `SCAN_BOMLENS_NETWORK` names the
   [network of the engine containers](./scan-engine.md#engine-containers), by default
   `trustedoss-scan-egress`, and that the service can be reached from it. When it is empty,
   nothing is matched.
3. Choose **Register a service** and enter the **Address**: `https://` with a host and, if
   needed, a port. A company address is fine. Loopback, link-local and cloud metadata
   addresses are refused.
4. Enter the **Key**, if the service has one. It needs 8 characters or more and is never
   shown again.
5. Choose the **Projects to match**: only those where a group administrator turns it on, or
   every project with a default branch, except those where it is turned off.
6. Read what is sent, check the terms of the service (they can limit storing or passing on
   its results), agree and choose **Save**.

**Test the connection** sends the key and the hash of one made-up file. The test runs in
the portal's backend while scans run in engine containers, which can be in another network.
So a failed test does not prevent saving, and a passed one does not prove that scans reach
the service.

### On Kubernetes {#kubernetes}

The portal has no permission to read or write Secrets, so you make one and register its
name.

1. Create the Secret in the namespace of the engine Jobs: that of the release, unless
   [`SCAN_ENGINE_K8S_NAMESPACE`](../reference/env-variables.md) names another
   ([the engine on Helm](./scan-engine.md#engine-helm)). Leave `SCANOSS_API_KEY` out for a
   service without a key.

   ```yaml
   apiVersion: v1
   kind: Secret
   metadata:
     name: source-match-1
   immutable: true
   stringData:
     SCANOSS_API_URL: https://match.example.com
     SCANOSS_API_KEY: "<key>"
   ```

2. Let the Jobs reach the service. `networkPolicy.engineJobs.internet` allows public
   addresses on ports 80 and 443. For a service on a private address or another port, add a
   rule to `networkPolicy.engineJobs.extraEgress`. The rule also applies to stage 1, where
   build scripts run.
3. Choose **Register a service** and enter the same **Address** as in the Secret. It is the
   one people see and agree to, and the portal cannot compare it with the Secret.
4. Enter the **Name of the Kubernetes Secret**, and tick **The Secret has a key too** if it
   holds `SCANOSS_API_KEY`.
5. Choose the **Projects to match**, read what is sent, check the terms of the service, agree
   and choose **Save**.

There is no connection test. Look at the last match on the page instead.

- The portal does not notice when the contents of a Secret change, which is why the example
  is `immutable`.
- For another address, make a Secret with a new name. The old name with a new address is
  refused. Delete the old Secret after the Jobs that use it have ended.
- The portal does not know the key, so it cannot mask it in an engine log.

### After the registration {#change}

The page shows how the last matched scan ended, and lists the projects that are left out
because they have no default branch.

**Edit** changes the registration. Widening it to every project needs the agreement again. A
new address needs the key, the choice of projects and the agreement again, and then:

- With "only projects where a group administrator turns it on", every project starts turned
  off.
- With "every project with a default branch", those projects are matched from their next
  source scan on.

Projects where matching was turned off stay off in both cases, at every later address and
also after a deletion. While no service is registered, turning a project off is not saved.

The [audit log](./audit-log.md) keeps every registration and change, every project that is
turned on or off, every connection test and every release of evidence.

### Proxy {#proxy}

The engine container uses the proxy variables of the engine worker. In `NO_PROXY`, tools
differ in whether they understand address ranges (CIDR), so write the host name of the
service.

### Limit where scans can connect {#egress}

The portal checks the address before each match, but the engine container looks the name
up again and follows a redirect of the service. If scans must reach nothing but the
service, allow only that in an egress firewall, or on Kubernetes by narrowing
`networkPolicy.engineJobs.internet.ipBlocks` too.

With Docker, a person who can inspect containers on the host can read the key in the
environment of a running engine container.

## Turn it on for a project {#project}

A group administrator opens the project's **Settings** tab, **Source matching**, checks
the default branch, reads what is sent and turns it on. The branch entered there is saved
as the project's default branch. Matching starts with the next source scan. When the
service is registered for every project, a project with a default branch is matched without
this, and a group administrator can turn it off here. Developers see whether it is on; the
address of the service is shown only to those who can turn it on.

The default branch matters: a branch without a match of its own is judged on what was
found there. The settings warn when it changed after matching was turned on, or differs
from what the code host last gave. If it is removed, matching goes on: the settings and the
**Source matching** page of the administration say so until one is set.

## Verified matches and evidence {#evidence}

A match is **verified** when the service answered and its result could be read. What it
found is kept as the **evidence** of the branch until the next verified match of that
branch replaces it. A match that is not verified changes no evidence.

## When the service does not answer {#unavailable}

The scan finishes without the match and says so on the **Identification** tab. It is
judged on the evidence of its branch, or on that of the default branch when its own has
none. So an outage neither blocks a clean build nor lets a blocked one through. With no
earlier match there is nothing to judge it on, and the build gate says so.

Matching pauses after repeated failures, and scans go on without it meanwhile:

- **For all projects, for 30 minutes**, when the service failed in three projects without a
  verified match in between. If more than one group uses matching, the failures have to come from
  at least two. [Super admins get an alert](./alerting.md#operator-alerts) once the pause
  has lasted 15 minutes. There is no alert for the other two.
- **For one branch or change request, for a day**, when its match used up the time or the
  memory of the scan three times in a row. The project's other branches go on being
  matched.
- **For everything in a project but its default branch, for a day**, when more than ten
  matches there used up the time or the memory within 24 hours of the first. Other
  branches, change requests, tags, uploaded archives and scans whose branch could not be
  read count together. The default branch is neither counted nor paused by this rule.

The reason is on the project's Identification tab.

A scan that starts during a pause is not matched, so scanning again helps only after it.

## Turn it off and release the evidence {#off}

There are three ways to stop: turn the project off in its settings, clear **Ask the service
in source scans** under **Edit** on the page of the service, or **Delete** the registration.
Each stops sending within seconds, also for scans that are waiting. A match that is being
made ends, and the whole scan runs again without one. What was sent until
then cannot be taken back. A deletion also deletes the key. After a new registration the projects that were turned on have to
be turned on again, and those that were turned off stay off.

Another key or Secret name ends the matches that use the old one in the same way. Those
scans are not verified; the next ones use the new key.

What an earlier match found is not forgotten: if one of those libraries blocks a build,
it keeps blocking until a group administrator chooses **Release the evidence** in the
project's settings, with a reason. That is possible only while matching is off, covers
every branch, and also reaches finished scans that are judged on a copy of the evidence.

Whether one person can do that depends on the organization's
[`policy_change_approval`](../reference/check-policies-api.md#approval). With `off`, one
group administrator can turn matching off and release the blocks alone. Otherwise the
release becomes a [change request](../user-guide/approvals.md#change-requests), and a group
with a single administrator needs a super admin to approve it.

## What it does not do {#limits}

- **Few vulnerabilities.** Most libraries found this way are named after a source
  repository, which the vulnerability data does not cover, so their vulnerabilities are not
  checked. An empty list does not mean that they have none. The Vulnerabilities tab says so.
- **Only what the service named.** People can
  [confirm a match, correct its version or refuse it](../user-guide/components-and-licenses.md#source-match-decide).
  They cannot add a library that the service did not find.
- **A declared package wins.** A library with the name of a declared package is shown on
  the Identification tab and not counted. If it was counted before the declaration, the
  earlier evidence keeps counting, also after the copy's version or license changed.
- **Branches stand alone.** Once a branch has evidence of its own, it does not take over
  what was carried on the default branch by a merge.
- "Nothing to compare" and "the service did not answer" are told apart. An answer that
  is only partly empty is not.

### Size of a result {#review-limits}

- A match result is listed for decisions up to 32 MiB, which is about 100,000 matched files. A
  larger one still counts for the SBOM and the gate, but nobody can decide about it.
- A preview works on the SBOM, the match result and the decisions of the branch, which may be
  20 MiB together. So a result can be listed and still be too large for a preview; the
  screen says so. Take back decisions that are not needed, or use
  [license exceptions](../user-guide/merge-gates.md#source-match).

### Looking up vulnerabilities for a preview {#vulnerability-lookup}

When decisions give a library a new package URL, the worker looks up its vulnerabilities with
Trivy, in the preview and in each scan that uses the decisions. If that fails, the preview
fails, or the scan goes on without the decisions.

The worker log says so under `source_match_preview_not_computed` with the `bundle_id` of the
preview, or under `source_match_decisions_not_applied` with the `scan_id`. The `reason` is
`vulnerabilities_failed`, and `cause` is one of these:

| `cause` | Meaning | What to do |
|---|---|---|
| `no_database` | The worker has no Trivy database, for example because it was never downloaded | See its state on the [System Health page](./disk-and-health.md#health) |
| `no_time` | The lookup takes two minutes at most. In a scan it also needs the scan to have more than ten minutes left | Try again. If it stays, raise `SCAN_SOFT_TIME_LIMIT_SECONDS` for scans |
| `report_too_large` | The answer is over 32 MiB, which is not read | Use fewer decisions at a time |
| `unusable_report` | The answer is not complete or cannot be read | Try again. If it stays, report it with the log |
| `trivy_failed` | Trivy ended with an error | See `trivy_sbom_failed` just before it in the log |

## Status codes {#api}

Every route takes a signed-in user's access token and answers `401` to an API key. A
write sends the `ETag` of the last read as `If-Match`, `"none"` without a registration.

| Request | Answers |
|---|---|
| `GET /v1/admin/source-match` | 200, 401, 403, 404 |
| `PUT /v1/admin/source-match` | 200, 401, 403, 404, 409, 412, 422, 503 |
| `DELETE /v1/admin/source-match` | 200, 401, 403, 404, 412, 503 |
| `POST /v1/admin/source-match/test` | 200, 401, 403, 404, 409, 429 |
| `GET /v1/projects/{project_id}/source-match` | 200, 401, 403, 404, 422 |
| `GET /v1/projects/{project_id}/source-match/settings` | 200, 401, 403, 404, 422 |
| `PUT /v1/projects/{project_id}/source-match/settings` | 200, 401, 403, 404, 409, 412, 422, 503 |
| `POST /v1/projects/{project_id}/source-match/release` | 200, 202, 401, 403, 404, 409, 422, 503 |
| `GET /v1/projects/{project_id}/source-match/items` | 200, 401, 403, 404, 409, 422, 429 |
| `GET /v1/projects/{project_id}/source-match/items/{item_id}/files` | 200, 401, 403, 404, 409, 422, 429 |
| `POST /v1/projects/{project_id}/source-match/decisions` | 201, 401, 403, 404, 409, 412, 422, 429, 503 |
| `POST /v1/projects/{project_id}/source-match/preview` | 202, 401, 403, 404, 409, 412, 422, 429, 503 |
| `GET /v1/projects/{project_id}/source-match/bundles/{bundle_id}` | 200, 401, 403, 404, 409, 422, 429 |
| `POST /v1/projects/{project_id}/source-match/bundles/{bundle_id}/confirm` | 200, 202, 401, 403, 404, 409, 422, 429, 503 |

`409` names what is in the way in `reason`, `422` the value in `field`, and `412` means
that somebody changed the settings since you read them. The release answers `202` when a
second person has to agree. `503` means that
another change or a scan that is finishing holds the settings: try again after
`Retry-After`. The connection test answers `429` after six tests in a minute.

The routes from `items` on are for [decisions about matches](../user-guide/components-and-licenses.md#source-match-decide)
and take a developer of the group or above; anybody else in the group gets `403`. Saving a
decision and asking for a preview send the `ETag` of `items` as `If-Match`. One request takes up
to 200 decisions. A preview is kept as a bundle: the decisions it was made of, what they change
and its state. It is worked out after the `202`: read `bundles/{bundle_id}` until `state` is
`ready` or `failed`. The confirmation answers `202` when a second person has to agree, and
`429` names a limit per user.

All of them follow the switch of source matching. While no service is registered, it is
disabled, or the project is off, what an earlier match left is kept, but reading it and
deciding about it answer `409` with the reason `matching_off`. `items?item=<id>` reads one
match with the `ETag` it is of, for a change that was refused with `412`.

## Verify it worked {#verify}

<!-- docs-uat: id=source-matching-admin-200 kind=api auth=admin url=/v1/admin/source-match expect=status:200 tier=nightly -->
- A super admin reads the registration, also when there is none yet.

<!-- docs-uat: id=source-matching-admin-404 kind=api auth=user url=/v1/admin/source-match expect=status:404 tier=nightly -->
- Anybody else gets 404.

<!-- docs-uat: id=source-matching-test-409 kind=api method=POST auth=admin url=/v1/admin/source-match/test expect=status:409 tier=nightly -->
- The connection test answers 409 while no service is registered.

<!-- docs-uat: id=source-matching-project-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/source-match expect=status:200 tier=nightly -->
- A project that was never matched answers 200 without a result.

<!-- docs-uat: id=source-matching-settings-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/source-match/settings expect=status:200 tier=nightly -->
- Its settings say why it is not matched.

<!-- docs-uat: id=source-matching-release-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/source-match/release expect=status:422 tier=nightly -->
- A release without a reason is refused with 422.

<!-- docs-uat: id=source-matching-items-404 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/source-match/items expect=status:404 tier=nightly -->
- A project that was never matched has nothing to decide about and answers 404.

<!-- docs-uat: id=source-matching-decisions-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/source-match/decisions expect=status:422 tier=nightly -->
- Decisions without a body are refused with 422.

<!-- docs-uat: id=source-matching-first-scan kind=manual tier=manual -->
- After the next source scan of a project where it is on, the project has an
  **Identification** tab that says "Verified".

## Troubleshooting {#troubleshooting}

### The test passes, but scans are not verified {#the-test-passes-but-scans-are-not-confirmed}

Read the reason on the Identification tab. When it says that the match was not made or
was stopped, the scan log names the cause. For a service that could not be reached, compare the network, proxy and certificates of the engine containers with
those of the backend; see [Private certificate authorities](./private-ca.md).

### A restored backup brought a registration back {#restore}

A backup holds the registration and its encrypted key. Restoring one from before you
deleted or changed it brings the old one back, and scans send again. After a restore,
open the page and check it. When a key must never be used again, revoke it at the service
too.

### Going back to an older release {#downgrade}

A release from before source matching does not know its change requests, and the list of
change requests can fail there. Decide or withdraw them first.

## See also

- [Copied open source in a project](../user-guide/components-and-licenses.md#source-match)
- [Resolve a build blocked by an earlier match](../user-guide/merge-gates.md#source-match)
- [Scan engine](./scan-engine.md)
