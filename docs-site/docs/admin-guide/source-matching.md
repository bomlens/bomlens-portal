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

It is off until a super admin registers a service, and in each project until it is
turned on there. It works for source scans on the [BomLens engine](./scan-engine.md).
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

A super admin opens **Administration > Source matching** (`/admin/source-match`).
The menu entry is there when source scans run on the BomLens engine.

1. Enter the **address**: `https://` with a host and, if needed, a port. A company
   address is fine. Loopback, link-local and cloud metadata addresses are refused.
2. Enter the **key**, if the service has one. It needs 8 characters or more. It is
   stored encrypted with [`GITHUB_APP_ENCRYPTION_KEY`](./encryption-key-rotation.md)
   and never shown again.
3. Choose the **projects**: only those where a group administrator turns it on, or
   every project with a default branch, except those where it is turned off.
4. Read what is sent, check the terms of the service (they can limit storing or
   passing on its results) and agree.

**Test the connection** sends the key and the hash of one made-up file. The test runs
in the portal's backend while scans run in engine containers, which can be in another
network. So a failed test does not prevent saving, and a passed one does not prove that
scans reach the service. The page also shows how the last matched scan ended.

A new address needs the key again, a new agreement, and starts with every project
turned off.

The page also lists the projects that are left out because they have no default branch.

### On Kubernetes {#kubernetes}

The portal has no permission to read or write Secrets, so you make one and register its
name:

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

- Create it in the namespace of the engine Jobs. Leave `SCANOSS_API_KEY` out for a
  service without a key.
- Enter the same address on the page. It is the one people see and agree to, and the
  portal cannot compare it with the Secret. It does not notice either when the contents
  of a Secret change, which is why the example is `immutable`.
- For another address, make a Secret with a new name. The old name with a new address
  is refused. Delete the old Secret after the Jobs that use it have ended.
- There is no connection test. Look at the last match instead.
- The portal does not know the key, so it cannot mask it in an engine log.
- `networkPolicy.engineJobs.internet` allows public addresses on ports 80 and 443. For a
  service on a private address or another port, add a rule to
  `networkPolicy.engineJobs.extraEgress`.
- In `NO_PROXY`, tools differ in whether they understand address ranges (CIDR). Write
  the host name of the service.

### Limit where scans can connect {#egress}

The portal checks the address before each match, but the engine container looks the name
up again and follows a redirect of the service. If scans must reach nothing but the
service, allow only that in an egress firewall, or on Kubernetes by narrowing
`networkPolicy.engineJobs.internet.ipBlocks` too.

With Docker, a person who can inspect containers on the host can read the key in the
environment of a running engine container.

## Turn it on for a project {#project}

A group administrator opens the project's **Settings** tab, **Source matching**, checks
the default branch, reads what is sent and turns it on. It starts with the next source
scan. Developers see whether it is on; the address of the service is shown only to
those who can turn it on.

The default branch matters: a branch without a match of its own is judged on what was
found there. The settings warn when it changed after matching was turned on, or differs
from what the code host last gave. If it is removed, matching goes on: the settings and the
**Source matching** page of the administration say so until one is set.

## When the service does not answer {#unavailable}

The scan finishes without the match and says so on the **Identification** tab. It is
judged on what the last confirmed match of its branch found, or that of the default
branch. So an outage neither blocks a clean build nor lets a blocked one through. With no
earlier match there is nothing to judge it on, and the build gate says so.

Matching pauses after repeated failures, and scans go on without it meanwhile:

- **For all projects, for 30 minutes**, when the service failed in three projects with no
  answer in between. If more than one group uses matching, the failures have to come from
  at least two. [Super admins get an alert](./alerting.md#operator-alerts) once the pause
  has lasted.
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

Turning a project off, turning the registration off and deleting it all stop sending
within seconds, also for scans that are waiting. A match that is being made ends, and its
scan starts again without one. What was sent until then cannot be taken back. A deletion
also deletes the key. After a new registration every project starts turned off.

Another key or Secret name ends the matches that use the old one in the same way. Those
scans are not confirmed; the next ones use the new key.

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

- **No vulnerabilities.** Libraries found this way are not matched against the
  vulnerability data in most cases, so an empty list does not mean that they have none.
  The Vulnerabilities tab says so.
- **No review yet.** Items the service could not decide are only counted. Whether a file
  is your own or matches by coincidence cannot be recorded.
- **A declared package wins.** A library with the name of a declared package is shown on
  the Identification tab and not counted. If it was counted before the declaration, the
  earlier evidence keeps counting, also after the copy's version or license changed.
- **Branches stand alone.** Once a branch has evidence of its own, it does not take over
  what was carried on the default branch by a merge.
- "Nothing to compare" and "the service did not answer" are told apart. An answer that
  is only partly empty is not.

## Status codes {#api}

Every route takes a signed-in user's access token, never an API key for a change. A
write sends the `ETag` of the last read as `If-Match`, `"none"` without a registration.

| Request | Answers |
|---|---|
| `GET /v1/admin/source-match` | 200, 401, 403, 404 |
| `PUT /v1/admin/source-match` | 200, 401, 403, 404, 409, 412, 422, 503 |
| `DELETE /v1/admin/source-match` | 200, 401, 403, 404, 412, 422, 503 |
| `POST /v1/admin/source-match/test` | 200, 401, 403, 404, 409, 429 |
| `GET /v1/projects/{project_id}/source-match` | 200, 401, 403, 404, 422 |
| `GET /v1/projects/{project_id}/source-match/settings` | 200, 401, 403, 404, 422 |
| `PUT /v1/projects/{project_id}/source-match/settings` | 200, 401, 403, 404, 409, 412, 422, 503 |
| `POST /v1/projects/{project_id}/source-match/release` | 200, 202, 401, 403, 404, 409, 422, 503 |

`409` names what is in the way in `reason`, `422` the value in `field`, and `412` means
that somebody changed the settings since you read them. The release answers `202` when a
second person has to agree. `503` means that a scan was finishing: try again.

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

<!-- docs-uat: id=source-matching-first-scan kind=manual tier=manual -->
- After the next source scan of a project where it is on, the project has an
  **Identification** tab that says "Confirmed".

## Troubleshooting {#troubleshooting}

### The test passes, but scans are not confirmed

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
