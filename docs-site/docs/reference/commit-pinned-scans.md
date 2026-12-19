---
id: commit-pinned-scans
title: Commit-pinned scans
description: Ask a source scan to check out one exact commit, and read which commit every source scan actually scanned.
sidebar_label: Commit-pinned scans
---

# Commit-pinned scans

:::note Switched by a setting
Commit-pinned scans are off by default. `COMMIT_PINNED_SCANS_ENABLED=true`
(`env.commitPinnedScans=true` for Helm) turns them on. While the setting is
off, a scan request that names `commit_sha` is refused with 422, webhooks pin
nothing, and the OpenAPI document (`/openapi.json`) leaves the field out.
:::

A source scan normally fetches a ref (a branch, a tag, `refs/pull/N/merge`)
and scans whatever that ref points at when a worker picks the scan up. If the
ref has gone by then, the scan falls back to the default branch. Either way
the scan can describe a different commit from the one that triggered it. A
commit-pinned scan names the commit instead.

## Asking for a commit {#request}

`POST /v1/projects/{project_id}/scans` takes an optional `commit_sha`:

```json
{
  "kind": "source",
  "commit_sha": "4f2c9a1b7d3e5081ac6420f9e8b1d7c3a5920e64",
  "metadata": {"ref": "refs/heads/main"}
}
```

- `commit_sha` must be a full commit id: 40 hexadecimal characters (SHA-1) or
  64 (SHA-256). Upper case is accepted and stored in lower case. An
  abbreviated id, a branch name, `HEAD`, or anything with a space, a leading
  dash or `..` is refused with 422 (`application/problem+json`, the error
  `loc` is `["body", "commit_sha"]`).
- Only a source scan of the project's git repository can be pinned. A
  container scan or an uploaded archive with `commit_sha` is refused with 422.
- The ref still names the scan's retention group (which earlier scans the new
  one supersedes). It is not what is checked out.

The worker fetches the commit by its id and checks it out. If the commit
cannot be fetched (it never existed, or it was force-pushed away and the host
has cleaned it up), or if the checked-out commit is not the requested one,
the scan fails with an `error_message` that starts with `fetch aborted:`.
It never falls back to the ref or the default branch.

## A scan already running {#conflict}

One scan per project and ref may be queued or running. A second request for
the same ref gets 409 with `scan_already_in_progress: true`.

- A request without `commit_sha` gets `active_scan_id` as before, whatever
  the running scan is checking out.
- A request with `commit_sha` gets `active_scan_id` only when the running
  scan asked for the same commit. Otherwise the 409 carries
  `active_scan_commit_differs: true` and no id: the running scan's result
  says nothing about the requested commit, so wait for it to finish and
  trigger again.

## Webhooks {#webhooks}

With the setting on, a webhook scan pins the commit its delivery names:

| Delivery | Commit |
|---|---|
| GitHub push | `after` |
| GitHub pull request | `pull_request.head.sha` (the head, not the merge ref) |
| GitLab push and tag push | `checkout_sha` |
| GitLab merge request | `object_attributes.last_commit.id` |

A value that is not a full commit id (a deleted branch's all-zero `after`,
for example) pins nothing, and the scan runs as an unpinned scan.

## Which commit was scanned {#recorded}

Every source scan of a git repository records the commit it checked out
(`git rev-parse HEAD`), pinned or not. The scan row holds three values:

| Column | Meaning |
|---|---|
| `requested_sha` | The commit the request or webhook asked for. Empty when none was named. |
| `scanned_sha` | The commit the worker checked out and scanned. Empty for container scans, uploaded archives, SBOM uploads, scans from before this feature, and when git could not say. |
| `sha_source` | How `scanned_sha` relates to the request: `pinned` (the requested commit, verified), `ref_head` (the head of the named ref when it was fetched), `default_branch` (no ref was named), or `ref_fallback` (the named ref was gone and the default branch was scanned). |

A pinned scan cannot record a commit other than the one it asked for; the
database refuses it. A build gate that publishes a result for a commit uses
`scanned_sha`, never a commit a caller reported.

These columns are not in the scan API responses yet.
