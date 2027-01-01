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
off, a scan request that names `commit_sha` (even as `null`) is refused with
422 exactly as an unknown field is, webhooks pin nothing, and the OpenAPI
document (`/openapi.json`) leaves the field out.
:::

A source scan normally fetches a ref (a branch, a tag, `refs/pull/N/head`)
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
- The ref still names the scan's retention group, so the commit must be on
  that ref (see below). Without a ref, the commit must be on the default
  branch.

The worker fetches the ref and the commit and checks that the commit is on
the ref: an ancestor of the ref's tip (`git merge-base --is-ancestor`). An
older commit of the ref passes; the worker fetches more of the ref's history
(commit objects only) until it finds the commit, at most
`COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS` commits back (default 10000). A
commit that is only on another branch or only in a fork fails. The setting
bounds commits, not bytes: if the Git server refuses the commits-only filter,
the worker fetches those commits with their files, which can be much larger. A pull request's merge ref (`refs/pull/N/merge`,
`refs/merge-requests/N/merge`) is checked as its head ref, because the merge
ref is missing while the request has conflicts.

The scan fails with an `error_message` that starts with `fetch aborted:`
when:

- the ref or the commit cannot be fetched (the commit never existed, or it
  was force-pushed away and the host has cleaned it up);
- the commit is not on the ref, or not within
  `COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS` commits of its tip, and is not a
  GitLab merged result ([below](#merged-results));
- the ref is not a plain ref (refspec syntax such as `:` or `*`);
- the checked-out commit is not the requested one.

It never falls back to the ref or the default branch, and a failed scan
supersedes nothing: the ref's earlier result stays the current one. A
64-character commit is fetched into a SHA-256 repository.

### GitLab merged results pipelines and merge trains {#merged-results}

These pipelines run on a commit GitLab makes by merging the source branch into
the target branch, and that commit is on no branch. From 0.31.1, the worker accepts it when
all of these hold:

- the portal knows the repository is on GitLab: it is on gitlab.com, a
  [code host connection](../admin-guide/vcs-connections.md) of kind GitLab is
  registered for the host, or the project's webhook was set up for GitLab. A
  registered connection for the host counts before the webhook's setting;
- the request says so, with `metadata.merge_request_event_type` set to
  `merged_result` or `merge_train` (GitLab's `CI_MERGE_REQUEST_EVENT_TYPE`,
  which the template sends);
- the request names the merge request, in `metadata.merge_request_iid` (the
  GitLab template sends it) or as the ref `refs/merge-requests/N/merge`;
- the merge request's head is on the stated ref;
- the commit is what `refs/merge-requests/N/merge` or
  `refs/merge-requests/N/train` points at when the worker checks.

GitLab moves the merge ref when either branch changes. A scan that starts after
that fails with `start a new pipeline for the merge request`. Running the job
again does not help, because it names the same commit. A merge request from a
fork fails too when the request names the source branch, as the template does:
that branch is not in the project's repository.

The scan is stored under the ref the request names but is only the result of
its own commit. The worker does not check which branch the merge request goes
into, so the ref's current result and the status of the default branch's
findings do not change. Name the scan when you ask for its gate (`scan_id` and
`commit_sha`), as the current GitLab template does. The 0.31.0 template asks by
ref, which would answer with the branch's earlier result. It does not declare
the merged result either, so its scan fails, with a message that asks you
to copy the template again. That goes for commit status mode too. The check adds one
request to the Git server, which is given at most 60 seconds.

### Which scan is the ref's current result {#current-result}

A scan that succeeds replaces the earlier result of its ref (the earlier
scans are superseded) only when it scanned the ref's current code:

- an unpinned scan, as before;
- a pinned scan whose commit is the ref's tip when the worker checked it.

A pinned scan of an older commit of the ref (a re-run of an old CI job, a
late webhook) succeeds and stays the result for that commit, but the ref's
current result does not change: the build gate (with a ref and no scan id),
the project overview, Components, the dashboard and the project list keep
showing the earlier result, even though the pinned scan is newer. The scan
row records the tip the commit was checked against in `ref_tip_sha`. The
result of a commit that was not the ref's tip when it was scanned does not
change the status of the default branch's findings either.

Two exceptions:

- When a ref has no current result at all, only pinned scans of older
  commits or of merged results, the build gate for that ref (`gate-result`
  and its SARIF report, with `ref` and no `scan_id`) evaluates the newest scan
  of an older commit, or the newest merged result when there is none. Judging old code
  of the ref is more conservative than the pass a ref without any succeeded
  scan gets. A ref with no succeeded scan still gets that pass.
- The component detail (`GET /v1/components/{id}`) with a `project_id` reads the
  project's current result, and the project's latest scan that saw the component
  when the current result does not have it. So a component only an older-commit pin
  saw still opens. With a `scan_id` it reads that scan only. With neither it reads
  the latest scan that saw the component among all the projects you can open.

Such scans are removed by the keep-last and max-age policy, like ref-less
scans, because no later scan supersedes them.

## A scan already running {#conflict}

One scan per project and ref may be queued or running. A second request for
the same ref gets 409 with `scan_already_in_progress: true`.

- A request without `commit_sha` gets `active_scan_id` as before, whatever
  the running scan is checking out. `commit_sha` of `GET /v1/scans/{id}` is
  the commit that scan reads, or `null` until it is known.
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

A value that is not a full commit id (a shortened one, for example)
pins nothing, and the scan runs as an unpinned scan.

A pinned pull request or merge request scan covers the head commit of the
request, not the result of merging it into the target branch. The commit
status attaches to the head commit, so that is the commit the scan
describes.

A delivery keeps the pin it was accepted with. When the capacity retry or a
follow-up scan (below) replays it later, it pins the same commit even if the
setting was turned off in between. A delivery accepted while the setting was
off is never pinned later.

### A newer commit while the ref is busy {#followup}

A push of commit B while a scan of commit A runs on the same ref is still
answered `skipped_active_scan`. With the setting on, the delivery also leaves
one follow-up for the ref, and B is scanned once the ref is free:

- At most one follow-up waits per ref. A later delivery replaces its commit,
  unless it names one the ref has already left behind: a push and its pull
  request are two deliveries, and the older can arrive last.
- None is left when the running scan already pins the same commit.
- The follow-up retries with the same backoff as the capacity retry (up to
  about an hour, not counting time in the queue). It is dropped when a scan of the ref started after it
  was left has succeeded and covers its commit: it checked out that commit,
  or it was unpinned and scanned the ref's head after the push. A failed
  scan, a pin of another commit, a scan that fell back to the default branch
  or one with no recorded commit (an upload) does not drop it. It is also dropped when its
  attempts run out.
- Archiving the project drops its waiting follow-up. The delivery stays
  recorded as `skipped_active_scan`, so sending it again answers `duplicate`
  and does not scan the commit, even if the project is active again.
- The follow-up scan's metadata is the delivery's, plus `followup: true`.

## Which commit was scanned {#recorded}

Every source scan of a git repository records the commit it checked out
(`git rev-parse HEAD`), pinned or not. The scan row holds these values:

| Column | Meaning |
|---|---|
| `requested_sha` | The commit the request or webhook asked for. Empty when none was named. |
| `scanned_sha` | The commit the worker checked out and scanned. Empty for container scans, uploaded archives, SBOM uploads, scans from before this feature, and when git could not say. |
| `ref_tip_sha` | For a pinned scan, the tip of the ref the commit was checked against. Equal to `scanned_sha` when the scan pinned the ref's current code. |
| `sha_source` | How `scanned_sha` relates to the request: `pinned` (the requested commit, verified), `ref_head` (the head of the named ref when it was fetched), `default_branch` (no ref was named), or `ref_fallback` (the named ref was gone and the default branch was scanned). |

A pinned scan cannot record a commit other than the one it asked for; the
database refuses it. A build gate that publishes a result for a commit uses
`scanned_sha`, never a commit a caller reported.

These columns are not in the scan API responses yet; they are added when a
reader needs them.

## For administrators: what changes with the setting off {#setting-off}

With `COMMIT_PINNED_SCANS_ENABLED` off, scan requests, webhooks and their
answers behave as before, with two accepted differences in what a source scan
of a git repository stores:

- `scanned_sha` and `sha_source` are written on the scan row (bookkeeping;
  no request or answer changes).
- `metadata.ref_fallback` is now stored when the named ref was gone and the
  default branch was scanned. The webhook and CI guides always described this
  record, but it was never saved; this is a bug fix.

The `scan_followups` table and the `scans.ref_tip_sha` column (migration
0127) stay empty while the setting is off.
