---
id: scan-retention
title: Scan retention
description: How the portal keeps the latest scan per branch / PR, reclaims superseded snapshots after a grace window, preserves release-labelled scans forever, and how to delete a scan by hand.
sidebar_label: Scan retention
---

# Scan retention

CI and webhook automation trigger a scan on every push, pull request, and merge request. Left unbounded, that produces thousands of near-identical snapshots per project. The portal keeps the history useful and the disk bounded with a **retention model**: only the latest successful scan per target stays *live*, older snapshots are *superseded* and reclaimed after a grace window, and scans you explicitly mark as a release are kept forever.

:::note Audience
`super_admin` and `group_admin` operating a portal that receives automated scans. Familiarity with `.env` editing and `docker-compose up -d`. For the per-scan lifecycle (queued → running → succeeded), see [Scans](../user-guide/scans.md).
:::

## The retention model

Every scan carries a **retention target** derived from its project and the **normalized ref** of the branch or PR it ran against. When a newer successful scan lands on the same target, the previous one is **superseded**. One exception: a [commit-pinned scan](../reference/commit-pinned-scans.md#current-result) of an older commit of the ref supersedes nothing, because it did not scan the ref's current code. Such a scan is never superseded either, so the keep-last and max-age sweep removes it like a ref-less scan.

```
target = (project_id, normalized_ref)

scan #1 on main  ──► live
scan #2 on main  ──► live, scan #1 becomes superseded ──► reclaimed after grace
scan #3 on main  ──► live, scan #2 becomes superseded ──► reclaimed after grace
```

- **Live** - the most recent successful scan for a target. Always queryable; never reclaimed by age.
- **Superseded** — a previously-live scan replaced by a newer success on the same target. Kept for a grace window (`SCAN_RETENTION_SUPERSEDED_GRACE_DAYS`, default 7 days) so you can diff or roll back, then reclaimed by the sweep.
- **Release** — a scan whose `metadata.release` label is set. **Permanent** — the sweep never deletes it, regardless of age or supersession. Only another scan claiming the same label can displace it from the Releases list, and even then the row survives. See [Keep a scan forever](#keep-a-scan-forever-release-label).
- **Ref-less / failed** — scans with no ref target (ad-hoc UI scans) and failed scans are not part of the supersession chain. They are protected by a per-project floor (`SCAN_RETENTION_KEEP_LAST`, default 30) and an age ceiling (`SCAN_RETENTION_MAX_AGE_DAYS`, default 180).

### Ref normalization

The retention target uses a **normalized** form of the ref so that the same logical branch or PR groups together regardless of how CI spells it. The portal normalizes the ref it receives in `metadata.ref` as follows:

| Incoming ref | Normalized | Notes |
|---|---|---|
| `refs/heads/main` | `main` | Branch refs drop the `refs/heads/` prefix. |
| `refs/pull/12/merge` | `pr-12` | GitHub PR merge refs become `pr-<number>`. |
| `refs/merge-requests/7/head` | `mr-7` | GitLab MR refs become `mr-<iid>`. |
| `main`, `release/2.0` | `main`, `release/2.0` | A bare branch name is kept as-is. |

The [GitHub Action](../ci-integration/github-actions.md#how-the-ref-becomes-a-retention-key) forwards `github.ref` (or the PR number) and the [GitLab CI template](../ci-integration/gitlab-ci.md#how-the-ref-becomes-a-retention-key) forwards `CI_COMMIT_REF_NAME` / the MR IID, so you get correct grouping without configuration. The [Jenkinsfile snippet](../ci-integration/jenkins.md#quick-start) forwards `BRANCH_NAME` the same way.

## Retention policy variables

The three keys are read at runtime via `os.getenv`. Edit `.env` and create the containers again to apply them: `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d` (`docker-compose restart` keeps the old values; see [Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes)). The sweep itself is queued by `beat` and runs in `worker-default`, so those two must see the new values. On the **dev** compose (`docker-compose.dev.yml`) the services are `celery-worker` and `celery-beat`. See [Environment variables → Scan retention](../reference/env-variables.md#scan-retention) for the canonical reference.

<!-- docs-uat: id=scan-retention-env kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# In the portal's .env
SCAN_RETENTION_SUPERSEDED_GRACE_DAYS=7    # keep superseded snapshots this long before reclaim
SCAN_RETENTION_KEEP_LAST=30               # per-project floor for ref-less / failed scans
SCAN_RETENTION_MAX_AGE_DAYS=180           # age ceiling for ref-less / failed scans
```

| Key | Default | Effect |
|---|---|---|
| `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` | `7` | Days a superseded snapshot survives before the sweep reclaims it. Raise it to keep more rollback history per branch. |
| `SCAN_RETENTION_KEEP_LAST` | `30` | Minimum ref-less and failed scans kept **per project**, regardless of age. The sweep never trims below this floor. |
| `SCAN_RETENTION_MAX_AGE_DAYS` | `180` | Among **ref-less successful scans and failed/cancelled scans**, those older than this (and beyond the keep-last floor) are reclaimed. The **live snapshot of a ref** and **release-labelled scans** are exempt — retire, not age, manages those. |

:::caution Lowering a value reclaims sooner
Lowering `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` or `SCAN_RETENTION_MAX_AGE_DAYS` means the next sweep reclaims more snapshots. The sweep is irreversible — reclaimed scans and their findings are gone. Tune up first, observe disk, then tune down.
:::

## The retention sweep

Reclamation runs as a **Celery beat task every 6 hours**, not synchronously on scan completion. Marking a scan superseded happens immediately when a newer success lands; the disk and database rows are reclaimed on the next sweep that finds the snapshot past its grace window.

Each sweep:

1. Reclaims **superseded** snapshots older than `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS`.
2. Among **ref-less successful scans and all failed/cancelled scans**, keeps the newest `SCAN_RETENTION_KEEP_LAST` per project and reclaims the rest that are older than `SCAN_RETENTION_MAX_AGE_DAYS`.
3. Never touches the **live snapshot of a ref** (managed by retire, not the sweep) or a scan with a `metadata.release` label.

Reclaiming a scan deletes its database rows (components, licenses, findings). The preserved source bundle under `scan-sources/` and the other workspace folders are removed by their own cleaners, on their own schedule (see [Disk & health](./disk-and-health.md#what-to-do-when-disk-fills-up)). The audit log records a `scans` `delete` event per reclaimed scan with the reason - `superseded` (step 1) or `aged` (step 2). The event also keeps the scan's `status`, `kind`, `created_at`, `started_at` and `completed_at`, as does the event of a scan a person deletes; [Scan usage](./usage.md) counts deleted scans from them.

## Keep a scan forever (release label)

To pin a scan so retention never reclaims it — for example the scan that backs a tagged release — set a `metadata.release` label when you trigger it. A release-labelled scan is **immutable**: it is exempt from the grace window, the age ceiling, and the keep-last trim.

**Set the label when you start the scan.** There is no way to add one to a scan
afterwards. For a version you have already shipped from an unlabelled scan:

- Download that scan's SBOM before retention removes the scan, with
  `?scan_id=<SCAN_ID>` on the [SBOM export](../user-guide/sbom.md#download-from-the-api).
- If you sign SBOMs, keep the [signature bundle](../ci-integration/sbom-signature-verification.md)
  too. It takes no `scan_id` and covers one signed scan of the project, so
  download it while `X-Signed-Scan-Id` still names your scan.
- Scanning the same version again can carry a label, but the result is not
  guaranteed to be the same: the scanner, the vulnerability data and the
  resolved dependencies can have changed.

**The Scan button scans only the default branch** of a Git repository, so a
**Version** typed there labels the default branch's code. To scan and label a
tag, start the scan over the API with both `metadata.ref` and
`metadata.release`. If the worker cannot fetch the ref, it scans the default
branch instead, keeps the label and records `metadata.ref_fallback`, so check
that field on a release scan.

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

<!-- docs-uat: id=scan-retention-release-label kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -sS -X POST \
  "https://<your-host>/v1/projects/${PROJECT_ID}/scans" \
  -H "Content-Type: application/json" \
  -d '{"kind": "source", "metadata": {"ref": "refs/tags/v2.0.0", "release": "v2.0.0"}}' | jq .
```

The `release` value is a label such as a version string: letters, digits and `.`, `_`, `/`, `-`, at most 100 characters. A tag such as `v1.0.0+build.2` is refused with `422`.

### From CI, on a tag push {#release-label-from-ci}

Set the label only in a job that runs on a tag push, so that everyday branch and pull request scans stay reclaimable. The [GitHub Action](../ci-integration/github-actions.md) and the [GitLab template](../ci-integration/gitlab-ci.md) have no input for it, so these examples start a scan of their own with the API. The job only starts the scan; check in the portal that it succeeds, or make the job wait with [this loop](../user-guide/scans.md#start-from-the-api).

The portal treats `refs/tags/v1.0.0` and `v1.0.0` as the same ref and runs one scan of a ref at a time. Do not run the action or the template on the same tag: whichever starts second gets `409`, and if that is this call, no scan carries the label.

GitHub Actions, in `.github/workflows/release-scan.yml`:

```yaml
name: Release scan
on:
  push:
    tags: ["v*"]
jobs:
  release-scan:
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - name: Start a scan labelled with the tag
        env:
          TRUSTEDOSS_API_URL: https://<your-host>
          TRUSTEDOSS_API_KEY: ${{ secrets.TRUSTEDOSS_API_KEY }}
          TRUSTEDOSS_PROJECT_ID: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
        run: |
          jq -nc --arg ref "$GITHUB_REF" --arg release "$GITHUB_REF_NAME" \
            '{kind: "source", metadata: {ref: $ref, release: $release}}' > body.json
          printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" |
            curl -q -K - --fail-with-body -sS -X POST \
              -H "Content-Type: application/json" -d @body.json \
              "$TRUSTEDOSS_API_URL/v1/projects/$TRUSTEDOSS_PROJECT_ID/scans"
```

GitLab CI, in `.gitlab-ci.yml`, with the variables the [template](../ci-integration/gitlab-ci.md) uses:

```yaml
release-scan:
  stage: test
  image: alpine:3.20
  rules:
    - if: $CI_COMMIT_TAG
  # Needed when TRUSTEDOSS_API_KEY is scoped to this environment.
  environment:
    name: trusca-upload
    action: access
  script:
    - apk add --no-cache curl jq
    - >
      jq -nc --arg ref "refs/tags/$CI_COMMIT_TAG" --arg release "$CI_COMMIT_TAG"
      '{kind: "source", metadata: {ref: $ref, release: $release}}' > body.json
    - >
      printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" |
      curl -q -K - --fail-with-body -sS -X POST
      -H "Content-Type: application/json" -d @body.json
      "$TRUSTEDOSS_API_URL/v1/projects/$TRUSTEDOSS_PROJECT_ID/scans"
```

:::note Branch traffic never supersedes a release
Two releases carrying **different** labels stay live side by side, even on the same branch, and ordinary pushes to that branch do not retire either of them. That is the point of a label: a branch pointer moves constantly, and a shipped version must not be retired by unrelated traffic on the branch it was cut from.
:::

### Rescanning a version you already labelled

Labelling a second scan with a label an earlier scan already carries is allowed, and the newer scan wins: the earlier one is marked `superseded_at` and drops out of the Releases list. Rescanning a shipped version is ordinary practice — the first attempt failed, the scanner improved, the label had a typo — so the portal moves the label rather than refusing the scan and leaving you with no way to correct it.

What supersession does **not** mean here is deletion. The reclaim sweep skips labelled scans on every path, so the displaced snapshot keeps its components, findings, and SBOM, and stays readable at `GET /v1/scans/{id}` and through the `?scan_id=` anchor. Only its claim on the label moves. If you need the older snapshot back on the Releases list, scan again with that label — or keep the two apart by labelling them distinctly (`4.0` and `4.0-rescan`).

Labels are compared with surrounding whitespace trimmed, so `4.0` and `" 4.0"` name the same version and cannot both be live.

## Delete a scan by hand

Use `DELETE /v1/scans/{scan_id}` to reclaim a single scan immediately rather than waiting for the sweep — for example a scan triggered against the wrong project, or a noisy snapshot you do not want in the history.

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

<!-- docs-uat: id=scan-retention-delete kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -X DELETE \
  "https://<your-host>/v1/scans/${SCAN_ID}" \
  | jq .
```

To delete a scan that carries a `metadata.release` label, add `?force=true`:

<!-- docs-uat: id=scan-retention-delete-force kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -X DELETE \
  "https://<your-host>/v1/scans/${SCAN_ID}?force=true" \
  | jq .
```

### Authorization and responses

| Condition | Requirement / response |
|---|---|
| Caller role | `developer` or higher on the **owning** team. `force=true` requires `group_admin` or higher. |
| Other team's scan | `404 Not Found` — other teams' scans are existence-hidden. A `404` does not confirm the scan exists. |
| Scan is `queued` or `running` | `409 Conflict`: the RFC 7807 body carries `scan_active: true`. An active scan cannot be deleted; [cancel it first](../user-guide/scans.md#cancel-a-scan), then delete. |
| Scan has a `release` label, no `force` | `409 Conflict`: the RFC 7807 body carries `scan_release_protected: true`. Re-issue with `?force=true` as a `group_admin`. |
| `force=true` by a non-`group_admin` | `403 Forbidden`: forcing the delete of a release-protected scan needs `group_admin`. |
| Deleted | `204 No Content`. Artefacts and rows are gone; the audit log records a `scans` `delete` event. |

## Verify it worked

<!-- docs-uat: id=scan-retention-verify-live kind=manual tier=manual -->
1. Trigger two source scans against the same branch. Fetch the older scan with `GET /v1/scans/{id}` — its `superseded_at` is now set. The project's **Releases** list (`GET /v1/projects/{id}/releases`) shows only the newer snapshot; the superseded one is hidden there.
<!-- docs-uat: id=scan-retention-verify-release kind=manual tier=manual -->
2. Trigger a scan with a `release` label and a second, unlabelled scan on the same branch. The release scan's `superseded_at` stays `null` and it remains in the Releases list — branch traffic does not supersede it.
<!-- docs-uat: id=scan-retention-verify-release-relabel kind=manual tier=manual -->
3. Trigger a second scan carrying the **same** `release` label. Now the first one's `superseded_at` is set and only the newer snapshot appears in the Releases list — but `GET /v1/scans/{first_id}` still returns it, and no sweep will delete it.
<!-- docs-uat: id=scan-retention-verify-sweep kind=manual tier=manual -->
4. After a superseded **unlabelled** scan passes its grace window, the next 6-hourly sweep removes it. Confirm with the audit log: a `scans` `delete` event with reason `superseded`.
<!-- docs-uat: id=scan-retention-verify-delete kind=manual tier=manual -->
5. `DELETE /v1/scans/{scan_id}` on a non-release, terminal scan returns `204` and the scan disappears from the history.

## Troubleshooting

:::info Logs to check first
- `docker-compose logs --tail=200 worker-default worker-scan | grep scan_retention_done` - the last sweep's verdict and per-reason counts (`reclaimed_superseded` / `reclaimed_aged`). The sweep runs in a worker, not in `beat`, which only queues it. The resolved policy is logged as `scan_retention_policy` at the start of each sweep. On the dev compose the worker is `celery-worker`.
- Audit log filtered to `scans` `delete` — what was reclaimed and why.
:::

### Two scans on the same branch both stay live

Either they are not on the same normalized target, or one of them carries a `release` label. Confirm both forwarded the **same** `metadata.ref`: a bare branch name (`main`) and a fully-qualified ref (`refs/heads/main`) normalize to the same target, but a PR merge ref (`refs/pull/12/merge` → `pr-12`) is a distinct target from the base branch — that is intentional. Then check `metadata.release` on both: a labelled scan is only displaced by another scan claiming the same label, never by branch traffic.

### A scan I expected to be reclaimed is still here

Check, in order:

- It is the **live** snapshot of a ref, or the project's latest scan - the sweep does not reclaim these by age, whatever `SCAN_RETENTION_MAX_AGE_DAYS` says. A live snapshot leaves only when a newer success supersedes it and its grace window ends.
- It carries a `metadata.release` label — release scans are permanent. Inspect the scan's metadata in the UI or API.
- It is within the `SCAN_RETENTION_KEEP_LAST` floor — a ref-less or failed scan among the newest N per project is protected regardless of age.
- The grace window has not elapsed — a superseded scan survives `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` before the sweep takes it.
- A stored gate verdict stands on it. The head verdict of a commit keeps its scan for `GATE_VERDICT_REPOST_WINDOW_DAYS` (default 30) after the verdict was made; see [Data retention → Gate verdicts](./data-retention.md#gate-verdicts).

### Disk is filling faster than the sweep reclaims

The sweep runs every 6 hours; a heavy CI day can outpace it. Lower `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` so superseded snapshots reclaim sooner, or delete the worst offenders by hand. For workspace-level cleanup of artefacts, see [Disk & health → What to do when disk fills up](./disk-and-health.md#what-to-do-when-disk-fills-up).

### `409` when deleting a scan

Either the scan is still `queued` / `running` (cancel it first — see [Cancel a scan](../user-guide/scans.md#cancel-a-scan)) or it has a `release` label and you did not pass `?force=true`. The RFC 7807 body's extension field tells you which: `scan_active: true` versus `scan_release_protected: true`.

## See also

- [Scans](../user-guide/scans.md) — the per-scan lifecycle and cancel flow
- [GitHub Actions](../ci-integration/github-actions.md) — forwarding the ref as a retention key
- [GitLab CI](../ci-integration/gitlab-ci.md) — forwarding the ref as a retention key
- [Disk & health](./disk-and-health.md) — workspace artefact cleanup
- [Audit log](./audit-log.md) — reclamation and delete events
- [Environment variables → Scan retention](../reference/env-variables.md#scan-retention)
