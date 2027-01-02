# BomLens Portal Scan: GitHub Action

Composite GitHub Action that triggers a BomLens Portal scan, waits for it to
finish, evaluates the build gate, and (on pull requests) posts the SCA report
back to the PR.

It exits non-zero when the gate fails, so the PR check turns red and the
branch protection rule blocks the merge — the same behaviour every commercial
SCA tool ships, on Apache-2.0 self-hosted infra.

---

## Quick start

```yaml
name: BomLens Portal SCA
on:
  pull_request:
  push:
    branches: [main]

jobs:
  sca:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: BomLens Portal SCA scan
        uses: bomlens/bomlens-portal/actions/scan@v0.33.0
        with:
          api-url: https://trustedoss.example.com
          api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
          project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
```

That's it. The action:

1. Calls `POST /v1/projects/{project-id}/scans` with `kind=source` to enqueue
   the cdxgen + Trivy pipeline.
2. Polls `GET /v1/scans/{scan-id}` every 30 seconds until the scan reaches
   `succeeded`, `failed`, or `cancelled` (timeout: 30 min).
3. Calls `GET /v1/projects/{project-id}/gate-result` and writes the verdict
   into the workflow's job summary.
4. On `pull_request` events, calls `POST /v1/scans/{scan-id}/post-pr-comment`
   so the SCA Markdown report shows up as a PR comment.
5. Exits 1 if the gate verdict is `fail`.

---

## Inputs

| Name | Required | Default | Description |
|---|---|---|---|
| `api-url` | yes | none | BomLens Portal base URL, e.g. `https://trustedoss.example.com`. Trailing slash OK. |
| `api-key` | yes | none | API key with the `tos_<prefix>_<secret>` shape. **Always** supply via `${{ secrets.* }}`. |
| `project-id` | yes | none | BomLens Portal project UUID: the last path segment of the project's portal URL (`/projects/<uuid>`). |
| `scan-kind` | no | `source` | `source` runs cdxgen + Trivy. `container` runs Trivy on the image named by `image-ref`. |
| `image-ref` | when `scan-kind: container` | none | Image the portal pulls, e.g. `ghcr.io/acme/api:1.4.0`. Push it before this step runs; a tag that exists only on the runner is not reachable. |
| `fail-on-gate` | no | `true` | If `true`, the job exits 1 when the gate verdict is `fail`. Set to `false` for advisory-only mode. |
| `post-pr-comment` | no | `true` | If `true` (and the workflow was triggered by `pull_request`), posts the SCA report as a PR comment. |
| `sarif-file` | no | none | Path to write the scan's open findings to as a SARIF 2.1.0 document, for upload to the repository's Code scanning tab. Empty writes nothing. Written in exit-code mode only. |
| `poll-timeout-seconds` | no | `1800` | Max seconds to wait for the scan to reach a terminal state. Real source scans typically finish in 1–10 min (cdxgen + Trivy). |
| `poll-interval-seconds` | no | `30` | Seconds between scan-status polls. |
| `gate-mode` | no | `exit-code` | `exit-code` exits 1 when the gate fails. `status` asks BomLens Portal to post a commit status and exits 1 only when it could not. See the commit status mode guide in the documentation. |
| `commit-sha` | no | none | Commit to scan and judge in status mode, a full commit id. Empty means the pull request's head commit, or the pushed commit. |
| `pin-commit` | no | `false` | `true` makes an exit-code mode scan check out exactly that commit instead of the ref. |
| `verdict-timeout-seconds` | no | `600` | Status mode: seconds to wait while a gate is still running. |

## Outputs

| Name | Description |
|---|---|
| `scan-id` | UUID of the scan that was enqueued and evaluated. |
| `gate` | `pass` or `fail`. In status mode, the verdict the commit status was posted for. |
| `reason` | Human-readable reason when `gate == 'fail'`. On a pass it is empty, unless the portal has `DEPENDENCY_SCOPE_EXCLUDED_ENABLED` on and left components out of the verdict, in which case it says how many. Use `gate`, not an empty `reason`, to tell pass from fail. |
| `critical-cve-count` | Open critical-severity findings on the evaluated scan. |
| `forbidden-license-count` | Distinct components with at least one forbidden-classification license. |
| `malicious-component-count` | Distinct components the malicious-package snapshot flags. These block regardless of severity. |
| `epss-gate-count` | Open findings whose EPSS score met or exceeded the configured EPSS threshold. `0` when the EPSS gate is off (the default). |
| `epss-outcome` | What the EPSS axis was able to judge: `not_configured`, `evaluated`, `partial` or `no_data`. |
| `kev-gate-count` | Open findings whose CVE is in the CISA Known Exploited Vulnerabilities catalog. `0` when the KEV axis is off (the default). |
| `kev-outcome` | What the KEV axis was able to judge, with the same four values. |
| `eol-gate-count` | Components on the evaluated scan whose release line is past end of life. `0` when the end-of-life axis is off (the default). |
| `eol-outcome` | What the end-of-life axis was able to judge, with the same four values. |
| `component-outcome` | What the scan's SBOM ended up containing: `components_found`, `empty_no_manifests` or `empty_with_manifests`. The last two mean a passing gate judged nothing. |
| `sarif-file` | Path of the SARIF document written, or empty when the input was not set or the gate mode is `status`. |
| `commit-status` | Status mode: the commit status BomLens Portal posted, or `pending` when the wait ran out. |
| `status-posted` | Status mode: `true` when the code host accepted the commit status. |
| `checks` | Status mode: the per-gate results of the verdict as a JSON array. |
| `verdict-url` | Status mode: the verdict's page in the portal (needs an https `PORTAL_PUBLIC_URL` on the portal). |

---

## Recipes

### Advisory mode (don't fail the build, just report)

Useful while you're seeding policies and don't want to block PRs yet.

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  with:
    api-url: https://trustedoss.example.com
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    fail-on-gate: 'false'
```

### Container scan instead of source scan

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  with:
    api-url: https://trustedoss.example.com
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    scan-kind: container
    image-ref: ghcr.io/acme/api:${{ github.sha }}
```

### Branch on the gate verdict in a follow-up step

```yaml
- id: sca
  uses: bomlens/bomlens-portal/actions/scan@v0.33.0
  with:
    api-url: https://trustedoss.example.com
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    fail-on-gate: 'false'

- name: Notify Slack on gate failure
  if: steps.sca.outputs.gate == 'fail'
  run: |
    curl -X POST -H 'Content-Type: application/json' \
      -d "{\"text\":\"SCA gate failed: ${{ steps.sca.outputs.reason }}\"}" \
      ${{ secrets.SLACK_WEBHOOK_URL }}
```

---

## Setup

### 1. Create an API key

In the portal: **/integrations → API keys → Create API key**. Pick scope
`project` and bind it to the project this workflow scans (or `team` to cover
every project a team owns). Set "What this key may do" to Read and write: this
action starts a scan, and a read-only key, which is the default, is refused.
Keys inherit the issuing user's role and there is no per-key allowed-actions
list in this release. Copy the `tos_<prefix>_<secret>` token shown once at
creation time.

### 2. Store secrets in GitHub

In the repo settings → **Secrets and variables → Actions**:

- Secret `TRUSTEDOSS_API_KEY` → the token from step 1.
- Variable `TRUSTEDOSS_PROJECT_ID` → the project's UUID, which is the last path
  segment of its portal URL (`/projects/<uuid>`).

(Project ID is not secret — using `vars.*` instead of `secrets.*` keeps it
visible in the workflow log for debugging.)

### 3. Pin the action version

The examples above name a release tag. A tag can be moved or deleted, so pin
the commit itself for maximum reproducibility. This prints the commit of a tag:

```bash
git ls-remote https://github.com/bomlens/bomlens-portal 'refs/tags/<tag>^{}'
```

```yaml
- uses: bomlens/bomlens-portal/actions/scan@<commit-sha>  # v0.33.0
```

---

## Required runner capabilities

- `bash` (default on `ubuntu-*`, `macos-*`).
- `curl` (default on hosted runners).
- `jq` (default on hosted runners; the action checks at startup and prints a
  fatal error with install hints if missing — relevant for self-hosted Alpine
  / `slim` containers).

The action does **not** require Docker.

---

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `401 Authentication required` | `api-key` is empty, expired, or revoked. Check the key list in the portal. |
| `403 Forbidden` on starting the scan | The API key is read-only (the default; issue a key whose "What this key may do" is Read and write), its scope does not cover the project, or its issuer is below `developer` in the project's group. The response's `detail` names which. |
| `404 project ... not found` | `project-id` is wrong, or the project is hidden from the API key's owner. The portal answers 404 on some cross-team requests so that it does not reveal which projects exist. |
| Polling times out at 30 min | The scan is taking longer than 30 min. Bump `poll-timeout-seconds`, or check the Admin → Scans dashboard for stuck workers. |
| `jq is required but was not found` | Self-hosted runner without jq. Add `apt-get install -y jq` (Debian/Ubuntu) or `apk add jq` (Alpine) to your runner image. |
| PR comment not appearing | `GITHUB_TOKEN` / `TRUSTEDOSS_GITHUB_TOKEN` must be configured on the portal side, with write access to the repository's pull requests, and `PR_COMMENT_REPOSITORIES` must allow the repository for the project's group. The action itself only calls the portal and does not call api.github.com. The portal's GitHub App connection is used for commit statuses, not for this comment. |

---

## Security notes

- The API key is passed as `Authorization: Bearer ...` over HTTPS. It is
  never echoed to stdout/stderr — every `curl` invocation captures only the
  status code and body, not the request headers.
- The action does not log the response body except on non-2xx status, and
  the portal's RFC 7807 problem detail does not include the API key.
- The PR-comment step is non-fatal by design: a 5xx from GitHub.com should
  not turn a passing SCA gate into a failed CI check.

## License

Apache-2.0, same as the portal.
