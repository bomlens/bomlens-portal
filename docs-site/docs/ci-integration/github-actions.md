---
id: github-actions
title: GitHub Actions
description: "Wire BomLens Portal into a GitHub Actions workflow with the in-repo composite action at actions/scan: trigger, poll, gate, comment."
sidebar_label: GitHub Actions
---

# GitHub Actions

The BomLens Portal composite action triggers a BomLens Portal scan, waits for it to finish, evaluates the build gate, and (on pull requests) posts the SCA report back to the PR. It exits non-zero when the gate fails so the PR check turns red and your branch-protection rule blocks the merge.

:::note Audience
Engineers maintaining a GitHub repository that uses GitHub Actions. You need an API key for the portal — see [API keys](../admin-guide/api-keys.md).
:::

:::note Action source
Use the in-repo composite action at `actions/scan/action.yml` directly via `uses: bomlens/bomlens-portal/actions/scan@v0.32.0` (referenced from this monorepo). A standalone Marketplace publication is on the roadmap.
:::

## Before you begin

Three things must exist before the workflow below can run:

- **A portal the runner can reach.** GitHub-hosted runners cannot reach
  `http://localhost:5173` — the [Quickstart](../quickstart.md) demo stack on
  your laptop is not enough. You need a BomLens Portal deployment with a
  network-reachable URL (see
  [Install with Docker Compose](../installation/docker-compose.md)); that URL
  becomes `api-url`. Self-hosted runners inside the same network can of course
  use an internal URL.
- **An API key**, issued in the portal under **/integrations → API keys** —
  Setup step 1 below walks through it.
- **The project id** of the portal project this repository maps to — the last
  path segment of its portal URL. Setup step 3 below shows where.

Do Setup steps 1 to 3 before you commit the workflow: it reads the secret and the
variable they create, and without them it runs with empty values.

Pull request comments are optional. The portal posts them with its own GitHub
token, so a portal administrator has to set `GITHUB_TOKEN` and
`PR_COMMENT_REPOSITORIES` first
([How the PR comment is posted](#how-the-pr-comment-is-posted)). Without them the
check works and no comment appears.

## Quick start

Start with exit code mode, the action's default: the job fails when the gate
fails, and it works with every portal. Commit status mode, in which the portal
posts a commit status instead, is available from v0.31.0, and
the portal settings it needs are off by default.

### Exit code mode {#quick-start-exit-code}

The job fails when the gate fails. This is what the action does when
`gate-mode` is not set.

Replace `<your-host>` with the address of your portal.

<!-- docs-uat: id=gha-quickstart-workflow kind=manual tier=manual -->
```yaml
# .github/workflows/sca.yml
name: BomLens Portal SCA
on:
  pull_request:
  push:
    branches: [main]

jobs:
  sca:
    runs-on: ubuntu-latest
    permissions:
      contents: read          # the action needs nothing beyond checkout
    steps:
      - uses: actions/checkout@v4
      - name: BomLens Portal SCA scan
        uses: bomlens/bomlens-portal/actions/scan@v0.32.0
        with:
          api-url: https://<your-host>
          api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
          project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
```

That's the minimum. The action:

1. Calls `POST /v1/projects/{project-id}/scans` with `kind=source` to enqueue cdxgen + scancode + Trivy.
2. Polls `GET /v1/scans/{scan-id}` every 30 seconds until terminal (`succeeded` / `failed` / `cancelled`), with a 30-minute timeout.
3. Calls `GET /v1/projects/{project-id}/gate-result?ref=<ref>` and writes the verdict into the workflow's job summary.
4. On `pull_request` events, calls `POST /v1/scans/{scan-id}/post-pr-comment` so the SCA Markdown report shows up as a PR comment.
5. Exits 1 if the gate verdict is `fail`.

The `ref` in step 3 is what keeps a pull request's verdict its own. Ask for a project's gate result without one and the portal answers with the newest succeeded scan of its **main line**, so a PR build that just waited out its own scan would be judged by `main`: blocked by a critical CVE it never introduced, or passed while carrying one of its own. The action sends the same ref it sent when triggering, and the portal normalizes both ends the same way (`refs/heads/main` and `main` are one key), so the verdict always describes the code that was scanned.

A ref with no succeeded scan yields the no-signal `pass` rather than another branch's findings. That is deliberate: naming a branch means that branch or nothing.

### Commit status mode {#quick-start-status}

Available from v0.31.0. An older action does not have this setting, so it stays
in exit code mode and posts no status. The portal must
have `GATE_VERDICTS_ENABLED` and `COMMIT_PINNED_SCANS_ENABLED` on, and a code host
connection that may post statuses for the repository; ask the portal
administrator.

With an action version that has it, one more input selects the mode:

```yaml
        with:
          gate-mode: status
```

BomLens Portal then posts a commit status on the pull request's head commit (or
the pushed commit).

While the status is not required on GitHub, nothing blocks: a commit status mode
job passes whatever the verdict. So keep the exit code job, and change over in
this order:

1. Next to the exit code job, add the step that asks for a verdict
   ([rollout step 3](../admin-guide/merge-gate-operations.md#rollout)), so every
   pipeline posts the status. The exit code job still blocks, provided it is a
   required check of the target branch.
2. Add the status to the required checks of the target branch. GitHub offers a
   status name there only after it was reported in the repository.
3. Only then switch the job to commit status mode and remove the extra step.

[Require the status on the host](../admin-guide/merge-gate-operations.md#require-github)
has the steps, and [Commit status mode](gate-mode.md) what the job does.

## Setup

### 1. Generate an API key

In the portal: **/integrations → API keys → Create API key**. Pick scope `project` and bind it to the project CI will scan (or `team` if you intend one key to cover every project owned by a team). Set "What this key may do" to Read and write; this action triggers a scan, which a read-only key (the default) is refused. API keys otherwise inherit the issuing user's role. See [API keys](../admin-guide/api-keys.md) for the scope and permission-breadth model.

### 2. Store the key in GitHub

In your repo: **Settings → Secrets and variables → Actions → New repository secret**.

- Name: `TRUSTEDOSS_API_KEY`
- Value: the full key (`tos_<prefix>_<secret>`)

### 3. Store the project ID as a variable

In the same screen, switch to **Variables** and add:

- Name: `TRUSTEDOSS_PROJECT_ID`
- Value: the project's UUID — the last path segment of its portal URL (`/projects/<uuid>`).

Variables (not secrets) keep the project ID readable in workflow logs — it is not sensitive.

### 4. Add the workflow

Drop `.github/workflows/sca.yml` (above) into the repo. On the next PR, the SCA check appears as a PR status.

## Inputs

| Name | Required | Default | Description |
|---|---|---|---|
| `api-url` | yes | none | Portal base URL, e.g. `https://<your-host>`. Trailing slash OK. |
| `api-key` | yes | — | API key. **Always** supply via `${{ secrets.* }}`. |
| `project-id` | yes | — | Project UUID. |
| `scan-kind` | no | `source` | `source` (cdxgen + scancode + Trivy) or `container` (Trivy image scan). |
| `image-ref` | when `scan-kind: container` | — | Image the portal pulls, e.g. `ghcr.io/acme/api:1.4.0`. Push it before this step runs. |
| `release` | no | - | [Release label](../admin-guide/scan-retention.md#release-label-from-ci) of the scan, e.g. `v1.4.0`: letters, digits and `.`, `_`, `/`, `-`, at most 100 characters; anything else is refused with `422`. Retention cleanup does not remove a labelled scan (a team admin can still delete it), so set it for release builds only. From 0.32.0. |
| `fail-on-gate` | no | `true` | Only `false`, in any letter case, is advisory: the job continues with a failed gate and says so. Any other value exits 1 when the verdict is `fail`. A verdict other than `pass` or `fail` always fails the job. |
| `post-pr-comment` | no | `true` | If `true` (and the workflow was triggered by `pull_request`), posts the SCA report as a PR comment. |
| `sarif-file` | no | - | Path to write the scan's open findings to as a SARIF 2.1.0 document, for upload to the repository's Code scanning tab. Empty writes nothing. Written in exit code mode only: status mode skips this step. See [Publish findings to code scanning](#publish-findings-to-code-scanning). |
| `poll-timeout-seconds` | no | `1800` | Max seconds to wait for the scan to reach a terminal state, and before that for a running scan of another commit to finish. |
| `poll-interval-seconds` | no | `30` | Seconds between scan-status polls. |
| `gate-mode` | no | `exit-code` | `exit-code` exits 1 when the gate fails. `status` asks BomLens Portal to post a commit status and exits 1 only when it could not. See [Commit status mode](gate-mode.md). |
| `commit-sha` | no | - | Commit to scan and judge in status mode, a full commit id. Empty means the pull request's head commit, or the pushed commit. |
| `pin-commit` | no | `false` | `true` makes an exit-code mode scan check out exactly that commit instead of the ref. |
| `verdict-timeout-seconds` | no | `600` | Status mode: seconds to wait while a gate is still running. |

## Outputs

| Name | Description |
|---|---|
| `scan-id` | UUID of the scan that was enqueued and evaluated. |
| `gate` | `pass` or `fail`. In status mode, the verdict the commit status was posted for. |
| `reason` | Human-readable reason for the verdict. Empty on a pass, unless components left out of the verdict by scope were skipped, in which case it says so. Empty in status mode. |
| `critical-cve-count` | Open critical-severity findings on the evaluated scan. |
| `forbidden-license-count` | Distinct components carrying a forbidden-classification license. |
| `epss-gate-count` | Open findings whose EPSS score met or exceeded the configured EPSS threshold. `0` when the EPSS gate is disabled (the default). See [Gate the build on EPSS](#gate-the-build-on-epss-optional). |
| `malicious-component-count` | Distinct components the malicious-package snapshot flags. These block regardless of severity — remove the package and rotate any credentials the build could reach. |
| `epss-outcome` | What the EPSS axis of the gate was able to judge. `not_configured`: no threshold set, so the axis was off by choice. `evaluated`: every open finding carried an EPSS score, so `epss-gate-count` is a complete answer. `partial`: some open findings carried no score, so a `0` there is not proof nothing would have tripped the threshold. `no_data`: not one open finding carried a score, so the axis decided nothing at all and the pass is the absence of a verdict. Empty on a portal too old to report it. |
| `sarif-file` | Path of the SARIF document written, or empty when the `sarif-file` input was not set or the gate mode is `status`. |
| `kev-gate-count` | Open findings whose CVE is listed in the CISA Known Exploited Vulnerabilities catalog. `0` when the KEV axis is off (the default). Read `kev-outcome` before treating a `0` as an all-clear. |
| `kev-outcome` | What the KEV axis was able to judge. `not_configured`: off by choice. `evaluated`: every open finding has been through a catalog sync. `partial`: some findings were discovered since the last sync, so their flag is a default rather than an answer. `no_data`: the catalog has never synced here, so the axis judged nothing. |
| `eol-gate-count` | Components on the evaluated scan whose release line is past end of life. `0` when the end-of-life axis is off (the default). |
| `eol-outcome` | What the end-of-life axis was able to judge, with the same four values. `partial` is the ordinary state: the lifecycle catalog covers a curated set of runtimes and frameworks, so most application dependencies have no entry. |
| `component-outcome` | What the scan's SBOM ended up containing. `components_found` is the ordinary case. `empty_no_manifests` and `empty_with_manifests` both mean the scan produced no components, so a passing gate reflects the absence of anything to judge rather than a clean result: the first is expected for a build system BomLens Portal does not read, the second points at a scan failure. Empty on a portal too old to report it. |
| `commit-status` | Status mode: the commit status BomLens Portal posted (`success`, `failure` or `error`), or `pending` when the wait ran out. Empty in exit-code mode. |
| `status-posted` | Status mode: `true` when the code host accepted the commit status. Empty in exit-code mode. |
| `checks` | Status mode: the per-gate results of the verdict as a JSON array. Empty in exit-code mode. |
| `verdict-url` | Status mode: the verdict's page in the portal, the same link as the commit status. Empty in exit-code mode and when the portal has no https `PORTAL_PUBLIC_URL`. |

In status mode the action does not read the gate result, so `reason`, the counts, the `*-outcome` values and `sarif-file` are empty. Use `gate`, `commit-status`, `status-posted` and `checks` there.

Use them in subsequent steps:

```yaml
- name: BomLens Portal SCA scan
  id: sca
  uses: bomlens/bomlens-portal/actions/scan@v0.32.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    fail-on-gate: 'false'    # collect, don't fail
- name: Branch on the gate verdict
  if: steps.sca.outputs.gate == 'fail'
  run: |
    echo "Critical CVEs: ${{ steps.sca.outputs.critical-cve-count }}"
    echo "Forbidden licenses: ${{ steps.sca.outputs.forbidden-license-count }}"
    exit 1
```

## Recipes

### Advisory mode (don't fail, just report)

Useful while you are seeding policies and don't want to block PRs yet:

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.32.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    fail-on-gate: 'false'
```

The PR comment still posts; the check stays green.

### Container scan

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.32.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    scan-kind: container
    image-ref: ghcr.io/acme/api:${{ github.sha }}
```

Container scans run Trivy on the image's OS packages and installed language packages. `image-ref` is required: the portal has no default image for a project, and a container scan without one is rejected at trigger time rather than failing later in a worker.

The portal pulls the image itself, so push it before this step runs. A tag that exists only in the runner's local Docker daemon is not reachable, and a private registry needs credentials configured on the portal rather than on the runner.

### Both source and container

Use two portal projects, one for the source and one for the image, and run two steps with different `id`s. Scans are kept per `(project, ref)` whatever their kind, so a container scan that succeeds on a project replaces the source scan of the same ref there. The project's current result, the gate verdict and the PR comment would then describe the image only.

```yaml
- name: SCA — source
  uses: bomlens/bomlens-portal/actions/scan@v0.32.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    scan-kind: source

- name: SCA — container
  uses: bomlens/bomlens-portal/actions/scan@v0.32.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_IMAGE_PROJECT_ID }}
    scan-kind: container
    image-ref: ghcr.io/acme/api:${{ github.sha }}
    post-pr-comment: 'false'   # one PR comment per pull request, see below
```

Either step failing fails the job by default.

Create the second project in the portal and store its UUID as the variable `TRUSTEDOSS_IMAGE_PROJECT_ID`. The same key can serve both projects if its scope covers them. Separate projects also let the two steps run as parallel jobs, because the portal allows one active scan per `(project, ref)`. The portal keeps one SCA comment per pull request and a later comment replaces an earlier one, so only one step posts it; the container step above turns it off.

### Gate by branch

Apply the gate only on `main`, advisory on PRs:

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.32.0
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
    fail-on-gate: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' && 'true' || 'false' }}
```

### Gate on known-exploited CVEs and end-of-life components (optional) {#gate-axes}

Severity says how bad a flaw could be. Three other signals say something
severity cannot, and each is its own opt-in axis on the portal (set in `.env`, then create the
backend container again with `docker-compose stop backend`,
`docker-compose rm -f backend` and `docker-compose up -d backend`):

| Variable | What it blocks on |
|---|---|
| `GATE_KEV_ENABLED=true` | Any open finding whose CVE is in the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog: somebody is exploiting it right now, whatever it scores. |
| `GATE_EOL_ENABLED=true` | Any component past end of life. Its CVE count understates the risk, because the flaws that will never be patched are the ones not yet found. |
| `GATE_INCOMPLETE_SCAN_ENABLED=true` | A scan that is known to be incomplete: SBOM generation fell back to a simpler method, build preparation or the CocoaPods fill-in degraded, distribution packages were [left out of matching](./sbom-upload.md#several-distributions), or the scan found nothing although the source declared dependency manifests. Every other count on such a scan is smaller for the same reason, so it passes the other axes. The verdict is the one the [SBOM export states](../user-guide/sbom.md#completeness), except for packages left out of matching: the gate counts them, and the export does not, because its component list and dependency graph lost nothing. |

All three are off by default, and switching one on changes which builds fail. The default gate already blocks Critical findings, forbidden licenses and packages the malicious-package snapshot flags (`GATE_MALICIOUS_ENABLED`, on by default).

The incomplete-scan axis reports `incomplete_scan_outcome` (`complete`, `incomplete` or `unknown`) and `incomplete_scan_basis` in the gate result. `incomplete` fails the build whenever the axis is on. `unknown` (a scan from before the stage record, an uploaded SBOM, a source with no manifests) passes unless you set `GATE_INCOMPLETE_SCAN_ON_UNKNOWN=block`, which suits deployments that generate every SBOM themselves.

**When the axis cannot judge.** Each reports a `*-outcome` alongside its count,
because a count of `0` has two very different meanings: nothing was found, or
nothing was checked. A KEV count of `0` on a portal whose catalog never synced
is not an all-clear, and the same is true of an end-of-life count on a scan
whose components were never matched against the lifecycle catalog. The action
prints a warning annotation and a job-summary row for both undecided states, so
a passing build says so rather than looking clean.

If you would rather an undecided axis fail the build than pass quietly, set
`GATE_KEV_ON_MISSING_DATA=block` or `GATE_EOL_ON_MISSING_DATA=block` on the
portal. Both apply to `no_data` only, never to `partial`: partial coverage is
normal for all three data-driven axes, and an option that fires on a normal
state is one that gets switched off within a week, which protects nothing.

```yaml
- uses: bomlens/bomlens-portal/actions/scan@v0.32.0
  id: sca
  with:
    api-url: https://<your-host>
    api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
    project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}

- name: Escalate a known-exploited finding
  if: steps.sca.outputs.kev-gate-count != '0'
  run: echo "::error::${{ steps.sca.outputs.kev-gate-count }} known-exploited CVE(s) in this build"
```

### Publish findings to code scanning

The gate answers one question: may this build proceed. It does not put the
findings anywhere a reviewer reads them. Setting `sarif-file` writes the scan's
open findings as a SARIF 2.1.0 document, which GitHub renders in the
repository's **Code scanning** tab beside every other scanner's results.

```yaml
permissions:
  contents: read
  security-events: write   # required by upload-sarif

steps:
  - uses: bomlens/bomlens-portal/actions/scan@v0.32.0
    id: sca
    with:
      api-url: https://<your-host>
      api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
      project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
      sarif-file: bomlens-portal.sarif

  - uses: github/codeql-action/upload-sarif@v3
    # `always()` matters: on a failing gate the action exits non-zero, and
    # without this the upload is skipped exactly when there is most to report.
    # The second condition skips the upload when no file was written, for
    # example when the scan itself failed or timed out.
    if: always() && steps.sca.outputs.sarif-file != ''
    with:
      sarif_file: ${{ steps.sca.outputs.sarif-file }}
```

Three behaviours worth knowing:

- **The file is written in exit code mode only.** In status mode the action
  does not read the gate result, so it writes no file and `sarif-file` stays
  empty. The same holds when the scan fails or times out before the gate is read.
- **The file is written even when the gate passes.** An empty run is how code
  scanning learns that an alert it raised earlier is fixed. Skipping the upload
  on green would leave resolved alerts standing on the branch forever.
- **Suppressed findings are omitted**, though the gate still counts them. A
  suppression is a decision your team already made; re-raising it as an alert
  is how a scanner teaches reviewers to ignore it. The gate takes the opposite
  view on purpose, because "we agreed to look away" does not answer whether a
  release should ship.
- **Severity maps onto SARIF's three levels.** SARIF has no *critical*, so
  critical and high both arrive as `error`; the exact severity stays in the
  alert body, and the numeric `security-severity` is what GitHub sorts on.

#### Approved exceptions {#sarif-exceptions}

Where the organization has
[`gate_reflects_exceptions`](../reference/gate-result-checks.md#exceptions-in-gate)
on, the document leaves out the critical findings the gate does
not count because of an approved exception. It keeps a finding the EPSS or KEV
rule still blocks on. The run's `properties` give the gate's verdict and,
as `releasedByException`, the number of critical findings the gate does not
count because of an exception. It is the number in the PR comment. It can be
higher than the number of results that left the document, because the gate also
counts suppressed findings, which the document never lists.

```json
"properties": {
  "gate": "pass",
  "releasedByException": 1,
  "scanId": "5b0c0c8e-7a52-4c55-9b8e-0a5f3f1d2c11",
  "currentResult": true
}
```

`scanId` is the scan the document describes, absent when there is none, and
`currentResult` says whether it is the current result of the project or of the
`ref` in the request. An older `scan_id` is answered with 200 and
`"currentResult": false`: uploading a document does not judge a build. The two
follow the SARIF 2.1.0 schema, whose property bags accept any name, and GitHub's
documentation says it takes any valid 2.1.0 file and uses the properties it
supports.

- When the exception is revoked or expires, the finding is in the next document
  again with the same fingerprint. That is what BomLens Portal guarantees.
- What GitHub does with it is expected from its documentation and was not
  checked with a real upload: it closes the alert of a finding that is no longer
  in the upload and shows it as **fixed**, not as excepted, opens it again when
  the finding returns, and does not show the run's `properties`. Look up
  exceptions, with their reasons and approvers, in BomLens Portal.
- The results are left out rather than marked with SARIF `suppressions`, because
  GitHub does not list that property among those it supports, so the alert would
  stay open beside a passing gate.

The document describes the branch the workflow is running on, resolved the same
way as the gate verdict, so a pull request's alerts are its own rather than the
main line's.

The SARIF tool name is `BomLens Portal`, and each alert's fingerprint is
`partialFingerprints.bomlensPortalFindingId`. Releases up to 0.26.0 wrote the
tool name `TRUSCA` and the key `truscaFindingId`. Code scanning keeps one
analysis per tool, so after an upgrade the repository shows the new tool beside
the old one, and the old alerts stay open because nothing uploads under that
name any more. Delete the old analysis once the first upload under the new name
has arrived: on the code scanning **Tool status** page, select `TRUSCA` and
delete its configuration, or use the REST API. List the old analyses with
`GET /repos/{owner}/{repo}/code-scanning/analyses?tool_name=TRUSCA` and delete
each with `DELETE /repos/{owner}/{repo}/code-scanning/analyses/{analysis_id}`;
the last analysis of a set also needs the `confirm_delete` parameter.
A rule or script that matches the tool name or the fingerprint key needs the
new names too.

### Gate the build on EPSS (optional)

The build gate evaluates Critical CVEs, forbidden licenses and flagged malicious packages by default. You can add an EPSS dimension so a CVE with a high predicted exploitation probability fails the build **even when it is not Critical**, which catches the small set of findings most likely to be attacked.

This is set on the portal, not as a workflow input. Open the **Policies** screen and use the **Build gate** section to set the exploit-prediction threshold for the organization or for one team. A team with no value follows the nearest parent group that sets one, then the organization. The environment variable `GATE_EPSS_THRESHOLD` is the deployment default, used where no policy sets a threshold; after you change it in `.env`, create the backend container again with `docker-compose stop backend`, `docker-compose rm -f backend` and `docker-compose up -d backend`. The condition is off by default; with both unset, only the default conditions above block.

<!-- docs-uat: id=gha-epss-threshold-env kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# Deployment default, in the portal's .env (not your CI workflow), a value from 0 to 1:
GATE_EPSS_THRESHOLD=0.5
```

With the threshold set, the gate also fails when any open finding has `epss_score >= GATE_EPSS_THRESHOLD`. The gate result then carries two extra fields, `epss_gate_count` (offending findings) and `epss_threshold` (the configured value), and the action exposes `epss-gate-count` as an [output](#outputs). Findings without an EPSS value never trip the gate (a missing score cannot satisfy `>=`). See [`GATE_EPSS_THRESHOLD`](../reference/env-variables.md#build--policy-gate) for the full reference and [EPSS - exploitation probability](../user-guide/vulnerability-signals.md#epss--exploitation-probability) for the concept.

#### When the threshold cannot be evaluated

`epss_gate_count` is `0` both when nothing scored above the threshold and when
nothing was scored at all, and those are not the same result. EPSS values are
filled by a daily sync that is **off by default**
(`EPSS_REFRESH_ENABLED`), so on a deployment that has never turned it on, or
one whose mirror is unreachable, every open finding has a NULL score and the
threshold you configured decides nothing. Before this was reported, that read
as a passing build.

The `epss-outcome` [output](#outputs) says which case you are in, and the
action writes a job-summary row and a warning annotation for `no_data` and
`partial`. `GATE_EPSS_ON_MISSING_DATA` on the portal decides what the verdict
should be:

<!-- docs-uat: id=gha-epss-on-missing-data kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# Default. An undecided EPSS axis lets the build through, which is what
# every deployment did before this option existed.
GATE_EPSS_ON_MISSING_DATA=allow

# Fail the build instead, so a configured threshold cannot be ignored.
GATE_EPSS_ON_MISSING_DATA=block
```

`block` applies to `no_data` only. It deliberately does not fire on `partial`,
because EPSS does not score every CVE and gaps are normal even with a healthy
sync: an option that fires on a normal state is one nobody can leave switched
on, and a control that has been switched off protects nothing.

### Pin to a tag

A release tag names one commit today, but a tag can be moved or deleted.
Pin to the commit itself for reproducibility. This prints the commit of a tag:

<!-- docs-uat: id=gha-commit-of-a-tag kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
git ls-remote https://github.com/bomlens/bomlens-portal 'refs/tags/<tag>^{}'
```

```yaml
- uses: bomlens/bomlens-portal/actions/scan@21ce1c1025cea6f964652ca72ff38f9da26862af  # v0.32.0
```

## What the ref does {#how-the-ref-becomes-a-retention-key}

The action automatically forwards the workflow's ref as scan metadata. On a push it is `github.ref` (`refs/heads/<branch>`). On a pull request it is the pull request's own branch, `refs/heads/<head branch>`, in both gate modes. A pull request from a fork has no branch in the repository, so it is sent as `refs/pull/<n>/head`, and so is one whose branch name has characters other than letters, digits and `. _ / + -`. That value does two jobs.

The portal checks it out. The worker fetches the ref you sent and scans that tree, so a pull request's scan sees the dependencies of its branch as they are there, not as they would be after the merge. GitHub's merge commit (`refs/pull/<n>/merge`) is not scanned. If the ref has disappeared by the time a worker picks the scan up (merged or force-pushed while it queued), the scan falls back to the default branch and records `metadata.ref_fallback` saying so. A pull request's job then fails, because that scan says nothing about the pull request.

It is also the retention key. The portal normalizes the ref (`refs/heads/main` → `main`, `refs/pull/12/head` → `pr-12`) and uses `(project, normalized ref)` to group scans: the latest successful scan for a key stays live and supersedes the previous one.

You do not configure anything for this: running the action on `push` and `pull_request` keeps one current scan for each branch, which a pull request from that branch shares. When both events start for one push, the second attaches to the scan that is already running. While a scan of another commit runs, the job waits for it and then starts its own. To keep a scan permanently (for a tagged release), set the `release` input; the [Scan retention](../admin-guide/scan-retention.md) page covers the full model and the release exemption.

## How the PR comment is posted

The PR comment is posted **server-side by the portal**, not by your workflow. The action uploads nothing: once the gate has been read, it asks the portal to post the report for the scan (`POST /v1/scans/{scan-id}/post-pr-comment`), and the portal calls `https://api.github.com` directly using a GitHub PAT stored in the portal's environment (`GITHUB_TOKEN` or `TRUSTEDOSS_GITHUB_TOKEN`). Your workflow never forwards `secrets.GITHUB_TOKEN` to the portal. The [GitHub App connection](../admin-guide/github-app.md) is used for commit statuses, not for this comment.

The comment is idempotent: re-running the workflow on the same PR updates the existing comment in place. The portal finds it by the marker `<!-- trustedoss-sca-bot -->` in the comment body. It scans the PR's most recent 500 comments looking for that marker, so on a thread longer than that it posts a new comment instead of updating.

The comment goes to the repository in the project's **Git URL**. The portal answers `422` when the workflow runs in another repository, or when the project has no Git URL. It also answers `422` when `PR_COMMENT_REPOSITORIES` does not allow the repository for the project's group; an empty list allows none. See [Repositories the tokens may comment on](../admin-guide/vcs-connections.md#comment-repositories).

How the comment treats findings an approved exception released is described under [Approved exceptions](gate-mode.md#exceptions).

## Branch protection

To enforce SCA on every PR:

1. **Settings → Branches → Branch protection rules → Add rule**.
2. Branch name pattern: `main`.
3. Check **Require status checks to pass before merging**.
4. Search and check `sca` (the job name from the workflow above).
5. Save.

Now PRs cannot merge while the SCA check is pending or failing. For a required check we recommend [`pin-commit: 'true'`](gate-mode.md#pinning), so the verdict is about exactly the commit the check is reported on.

## Troubleshooting

### Job times out at "Polling scan status"

Either the worker is overwhelmed (raise `poll-timeout-seconds`) or the scan genuinely hangs. Open the portal's scan in the UI for the live log.

Timing out stops the *waiting*, not the scan — the portal keeps running it. Re-running the workflow right away therefore attaches to that same scan rather than starting a second one, and finishes as soon as it does.

### "Attaching to the scan already running for this ref"

Not an error. The portal permits one active scan per `(project, ref)`, so when a run finds its ref already being scanned at its own commit, it waits on that scan instead of failing.

The usual cause is the workflow's own previous run. `cancel-in-progress: true` cancels the *runner*, but the scan it triggered keeps going server-side, so the replacement run collides with a scan nobody is watching. Attaching turns that into a normal wait.

### "This ref is being scanned at another commit"

The running scan reads another commit of the same ref, or the portal does not say yet which one. The job waits until the ref is free and then scans its own commit. It fails when that takes longer than `poll-timeout-seconds`: run it again once the other scan finishes, or raise the limit.

### Trigger is rate-limited (`429`)

The action honours `Retry-After` and retries up to four times before failing. One API key shared across many repositories is the usual cause — the limit is per key, so give each repository its own.

### `403 Forbidden` from the action

The response body's `detail` says which of three causes applies:

- **The key is read-only.** Keys are read-only by default, and starting a scan changes something. Issue a new key with "What this key may do" set to Read and write.
- **The key's scope does not cover the project.** Re-issue the key with scope `project` (preferred) bound to that project, or scope `team` if it must reach every project owned by a team. Verify the project belongs to the scope-bound team.
- **The user who issued the key lacks the role.** A key acts with its issuer's role, and starting a scan needs `developer` or higher in the project's own group.

See [API keys](../admin-guide/api-keys.md).

### PR comment did not appear

Five possibilities:

- The workflow was triggered by `push`, not `pull_request` — only PR events get a comment.
- The portal's `GITHUB_TOKEN` / `TRUSTEDOSS_GITHUB_TOKEN` env is unset, expired, or lacks write access to the target repo's pull requests. The comment is posted by the portal with its own credentials, not by the workflow's `GITHUB_TOKEN`, so granting the job more permission changes nothing. Operators rotate or extend the token in the portal `.env` and create the backend container again with `docker-compose stop backend`, `docker-compose rm -f backend` and `docker-compose up -d backend`.
- The PR number reaching the portal was wrong or absent. The action reads it from `github.event.pull_request.number`, which is empty outside `pull_request` events.
- The project's **Git URL** is empty or names another repository, for example after a rename. Correct it in the project settings.
- `PR_COMMENT_REPOSITORIES` on the portal does not allow the repository for the project's group. The job log shows `Repository Not Allowed` and the group's id, which a portal administrator [adds to the list](../admin-guide/vcs-connections.md#comment-repositories).

### Need to skip on a chore PR

If `sca` is a required check (see [Branch protection](#branch-protection)), do not skip it with `paths-ignore` or `paths` on the trigger. A workflow that does not start reports no check at all, so the required check stays pending and the pull request cannot be merged. Let the workflow always run and skip only the scan step. A job whose steps are skipped is reported as passed:

```yaml
on:
  pull_request:
  push:
    branches: [main]

jobs:
  sca:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Check whether anything besides docs changed
        id: changed
        env:
          BASE_REF: ${{ github.base_ref }}
        run: |
          scan=true
          if [ "${GITHUB_EVENT_NAME}" = "pull_request" ]; then
            files=$(git diff --name-only "origin/${BASE_REF}...HEAD")
            if ! printf '%s\n' "${files}" | grep -qvE '^docs/|\.md$|^$'; then
              scan=false
            fi
          fi
          echo "scan=${scan}" >> "$GITHUB_OUTPUT"
      - name: BomLens Portal SCA scan
        if: steps.changed.outputs.scan == 'true'
        uses: bomlens/bomlens-portal/actions/scan@v0.32.0
        with:
          api-url: https://<your-host>
          api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}
          project-id: ${{ vars.TRUSTEDOSS_PROJECT_ID }}
```

Without a required check, a path filter on the trigger is enough.

## See also

- [GitLab CI](./gitlab-ci.md)
- [Jenkins](./jenkins.md)
- [Webhooks](./webhooks.md) — for non-Action push automation
- [API keys](../admin-guide/api-keys.md)
- [Scan retention](../admin-guide/scan-retention.md) — how per-branch / per-PR scans are kept and reclaimed
