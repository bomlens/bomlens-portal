---
id: engine-upgrades
title: BomLens engine upgrades
description: "How a new BomLens engine release reaches BomLens Portal: what the engine-bump workflow does, what a maintainer does by hand, and what a reviewer judges before merging."
sidebar_label: Engine upgrades
sidebar_position: 6
---

# BomLens engine upgrades

BomLens Portal runs a pinned release of the
[BomLens](https://github.com/sktelecom/bomlens) engine. A new release reaches
the Portal as one pull request from the branch `engine/bomlens-next`. A
workflow prepares it, and a person judges and merges it.

| Step | Done by |
|---|---|
| Notice a new release | `engine-bump` workflow, daily |
| Rewrite the pins and lockfiles, re-record the fixtures | `engine-bump` workflow |
| Open the pull request | A maintainer, once |
| Compare scan results | `golden-nightly`, dispatched by `engine-bump` |
| Judge the differences and merge | A reviewer |

## How a release is detected {#detection}

[`engine-bump.yml`](https://github.com/bomlens/bomlens-portal/blob/main/.github/workflows/engine-bump.yml)
runs every day and compares the `bomlens-runner==` pin in
`apps/backend/requirements.txt` with the newest release of `bomlens-runner` on
PyPI. A release appears on PyPI only after it passed the BomLens release gate,
so PyPI is the "released" signal. When nothing newer exists, the run stops.

To run it by hand, dispatch the workflow on `main`. The `version` input picks a
release other than the newest one; it can also name an older release, and the
report then says the change is a downgrade.

## What the workflow changes {#what-changes}

The workflow commits one commit on top of `main` and force-pushes it to
`engine/bomlens-next`:

- `bomlens-runner==` in `apps/backend/requirements.txt`
- `apps/backend/requirements.lock` and `requirements-dev.lock`, regenerated
  with `pip-compile`
- the two engine image defaults in `apps/backend/core/config.py`, taken from
  the images the new runner package names
- the captured fixtures under `apps/backend/tests/fixtures/bomlens/` and
  `bomlens-plan/`, and their `PROVENANCE.md` files

The engine runs in a job that holds no write token and no secret. A separate
job checks the resulting patch before pushing it: only existing files of the
list above may change, and the four pin files must equal the ones rebuilt from
PyPI.

If a fixture case fails or runs degraded, no fixture is written. The branch
then carries the pins only, the pull request body says which cases failed, and
the fixture consistency tests fail until they are fixed.

## What the workflow refuses {#refusals}

It changes nothing in these cases:

- a yanked release or a prerelease
- a runner republish (`X.Y.Z.postN`) whose image digests differ from those of
  `X.Y.Z`
- an engine image that is missing or outside
  `ghcr.io/sktelecom/bomlens` and `ghcr.io/sktelecom/bomlens-deep-license`
- a patch that touches a path outside the list above, or adds or removes a file

It leaves the branch as it is when:

- `main` or `engine/bomlens-next` moved while the run was working
- the branch tip is not a commit the workflow made, which means a person pushed
  work of their own
- the open pull request has the label `engine-bump:hold`

A person's commit stops all later updates, including newer releases, until the
branch is deleted. Add `engine-bump:hold` before you push your own commits, so
the pull request says that it is being worked on. Delete the branch after you
merge or abandon the pull request.

## What a maintainer does by hand {#manual-steps}

### Open the pull request once {#open-the-pull-request}

The repository setting that lets GitHub Actions create pull requests (Settings,
Actions, General) stays off. The first run that pushes the branch cannot open
the pull request, so it writes a compare link and the pull request text into
the run summary. Open the pull request from that link. Later runs edit its
title and body.

### Approve CI after a bot push {#approve-ci}

Pull request CI does not start by itself on a commit pushed by GitHub Actions.
After each new bot commit, click **Approve and run** on the pull request's
checks (or close and reopen the pull request), so that the required checks run.

## What a reviewer judges {#review}

### The judgement report {#judgement-report}

The pull request body carries the recapture summary and a report written by
[`bump-engine.py`](https://github.com/bomlens/bomlens-portal/blob/main/scripts/bomlens/bump-engine.py).
Both are shown as plain text. The report has:

| Part | What to decide |
|---|---|
| Images | The old and new digests of the engine and deep-license images. |
| Engine contract | The contract version and the major versions the runner supports. A change here usually needs a change in the Portal adapter. |
| Runner policy lists | Options, environment variables, mounts and volumes that were added or removed. Decide whether the Portal should expose a new one. |
| `schemas/` diff | Which published data formats changed. Check the code that reads them. |
| Upstream CHANGELOG | The entries between the two versions. Look for changes to what the SBOM contains. |

A part marked "not checked" was not looked at. Do not read it as "no change".

Also read the fixture diff. Decide whether each change is one the new release
is meant to make.

### The golden comparison {#golden-comparison}

`engine-bump` dispatches `golden-nightly` on the branch with the BomLens
engine. It scans the golden source fixtures and container images against a
pinned Trivy database and compares the output with the baselines committed on
`main`. When the run finishes,
[`golden-comment.yml`](https://github.com/bomlens/bomlens-portal/blob/main/.github/workflows/golden-comment.yml)
posts the outcome table as one pull request comment and edits it on later runs.
Each case has one outcome:

| Outcome | Meaning |
|---|---|
| same | The scan succeeded and matches the baseline. |
| different | The scan succeeded and the output differs. The row lists the differing fields. |
| missing | The case did not run, or has no committed baseline. |
| degraded or failed | The scan failed or a stage was degraded, even if the output matches. |

A missing or degraded case compared nothing. The comparison is **not a merge
gate**; the required checks are. It covers the golden cases only.

The comment is posted only when the branch tip is the workflow's own commit and
exactly one open pull request has it as its head. In other cases read the
`golden-summary` job of the run:

- The run finished before you opened the pull request. Re-run the
  `golden-comment` run afterwards to post the table.
- A person pushed a commit to the branch. Dispatch the comparison yourself:

```bash
gh workflow run golden-nightly.yml --ref engine/bomlens-next -f engine=bomlens
```

### When to merge {#release-rule}

- A bump that leaves results **unchanged** can be merged at any time. Unchanged
  means every golden case is `same` and the fixture diff shows no change in
  what a scan reports.
- A bump that **changes results** waits until the next minor release has been
  cut, and is merged after it. Add a `CHANGELOG.md` entry that says what
  changes for users.

A result-changing bump usually needs a person's commits too: new golden
baselines (dispatch `golden-nightly` with `update_baselines=true` on the branch
and review the downloaded files), updated component and finding counts in
`apps/backend/tests/integration/scan/test_bomlens_result.py`, and sometimes an
adapter change. Put them in the same pull request.

## Running the tools locally {#local}

Both scripts run with the backend's Python 3.12 environment. The full option
list is in
[`scripts/bomlens/README.md`](https://github.com/bomlens/bomlens-portal/blob/main/scripts/bomlens/README.md).

### See what a bump would change {#dry-run}

```bash
python scripts/bomlens/bump-engine.py --version <version> --dry-run --upstream ../bomlens
```

`--dry-run` writes no pin and prints the report. `--upstream` is a BomLens
checkout with the release tags (`git fetch --tags` first). Without `--version`
the script takes the newest stable release. Without `--dry-run` it also needs
`pip-compile` (pip-tools) on `PATH`.

### Compare the fixtures {#recapture-check}

```bash
python3 scripts/bomlens/recapture-fixtures.py --runner-version <version> \
  --bundle ~/.cache/bomlens-portal/recapture-bundle \
  --bomlens-repo ../bomlens --check
```

`--check` captures the fixtures again and compares them, ignoring the values
that change on every run. It writes nothing in the repository and exits with 0
(no difference), 1 (differences) or 2 (a case failed, degraded or did not run,
or an input is missing). It needs Docker with `linux/arm64` and access to the
image registries. Without `--check` the captures replace the fixtures, and only
when every case ran cleanly.

### The input bundle {#input-bundle}

Captures use fixed inputs so that two runs can be compared: an archived Trivy
database and a Go module cache.

```text
<bundle>/trivy-db/db/trivy.db
<bundle>/trivy-db/db/metadata.json
<bundle>/go-proxy/golang.org/x/...
```

The script has no default location; pass the folder with `--bundle`
(`~/.cache/bomlens-portal/recapture-bundle` in the example). It checks every
file against `scripts/bomlens/recapture-inputs.lock.json` and refuses a bundle
that does not match. Keep the bundle, because Trivy does not publish old
databases again. In CI, `engine-bump.yml` rebuilds the same files and keeps the
database archive in the Actions cache. The README explains how to make and
record a new bundle.

A difference can also come from the database: if the fixtures were recorded
with a database other than the bundle's, the Trivy results differ without any
engine change. Read the listed paths before blaming the engine.

## Where engine changes belong {#upstream}

The Portal does not reimplement engine behaviour. If a release detects,
identifies or reports something wrongly, or if the Portal needs a new option or
output, the change belongs in
[BomLens](https://github.com/sktelecom/bomlens). The Portal adapter converts the
engine's output into the Portal's data model, for example by keeping the scan
target out of the component inventory and keeping the Go standard library
under `pkg:golang/stdlib` so that findings and triage carry over. A workaround
of that kind is narrow, covered by a test with captured engine output, and
removed once a release makes it unnecessary.

## See also {#see-also}

- [Releasing](./releasing.md)
- [Testing guide](./testing-guide.md)
