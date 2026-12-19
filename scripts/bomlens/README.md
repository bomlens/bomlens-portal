# scripts/bomlens

## Bumping the engine (bump-engine.py)

Moves every hand-set engine pin to one `bomlens-runner` release and writes a
report of what to judge. Run it with the backend's Python 3.12 environment
(it needs `packaging`) and `pip-compile` (pip-tools) on `PATH`.

```sh
# What would change, plus the report; writes no pin.
python scripts/bomlens/bump-engine.py --version 1.15.16 --dry-run --upstream ../bomlens

# Newest stable release, report to a file.
python scripts/bomlens/bump-engine.py --upstream ../bomlens --report bump-report.md
```

It updates:

- `apps/backend/requirements.txt` (`bomlens-runner==`)
- `apps/backend/requirements.lock` and `requirements-dev.lock`, with the
  `pip-compile` command CI checks
- `BOMLENS_IMAGE_DEFAULT` and `BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT` in
  `apps/backend/core/config.py`, from the images the new wheel names

It does not recapture test fixtures.

It refuses, changing nothing:

- a yanked release or a prerelease
- `X.Y.Z.postN` whose image digests differ from those of `X.Y.Z`
- a missing image, or one outside `ghcr.io/sktelecom/bomlens` and
  `ghcr.io/sktelecom/bomlens-deep-license`

`--upstream` is a BomLens checkout with the release tags (`git fetch --tags`
first). Without it, the report marks the CHANGELOG, `schemas/` and contract
version parts as "not checked".

## Recapturing the fixtures (`recapture-fixtures.py`)

Re-records the fixtures under `apps/backend/tests/fixtures/bomlens/` and
`bomlens-plan/` that follow the pinned engine version.

```sh
python3 scripts/bomlens/recapture-fixtures.py --runner-version 1.15.7 \
  --bundle ~/.cache/bomlens-portal/recapture-bundle \
  --bomlens-repo <BomLens checkout with release tags> --check
```

`--check` writes nothing in the repository and exits 0 (no difference), 1
(differences) or 2 (a case failed, degraded or did not run, or an input is
missing). Without it the captures replace the fixtures, and only when every case
ran cleanly. `--case NAME` (with `--check`) limits the run; the others are
listed as `NOT RUN` and the exit status is 2.

It needs Docker (with `linux/arm64`), registry access for the pinned images,
and the backend virtual environment. For another `--runner-version` it installs
that release into a temporary virtual environment and leaves yours alone.
`--extra-ca FILE` trusts a TLS-inspecting proxy. Captures stay in
`~/.cache/bomlens-portal/recapture-work/` (or `--work-dir`), and the Docker
network `bomlens-recapture` stays for the next run.

### Input bundle

```text
<bundle>/trivy-db/db/trivy.db
<bundle>/trivy-db/db/metadata.json
<bundle>/go-proxy/golang.org/x/...      # GOPROXY layout
```

The hashes of every file are in `recapture-inputs.lock.json`, and the script
refuses a bundle that does not match. Keep the bundle: Trivy does not publish
old databases again. To make a new one, then record it:

```sh
trivy image --download-db-only --cache-dir <bundle>/trivy-db
(cd scripts/bomlens/recapture-inputs/go-vulndb &&
  GOMODCACHE=/tmp/gomod GOFLAGS=-modcacherw go mod download all)
mkdir -p <bundle>/go-proxy && cp -R /tmp/gomod/cache/download/golang.org <bundle>/go-proxy/
python3 scripts/bomlens/recapture-fixtures.py --runner-version 1.15.7 --bundle <bundle> --update-lock
```

`.github/workflows/engine-bump.yml` rebuilds the same bundle in CI: it pulls
the Trivy database archive by digest (`TRIVY_DB_SOURCE`,
`TRIVY_DB_ARCHIVE_SHA256`), writes the `DownloadedAt` the bundle's
`metadata.json` holds (`TRIVY_DB_DOWNLOADED_AT`), and downloads the Go modules
again. With a new bundle, set those three values from it as well: the archive
is the one `oras pull ghcr.io/aquasecurity/trivy-db@<digest>` returns for the
database you downloaded (`gh api /orgs/aquasecurity/packages/container/trivy-db/versions`
lists the digests by date).

## Automated bump (`engine-bump.yml`)

Daily, or when dispatched on the default branch, the workflow bumps to the
newest release and force-pushes one commit to `engine/bomlens-next`. A pull
request that changes the workflow runs only its read-only jobs (detect and
the capture); pushing and dispatching happen only from the default branch.
Before it pushes, `check-bump.py` checks the patch: only existing files of the
pins and the BomLens fixtures may change, as plain files, and the four pin
files must equal the ones it rebuilds from the base commit and PyPI.

GitHub Actions may not open pull requests in this repository, so the first
push leaves a compare link in the run summary and a maintainer opens the PR
from it once; later runs edit its body (each run repairs a body or a
golden-nightly dispatch an earlier run did not finish). CI on that PR waits for
a maintainer's "Approve and run".

The workflow only replaces a branch whose tip is its own commit. Once someone
pushes a commit of their own (for example the component and finding counts in
`tests/integration/scan/test_bomlens_result.py`, which move with a
result-changing bump), runs leave the branch alone; add the label
`engine-bump:hold` first so the PR says so. Delete the branch after merging or
abandoning the PR to resume the automated bump.
