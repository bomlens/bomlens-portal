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
