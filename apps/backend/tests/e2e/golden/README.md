# Golden-fixture drift gate (Tier 1)

Scans every baseline-scan fixture through the **real** pipeline (cdxgen → scancode →
Trivy → preserve) and diffs the normalised output against a committed baseline.
Catches the class of bug that mocked unit/integration tests miss: spurious
components (`pkg:nix`), compound-SPDX mis-classification, vanished transitive
deps, broken NOTICE/SBOM/PDF.

Why this exists: in the 2026-05-22 fixtures e2e, the entire unit+integration
suite was green while real-tool output was wrong. Asserting on **normalised
output content vs a baseline** is what surfaces that drift.

## Layout
- `run_golden.py` — stdlib-only harness (HTTP drive + zip + normalised capture +
  baseline diff/update). Runnable anywhere (host / container / CI).
- `test_golden_fixtures.py` — pytest wrapper, marker `golden` (nightly only).
- `baselines/<fixture>.json` - committed normalised snapshots of the
  in-process engine.
- `baselines-bomlens/<fixture>.json` - the same for the BomLens engine, with the
  engine name and degraded stages. `GOLDEN_ENGINE` (`inprocess`, the default
  here, or `bomlens`) picks the folder.
- `baselines-bomlens/containers/<image>.json` - the BomLens engine's
  snapshots of the container images in `container_images.json`. One folder
  down, so the source fixture lists never see them.
- `container_images.json` - the container images, pinned by digest.
- `golden_summary.py` - one table of every gate case's outcome (see
  "Outcomes and the PR comment").

## Run (needs a live stack with real cdxgen/scancode/Trivy)
```bash
# diff against baselines (CI nightly)
pytest -m golden apps/backend/tests/e2e/golden/

# or the raw harness
python apps/backend/tests/e2e/golden/run_golden.py \
  --api http://localhost:8000 \
  --fixtures ~/projects/baseline-scan/tests/fixtures/projects \
  --names scancode-mixed-policy gradle maven rust node ...
```

## Regenerate baselines (deliberate — review the diff in the PR!)
```bash
python run_golden.py --api ... --fixtures ... --update --names <fixture> ...
```
Env: `GOLDEN_API`, `GOLDEN_EMAIL`, `GOLDEN_PASSWORD`, `GOLDEN_TEAM`,
`GOLDEN_FIXTURES`, `GOLDEN_POLL_TIMEOUT`, `GOLDEN_NAMES` (space or comma
separated subset of baselines; an unknown name is an error), `GOLDEN_STRICT`
(`1`: an unreachable stack or a missing fixture fails instead of skipping).

## Nightly
`.github/workflows/golden-nightly.yml` runs one ephemeral stack per shard, with
`GOLDEN_STRICT=1`: daily with the BomLens engine, weekly with the in-process one
(dispatch input `engine`). The shard list in that file is the set of baselines the
nightly compares; `tests/unit/test_golden_gate_contract.py` keeps it in step
with `baselines/` and `fixtures/`, and names the baselines still waiting for a
fixture. Regenerate baselines only there: dispatch with `update_baselines=true`
and download the artifact. `refresh_trivy_db=true` does the same against a newly
downloaded Trivy database (kept in the Actions cache) and also uploads the
matching `trivy-db.lock.json`.

Every BomLens run also starts the `golden (containers)` job: it scans the
images in `container_images.json` with `SCAN_CONTAINER_ENGINE=bomlens`
against the same pinned database and diffs each with
`baselines-bomlens/containers/<image>.json`, failing on a difference like a
source shard. An update or refresh dispatch rewrites those baselines and
uploads them as `golden-baselines-containers`. The weekly in-process run
scans no images.

```bash
GOLDEN_ENGINE=bomlens python run_golden.py --api http://localhost:8000 \
  --images container_images.json [--update] [--results-out golden-results]
```

## Outcomes and the PR comment
Each gate case writes one record (`GOLDEN_RESULTS_DIR` for the pytest
wrapper, `--results-out` for the harness) with one of four outcomes:

- `same`: the capture equals its baseline.
- `different`: a field differs; the record names the fields.
- `missing`: the case did not run (no fixture, no baseline, or no record at
  all because its shard died or was cancelled).
- `degraded`: the scan failed, an engine step degraded, or the harness could
  not drive the scan. Such a case compared nothing, even if it equals its
  baseline.

The `golden-summary` job reads every shard's records (`golden_summary.py`)
and writes one table to the job summary and the `golden-summary` artifact.
The expected cases are the fixture folders and, for the BomLens engine, the
images of `container_images.json`; a case with no committed baseline is
`missing` with that reason. The records are uploaded after the Trivy
database check, and a gate job that did not succeed (a scan shard, or that
check) makes the run not clean whatever its records say. The table reads as
clean only when every job succeeded and every expected case ran and was
`same`; otherwise the job fails, and on a scheduled run the nightly alert
opens its issue.

A baseline update (`update_baselines=true`) writes a shard's baselines only
when every case produced a capture of a succeeded, not degraded scan; any
other case fails the shard and nothing is uploaded.

For the engine-bump branch (`engine/bomlens-next`), `golden-comment.yml`
posts the table as one comment on its PR and edits it on later runs. A run
executes its branch's code, which writes the records, so no other branch
gets a comment: a branch could report whatever it likes. The comment is
posted only when the scanned commit is still the branch tip and passes the
engine-bump publish job's ownership check (the default branch's
`scripts/bomlens/check-bump.py`: one commit by the workflow, changing only
engine pins and BomLens fixtures, on default-branch history). The workflow
runs on `workflow_run` from the default branch, with the default branch's
`golden_comment.py` and the default branch's expected cases and baselines;
records are validated and escaped, and the comment says it is not a merge
gate. It never posts over a newer run or attempt. It cannot run before it is
on the default branch; try the rendering on downloaded artifacts with
`golden_comment.py --dry-run --no-source-check`.

## Shadow run (in-process vs BomLens engine)
Dispatch `golden-nightly` with `shadow=true` (`gh workflow run golden-nightly.yml
-f shadow=true --ref <branch>`). Instead of diffing baselines, each shard scans
its fixtures with the in-process engine, then recreates the backend with
`SCAN_ENGINE=bomlens`, starts the engine worker and socket proxy from
`compose.bomlens.yml` on the same stack, and scans them again. Both passes read
celery-worker's Trivy database volume, so the report also compares
vulnerability ids; the database metadata before and after is recorded per
shard. The `shadow-report` job runs `shadow_report.py` over every shard's
captures and puts the difference table in the job summary and the
`golden-shadow-report` artifact. A difference never fails the run.

The report's "Stage timings" section shows, per fixture, the seconds each
engine spent per stage and each stage's share of the scan, from the scan row's
`stage_timings`. Stages the BomLens engine reports from its own step times
(`trivy`, `postprocess`) sit inside the stage 2 window and are marked `(in
scancode)`, not added. A second table lists each engine container of the
BomLens scan (plan, stage 1, stage 2, ownership reset) from the engine
worker's log, which the run keeps in `golden-shadow/engine-log/`. The wait
before a container includes checking for its image and pulling it when it is
missing; neither the log nor the scan row says whether a pull happened.

To rebuild the table from downloaded artifacts:
```bash
python shadow_report.py --inprocess golden-shadow/inprocess \
  --bomlens golden-shadow/bomlens --trivy-db golden-shadow/trivy-db \
  --engine-log golden-shadow/engine-log
```
The first scan per language includes pulling its cdxgen image; the two
BomLens images are pulled before the pass.

### Container images in the engine comparison run
In a shadow dispatch the `golden (containers)` job scans the images
listed in `container_images.json` (each pinned to its index digest, with the
reason it was chosen) through the container scan API (`kind: container`,
`metadata.image_ref`). The first pass dispatches with
`SCAN_CONTAINER_ENGINE=inprocess`; the job then recreates the backend with
`SCAN_CONTAINER_ENGINE=bomlens` and starts the engine worker, as the source
shards do, and scans them again. `compose.containers.yml` passes the registry
allow-list (`CONTAINER_SCAN_ALLOWED_REGISTRIES=docker.io/library`) and the
engine setting to the containers; the engine worker gets the allow-list with
the in-process worker's environment. Both passes read celery-worker's Trivy
database, and its metadata is kept as `containers-before.json` and
`containers-after.json`.

The images are not pulled into the runner's Docker before either pass,
because neither engine would read them there: celery-worker has no Docker
socket, so `trivy image` reads each image from its registry, and the BomLens
engine reads it from the registry with syft. Each scan's time therefore
includes downloading the image, on both sides. The BomLens image itself is
pulled before the second pass.

The captures land in the same folders as the source fixtures' and the report
shows them in the same summary table, with `container` in its `Input` column,
after a `Container images` section that lists each reference. A shadow run
reads the live database and has no baseline for the images; the BomLens gate
above is where they are diffed.

```bash
python run_golden.py --api http://localhost:8000 --images container_images.json \
  --shadow-out golden-shadow/inprocess
```

## Notes
- **Not in the PR gate.** CI runs `pytest tests/unit tests/integration`; this
  lives under `tests/e2e/` and runs only in the golden-nightly workflow.
- Vulnerability findings (`id|component@version|severity`) and their count
  are part of the diff. The nightly seeds the worker with the Trivy database
  whose sha256 is in `trivy-db.lock.json`, restored from the Actions cache
  (a miss fails the shard), and keeps it from downloading the live one
  (`compose.trivy-db.yml`), so a newly published advisory cannot move a
  baseline (issue #549). Move to a newer database with a `refresh_trivy_db=true`
  dispatch; see the contributor testing guide, "The golden gate and its
  pinned advisory database".
- Skips cleanly when the stack / fixtures aren't reachable.
