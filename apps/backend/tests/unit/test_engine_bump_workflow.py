# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The privilege split of ``.github/workflows/engine-bump.yml``.

Only one job runs the engine, and it holds no write token and no secret; the
jobs that can write run nothing from the repository or the artifact. The
workflow runs in CI only, so the lines that keep those boundaries are checked
here.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[4]
WORKFLOW = REPO / ".github/workflows/engine-bump.yml"


def _workflow() -> dict:
    data: dict = yaml.safe_load(WORKFLOW.read_text())
    return data


def _jobs() -> dict:
    jobs: dict = _workflow()["jobs"]
    return jobs


def _runs(job: str) -> str:
    return "\n".join(s.get("run", "") for s in _jobs()[job]["steps"])


def _uses(job: str) -> list[str]:
    return [s.get("uses", "") for s in _jobs()[job]["steps"]]


def test_triggers_and_serialisation() -> None:
    wf = _workflow()
    triggers = wf.get("on", wf.get(True))
    assert set(triggers) == {"schedule", "workflow_dispatch", "pull_request"}
    assert "version" in triggers["workflow_dispatch"]["inputs"]
    # The pull request trigger exists to try the file; only its own changes run it.
    assert triggers["pull_request"]["paths"] == [".github/workflows/engine-bump.yml"]
    assert wf["permissions"] == {}
    assert wf["concurrency"] == {"group": "engine-bump", "cancel-in-progress": False}
    assert wf["env"]["BUMP_BRANCH"] == "engine/bomlens-next"
    assert wf["env"]["HOLD_LABEL"] == "engine-bump:hold"


def test_every_job_declares_least_permissions() -> None:
    assert {name: job["permissions"] for name, job in _jobs().items()} == {
        "detect": {"contents": "read"},
        "trivy-db-archive": {"contents": "read"},
        "prepare": {"contents": "read"},
        "publish": {"contents": "write", "pull-requests": "write"},
        "golden": {"actions": "write"},
    }


def test_the_engine_job_has_no_token_and_no_secret() -> None:
    job = _jobs()["prepare"]
    assert job["runs-on"] == "ubuntu-24.04-arm"
    text = yaml.safe_dump(job)
    assert "secrets." not in text and "github.token" not in text
    checkout = next(s for s in job["steps"] if s.get("uses", "").startswith("actions/checkout"))
    assert checkout["with"]["persist-credentials"] is False
    # The commit the patch is made on is the one detect resolved.
    assert checkout["with"]["ref"] == "${{ env.BASE_SHA }}"
    runs = _runs("prepare")
    assert "scripts/bomlens/bump-engine.py" in runs
    assert "scripts/bomlens/recapture-fixtures.py" in runs
    assert "git push" not in runs and "gh " not in runs


def test_the_writing_jobs_run_nothing_from_the_tree_or_the_artifact() -> None:
    for job in ("publish", "golden"):
        uses = _uses(job)
        assert not any(u.startswith("./") or "setup-python" in u for u in uses), job
        runs = _runs(job)
        assert "python" not in runs and "docker" not in runs, job
        assert "scripts/" not in runs, job
    assert not any("checkout" in u for u in _uses("golden"))
    publish = _jobs()["publish"]
    assert publish["needs"] == ["detect", "prepare"]
    # A bump equal to the branch's after normalisation publishes nothing.
    assert "needs.prepare.outputs.changed == 'true'" in publish["if"]
    prepare = _jobs()["prepare"]
    assert prepare["outputs"]["changed"] == "${{ steps.current.outputs.unchanged != 'true' }}"
    assert "--check" in _runs("prepare") and "--fixtures-root" in _runs("prepare")
    # Pull requests from forks never reach the job with a write token.
    assert "github.event.pull_request.head.repo.full_name == github.repository" in publish["if"]


def test_publish_checks_before_it_pushes() -> None:
    run = _runs("publish")
    order = [
        '"$(jq -r .run_id "$BUMP/meta.json")" != "$RUN_ID"',
        'if [ "$tip" != "$BASE_SHA" ]; then',
        "$HOLD_LABEL",
        "git apply --numstat -z",
        "git apply --index",
        "config.py changes more than the engine images",
        "requirements.txt changes more than the runner pin",
        "changes more than the bomlens-runner block",
        "git push",
        "gh pr create",
    ]
    positions = [run.index(fragment) for fragment in order]
    assert positions == sorted(positions), order
    assert '--force-with-lease="refs/heads/$BUMP_BRANCH:$old"' in run
    # Changed lines cannot pass for diff headers, and a NUL byte cannot hide them.
    assert "--text -U0" in run and "--output-indicator-new='>'" in run
    assert "binary change outside the fixtures" in run
    assert "compare/$BASE_REF...$BUMP_BRANCH" in run
    assert "${{" not in run


def test_the_allowlist() -> None:
    run = _runs("publish")
    fixtures = re.search(r"fixtures='([^']+)'", run)
    assert fixtures
    pattern = re.compile(
        r"apps/backend/requirements\.txt|apps/backend/requirements(-dev)?\.lock"
        rf"|apps/backend/core/config\.py|{fixtures.group(1)}"
    )
    assert 'allow="^(apps/backend/requirements\\.txt|' in run
    for ok in (
        "apps/backend/requirements.txt",
        "apps/backend/requirements.lock",
        "apps/backend/requirements-dev.lock",
        "apps/backend/core/config.py",
        "apps/backend/tests/fixtures/bomlens/PROVENANCE.md",
        "apps/backend/tests/fixtures/bomlens-plan/node-ok/engine-plan-1.json",
    ):
        assert pattern.fullmatch(ok), ok
    for bad in (
        ".github/workflows/ci.yml",
        "apps/backend/core/settings.py",
        "apps/backend/tests/fixtures/other/x.json",
        "scripts/bomlens/bump-engine.py",
        "apps/backend/requirements.in",
        "apps/backend/tests/fixtures/bomlens/../../../../.github/workflows/x.yml",
        "apps/backend/tests/fixtures/bomlens/a b.json",
    ):
        assert not pattern.fullmatch(bad), bad


def test_golden_is_dispatched_only_after_a_push() -> None:
    job = _jobs()["golden"]
    assert job["needs"] == "publish"
    assert job["if"] == "${{ needs.publish.outputs.pushed == 'true' }}"
    assert '--ref "$BUMP_BRANCH" -f engine=bomlens' in _runs("golden")


def test_the_bundle_comes_from_locked_inputs() -> None:
    env = _workflow()["env"]
    source = env["TRIVY_DB_SOURCE"]
    assert re.fullmatch(r"ghcr\.io/aquasecurity/trivy-db@sha256:[0-9a-f]{64}", source)
    assert re.fullmatch(r"[0-9a-f]{64}", env["TRIVY_DB_ARCHIVE_SHA256"])
    assert (REPO / env["GO_PROXY_SOURCE"] / "go.mod").is_file()
    archive = _jobs()["trivy-db-archive"]
    restore = next(s for s in archive["steps"] if s.get("id") == "cache")
    assert set(restore["with"]) == {"path", "key"}  # exact key, no fallback
    assert 'if [ "$got" != "$WANT" ]; then' in _runs("trivy-db-archive")
    prepare = _runs("prepare")
    assert 'want="$TRIVY_DB_ARCHIVE_SHA256"' in prepare and "bundle-problems.txt" in prepare
