# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The privilege split of ``.github/workflows/engine-bump.yml``.

Only one job runs the engine, and it holds no write token and no secret. The
jobs that can write run only for the default branch's schedule or dispatch,
so the only code they run is the default branch's (scripts/bomlens/
check-bump.py, tested in test_check_bump.py). The workflow runs in CI only,
so the lines that keep those boundaries are checked here.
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
    assert wf["concurrency"] == {
        "group": "engine-bump-${{ github.event_name == 'pull_request' "
        "&& github.ref || 'default' }}",
        "cancel-in-progress": False,
    }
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


DEFAULT_BRANCH_ONLY = (
    "github.event_name != 'pull_request'",
    "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
)


def test_the_writing_jobs_never_run_for_a_pull_request() -> None:
    publish = _jobs()["publish"]
    assert publish["needs"] == ["detect", "prepare"]
    for fragment in DEFAULT_BRANCH_ONLY:
        assert fragment in publish["if"]
    # golden needs publish, so it inherits the condition.
    assert _jobs()["golden"]["needs"] == "publish"
    uses = _uses("publish")
    assert not any(u.startswith("./") for u in uses)
    runs = _runs("publish")
    assert "docker" not in runs
    # The only repository code publish runs is the checker, from the base.
    assert set(re.findall(r"scripts/[\w/.-]+", runs)) == {"scripts/bomlens/check-bump.py"}
    checkout = next(s for s in publish["steps"] if s.get("uses", "").startswith("actions/checkout"))
    assert checkout["with"]["ref"] == "${{ env.BASE_SHA }}"
    assert checkout["with"]["persist-credentials"] is False
    assert not any("checkout" in u for u in _uses("golden"))
    assert "python" not in _runs("golden")
    # The packaging wheel is installed with the lockfile's hashes.
    assert "--require-hashes" in runs and "--only-binary=:all:" in runs


def _step(job: str, name: str) -> dict:
    return next(s for s in _jobs()[job]["steps"] if s.get("name") == name)


def test_publish_checks_the_branch_before_it_writes() -> None:
    branch = _step("publish", "Check the branch")["run"]
    order = [
        '"$(jq -r .run_id "$BUMP/meta.json")" != "$RUN_ID"',
        'if [ "$tip" != "$BASE_SHA" ]; then',
        'if [ "$live" != "$BUMP_TIP" ]; then',
        "check-bump.py owner",
        "compare/$parent...$BASE_SHA",
        "$HOLD_LABEL",
        'echo "go=true"',
    ]
    positions = [branch.index(fragment) for fragment in order]
    assert positions == sorted(positions), order
    # The tip publish leases on is the one detect recorded before anything ran.
    assert "bump_tip=$tip" in _step("detect", "Base commit")["run"]
    commit = _step("publish", "Check and commit the bump")
    assert commit["if"] == "steps.branch.outputs.go == 'true'"
    assert "git apply --cached --check" in commit["run"]
    assert "git apply --index" not in commit["run"]
    assert "check-bump.py patch --target" in commit["run"]
    assert "GH_TOKEN" not in yaml.safe_dump(commit)
    push = _step("publish", "Push")["run"]
    order = [
        '!= "$BASE_SHA" ]',
        '!= "$BUMP_TIP" ]',
        "$HOLD_LABEL",
        '--force-with-lease="refs/heads/$BUMP_BRANCH:$BUMP_TIP"',
    ]
    positions = [push.index(fragment) for fragment in order]
    assert positions == sorted(positions), order
    for job in ("publish", "golden"):
        assert "${{" not in _runs(job), job


def test_unfinished_publication_is_repaired_by_the_next_run() -> None:
    reconcile = _step("publish", "Bring the PR up to date")
    # Runs whether or not this run pushed, and edits only a body that does
    # not name the branch's commit.
    assert reconcile["if"] == (
        "steps.branch.outputs.go == 'true' && steps.push.outputs.stopped != 'true'"
    )
    assert 'marker="<!-- engine-bump head=$head -->"' in reconcile["run"]
    # The body is written by the default branch's code; the artifact's text
    # is never copied in as Markdown.
    assert "check-bump.py body" in reconcile["run"]
    assert 'cat "$BUMP/' not in reconcile["run"]
    push = _step("publish", "Push")["run"]
    assert push.index('echo "stopped=true"') < push.index("git -c")
    assert push.index("git -c") < push.index('echo "stopped=false"')
    assert "gh pr edit" in reconcile["run"]
    assert "compare/$BASE_REF...$BUMP_BRANCH" in reconcile["run"]
    golden = _jobs()["golden"]
    assert "needs.publish.outputs.head != ''" in golden["if"]
    run = _runs("golden")
    assert run.index("gh run list") < run.index("gh workflow run")
    assert '--ref "$BUMP_BRANCH" -f engine=bomlens' in run
    # prepare uploads its report even when the branch is current.
    upload = _step("prepare", "Upload the bump")
    assert "if" not in upload
    assert "--check" in _runs("prepare") and "--fixtures-root" in _runs("prepare")


def test_the_recapture_records_its_status_when_it_fails() -> None:
    run = _step("prepare", "Re-record the fixtures")["run"]
    assert run.splitlines()[2].startswith("set +e")
    assert 'echo "status=${PIPESTATUS[0]}"' in run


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


def test_every_ref_lookup_matches_the_exact_ref() -> None:
    text = WORKFLOW.read_text()
    lookups = re.findall(r"git ls-remote origin [^\n]*", text)
    assert len(lookups) == 6
    for line in lookups:
        assert "awk -v r=" in line and "'$2 == r {print $1}'" in line, line
