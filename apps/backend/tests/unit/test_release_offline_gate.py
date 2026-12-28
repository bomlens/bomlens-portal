# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A release is not revealed before the offline install works on its images.

The check is offline-install.yml, the same file the weekly install UAT runs.
release.yml calls it with the tag being released, and release-gate, which holds
the only step that drops the draft, waits for it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[4] / ".github" / "workflows"
CALL = "./.github/workflows/offline-install.yml"


def _jobs(name: str) -> dict[str, Any]:
    jobs: dict[str, Any] = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))["jobs"]
    return jobs


def test_the_release_checks_the_images_and_scripts_of_its_own_tag() -> None:
    job = _jobs("release.yml")["offline-install"]
    assert job["uses"] == CALL
    assert job["with"] == {"image_tag": "${{ needs.release.outputs.version }}"}
    assert "if" not in job


def test_the_check_uses_the_ref_of_a_run_that_was_stopped_off_its_tag() -> None:
    """offline-install.yml takes no ref, so it runs the scripts of the ref the
    run is on. That is the release tag only because release.yml stops in its
    first step anywhere else, and the check comes after that step."""
    checkout = _jobs("offline-install.yml")["offline-install"]["steps"][0]
    assert checkout["uses"].startswith("actions/checkout@")
    assert "with" not in checkout

    jobs = _jobs("release.yml")
    first = jobs["tag-signature"]["steps"][0]
    assert first["name"] == "Stop unless the run is on the release tag"
    assert "if" not in first and "continue-on-error" not in first

    def before(name: str) -> set[str]:
        needs = jobs[name].get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        # A job `if` could start a job although what it needs had failed.
        assert "if" not in jobs[name], name
        return set(needs).union(*(before(need) for need in needs))

    assert "tag-signature" in before("offline-install")


def test_the_reveal_waits_for_the_offline_install() -> None:
    jobs = _jobs("release.yml")
    revealing = [
        name
        for name, job in jobs.items()
        if any("--draft=false" in step.get("run", "") for step in job.get("steps", []))
    ]
    assert revealing == ["release-gate"]
    gate = jobs["release-gate"]
    assert "offline-install" in gate["needs"]
    # A job `if` with always() would run the gate after a failed dependency.
    assert "if" not in gate


def test_the_check_cuts_the_network_and_cannot_pass_over_a_failure() -> None:
    job = _jobs("offline-install.yml")["offline-install"]
    script = "\n".join(step.get("run", "") for step in job["steps"])
    assert 'bundle-offline.sh --tag "$IMAGE_TAG"' in script
    assert "iptables -I DOCKER-USER" in script
    assert 'install.sh --no-prompt --offline "$RUNNER_TEMP/bundle.tar"' in script
    assert "continue-on-error" not in job
    assert not any(step.get("continue-on-error") for step in job["steps"])


def test_the_weekly_install_uat_runs_the_same_check() -> None:
    jobs = _jobs("install-uat.yml")
    assert jobs["offline-install"]["uses"] == CALL
    assert "offline-install" in jobs["weekly-alert"]["needs"]


@pytest.mark.skipif(not shutil.which("bash"), reason="bash is required")
@pytest.mark.parametrize(
    ("ref", "input_tag", "passes"),
    [
        ("refs/tags/v1.2.3", "", True),
        ("refs/tags/v1.2.3", "v1.2.3", True),
        ("refs/heads/main", "v1.2.3", False),
        ("refs/heads/v1.2.3", "v1.2.3", False),
        ("refs/tags/v1.2.4", "v1.2.3", False),
    ],
)
def test_a_release_run_goes_on_only_on_its_own_tag(ref: str, input_tag: str, passes: bool) -> None:
    jobs = _jobs("release.yml")
    step = jobs["tag-signature"]["steps"][0]
    env = os.environ | {
        "GITHUB_REF": ref,
        "REF_NAME": ref.split("/", 2)[2],
        "INPUT_TAG": input_tag,
    }
    done = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True)
    assert (done.returncode == 0) is passes, done.stdout + done.stderr
    assert "tag-signature" in jobs["build"]["needs"]


@pytest.mark.parametrize("name", ["release.yml", "offline-install.yml"])
def test_the_downloaded_compose_binary_is_checked_before_it_runs(name: str) -> None:
    scripts = [
        step["run"]
        for job in _jobs(name).values()
        for step in job.get("steps", [])
        if "docker/compose/releases/download" in step.get("run", "")
    ]
    assert scripts
    for script in scripts:
        assert script.index("sha256sum -c") < script.index("chmod +x")
        assert script.index("set -euo pipefail") < script.index("sha256sum -c")
