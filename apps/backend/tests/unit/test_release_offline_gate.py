# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A release is not revealed before the offline install works on its images.

The check is offline-install.yml, the same file the weekly install UAT runs.
release.yml calls it with the tag being released, and release-gate, which holds
the only step that drops the draft, waits for it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

WORKFLOWS = Path(__file__).resolve().parents[4] / ".github" / "workflows"
CALL = "./.github/workflows/offline-install.yml"


def _jobs(name: str) -> dict[str, Any]:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))["jobs"]


def test_the_release_checks_the_images_and_scripts_of_its_own_tag() -> None:
    job = _jobs("release.yml")["offline-install"]
    assert job["uses"] == CALL
    assert job["with"] == {
        "image_tag": "${{ needs.release.outputs.version }}",
        "ref": "${{ needs.release.outputs.tag }}",
    }
    assert "if" not in job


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
    assert job["steps"][0]["with"]["ref"] == "${{ inputs.ref }}"


def test_the_weekly_install_uat_runs_the_same_check() -> None:
    jobs = _jobs("install-uat.yml")
    assert jobs["offline-install"]["uses"] == CALL
    assert "offline-install" in jobs["weekly-alert"]["needs"]
