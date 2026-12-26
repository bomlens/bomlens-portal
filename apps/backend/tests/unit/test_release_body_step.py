# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""release.yml puts the converted notes in the Release, or the notes as written."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(
    BASH is None or shutil.which("node") is None, reason="needs bash and node"
)

NOTES = "---\nid: v9-9-9\n---\n\n# v9.9.9\n\n:::note\nSee [the guide]({link}).\n:::\n"


def _create_release(tmp_path: Path, link: str) -> tuple[str, str]:
    """Run the step on notes with one link: the Release body, and what the step said."""
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows/release.yml").read_text())
    (script,) = [
        step["run"]
        for job in workflow["jobs"].values()
        for step in job.get("steps", [])
        if step.get("name") == "Create draft release (idempotent)"
    ]
    docs = tmp_path / "docs-site" / "docs"
    (docs / "release-notes").mkdir(parents=True)
    (docs / "release-notes" / "v9.9.9.md").write_text(NOTES.format(link=link))
    (docs / "guide.md").write_text("text\n")
    shutil.copy(REPO_ROOT / "docs-site" / "docusaurus.config.ts", tmp_path / "docs-site")
    shutil.copytree(REPO_ROOT / "tools" / "release-body", tmp_path / "tools" / "release-body")
    gh = tmp_path / "bin" / "gh"
    gh.parent.mkdir()
    gh.write_text(
        '#!/bin/sh\n[ "$2" = create ] || exit 1\n'
        'while [ "$1" != --notes-file ]; do shift; done\ncat "$2" > body\n'
    )
    gh.chmod(0o755)
    assert BASH is not None
    done = subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, "-e", "-c", script],
        cwd=tmp_path,
        env={
            "PATH": f"{gh.parent}:{os.environ['PATH']}",
            "RUNNER_TEMP": str(tmp_path),
            "TAG": "v9.9.9",
            "VERSION": "9.9.9",
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.returncode == 0, done.stderr
    return (tmp_path / "body").read_text(), done.stdout


def test_the_release_body_is_converted(tmp_path: Path) -> None:
    body, said = _create_release(tmp_path, "../guide.md#a")
    assert "](https://bomlens.github.io/bomlens-portal/docs/guide#a)" in body
    assert "**Note**" in body
    assert ":::" not in body
    assert "::warning::" not in said


def test_a_failed_conversion_does_not_hold_the_release(tmp_path: Path) -> None:
    body, said = _create_release(tmp_path, "../none.md")
    assert body.strip() == NOTES.format(link="../none.md").split("---\n", 2)[2].strip()
    assert "::warning::could not convert" in said
