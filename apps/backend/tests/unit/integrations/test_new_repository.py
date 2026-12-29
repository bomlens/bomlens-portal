# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Builds that ask git for a version find a repository."""

from __future__ import annotations

import subprocess
from pathlib import Path

from integrations.build_prep import new_repository


def test_the_source_becomes_a_repository_of_its_own(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("x")
    new_repository(tmp_path)
    asked = ["git", "-C", str(tmp_path)]
    count = subprocess.run(
        [*asked, "rev-list", "--count", "HEAD"], capture_output=True, text=True, check=True
    )
    remotes = subprocess.run([*asked, "remote"], capture_output=True, text=True, check=True)
    assert count.stdout.strip() == "1" and remotes.stdout == ""
