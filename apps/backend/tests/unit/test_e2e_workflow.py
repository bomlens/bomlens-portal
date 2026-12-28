# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The Playwright suite can run alone without touching a required check.

e2e.yml holds the steps and ci.yml calls it. A run dispatched on e2e.yml
reports only that file's jobs. Were it instead a narrowed run of ci.yml, the
jobs it skipped would report success under the names branch protection
requires, on the same commit as the pull request.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

WORKFLOWS = Path(__file__).resolve().parents[4] / ".github" / "workflows"


def _workflow(name: str) -> dict[Any, Any]:
    workflow: dict[Any, Any] = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    return workflow


def test_the_suite_alone_holds_no_job_but_the_suite() -> None:
    e2e = _workflow("e2e.yml")
    # YAML reads the key `on` as True.
    assert set(e2e[True]) == {"workflow_call", "workflow_dispatch"}
    assert set(e2e["jobs"]) == {"e2e"}
    assert e2e["jobs"]["e2e"]["name"] == "e2e (${{ matrix.shard }})"
    assert "if" not in e2e["jobs"]["e2e"]


def test_ci_runs_the_same_suite_on_its_schedule_and_manual_runs() -> None:
    ci = _workflow("ci.yml")
    job = ci["jobs"]["e2e"]
    assert job["uses"] == "./.github/workflows/e2e.yml"
    assert job["if"] == (
        "${{ github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' }}"
    )
    assert job["permissions"] == {"contents": "read", "packages": "read"}
    assert "e2e" in ci["jobs"]["nightly-alert"]["needs"]
    # No input narrows a manual CI run.
    assert not ci[True]["workflow_dispatch"]
