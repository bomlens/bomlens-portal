# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Documentation screenshots are captured on a database no other spec wrote to."""

from __future__ import annotations

from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parents[4] / ".github/workflows/ui-gates.yml"


def test_the_database_is_recreated_right_before_the_capture() -> None:
    steps = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["ui-gates"][
        "steps"
    ]
    names = [step.get("name") for step in steps]
    capture = names.index("Capture documentation screenshots")
    before = steps[capture - 1]

    assert before["if"] == steps[capture]["if"]
    assert "DROP DATABASE trustedoss" in before["run"]
    assert "alembic upgrade head" in before["run"]
