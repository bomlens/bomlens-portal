# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The integration shards have the application role, and say so if they do not.

Tests of what the role may do skip on a database without it. CI's service
container runs no init script, so they skipped there on every run.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from tests._db_required import APP_ROLE_ENV, no_app_role

CI = Path(__file__).resolve().parents[4] / ".github" / "workflows" / "ci.yml"


def test_the_role_is_created_before_the_shard_runs_its_tests() -> None:
    jobs = yaml.safe_load(CI.read_text(encoding="utf-8"))["jobs"]
    steps = jobs["test-integration-shards"]["steps"]
    runs = [step.get("run", "") for step in steps]
    created = next(i for i, run in enumerate(runs) if "scripts/postgres-init.sh" in run)
    tested = next(i for i, run in enumerate(runs) if "tests/integration" in run)
    assert created < tested
    assert "job.services.postgres.id" in runs[created]
    assert "if" not in steps[created] and "continue-on-error" not in steps[created]
    assert steps[tested]["env"][APP_ROLE_ENV] == "1"


@pytest.mark.parametrize(
    ("value", "outcome"),
    [("1", pytest.fail.Exception), ("", pytest.skip.Exception)],
    ids=["required", "not-required"],
)
def test_a_missing_role_fails_only_where_it_is_required(
    monkeypatch: pytest.MonkeyPatch, value: str, outcome: type[BaseException]
) -> None:
    monkeypatch.setenv(APP_ROLE_ENV, value)
    with pytest.raises(outcome):
        no_app_role("no role")
