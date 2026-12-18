# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-16b vocabularies, migration 0116 and the beat's finalize half,
without a database.

Hardening rule 2: the finalize reasons and the left states live in the
service, the vocabulary, the model and migration CHECKs and the admin
schema; each pair of them is held equal here. The beat's finalize half is
driven with fakes: what it passes on, and that a failed finalize fails the
run.
"""

from __future__ import annotations

import importlib.util
import re
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import Any, get_args

import pytest
from sqlalchemy import Table

from core.config import sca_verdict_finalize_after_days
from models.security_finding_state import ScaVerdictCutoverArming, SecurityCheckJudgmentState
from models.security_finding_vocab import (
    PACKAGE_CHECK_TYPES,
    SCA_VERDICT_FINALIZE_REASONS,
    SCA_VERDICT_LEFT_STATES,
    SCA_VERDICT_NEW_PAIR,
)
from schemas.admin_ops import ScaVerdictFinalizeReason
from services import sca_verdict_cutover as cutover
from tasks import sca_verdict_cutover as task

VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"


def _load(revision: str) -> ModuleType:
    (path,) = VERSIONS.glob(f"{revision}_*.py")
    spec = importlib.util.spec_from_file_location(f"rev_{revision}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_finalize_reasons_are_the_finalizable_states_and_new_pair() -> None:
    assert SCA_VERDICT_FINALIZE_REASONS == (*cutover.FINALIZABLE_STATES, SCA_VERDICT_NEW_PAIR)
    assert set(get_args(ScaVerdictFinalizeReason)) == set(SCA_VERDICT_FINALIZE_REASONS)
    # Every finalizable state is a state a pair can be left in, and neither
    # of the cutover's own states is one.
    assert set(cutover.FINALIZABLE_STATES) <= set(cutover.PAIR_STATES)
    assert not {"cut_over", "pending", "unlinked_rows"} & set(cutover.FINALIZABLE_STATES)


def _ts_tuple(name: str) -> tuple[str, ...]:
    source = (
        Path(__file__).resolve().parents[3]
        / "frontend"
        / "src"
        / "features"
        / "admin"
        / "health"
        / "api"
        / "adminScaVerdictCutoverApi.ts"
    ).read_text(encoding="utf-8")
    match = re.search(rf"export const {name} = \[(.*?)\] as const;", source, re.S)
    assert match is not None, name
    return tuple(re.findall(r'"([a-z_]+)"', match.group(1)))


def test_the_screen_mirrors_the_finalize_reasons_and_the_pair_states() -> None:
    assert _ts_tuple("SCA_VERDICT_FINALIZE_REASONS") == SCA_VERDICT_FINALIZE_REASONS
    assert _ts_tuple("SCA_VERDICT_PAIR_STATES") == cutover.PAIR_STATES


def test_the_left_states_are_every_pair_state_but_cut_over() -> None:
    assert set(SCA_VERDICT_LEFT_STATES) == set(cutover.PAIR_STATES) - {"cut_over"}


def test_0116_follows_0115_and_holds_the_vocabularies_of_the_model() -> None:
    m0116 = _load("0116")
    assert (m0116.revision, m0116.down_revision) == ("0116", "0115")
    assert m0116.FINALIZE_REASONS == SCA_VERDICT_FINALIZE_REASONS
    assert set(m0116.LEFT_STATES) == set(SCA_VERDICT_LEFT_STATES)
    assert set(m0116.PACKAGE_CHECK_TYPES) == set(PACKAGE_CHECK_TYPES)
    sql = "\n".join(m0116.STATEMENTS)
    assert "CONCURRENTLY" not in sql.upper()
    table: Table = SecurityCheckJudgmentState.__table__  # type: ignore[assignment]
    names = {
        str(c.name)
        for c in table.constraints
        if c.name and ("finalized" in str(c.name) or "left_state" in str(c.name))
    }
    assert names == {
        "ck_security_check_judgment_states_finalized_reason",
        "ck_security_check_judgment_states_left_state",
    }
    for name in names:
        assert f"ADD CONSTRAINT {name}" in sql and f"VALIDATE CONSTRAINT {name}" in sql
    for column in (
        "sca_verdict_finalized_reason",
        "sca_verdict_left_state",
        "sca_verdict_left_since",
    ):
        assert f"ADD COLUMN {column}" in sql
        assert column in table.c
    arming: Table = ScaVerdictCutoverArming.__table__  # type: ignore[assignment]
    assert "converged_at" in arming.c and "ADD COLUMN converged_at TIMESTAMPTZ" in sql
    with pytest.raises(NotImplementedError):
        m0116.downgrade()


@pytest.mark.parametrize(
    ("raw", "days"),
    [(None, 30), ("", 30), ("7", 7), ("0", 0), ("-3", 0), ("x", 30), ("99999", 3650)],
)
def test_the_finalize_wait_setting(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, days: int
) -> None:
    if raw is None:
        monkeypatch.delenv("SCA_VERDICT_FINALIZE_AFTER_DAYS", raising=False)
    else:
        monkeypatch.setenv("SCA_VERDICT_FINALIZE_AFTER_DAYS", raw)
    assert sca_verdict_finalize_after_days() == days


# ---------------------------------------------------------------------------
# The beat's finalize half
# ---------------------------------------------------------------------------


class _Session:
    def commit(self) -> None:
        pass


class _Moves:
    def __init__(self, failed: int = 0) -> None:
        self.failed = failed

    def as_dict(self) -> dict[str, int]:
        return {"approval_move_failed": self.failed}


@pytest.fixture
def fakes(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[Any]]:
    calls: dict[str, list[Any]] = {"left": [], "finalize": [], "moves": [], "converge": []}
    states = [("p", "sca", "upload_only")]

    @contextmanager
    def scope() -> Any:
        yield _Session()

    monkeypatch.setattr(task, "sync_session_scope", scope)
    monkeypatch.setattr(task, "pair_states", lambda session: states)
    monkeypatch.setattr(task, "record_left_states", lambda s, st: calls["left"].append(st))

    def finalize(**kwargs: Any) -> cutover.CutoverSummary:
        calls["finalize"].append(kwargs)
        summary = cutover.CutoverSummary()
        summary.add(
            cutover.PairCutover(
                "p",  # type: ignore[arg-type]
                "sca",
                outcome="finalized",
                finalized_reason="upload_only",
            )
        )
        return summary

    def moves(**kwargs: Any) -> _Moves:
        calls["moves"].append(kwargs)
        return _Moves()

    def converge(session: Any) -> bool:
        calls["converge"].append(session)
        return True

    monkeypatch.setattr(task, "run_finalize", finalize)
    monkeypatch.setattr(task, "run_approval_moves", moves)
    monkeypatch.setattr(task, "mark_converged", converge)
    return calls


def test_the_finalize_half_waits_the_setting_and_passes_its_budget(
    fakes: dict[str, list[Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    from celery.exceptions import SoftTimeLimitExceeded

    monkeypatch.setenv("SCA_VERDICT_FINALIZE_AFTER_DAYS", "12")
    out = task._finalize_pass(100.0)
    assert fakes["left"] == [[("p", "sca", "upload_only")]]
    (kwargs,) = fakes["finalize"]
    assert kwargs["after_days"] == 12 and kwargs["budget_seconds"] == 100.0
    assert kwargs["states"] == [("p", "sca", "upload_only")]
    assert kwargs["invoked_by"] == "beat" and kwargs["reraise"] == (SoftTimeLimitExceeded,)
    assert out["finalize_pairs_finalized"] == 1 and out["finalize_finalized_upload_only"] == 1
    assert out["converged"] is True and len(out["_pairs"]) == 1
    assert len(fakes["moves"]) == 1 and len(fakes["converge"]) == 1


def test_zero_days_or_no_budget_finalizes_nothing_but_still_moves_and_converges(
    fakes: dict[str, list[Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCA_VERDICT_FINALIZE_AFTER_DAYS", "0")
    out = task._finalize_pass(100.0)
    monkeypatch.setenv("SCA_VERDICT_FINALIZE_AFTER_DAYS", "30")
    task._finalize_pass(0.0)
    assert fakes["finalize"] == []
    assert out["finalize_after_days"] == 0 and out["_pairs"] == []
    assert len(fakes["left"]) == len(fakes["moves"]) == len(fakes["converge"]) == 2


class _Summary:
    pairs_failed = 0
    pairs: list[Any] = []

    def as_dict(self) -> dict[str, Any]:
        return {"pairs_cut_over": 0}


@pytest.mark.parametrize("key", ["finalize_pairs_failed", "approval_move_failed"])
def test_a_failed_finalize_or_move_fails_the_run(monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    monkeypatch.setenv("SCA_VERDICT_CUTOVER_ENABLED", "true")
    monkeypatch.setattr(task, "_armed", lambda: True)
    monkeypatch.setattr(task, "run_cutover", lambda **kw: _Summary())
    monkeypatch.setattr(task, "record_pass", lambda pairs: {})
    budgets: list[float] = []

    def half(budget: float) -> dict[str, Any]:
        budgets.append(budget)
        return {key: 2, "_pairs": []}

    monkeypatch.setattr(task, "_finalize_pass", half)
    with pytest.raises(RuntimeError, match="failed for 2 pairs"):
        task.sca_verdict_cutover_task.run()
    (budget,) = budgets
    assert 0 < budget <= task.BUDGET_SECONDS


def test_the_finalize_outcomes_reach_the_time_budget_streaks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCA_VERDICT_CUTOVER_ENABLED", "true")
    monkeypatch.setattr(task, "_armed", lambda: True)
    monkeypatch.setattr(task, "run_cutover", lambda **kw: _Summary())
    finalized = cutover.PairCutover("p", "sca", outcome="skipped", reason="time_budget")  # type: ignore[arg-type]
    monkeypatch.setattr(task, "_finalize_pass", lambda budget: {"_pairs": [finalized]})
    seen: list[list[Any]] = []

    def record(pairs: Any) -> dict[Any, int]:
        seen.append(list(pairs))
        return {}

    monkeypatch.setattr(task, "record_pass", record)
    result = task.sca_verdict_cutover_task.run()
    assert seen == [[finalized]]
    assert "_pairs" not in result
