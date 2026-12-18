# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-16b vocabularies and migration 0116, without a database.

Hardening rule 2: the finalize reasons and the left states live in the
service, the vocabulary, the model and migration CHECKs and the admin
schema; each pair of them is held equal here. The finalize itself ended
with 0.30.x (stage 2b-17); the vocabularies stay, as the finalized pairs'
records and the admin status read them.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType
from typing import get_args

import pytest
from sqlalchemy import Table

from models.security_finding_state import ScaVerdictCutoverArming, SecurityCheckJudgmentState
from models.security_finding_vocab import (
    PACKAGE_CHECK_TYPES,
    SCA_VERDICT_FINALIZE_REASONS,
    SCA_VERDICT_LEFT_STATES,
    SCA_VERDICT_NEW_PAIR,
)
from schemas.admin_ops import ScaVerdictFinalizeReason
from services import sca_verdict_cutover as cutover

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




# ---------------------------------------------------------------------------
# The beat's finalize half
# ---------------------------------------------------------------------------
















