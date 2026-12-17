# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-12b vocabularies and migration 0115, without a database.

Hardening rule 2: the pair states, the refusals a cutover records, the
states that ask for a look at the default branch and the reasons a skipped
pair carries live in several places (the service, the model and migration
CHECKs, the admin and project schemas, the metric's help); each pair of them
is held equal here.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType
from typing import Any, get_args

from sqlalchemy import Table

from models.security_finding_state import ScaVerdictCutoverArming, SecurityCheckJudgmentState
from models.security_finding_vocab import PACKAGE_CHECK_TYPES, SCA_VERDICT_CUTOVER_REFUSALS
from schemas.admin_ops import ScaVerdictDefaultBranchNeeded, ScaVerdictPairState
from services import sca_verdict_cutover as cutover

VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"


def _load(revision: str) -> ModuleType:
    (path,) = VERSIONS.glob(f"{revision}_*.py")
    spec = importlib.util.spec_from_file_location(f"rev_{revision}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _constraints(model: type[Any]) -> list[Any]:
    table: Table = model.__table__
    return list(table.constraints)


def test_the_recorded_refusals_are_pair_states_and_skip_reasons() -> None:
    assert set(SCA_VERDICT_CUTOVER_REFUSALS) == {"no_unit_target", "units_held"}
    assert set(SCA_VERDICT_CUTOVER_REFUSALS) <= set(cutover.PAIR_STATES)
    assert set(SCA_VERDICT_CUTOVER_REFUSALS) <= set(get_args(cutover.SkipReason))
    # refusal_whens names each recorded refusal once.
    assert [state for _, state in cutover.refusal_whens("p", "sca")] == list(
        SCA_VERDICT_CUTOVER_REFUSALS
    )


def test_every_state_a_pass_skips_is_a_skip_reason() -> None:
    """run_cutover passes a pair's state on as its skip reason."""
    left = set(cutover.PAIR_STATES) - {"cut_over", "pending"}
    assert left <= set(get_args(cutover.SkipReason))


def test_the_scan_states_are_pair_states_in_order() -> None:
    assert [state for _, state in cutover.baseline_whens("p", "sca")] == [
        "upload_only",
        "no_baseline_scan",
        "stale_baseline_scan",
    ]


def test_the_default_branch_states() -> None:
    states = get_args(ScaVerdictDefaultBranchNeeded.model_fields["state"].annotation)
    assert set(states) == set(cutover.DEFAULT_BRANCH_STATES)
    assert set(cutover.DEFAULT_BRANCH_STATES) <= set(get_args(ScaVerdictPairState))
    assert "upload_only" not in cutover.DEFAULT_BRANCH_STATES


def test_the_metric_help_names_every_state() -> None:
    source = (Path(__file__).resolve().parents[2] / "services" / "metrics_service.py").read_text()
    block = source[source.index('"bomlens_portal_sca_verdict_pairs"') :]
    block = block[: block.index('"gauge"')]
    named = set(re.findall(r"[a-z_]+", block))
    assert set(cutover.PAIR_STATES) <= named


def test_0115_follows_0114_and_holds_the_refusals_of_the_model() -> None:
    m0115 = _load("0115")
    assert (m0115.revision, m0115.down_revision) == ("0115", "0114")
    assert set(m0115.REFUSALS) == set(SCA_VERDICT_CUTOVER_REFUSALS)
    assert set(m0115.PACKAGE_CHECK_TYPES) == set(PACKAGE_CHECK_TYPES)
    sql = "\n".join(m0115.STATEMENTS)
    assert "CONCURRENTLY" not in sql.upper()
    assert "GRANT SELECT, INSERT, UPDATE ON sca_verdict_cutover_arming TO trustedoss_app" in sql
    assert "REVOKE DELETE ON sca_verdict_cutover_arming FROM trustedoss_app" in sql
    names = {
        str(c.name)
        for c in _constraints(SecurityCheckJudgmentState)
        if c.name and "cutover_refus" in str(c.name)
    }
    for name in names:
        assert f"ADD CONSTRAINT {name}" in sql and f"VALIDATE CONSTRAINT {name}" in sql
    assert len(names) == 2
    arming = {str(c.name) for c in _constraints(ScaVerdictCutoverArming) if c.name}
    assert "ck_sca_verdict_cutover_arming_single_row" in arming
