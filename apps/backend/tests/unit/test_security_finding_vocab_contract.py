# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0105's frozen vocabularies vs ``models.security_finding_vocab``.

Hardening rule 2: a vocabulary in two places needs a test that imports both.
The two places are the literal tuples migration 0105 writes into its CHECK
constraints and index predicates, and the tuples the judgment module and the
services import. The live-database half is
``tests/integration/test_security_finding_state_schema.py``.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from models import Base
from models import security_check_vocab as check_vocab
from models import security_finding_vocab as vocab
from models.scan import VULN_FINDING_STATUS_VALUES
from models.source_match import ITEM_FIRST_STATES
from models.transition_approval import (
    TRANSITION_APPROVAL_NEW_SUBJECT_COLUMNS,
    TRANSITION_APPROVAL_SUBJECT_COLUMNS,
    TRANSITION_APPROVAL_TARGET_STATUSES,
    ApprovalSubjectKind,
    target_status_check_sql,
)

_MIGRATION_PATH = (
    Path(__file__).resolve().parents[2]
    / "alembic"
    / "versions"
    / "0105_security_finding_state_schema.py"
)

#: Each vocabulary CHECK in 0105 and the module tuple it must equal. A CHECK
#: added to the migration's table without a row here fails
#: ``test_every_vocab_check_is_paired``.
EXPECTED: dict[str, tuple[str, ...]] = {
    "ck_security_findings_resolution_context": vocab.RESOLUTION_CONTEXT_VALUES,
    "ck_security_check_units_check_type": check_vocab.CHECK_TYPE_VALUES,
    "ck_security_check_units_retired_kind": vocab.UNIT_RETIRED_KIND_VALUES,
    "ck_security_check_judgment_states_check_type": check_vocab.CHECK_TYPE_VALUES,
    "ck_security_finding_targets_check_type": check_vocab.CHECK_TYPE_VALUES,
    "ck_security_finding_targets_state": vocab.TARGET_STATE_VALUES,
    "ck_security_finding_targets_hold_reason": vocab.HOLD_REASON_VALUES,
    "ck_security_finding_holds_check_type": check_vocab.CHECK_TYPE_VALUES,
    "ck_security_finding_holds_reason": vocab.HOLD_REASON_VALUES,
    "ck_security_finding_holds_status": vocab.HOLD_STATUS_VALUES,
    "ck_finding_exceptions_check_type": check_vocab.CHECK_TYPE_VALUES,
    "ck_finding_exceptions_scope_kind": vocab.EXCEPTION_SCOPE_VALUES,
    "ck_finding_exceptions_status": vocab.EXCEPTION_STATUS_VALUES,
    "ck_finding_exceptions_decision_kind": vocab.EXCEPTION_DECISION_KIND_VALUES,
}


@pytest.fixture(scope="module")
def migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("security_finding_state_0105", _MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_vocab_check_is_paired(migration: ModuleType) -> None:
    assert set(migration._VOCAB_CHECKS) == set(EXPECTED)


#: CHECKs of 0105 that a later revision replaced, with the revision's frozen
#: tuple. The module must equal the latest one.
_REPLACED_BY_0161 = ("ck_security_findings_resolution_context",)


@pytest.fixture(scope="module")
def migration_0110() -> ModuleType:
    path = _MIGRATION_PATH.with_name("0110_sca_verdict_finding_layer.py")
    spec = importlib.util.spec_from_file_location("sca_verdict_finding_layer_0110", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def migration_0161() -> ModuleType:
    path = _MIGRATION_PATH.with_name("0161_source_match_applied.py")
    spec = importlib.util.spec_from_file_location("source_match_applied_0161", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _latest(migration: ModuleType, migration_0161: ModuleType, name: str) -> tuple[str, ...]:
    if name in _REPLACED_BY_0161:
        return migration_0161._RESOLUTION_CONTEXTS  # type: ignore[no-any-return]
    return migration._VOCAB_CHECKS[name]  # type: ignore[no-any-return]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_migration_vocab_equals_module_vocab(
    migration: ModuleType, migration_0161: ModuleType, name: str
) -> None:
    frozen = _latest(migration, migration_0161, name)
    assert len(frozen) == len(set(frozen)), f"{name} lists a value twice"
    assert set(frozen) == set(EXPECTED[name]), (
        f"{name}: the latest migration has {sorted(frozen)}, the vocabulary module has "
        f"{sorted(EXPECTED[name])}. A change needs a new revision that replaces the CHECK."
    )


def test_later_revisions_only_widened_the_resolution_contexts(
    migration: ModuleType, migration_0110: ModuleType, migration_0161: ModuleType
) -> None:
    """A widened CHECK keeps every value existing rows may hold."""
    old = set(migration._VOCAB_CHECKS["ck_security_findings_resolution_context"])
    assert old < set(migration_0110._RESOLUTION_CONTEXTS) < set(migration_0161._RESOLUTION_CONTEXTS)


def test_0161_writes_its_contexts_into_both_checks(migration_0161: ModuleType) -> None:
    source = Path(str(migration_0161.__file__)).read_text(encoding="utf-8")
    contexts = migration_0161._RESOLUTION_CONTEXTS
    # The SQL is split into string literals: join them first.
    sql = re.sub(r'"\s*"', "", source)
    listed = re.findall(r"resolution_context IN \(([^)]*)\)", sql)
    assert [re.findall(r"'([^']*)'", values) for values in listed] == [list(contexts)] * 2
    [states] = re.findall(r"first_state IN \(([^)]*)\)", sql)
    assert tuple(re.findall(r"'([^']*)'", states)) == migration_0161._FIRST_STATES
    assert migration_0161._FIRST_STATES == ITEM_FIRST_STATES


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_the_model_declares_the_same_vocabulary(name: str) -> None:
    """The model's CHECK text lists the same values, so the live-schema test
    and the model cannot both pass while disagreeing."""
    [constraint] = [
        c for table in Base.metadata.tables.values() for c in table.constraints if c.name == name
    ]
    literals = set(re.findall(r"'([^']*)'", str(constraint.sqltext)))  # type: ignore[attr-defined]
    assert literals == set(EXPECTED[name])


def test_status_vocabulary_is_the_shared_enum() -> None:
    """One stored vocabulary for SCA and the security finding layer (D2-2)."""
    assert vocab.FINDING_STATUS_VALUES == VULN_FINDING_STATUS_VALUES


def test_status_sets_partition_the_vocabulary() -> None:
    """R10: every status is either open to automatic resolution, closed by a
    person, or the resolved status, and no status is two of these."""
    auto = set(vocab.AUTO_RESOLVABLE_STATUSES)
    human = set(vocab.HUMAN_CLOSED_STATUSES)
    assert not auto & human
    assert vocab.RESOLVED_STATUS not in auto | human
    assert auto | human | {vocab.RESOLVED_STATUS} == set(vocab.FINDING_STATUS_VALUES)
    assert vocab.INITIAL_STATUS in auto


def test_status_sets_as_decided() -> None:
    """The decision itself, so a change to it is a visible edit here."""
    assert set(vocab.AUTO_RESOLVABLE_STATUSES) == {"new", "analyzing", "exploitable"}
    assert set(vocab.HUMAN_CLOSED_STATUSES) == {"not_affected", "false_positive", "suppressed"}


def test_0105_open_due_index_listed_the_auto_resolvable_statuses(migration: ModuleType) -> None:
    """0105 is frozen. The index it built is rebuilt by 0110, whose predicate
    ``tests/unit/test_sca_verdict_schema_contract.py`` pins."""
    assert set(migration._AUTO_RESOLVABLE_STATUSES) == set(vocab.AUTO_RESOLVABLE_STATUSES)


def test_every_hold_reason_resolves_under_one_context() -> None:
    mapping = vocab.HOLD_REASON_RESOLUTION_CONTEXT
    assert set(mapping) == set(vocab.HOLD_REASON_VALUES)
    assert set(mapping.values()) <= set(vocab.RESOLUTION_CONTEXT_VALUES)
    assert len(set(mapping.values())) == len(mapping)


def test_exception_status_subsets() -> None:
    statuses = set(vocab.EXCEPTION_STATUS_VALUES)
    assert vocab.EXCEPTION_ACTIVE_STATUS in statuses
    assert set(vocab.EXCEPTION_CLOSED_STATUSES) <= statuses
    assert set(vocab.EXCEPTION_APPROVED_STATUSES) <= statuses
    assert vocab.EXCEPTION_ACTIVE_STATUS not in vocab.EXCEPTION_CLOSED_STATUSES
    assert "requested" not in vocab.EXCEPTION_CLOSED_STATUSES


def test_mttr_exclusions_are_resolution_contexts() -> None:
    assert set(vocab.RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR) <= set(vocab.RESOLUTION_CONTEXT_VALUES)


def test_check_types_match_the_stage_one_vocabulary(migration: ModuleType) -> None:
    assert migration._CHECK_TYPES == check_vocab.CHECK_TYPE_VALUES


def test_approval_subject_columns_match_the_migration() -> None:
    """The model builds its indexes from the tuple; the migration lists the
    columns itself. Both must name the same three."""
    source = _MIGRATION_PATH.read_text()
    for column in TRANSITION_APPROVAL_NEW_SUBJECT_COLUMNS:
        assert f'("{column}"' in source, column
    model_indexes = {i.name for i in Base.metadata.tables["transition_approvals"].indexes}
    for column in TRANSITION_APPROVAL_NEW_SUBJECT_COLUMNS:
        assert f"uq_transition_approvals_open_{column.removesuffix('_id')}" in model_indexes


# ---------------------------------------------------------------------------
# 0106: target status per subject kind
# ---------------------------------------------------------------------------

_MIGRATION_0106 = _MIGRATION_PATH.with_name("0106_transition_approval_target_status.py")


def _load_0106() -> ModuleType:
    spec = importlib.util.spec_from_file_location("transition_approval_0106", _MIGRATION_0106)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_subject_kinds_are_one_vocabulary() -> None:
    """The Literal the services type with and the column map name the same kinds."""
    import typing

    assert set(typing.get_args(ApprovalSubjectKind)) == set(TRANSITION_APPROVAL_SUBJECT_COLUMNS)
    assert set(TRANSITION_APPROVAL_TARGET_STATUSES) == set(TRANSITION_APPROVAL_SUBJECT_COLUMNS)
    assert set(TRANSITION_APPROVAL_NEW_SUBJECT_COLUMNS) == (
        set(TRANSITION_APPROVAL_SUBJECT_COLUMNS.values()) - {"finding_id"}
    )


def test_target_statuses_match_migration_0106() -> None:
    """0106 set the vocabulary per subject column; 0117 (stage 2b-17) dropped
    ``finding_id`` and kept the rest as 0106 wrote them."""
    migration = _load_0106()
    by_column = {
        TRANSITION_APPROVAL_SUBJECT_COLUMNS[kind]: values
        for kind, values in TRANSITION_APPROVAL_TARGET_STATUSES.items()
    }
    assert {k: v for k, v in migration._TARGET_STATUSES.items() if k != "finding_id"} == by_column
    assert "finding_id" in migration._TARGET_STATUSES
    # Both finding layers share the stored status vocabulary (D2-2).
    assert migration._FINDING_STATUSES == VULN_FINDING_STATUS_VALUES == vocab.FINDING_STATUS_VALUES


def _load_0117() -> Any:
    import importlib.util

    (path,) = (Path(__file__).resolve().parents[2] / "alembic" / "versions").glob("0117_*.py")
    spec = importlib.util.spec_from_file_location("rev_0117", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_model_check_matches_migration_0117() -> None:
    """The model's CHECK text is the one 0117 rebuilt without the scan row
    subject, so autogenerate sees no drift."""
    statements = [
        s for s in _load_0117().STATEMENTS if "ck_transition_approvals_target_status CHECK" in s
    ]
    assert len(statements) == 1
    assert f"CHECK ({target_status_check_sql()})" in statements[0]
    table = Base.metadata.tables["transition_approvals"]
    names = {c.name for c in table.constraints}
    assert "ck_transition_approvals_target_status" in names
