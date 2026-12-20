# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The fold of ``services.security_check_policy`` without a database.

Every (group value, organization value) pair of every field is checked
against an order written out here by hand, so a reversed or dropped floor
cannot agree with itself. The database walk (chain, cascade, organization
filter, reparent) is in ``tests/integration/test_security_check_policies.py``.
"""

from __future__ import annotations

import itertools
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from models.security_check_vocab import CHECK_TYPE_VALUES
from services.security_check_policy import (
    BUILT_IN_DEFAULTS,
    CHECK_POLICY_FIELDS,
    CheckFieldSource,
    fold_check_policy,
)

#: Loosest first, independent of the module.
ORDERS: dict[str, tuple[str, ...]] = {
    "block_severity": ("critical", "high", "medium", "low", "info"),
    "enforcement_mode": ("observe", "warn", "block"),
    "missing_run_mode": ("pending", "failed"),
    # None (no threshold) is looser than every tier (unit 4-23).
    "block_priority": ("urgent", "high", "medium", "low"),
}

NEAR, MID, FAR = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
CHAIN = (NEAR, MID, FAR)


def row(**values: str | None) -> Any:
    return SimpleNamespace(**{name: values.get(name) for name in CHECK_POLICY_FIELDS})


def rank(field: str, value: str | None) -> int:
    return -1 if value is None else ORDERS[field].index(value)


def stricter_by_hand(field: str, a: str | None, b: str | None) -> str | None:
    return a if rank(field, a) >= rank(field, b) else b


@pytest.mark.parametrize("check_type", CHECK_TYPE_VALUES)
def test_no_rows_resolves_to_the_defaults(check_type: str) -> None:
    resolved = fold_check_policy(check_type, CHAIN, {}, None)
    defaults = BUILT_IN_DEFAULTS[check_type]
    for name in CHECK_POLICY_FIELDS:
        assert getattr(resolved, name) == getattr(defaults, name)
        assert resolved.sources[name] == CheckFieldSource(origin="default")
    assert resolved.chain == CHAIN


@pytest.mark.parametrize("field", CHECK_POLICY_FIELDS)
def test_organization_value_is_a_floor_for_every_pair(field: str) -> None:
    for group_value, org_value in itertools.product(ORDERS[field], repeat=2):
        resolved = fold_check_policy(
            "sast", CHAIN, {NEAR: row(**{field: group_value})}, row(**{field: org_value})
        )
        expected = stricter_by_hand(field, group_value, org_value)
        assert getattr(resolved, field) == expected, (group_value, org_value)
        source = resolved.sources[field]
        if rank(field, group_value) >= rank(field, org_value):
            assert source == CheckFieldSource(origin="group", group_id=NEAR)
        else:
            assert source == CheckFieldSource(origin="organization", floored_group_id=NEAR)


@pytest.mark.parametrize("field", CHECK_POLICY_FIELDS)
def test_without_an_organization_value_the_default_is_the_floor(field: str) -> None:
    default = getattr(BUILT_IN_DEFAULTS["sca"], field)
    for group_value in ORDERS[field]:
        resolved = fold_check_policy("sca", CHAIN, {MID: row(**{field: group_value})}, None)
        assert getattr(resolved, field) == stricter_by_hand(field, group_value, default)
        source = resolved.sources[field]
        if rank(field, group_value) >= rank(field, default):
            assert source == CheckFieldSource(origin="group", group_id=MID)
        else:
            assert source == CheckFieldSource(origin="default", floored_group_id=MID)


def test_a_group_cannot_turn_sca_down_to_observe() -> None:
    resolved = fold_check_policy(
        "sca", CHAIN, {NEAR: row(enforcement_mode="observe", block_severity="critical")}, None
    )
    assert resolved.enforcement_mode == "block"
    assert resolved.sources["enforcement_mode"] == CheckFieldSource(
        origin="default", floored_group_id=NEAR
    )


def test_nearest_group_wins_even_when_a_farther_one_is_stricter() -> None:
    """Ancestors between the project and the root are not floors."""
    rows = {NEAR: row(block_severity="high"), FAR: row(block_severity="info")}
    resolved = fold_check_policy("sast", CHAIN, rows, None)
    assert resolved.block_severity == "high"
    assert resolved.sources["block_severity"] == CheckFieldSource(origin="group", group_id=NEAR)


def test_a_null_column_falls_through_to_the_next_group() -> None:
    rows = {
        NEAR: row(enforcement_mode="warn"),
        MID: row(block_severity="medium"),
        FAR: row(block_severity="low", missing_run_mode="failed"),
    }
    resolved = fold_check_policy("iac", CHAIN, rows, row(missing_run_mode="pending"))
    assert (resolved.enforcement_mode, resolved.block_severity, resolved.missing_run_mode) == (
        "warn",
        "medium",
        "failed",
    )
    assert resolved.sources == {
        "enforcement_mode": CheckFieldSource(origin="group", group_id=NEAR),
        "block_severity": CheckFieldSource(origin="group", group_id=MID),
        "missing_run_mode": CheckFieldSource(origin="group", group_id=FAR),
        "block_priority": CheckFieldSource(origin="default"),
    }


def test_rows_of_groups_outside_the_chain_are_ignored() -> None:
    resolved = fold_check_policy("sast", (NEAR,), {FAR: row(enforcement_mode="block")}, None)
    assert resolved.enforcement_mode == "observe"


def test_organization_value_applies_without_group_rows() -> None:
    resolved = fold_check_policy("sast", CHAIN, {}, row(enforcement_mode="block"))
    assert resolved.enforcement_mode == "block"
    assert resolved.sources["enforcement_mode"] == CheckFieldSource(origin="organization")
    assert resolved.sources["block_severity"] == CheckFieldSource(origin="default")


@pytest.mark.parametrize("check_type", CHECK_TYPE_VALUES)
def test_commit_status_mode_is_capped_except_for_sca(check_type: str) -> None:
    resolved = fold_check_policy(check_type, CHAIN, {}, row(enforcement_mode="block"))
    assert resolved.enforcement_mode == "block"
    if check_type == "sca":
        assert resolved.commit_status_enforcement_mode == "block"
        assert resolved.commit_status_observe_reason is None
    else:
        assert resolved.commit_status_enforcement_mode == "observe"
        assert resolved.commit_status_observe_reason


def test_unknown_check_type_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown check_type"):
        fold_check_policy("fuzzing", CHAIN, {}, None)
