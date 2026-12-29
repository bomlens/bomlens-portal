# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The strictness order every policy field is folded and compared by.

The expected orders below are written out by hand rather than read from the
module, so a test compares the module against an independent statement of
intent: an implementation that reversed a field would otherwise agree with
itself. ``test_reversing_each_order_is_caught`` keeps that property checked by
reversing each field in turn and asserting the semantic check notices.
"""

from __future__ import annotations

import dataclasses
import itertools
from collections.abc import Callable, Iterator

import pytest
from sqlalchemy import inspect as sa_inspect

from models.gate_policy import GatePolicy
from schemas.gate_policy import APPROVABLE_STATUSES
from services import policy_strictness as ps
from services.gate_policy_service import ResolvedGatePolicy

#: ``gate_policies`` columns that identify or record a row rather than say what
#: the gate enforces. A new column must land in this set or in the module's
#: ``GATE_POLICY_FIELDS`` with an order, or the parity test fails.
NON_POLICY_GATE_COLUMNS = frozenset(
    {"id", "organization_id", "group_id", "name", "created_by_user_id", "created_at", "updated_at"}
)

#: Loosest first, written independently of the module.
EXPECTED_RANKED: dict[str, tuple[object, ...]] = {
    "reachable_critical_only": (True, False),
    "malicious_blocks": (False, True),
    "block_severity": ("critical", "high", "medium", "low", "info"),
    "enforcement_mode": ("observe", "warn", "block"),
    "missing_run_mode": ("pending", "failed"),
    "policy_change_approval": ("off", "loosening_only", "all"),
    "gate_policy_floor": (False, True),
    "gate_reflects_exceptions": (True, False),
}

#: Loosest first, where ``None`` (no threshold) is a real value and the
#: loosest (unit 4-23).
EXPECTED_NULLABLE_RANKED: dict[str, tuple[object, ...]] = {
    "block_priority": (None, "urgent", "high", "medium", "low"),
}

#: Fields whose effective value may be ``None``.
NONE_ALLOWED = frozenset({"epss_threshold", *EXPECTED_NULLABLE_RANKED})

#: Loosest first; ``None`` (condition off) is loosest.
EPSS_SAMPLES: tuple[float | None, ...] = (None, 1.0, 0.9, 0.5, 0.1, 0.0)


def _subsets(names: frozenset[str]) -> list[frozenset[str]]:
    ordered = sorted(names)
    return [
        frozenset(combo)
        for size in range(len(ordered) + 1)
        for combo in itertools.combinations(ordered, size)
    ]


STATUS_SUBSETS = _subsets(APPROVABLE_STATUSES)


def _domain(field: str) -> list[object]:
    if field in EXPECTED_RANKED:
        return list(EXPECTED_RANKED[field])
    if field in EXPECTED_NULLABLE_RANKED:
        return list(EXPECTED_NULLABLE_RANKED[field])
    if field == "epss_threshold":
        return list(EPSS_SAMPLES)
    if field == "approval_required_statuses":
        return list(STATUS_SUBSETS)
    raise AssertionError(f"no test domain for {field}")


def _expected_loosens(field: str, before: object, after: object) -> bool:
    """The intended answer, computed without the module."""
    if field in EXPECTED_RANKED or field in EXPECTED_NULLABLE_RANKED:
        order = EXPECTED_RANKED.get(field) or EXPECTED_NULLABLE_RANKED[field]
        return order.index(after) < order.index(before)
    if field == "epss_threshold":
        return EPSS_SAMPLES.index(after) < EPSS_SAMPLES.index(before)  # type: ignore[arg-type]
    assert field == "approval_required_statuses"
    return not frozenset(after) >= frozenset(before)  # type: ignore[call-overload]


def _expected_stricter(field: str, a: object, b: object) -> object:
    if field == "approval_required_statuses":
        return frozenset(a) | frozenset(b)  # type: ignore[call-overload]
    return a if not _expected_loosens(field, b, a) else b


def _pairs(field: str) -> Iterator[tuple[object, object]]:
    domain = _domain(field)
    return itertools.product(domain, domain)


def _semantics_violations(field: str) -> list[tuple[object, object]]:
    """Pairs where the module disagrees with the hand-written order."""
    bad = []
    for a, b in _pairs(field):
        if ps.loosens(field, a, b) != _expected_loosens(field, a, b):
            bad.append((a, b))
        elif ps.stricter(field, a, b) != _expected_stricter(field, a, b):
            bad.append((a, b))
    return bad


ALL_FIELDS = sorted(ps.STRICTNESS)


# ---------------------------------------------------------------------------
# Parity (hardening rule 2)
# ---------------------------------------------------------------------------


def test_gate_policy_fields_match_model_columns() -> None:
    columns = {attr.key for attr in sa_inspect(GatePolicy).column_attrs}
    assert NON_POLICY_GATE_COLUMNS <= columns, "a non-policy column was renamed or dropped"
    assert columns - NON_POLICY_GATE_COLUMNS == ps.GATE_POLICY_FIELDS


def test_gate_policy_fields_match_resolver_fields() -> None:
    resolved = {f.name for f in dataclasses.fields(ResolvedGatePolicy)} - {"sources", "chain"}
    assert resolved == ps.GATE_POLICY_FIELDS


def test_strictness_table_covers_exactly_the_declared_fields() -> None:
    declared = (
        ps.GATE_POLICY_FIELDS | ps.SECURITY_CHECK_POLICY_FIELDS | ps.ORGANIZATION_SETTING_FIELDS
    )
    assert set(ps.STRICTNESS) == declared
    assert ps.SECURITY_CHECK_POLICY_FIELDS == {
        "block_severity",
        "enforcement_mode",
        "missing_run_mode",
        "block_priority",
    }
    assert ps.ORGANIZATION_SETTING_FIELDS == {
        "policy_change_approval",
        "gate_policy_floor",
        "gate_reflects_exceptions",
    }
    # The three surfaces do not share a name, so a flat key is unambiguous.
    assert not ps.GATE_POLICY_FIELDS & ps.SECURITY_CHECK_POLICY_FIELDS
    assert not ps.GATE_POLICY_FIELDS & ps.ORGANIZATION_SETTING_FIELDS
    assert not ps.SECURITY_CHECK_POLICY_FIELDS & ps.ORGANIZATION_SETTING_FIELDS


def test_every_field_has_a_test_domain() -> None:
    for field in ALL_FIELDS:
        assert _domain(field)


def test_ranked_domains_match_the_module_exactly() -> None:
    for field, expected in EXPECTED_RANKED.items():
        order = ps.STRICTNESS[field]
        assert isinstance(order, ps.RankedOrder)
        assert set(order.loosest_first) == set(expected), field


def test_nullable_domains_match_the_module_exactly() -> None:
    for field, expected in EXPECTED_NULLABLE_RANKED.items():
        order = ps.STRICTNESS[field]
        assert isinstance(order, ps.RankedOrder) and order.nullable, field
        assert (None, *order.loosest_first) == expected, field


def test_block_severity_is_the_finding_scale_without_unknown() -> None:
    from models.scan import VULN_SEVERITY_VALUES

    assert set(ps.BLOCK_SEVERITY_LOOSEST_FIRST) == set(VULN_SEVERITY_VALUES) - {"unknown"}


# ---------------------------------------------------------------------------
# Semantics per field
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", ALL_FIELDS)
def test_order_matches_intent(field: str) -> None:
    assert _semantics_violations(field) == []


@pytest.mark.parametrize("field", ALL_FIELDS)
def test_reversing_each_order_is_caught(field: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Hardening rule 7: the check above must fail when the order is flipped."""
    order = ps.STRICTNESS[field]
    if isinstance(order, ps.RankedOrder):
        # ``None`` stays the loosest of a nullable order; the listed values flip.
        flipped: ps.Order = dataclasses.replace(
            order, loosest_first=tuple(reversed(order.loosest_first))
        )
        monkeypatch.setitem(ps.STRICTNESS, field, flipped)  # type: ignore[arg-type]
    elif isinstance(order, ps.ThresholdOrder):
        real_loosens, real_stricter = ps.loosens, ps.stricter

        def flip_loosens(f: str, before: object, after: object) -> bool:
            return real_loosens(f, after, before) if f == field else real_loosens(f, before, after)

        def flip_stricter(f: str, a: object, b: object) -> object:
            if f != field:
                return real_stricter(f, a, b)
            return a if real_stricter(f, a, b) == b else b

        monkeypatch.setattr(ps, "loosens", flip_loosens)
        monkeypatch.setattr(ps, "stricter", flip_stricter)
    else:
        real_loosens = ps.loosens

        def subset_loosens(f: str, before: object, after: object) -> bool:
            return real_loosens(f, after, before) if f == field else real_loosens(f, before, after)

        monkeypatch.setattr(ps, "loosens", subset_loosens)
    assert _semantics_violations(field), f"reversing {field} went unnoticed"


@pytest.mark.parametrize("field", ALL_FIELDS)
def test_loosens_is_the_negation_of_not_loosening(field: str) -> None:
    """``loosens`` is True exactly when the stricter of the pair is not ``after``."""
    for before, after in _pairs(field):
        result = ps.stricter(field, before, after)
        if field == "approval_required_statuses":
            after_holds = result == frozenset(after)  # type: ignore[call-overload]
        else:
            after_holds = result == after
        assert ps.loosens(field, before, after) is (not after_holds), (field, before, after)


@pytest.mark.parametrize("field", ALL_FIELDS)
def test_stricter_is_a_floor_for_both_inputs(field: str) -> None:
    """Folding a floor in never loosens either side, and order of arguments does not matter."""
    for a, b in _pairs(field):
        folded = ps.stricter(field, a, b)
        assert not ps.loosens(field, a, folded), (field, a, b)
        assert not ps.loosens(field, b, folded), (field, a, b)
        assert ps.stricter(field, b, a) == folded or not ps.loosens(
            field, folded, ps.stricter(field, b, a)
        )


@pytest.mark.parametrize("field", ALL_FIELDS)
def test_no_change_never_loosens(field: str) -> None:
    for value in _domain(field):
        assert ps.loosens(field, value, value) is False


def test_set_field_swap_counts_as_loosening() -> None:
    assert ps.loosens("approval_required_statuses", ["fixed"], ["suppressed"]) is True
    assert ps.stricter("approval_required_statuses", ["fixed"], ["suppressed"]) == {
        "fixed",
        "suppressed",
    }
    assert ps.loosens("approval_required_statuses", [], ["fixed"]) is False


def test_epss_between_samples() -> None:
    assert ps.stricter("epss_threshold", 0.3, 0.25) == 0.25
    assert ps.loosens("epss_threshold", 0.25, 0.3) is True
    assert ps.loosens("epss_threshold", 0.3, None) is True
    assert ps.loosens("epss_threshold", None, 0.99) is False
    assert ps.stricter("epss_threshold", None, None) is None
    assert ps.stricter("epss_threshold", 1, None) == 1


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", [f for f in ALL_FIELDS if f not in NONE_ALLOWED])
def test_none_is_refused_outside_epss(field: str) -> None:
    value = _domain(field)[0]
    for call in (ps.stricter, ps.loosens):
        with pytest.raises(ps.UnknownPolicyValue, match="resolve the inherited value|not a value"):
            call(field, None, value)
        with pytest.raises(ps.UnknownPolicyValue, match="resolve the inherited value|not a value"):
            call(field, value, None)


Call = Callable[[str, object, object], object]


@pytest.mark.parametrize("call", [ps.stricter, ps.loosens])
@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("enforcement_mode", "enforce"),
        ("block_severity", "unknown"),
        ("missing_run_mode", "pass"),
        ("block_priority", "critical"),
        ("block_priority", "Urgent"),
        ("block_priority", 0),
        ("policy_change_approval", "loosening"),
        # 1 == True in Python; the order must not accept an int as a boolean.
        ("malicious_blocks", 1),
        ("gate_policy_floor", "on"),
        ("gate_reflects_exceptions", "on"),
        ("epss_threshold", 1.5),
        ("epss_threshold", -0.1),
        ("epss_threshold", float("nan")),
        ("epss_threshold", True),
        ("epss_threshold", "0.5"),
        ("approval_required_statuses", "fixed"),
        ("approval_required_statuses", [1]),
        ("approval_required_statuses", 3),
    ],
)
def test_values_outside_the_domain_are_refused(call: Call, field: str, bad: object) -> None:
    good = _domain(field)[-1]
    with pytest.raises(ps.UnknownPolicyValue):
        call(field, bad, good)
    with pytest.raises(ps.UnknownPolicyValue):
        call(field, good, bad)


@pytest.mark.parametrize("call", [ps.stricter, ps.loosens])
def test_unknown_field_is_refused(call: Call) -> None:
    with pytest.raises(KeyError, match="no strictness order"):
        call("name", "a", "b")
