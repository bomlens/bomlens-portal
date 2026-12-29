# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Which of two policy values enforces more, per policy field.

Two later features need the same answer and must not each invent it. Folding
an organization floor into a group's policy keeps the stricter of the two
values, and a policy write that makes enforcement weaker goes to a change
request instead of applying at once. If those two disagreed about which
direction is "weaker", a change could slip under the floor without a request,
or be held for approval while the floor already allowed it. So the order for
every field lives in one table here, and both features call ``stricter`` and
``loosens``.

The functions compare EFFECTIVE values, never stored ones. A NULL column in a
policy row means "not decided here, inherit", and that is not a value with a
place in any order: a group row with NULL for a field is exactly as strict as
whatever it inherits. Callers resolve the inheritance first (the resolver plus
the deployment fallback in ``policy_gate``) and then compare. The two fields
whose effective value can still be ``None`` are ``epss_threshold`` and
``block_priority``, where ``None`` is a real setting (the condition is off),
and it sorts as the loosest value. Passing any other field ``None`` raises,
because that would be a caller comparing an unresolved row.

The per-gate policy resolver (``services.security_check_policy``, stage
4-04) folds by ``stricter``; the change request work will call ``loosens``.
"""

from __future__ import annotations

import math
from collections.abc import Collection, Mapping
from dataclasses import dataclass

from models.scan import VULN_SEVERITY_VALUES
from models.security_check_vocab import CHECK_POLICY_BLOCK_PRIORITY_VALUES


class UnknownPolicyValue(ValueError):
    """A value outside the field's domain, which has no place in the order."""


@dataclass(frozen=True)
class RankedOrder:
    """A finite domain listed from loosest to strictest.

    With ``nullable`` set, ``None`` is a real setting (the condition is off)
    and ranks below every listed value, as ``epss_threshold``'s ``None`` does.
    """

    loosest_first: tuple[object, ...]
    nullable: bool = False

    def rank(self, field: str, value: object) -> int:
        if value is None and self.nullable:
            return -1
        # ``index`` compares with ``==``, so 1 would match True; booleans and
        # strings never share a domain here, but the type check keeps a stray
        # integer from passing as a boolean anyway.
        for position, candidate in enumerate(self.loosest_first):
            if type(candidate) is type(value) and candidate == value:
                return position
        raise UnknownPolicyValue(f"{value!r} is not a value of {field}")


@dataclass(frozen=True)
class ThresholdOrder:
    """A number where a lower value blocks more; ``None`` means the condition is off."""

    low: float
    high: float

    def check(self, field: str, value: object) -> float | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise UnknownPolicyValue(f"{value!r} is not a value of {field}")
        number = float(value)
        if math.isnan(number) or not self.low <= number <= self.high:
            raise UnknownPolicyValue(f"{value!r} is outside the range of {field}")
        return number


@dataclass(frozen=True)
class SupersetOrder:
    """A set of names where naming more enforces more."""

    def check(self, field: str, value: object) -> frozenset[str]:
        if isinstance(value, str) or not isinstance(value, Collection):
            raise UnknownPolicyValue(f"{value!r} is not a value of {field}")
        if not all(isinstance(item, str) for item in value):
            raise UnknownPolicyValue(f"{value!r} is not a value of {field}")
        return frozenset(value)


Order = RankedOrder | ThresholdOrder | SupersetOrder


#: The columns of ``gate_policies`` that are policy, as opposed to identity and
#: bookkeeping. A test introspects the model, so a new column must be put
#: either here (with an order below) or in the non-policy list of that test.
GATE_POLICY_FIELDS: frozenset[str] = frozenset(
    {
        "epss_threshold",
        "reachable_critical_only",
        "malicious_blocks",
        "approval_required_statuses",
    }
)

#: ``security_check_policies`` columns (stage 4-04, migration 0121). Their
#: CHECK vocabularies equal these domains (``test_security_check_policy_contract``).
SECURITY_CHECK_POLICY_FIELDS: frozenset[str] = frozenset(
    {"block_severity", "enforcement_mode", "missing_run_mode", "block_priority"}
)

#: Organization settings whose weakening goes through a change request.
ORGANIZATION_SETTING_FIELDS: frozenset[str] = frozenset(
    {"policy_change_approval", "gate_policy_floor", "gate_reflects_exceptions"}
)

#: Severities a gate can block at, loosest first: a gate blocks findings at or
#: above the chosen severity, so ``critical`` blocks the fewest and ``info`` the
#: most. The finding scale is already listed most severe first. ``unknown`` has no place
#: on the scale, so it is not a threshold one can choose.
BLOCK_SEVERITY_LOOSEST_FIRST: tuple[str, ...] = tuple(
    s for s in VULN_SEVERITY_VALUES if s != "unknown"
)

STRICTNESS: Mapping[str, Order] = {
    # A finding blocks when its EPSS score is at or above the threshold, so a
    # lower threshold blocks more. ``None`` turns the condition off and is
    # looser than any number.
    "epss_threshold": ThresholdOrder(low=0.0, high=1.0),
    # True counts only criticals an analyser proved reachable, which can only
    # shrink the blocking set. False is stricter.
    "reachable_critical_only": RankedOrder((True, False)),
    # True lets a flagged malicious package block the build. True is stricter.
    "malicious_blocks": RankedOrder((False, True)),
    # Statuses one person may not reach alone. Naming more statuses puts more
    # decisions behind a second person; the resolver already unions this field
    # down the group chain for the same reason.
    "approval_required_statuses": SupersetOrder(),
    "block_severity": RankedOrder(BLOCK_SEVERITY_LOOSEST_FIRST),
    # observe records the verdict, warn adds a note, block fails the status.
    "enforcement_mode": RankedOrder(("observe", "warn", "block")),
    # What a gate reports when the run it needs is missing. Both values hold a
    # required status back; failed is final while pending can still turn into
    # success. There is deliberately no "pass": a missing run never passes.
    "missing_run_mode": RankedOrder(("pending", "failed")),
    # The stored finding priority at or above which a finding also counts
    # (unit 4-23): ``urgent`` blocks the fewest, ``low`` the most. ``None``
    # (no priority threshold) is a real effective value and the loosest.
    "block_priority": RankedOrder(CHECK_POLICY_BLOCK_PRIORITY_VALUES, nullable=True),
    "policy_change_approval": RankedOrder(("off", "loosening_only", "all")),
    "gate_policy_floor": RankedOrder((False, True)),
    # True lets an approved exception take a critical finding out of the build
    # gate's count, which can only shrink the blocking set. False is stricter.
    "gate_reflects_exceptions": RankedOrder((True, False)),
}


def _order(field: str) -> Order:
    try:
        return STRICTNESS[field]
    except KeyError:
        raise KeyError(f"no strictness order for policy field {field!r}") from None


def _not_none(field: str, value: object) -> None:
    if value is None:
        raise UnknownPolicyValue(f"{field} is None; resolve the inherited value before comparing")


def stricter(field: str, a: object, b: object) -> object:
    """The value of ``a`` and ``b`` that enforces more.

    For a set field the answer is the union, which is at least as strict as
    both even when neither contains the other. Equal strictness returns ``a``.
    """
    order = _order(field)
    if isinstance(order, ThresholdOrder):
        first, second = order.check(field, a), order.check(field, b)
        if first is None:
            return b if second is not None else a
        if second is None:
            return a
        return b if second < first else a
    if isinstance(order, SupersetOrder):
        return order.check(field, a) | order.check(field, b)
    if not order.nullable:
        _not_none(field, a)
        _not_none(field, b)
    return b if order.rank(field, b) > order.rank(field, a) else a


def loosens(field: str, before: object, after: object) -> bool:
    """Whether changing ``before`` to ``after`` enforces less anywhere.

    For a set field, removing any name loosens even if other names are added
    at the same time, because the removed decision no longer needs a second
    person.
    """
    order = _order(field)
    if isinstance(order, ThresholdOrder):
        old, new = order.check(field, before), order.check(field, after)
        if new is None:
            return old is not None
        if old is None:
            return False
        return new > old
    if isinstance(order, SupersetOrder):
        return not order.check(field, after) >= order.check(field, before)
    if not order.nullable:
        _not_none(field, before)
        _not_none(field, after)
    return order.rank(field, after) < order.rank(field, before)


__all__ = [
    "BLOCK_SEVERITY_LOOSEST_FIRST",
    "GATE_POLICY_FIELDS",
    "ORGANIZATION_SETTING_FIELDS",
    "SECURITY_CHECK_POLICY_FIELDS",
    "STRICTNESS",
    "UnknownPolicyValue",
    "loosens",
    "stricter",
]
