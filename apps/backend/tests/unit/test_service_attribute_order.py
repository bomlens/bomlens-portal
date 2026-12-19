# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The order of exposure and environment values (D3-9) is the priority
model's.

``SERVICE_ATTRIBUTE_PRIORITY_RANK`` decides which service writes are
loosening changes; :func:`services.finding_priority.service_change_lowers_priority`
reads lowering off the model itself. They must agree on every change, so a
rule change in the model that moves the order fails here instead of letting
a lowering write through unapproved.
"""

from __future__ import annotations

import pytest

from models.security_finding_vocab import (
    PRIORITY_ENVIRONMENT_VALUES,
    PRIORITY_EXPOSURE_VALUES,
    SERVICE_ATTRIBUTE_PRIORITY_RANK,
)
from services.finding_priority import (
    SERVICE_CONTEXT_VALUES,
    service_change_lowers_priority,
    service_set_change_lowers_priority,
)
from services.service_attribute_changes import (
    ATTRIBUTES,
    LOWER,
    RAISE,
    SAME,
    direction,
)

_CHANGES = [
    (attribute, old, new)
    for attribute, values in SERVICE_CONTEXT_VALUES.items()
    for old in values
    for new in values
]


def test_the_order_ranks_exactly_the_values_priority_reads() -> None:
    assert set(SERVICE_ATTRIBUTE_PRIORITY_RANK) == set(SERVICE_CONTEXT_VALUES)
    assert set(SERVICE_ATTRIBUTE_PRIORITY_RANK["exposure"]) == set(PRIORITY_EXPOSURE_VALUES)
    assert set(SERVICE_ATTRIBUTE_PRIORITY_RANK["environment"]) == set(PRIORITY_ENVIRONMENT_VALUES)
    assert set(ATTRIBUTES) == set(SERVICE_CONTEXT_VALUES)


@pytest.mark.parametrize(("attribute", "old", "new"), _CHANGES)
def test_the_order_agrees_with_the_priority_model(attribute: str, old: str, new: str) -> None:
    moved = direction(attribute, old, new)
    assert (moved == LOWER) is service_change_lowers_priority(attribute, old, new)
    assert (moved == RAISE) is service_change_lowers_priority(attribute, new, old)


def test_the_d3_9_examples() -> None:
    assert direction("exposure", "internet", "internal") == LOWER
    assert direction("exposure", "unknown", "internal") == LOWER
    assert direction("exposure", "internal", "internet") == RAISE
    assert direction("exposure", "internet", "unknown") == SAME
    assert direction("environment", "production", "non_production") == LOWER
    assert direction("environment", "non_production", "unknown") == RAISE
    assert direction("environment", "unknown", "production") == SAME


def test_an_unknown_value_is_refused() -> None:
    with pytest.raises(ValueError):
        direction("exposure", "internet", "public")
    with pytest.raises(ValueError):
        direction("environment", "staging", "production")
    with pytest.raises(KeyError):
        direction("data_classification", "public", "internal")


HIGH = ("internet", "production")
LOW = ("internal", "non_production")
HALF = ("internal", "production")


@pytest.mark.parametrize(
    ("before", "after", "lowers"),
    [
        ([], [LOW], True),
        ([], [HIGH], False),
        ([], [HALF], False),
        ([HIGH], [], False),
        ([LOW], [], False),
        ([HIGH, LOW], [LOW], True),
        ([HIGH, LOW], [HIGH], False),
        ([LOW], [HIGH, LOW], False),
        ([HALF], [LOW], True),
        ([LOW], [LOW], False),
        ([HIGH], [HALF], False),
    ],
)
def test_a_change_of_services_lowers_when_the_most_urgent_tier_drops(
    before: list[tuple[str, str]], after: list[tuple[str, str]], lowers: bool
) -> None:
    """No service reads as the stored tier (both unknown); several read as
    the most urgent of them."""
    assert service_set_change_lowers_priority(before, after) is lowers


def test_a_change_of_services_refuses_an_unknown_value() -> None:
    with pytest.raises(ValueError):
        service_set_change_lowers_priority([("public", "production")], [])
    with pytest.raises(ValueError):
        service_set_change_lowers_priority([], [("internal", "staging")])
