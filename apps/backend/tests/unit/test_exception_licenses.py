# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What an exception can be for when a license expression is forbidden."""

from __future__ import annotations

from itertools import combinations
from typing import Any

import pytest

from services.license_expression import license_ids
from services.license_policy_service import AppliedPolicy
from services.policy_gate import exception_licenses, forbidden_pairs


def _policy(*excepted: str, has_policy: bool = True, **values: Any) -> AppliedPolicy:
    given: dict[str, Any] = {
        "id": None,
        "has_policy": has_policy,
        "category_overrides": {},
        "license_exceptions": [{"spdx_id": name} for name in excepted],
        "malicious_exceptions": [],
        "unknown_license_category": "conditional",
        "compound_operator_strategy": {},
    }
    return AppliedPolicy(**{**given, **values})


GPL2, GPL3, AGPL = "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"
STRICT_OR = {"compound_operator_strategy": {"OR": "most_restrictive"}}


@pytest.mark.parametrize(
    ("expression", "values", "names", "sufficient"),
    [
        (GPL2, {}, (GPL2,), (GPL2,)),
        # It is judged without looking for an exception.
        ("Some License 2", {}, (), ()),
        (f"{GPL2} AND MIT", {}, (GPL2,), (GPL2,)),
        (f"{GPL2} AND {AGPL}", {}, (GPL2, AGPL), ()),
        (f"{GPL2} OR {AGPL}", {}, (GPL2, AGPL), (GPL2, AGPL)),
        (f"{GPL2} OR {AGPL}", STRICT_OR, (GPL2, AGPL), ()),
        (f"({GPL2} OR {AGPL}) AND {GPL3}", {}, (GPL2, AGPL, GPL3), ()),
        (f"({GPL2} AND {AGPL}) OR {GPL3}", {}, (GPL2, AGPL, GPL3), (GPL3,)),
        # The choice is allowed, so its forbidden side needs nothing.
        (f"({GPL2} OR MIT) AND {AGPL}", {}, (AGPL,), (AGPL,)),
        (f"{GPL2} AND ({GPL2} OR {AGPL})", {}, (GPL2, AGPL), (GPL2,)),
        (f"{GPL2} WITH Classpath-exception-2.0", {}, (GPL2,), (GPL2,)),
    ],
)
@pytest.mark.parametrize("has_policy", [True, False])
def test_the_names_that_make_it_forbidden(
    expression: str,
    values: dict[str, Any],
    names: tuple[str, ...],
    sufficient: tuple[str, ...],
    has_policy: bool,
) -> None:
    found = exception_licenses(expression, "forbidden", _policy(has_policy=has_policy, **values))
    assert found == (names, sufficient)


def test_a_part_the_catalog_does_not_know_counts_as_it_is_stored() -> None:
    expression = f"{GPL2} AND LicenseRef-other"
    assert exception_licenses(expression, "forbidden", None) == (
        (GPL2, "LicenseRef-other"),
        (),
    )
    # Under a policy the unknown one has the category the policy gives it.
    assert exception_licenses(expression, "forbidden", _policy()) == ((GPL2,), (GPL2,))


def test_each_part_counts_where_the_catalog_does_not_explain_the_category() -> None:
    assert exception_licenses("MIT AND ISC", "forbidden", None) == (("MIT", "ISC"), ())
    assert exception_licenses("MIT WITH Some-exception", "forbidden", None).names == (
        "MIT",
        "Some-exception",
    )


def test_nothing_is_named_where_the_policy_does_not_forbid_it() -> None:
    policy = _policy(category_overrides={GPL2: "conditional"})
    assert exception_licenses(f"{GPL2} AND MIT", "forbidden", policy).names == ()


def test_a_name_that_has_an_exception_stays() -> None:
    assert exception_licenses(f"{GPL2} AND {AGPL}", "forbidden", _policy(GPL2)).names == (
        GPL2,
        AGPL,
    )


NAMES = (GPL2, AGPL, "MIT", "LicenseRef-x")
SHAPES = (
    "{} AND {}", "{} OR {}", "{} WITH {}", "({} OR {}) AND {}", "({} AND {}) OR {}",
    "{} WITH {} AND {}", "({} OR {}) AND ({} OR {})",
)  # fmt: skip


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("strategy", [{}, STRICT_OR])
@pytest.mark.parametrize("has_policy", [True, False])
@pytest.mark.parametrize("unknown", ["conditional", "forbidden"])
def test_the_gate_agrees(
    shape: str, strategy: dict[str, Any], has_policy: bool, unknown: str
) -> None:
    """Exceptions for the names release the expression, and one alone exactly
    where the answer says so."""
    size = shape.count("{}")
    values = {**strategy, "has_policy": has_policy, "unknown_license_category": unknown}

    def forbidden(expression: str, *excepted: str) -> bool:
        pair = (expression, "pkg:npm/a@1")
        return bool(
            forbidden_pairs([pair], _policy(*excepted, **values), {expression: "forbidden"})
        )

    checked = 0
    for start in range(len(NAMES)):
        for step in range(1, len(NAMES)):
            given = [NAMES[(start + step * i) % len(NAMES)] for i in range(size)]
            expression = shape.format(*given)
            found = exception_licenses(expression, "forbidden", _policy(**values))
            if not found.names:
                assert not forbidden(expression)
                continue
            checked += 1
            assert not forbidden(expression, *found.names), expression
            alone = tuple(n for n in found.names if not forbidden(expression, n))
            assert found.sufficient == alone, expression
            # No set of the other names releases it.
            others = [n for n in license_ids(expression) if n not in found.names]
            for count in range(len(others) + 1):
                for some in combinations(others, count):
                    assert forbidden(expression, *some), (expression, some)
    assert checked
