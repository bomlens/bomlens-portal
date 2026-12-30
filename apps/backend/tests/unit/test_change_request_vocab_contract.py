# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The change request vocabularies agree wherever they are written (rule 2).

A target kind, a classification and a state each live in the model tuple,
the frozen CHECK literals of the newest migration that wrote that CHECK
(0122, and 0157 for the target kind), the model's CHECK, and the API's
``Literal``. A kind added to one and not the others is a request the API
promises and the database refuses, or the other way round. The live CHECKs
are compared in ``tests/integration/test_change_requests.py``.

The strictness side: every policy field in ``services.policy_strictness``
belongs to exactly one field-valued target kind, so a request on any field can
be classified, and no kind names a field the strictness table has no order
for. There is no frontend mirror yet (the screen is unit 4-16).
"""

from __future__ import annotations

import importlib.util
import re
import typing
from pathlib import Path
from types import ModuleType
from typing import cast

import pytest
from sqlalchemy import CheckConstraint, Table

from models.change_request import (
    CHANGE_REQUEST_CLASSIFICATIONS,
    CHANGE_REQUEST_STATES,
    CHANGE_REQUEST_TARGET_KINDS,
    ChangeRequest,
)
from schemas.change_request import (
    ChangeRequestClassification,
    ChangeRequestState,
    ChangeRequestTargetKind,
)
from services.change_request_service import FIELDS_BY_KIND, MESSAGE_KEYS, classify
from services.policy_strictness import STRICTNESS

_VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"
#: Oldest first: a later migration's literals replace an earlier one's.
_MIGRATIONS = (
    "0122_change_requests.py",
    "0129_change_requests_service_link.py",
    "0157_source_match_registration.py",
)

EXPECTED: dict[str, tuple[str, ...]] = {
    "ck_change_requests_target_kind": CHANGE_REQUEST_TARGET_KINDS,
    "ck_change_requests_classification": CHANGE_REQUEST_CLASSIFICATIONS,
    "ck_change_requests_state": CHANGE_REQUEST_STATES,
}

LITERALS: dict[str, object] = {
    "ck_change_requests_target_kind": ChangeRequestTargetKind,
    "ck_change_requests_classification": ChangeRequestClassification,
    "ck_change_requests_state": ChangeRequestState,
}


def _load(filename: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"cr_{filename[:4]}", _VERSIONS / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def frozen() -> dict[str, tuple[str, ...]]:
    """Each CHECK's literals as the newest migration that wrote it froze them."""
    checks: dict[str, tuple[str, ...]] = {}
    for filename in _MIGRATIONS:
        checks.update(_load(filename)._VOCAB_CHECKS)
    return checks


def test_the_migrations_name_every_vocabulary_check(frozen: dict[str, tuple[str, ...]]) -> None:
    assert set(frozen) == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_migration_literals_equal_the_model(frozen: dict[str, tuple[str, ...]], name: str) -> None:
    assert frozen[name] == EXPECTED[name]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_model_check_lists_the_model_values(name: str) -> None:
    table = cast(Table, ChangeRequest.__table__)
    checks = {c.name: str(c.sqltext) for c in table.constraints if isinstance(c, CheckConstraint)}
    assert set(re.findall(r"'([a-z_]+)'", checks[name])) == set(EXPECTED[name])


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_the_api_literal_equals_the_model(name: str) -> None:
    assert set(typing.get_args(LITERALS[name])) == set(EXPECTED[name])


def test_every_strictness_field_belongs_to_exactly_one_kind() -> None:
    owners: dict[str, list[str]] = {}
    for kind, fields in FIELDS_BY_KIND.items():
        for field in fields:
            owners.setdefault(field, []).append(kind)
    assert set(owners) == set(STRICTNESS)
    assert all(len(kinds) == 1 for kinds in owners.values()), owners


def test_field_kinds_are_target_kinds() -> None:
    assert set(FIELDS_BY_KIND) <= set(CHANGE_REQUEST_TARGET_KINDS)


def test_the_notification_keys_cover_every_state_that_notifies() -> None:
    assert set(MESSAGE_KEYS) == {"applied", "rejected", "expired"}
    assert set(MESSAGE_KEYS) <= set(CHANGE_REQUEST_STATES)


@pytest.mark.parametrize(
    ("kind", "changes", "expected"),
    [
        ("gate_policy", {"epss_threshold": (0.5, 0.9)}, "loosening"),
        ("gate_policy", {"epss_threshold": (0.9, 0.5)}, "other"),
        (
            "gate_policy",
            {"malicious_blocks": (True, True), "epss_threshold": (0.5, None)},
            "loosening",
        ),
        ("check_policy", {"enforcement_mode": ("block", "observe")}, "loosening"),
        ("check_policy", {"enforcement_mode": ("observe", "block")}, "other"),
        ("org_setting", {"policy_change_approval": ("loosening_only", "off")}, "loosening"),
        ("org_setting", {"gate_policy_floor": (False, True)}, "other"),
        ("org_setting", {"gate_reflects_exceptions": (False, True)}, "loosening"),
        ("org_setting", {"gate_reflects_exceptions": (True, False)}, "other"),
        ("not_applicable", {}, "loosening"),
        ("baseline_key", {}, "loosening"),
        ("service_attribute", {}, "loosening"),
    ],
)
def test_classify_follows_the_strictness_order(
    kind: str, changes: dict[str, tuple[object, object]], expected: str
) -> None:
    assert classify(kind, changes) == expected


def test_classify_refuses_a_field_of_another_kind() -> None:
    with pytest.raises(ValueError, match="not a field of gate_policy"):
        classify("gate_policy", {"enforcement_mode": ("block", "observe")})


def test_classify_refuses_an_unknown_kind() -> None:
    with pytest.raises(ValueError, match="unknown change request target kind"):
        classify("policy", {})
