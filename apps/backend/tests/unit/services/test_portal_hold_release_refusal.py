# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who may release a portal unit's hold, as pure rules (unit 2b-11b).

The database paths are in ``tests/integration/test_portal_hold_designator.py``;
these pin the two pure pieces they rest on: which starter a scan pins, and
what :func:`release_refusal` answers for each pinned starter.
"""

from __future__ import annotations

import re
import uuid

import pytest

from services.security_check_self_scan import (
    SCAN_STARTER_VALUES,
    STARTER_SYSTEM,
    STARTER_USER,
    starter_columns,
)
from services.security_finding_holds import (
    REFUSAL_DESIGNATOR_UNKNOWN,
    REFUSAL_KEY_HOLDER,
    REFUSAL_TARGET_RETIRER,
    KeyHolders,
    release_refusal,
)

REQUESTER = uuid.uuid4()
OTHER = uuid.uuid4()


def test_a_person_s_id_wins_over_the_system_marker() -> None:
    assert starter_columns(REQUESTER, True) == {
        "scan_starter": STARTER_USER,
        "scan_requester_id": REQUESTER,
    }


def test_the_system_marker_pins_the_system_without_a_requester() -> None:
    assert starter_columns(None, True) == {
        "scan_starter": STARTER_SYSTEM,
        "scan_requester_id": None,
    }


def test_a_scan_naming_nobody_pins_nothing() -> None:
    assert starter_columns(None, False) == {"scan_starter": None, "scan_requester_id": None}


def test_the_starter_values_match_the_database_check() -> None:
    """The vocabulary in code and the CHECK of 0113 name the same values."""
    from sqlalchemy import CheckConstraint

    from models import SecurityCheckRun

    table = SecurityCheckRun.metadata.tables["security_check_runs"]
    [check] = [
        c
        for c in table.constraints
        if isinstance(c, CheckConstraint) and c.name == "ck_security_check_runs_scan_starter"
    ]
    named = set(re.findall(r"scan_starter = '(\w+)'", str(check.sqltext)))
    assert named == set(SCAN_STARTER_VALUES)


def _portal(starter: str | None, *, retirer: uuid.UUID | None = None) -> KeyHolders:
    return KeyHolders(
        designation_found=starter is not None,
        designator_id=REQUESTER if starter == STARTER_USER else None,
        minter_id=None,
        retirer_id=retirer,
        started_by_system=starter == STARTER_SYSTEM,
    )


@pytest.mark.parametrize(
    ("starter", "actor", "super_admin", "expected"),
    [
        (STARTER_USER, REQUESTER, False, REFUSAL_KEY_HOLDER),
        (STARTER_USER, REQUESTER, True, REFUSAL_KEY_HOLDER),
        (STARTER_USER, OTHER, False, None),
        (STARTER_SYSTEM, OTHER, False, None),
        (STARTER_SYSTEM, REQUESTER, False, None),
        (None, OTHER, False, REFUSAL_DESIGNATOR_UNKNOWN),
        (None, OTHER, True, None),
    ],
)
def test_release_refusal_for_a_portal_run(
    starter: str | None, actor: uuid.UUID, super_admin: bool, expected: str | None
) -> None:
    assert release_refusal(_portal(starter), actor, super_admin=super_admin) == expected


@pytest.mark.parametrize("starter", [STARTER_USER, STARTER_SYSTEM])
def test_the_retirer_rule_still_applies_to_a_portal_hold(starter: str) -> None:
    holders = _portal(starter, retirer=OTHER)
    assert release_refusal(holders, OTHER, super_admin=False) == REFUSAL_TARGET_RETIRER
