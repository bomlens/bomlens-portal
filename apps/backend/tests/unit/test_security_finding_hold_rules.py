# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who may release a hold (contract 4.5, unit 2a-10), as a table."""

from __future__ import annotations

import uuid

import pytest

from models.security_finding_vocab import RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR
from services.security_finding_holds import (
    REFUSAL_DESIGNATOR_UNKNOWN,
    REFUSAL_KEY_HOLDER,
    REFUSAL_TARGET_RETIRER,
    KeyHolders,
    release_refusal,
)

DESIGNATOR = uuid.UUID(int=1)
MINTER = uuid.UUID(int=2)
OTHER = uuid.UUID(int=3)

KNOWN = KeyHolders(designation_found=True, designator_id=DESIGNATOR, minter_id=MINTER)
MAKER_UNKNOWN = KeyHolders(designation_found=True, designator_id=DESIGNATOR, minter_id=None)
DESIGNATOR_GONE = KeyHolders(designation_found=True, designator_id=None, minter_id=MINTER)
DESIGNATION_GONE = KeyHolders(designation_found=False, designator_id=None, minter_id=None)
RETIRER = uuid.UUID(int=4)
RETIRED = KeyHolders(
    designation_found=True, designator_id=DESIGNATOR, minter_id=MINTER, retirer_id=RETIRER
)
RETIRED_UNKNOWN = KeyHolders(
    designation_found=False, designator_id=None, minter_id=None, retirer_id=RETIRER
)


@pytest.mark.parametrize(
    ("holders", "actor", "super_admin", "expected"),
    [
        (KNOWN, OTHER, False, None),
        (KNOWN, OTHER, True, None),
        (KNOWN, DESIGNATOR, False, REFUSAL_KEY_HOLDER),
        (KNOWN, MINTER, False, REFUSAL_KEY_HOLDER),
        # A super admin is still a key holder when they are one.
        (KNOWN, DESIGNATOR, True, REFUSAL_KEY_HOLDER),
        (KNOWN, MINTER, True, REFUSAL_KEY_HOLDER),
        # A key whose maker is unknown excludes the designator only.
        (MAKER_UNKNOWN, OTHER, False, None),
        (MAKER_UNKNOWN, DESIGNATOR, False, REFUSAL_KEY_HOLDER),
        # Nobody can be shown not to be an unknown designator: a super admin
        # only, and not the key's maker.
        (DESIGNATOR_GONE, OTHER, False, REFUSAL_DESIGNATOR_UNKNOWN),
        (DESIGNATOR_GONE, OTHER, True, None),
        (DESIGNATOR_GONE, MINTER, True, REFUSAL_DESIGNATOR_UNKNOWN),
        (DESIGNATION_GONE, OTHER, False, REFUSAL_DESIGNATOR_UNKNOWN),
        (DESIGNATION_GONE, OTHER, True, None),
        # Whoever retired the scan target by hand does not release its hold,
        # a super admin included.
        (RETIRED, RETIRER, False, REFUSAL_TARGET_RETIRER),
        (RETIRED, RETIRER, True, REFUSAL_TARGET_RETIRER),
        (RETIRED, OTHER, False, None),
        (RETIRED, DESIGNATOR, False, REFUSAL_KEY_HOLDER),
        (RETIRED_UNKNOWN, RETIRER, True, REFUSAL_TARGET_RETIRER),
        (RETIRED_UNKNOWN, OTHER, True, None),
    ],
)
def test_release_refusal(
    holders: KeyHolders, actor: uuid.UUID, super_admin: bool, expected: str | None
) -> None:
    assert release_refusal(holders, actor, super_admin=super_admin) == expected


def test_a_designation_without_a_designator_is_not_known() -> None:
    assert KNOWN.designator_known
    assert not DESIGNATOR_GONE.designator_known
    assert not DESIGNATION_GONE.designator_known


def test_a_retired_target_s_release_is_left_out_of_mean_time_to_remediate() -> None:
    """It resolves at the decision, not when the fix happened."""
    assert "unit_retired_hold" in RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR
