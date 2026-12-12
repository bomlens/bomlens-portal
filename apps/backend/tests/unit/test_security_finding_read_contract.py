# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The findings read API's query and response vocabularies are copies of the
stored ones (hardening rule 2): each Literal is held to its tuple."""

from __future__ import annotations

from typing import get_args

from models.scan import VULN_FINDING_STATUS_VALUES, VULN_SEVERITY_VALUES
from models.security_check_vocab import FINGERPRINT_BASIS_VALUES
from models.security_finding_vocab import (
    FINDING_STATUS_VALUES,
    HOLD_REASON_VALUES,
    TARGET_STATE_VALUES,
)
from schemas.security_finding_read import (
    FindingStatus,
    FindingStatusFilter,
    FindingUnitState,
    FingerprintBasis,
    HoldReason,
    Severity,
)
from services import security_finding_read_service as reads


def test_status_literals_match_the_stored_vocabulary() -> None:
    assert get_args(FindingStatus) == FINDING_STATUS_VALUES == VULN_FINDING_STATUS_VALUES
    assert get_args(FindingStatusFilter) == (*FINDING_STATUS_VALUES, "none")


def test_severity_basis_and_hold_literals_match() -> None:
    assert get_args(Severity) == VULN_SEVERITY_VALUES
    assert get_args(FingerprintBasis) == FINGERPRINT_BASIS_VALUES
    assert get_args(HoldReason) == HOLD_REASON_VALUES


def test_unit_state_literal_matches_the_target_states() -> None:
    annotation = FindingUnitState.model_fields["state"].annotation
    assert get_args(annotation) == TARGET_STATE_VALUES


def test_severity_rank_orders_worst_first_and_covers_every_severity() -> None:
    rank = reads._SEVERITY_RANK
    assert set(rank) == set(VULN_SEVERITY_VALUES)
    assert sorted(rank, key=rank.__getitem__, reverse=True) == list(VULN_SEVERITY_VALUES)
    assert min(rank.values()) > 0, "0 is the CASE fallback and must rank below every value"
