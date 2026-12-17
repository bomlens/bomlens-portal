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
    OBSERVED_BY_VALUES,
    TARGET_STATE_VALUES,
)
from schemas.security_finding_read import (
    FindingStatus,
    FindingStatusFilter,
    FindingUnitState,
    FingerprintBasis,
    HoldReason,
    ObservedBy,
    SecurityFindingItem,
    Severity,
)
from services import security_finding_read_service as reads
from services.due_date import DUE_SOURCE_VALUES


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


def test_source_and_deadline_literals_match() -> None:
    """Unit 2b-16: the source filter, the item's ``observed_by`` and its
    ``due_source`` are copies of the stored and computed vocabularies."""
    assert get_args(ObservedBy) == OBSERVED_BY_VALUES
    due = SecurityFindingItem.model_fields["due_source"].annotation
    assert set(get_args(get_args(due)[0])) == set(DUE_SOURCE_VALUES)


def test_due_source_names_the_deadline_that_won() -> None:
    """The committed day wins the earlier-of rule when it is not later than
    ``due_on``; equal counts as the person's (D2b-19)."""
    from datetime import date
    from types import SimpleNamespace
    from typing import Any

    def row(due: date | None, committed: date | None) -> Any:
        return SimpleNamespace(due_on=due, committed_due_on=committed)

    day = date(2026, 12, 20)
    assert reads.due_source(row(None, day)) is None
    assert reads.due_source(row(day, None)) == "sla"
    assert reads.due_source(row(day, day)) == "manual"
    assert reads.due_source(row(day, date(2026, 12, 19))) == "manual"
    assert reads.due_source(row(day, date(2026, 12, 21))) == "sla"
