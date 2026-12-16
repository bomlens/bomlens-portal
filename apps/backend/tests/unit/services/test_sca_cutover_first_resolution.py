# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The rules of the first resolution of a cut-over pair (unit 2b-10c), one
row state each, on the pure planner. The database path is
``tests/integration/scan/test_sca_cutover_first_resolution_db.py``."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest

from services import security_finding_judgment as judgment
from services.sca_cutover_first_resolution import FirstResolution, RowState, plan_rows, unit_hold

DETECTED = datetime(2026, 9, 1, tzinfo=UTC)
STARTED = datetime(2026, 9, 2, tzinfo=UTC)
RESOLVED = datetime(2026, 11, 1, tzinfo=UTC)
GONE_AT = datetime(2026, 12, 1, tzinfo=UTC)
NOW = datetime(2026, 12, 16, tzinfo=UTC)


def row(
    status: str | None,
    verdict: str | None = None,
    *,
    resolved_at: datetime | None = None,
    detected: datetime | None = DETECTED,
) -> RowState:
    return RowState(uuid.uuid4(), status, verdict, resolved_at, detected, STARTED, 3)


def plan(item: RowState, *, shown: bool) -> tuple[Any, FirstResolution]:
    outcome = FirstResolution()
    result = plan_rows(
        [item],
        shown=frozenset({item.id}) if shown else frozenset(),
        resolved_at={} if shown else {item.id: GONE_AT},
        opened_at=NOW,
        outcome=outcome,
    )
    transition = result.transitions[0] if result.transitions else None
    if transition is not None:
        assert transition.reopened_count == 3, "never counted as a recurrence"
    return (transition, result.cleared, outcome), outcome


# Shown by a current scan: (status, verdict, resolved_at) -> (kind, new
# status, cleared, counter).
SHOWN = [
    (None, None, None, judgment.TRANSITION_NEW, "new", False, "opened"),
    (None, "analyzing", None, judgment.TRANSITION_NEW, "analyzing", False, "opened"),
    (None, "not_affected", None, judgment.TRANSITION_NEW, "not_affected", False, "opened"),
    (None, "fixed", None, judgment.TRANSITION_NEW, "new", True, "opened"),
    ("fixed", None, RESOLVED, judgment.TRANSITION_REOPEN, "new", False, "reopened"),
    (
        "fixed",
        "false_positive",
        RESOLVED,
        judgment.TRANSITION_REOPEN,
        "false_positive",
        False,
        "reopened",
    ),
    ("fixed", "fixed", RESOLVED, judgment.TRANSITION_REOPEN, "new", True, None),
    (
        "not_affected",
        "not_affected",
        RESOLVED,
        judgment.TRANSITION_CLOSED_REOPEN,
        None,
        False,
        "reopened",
    ),
]


@pytest.mark.parametrize(
    ("status", "verdict", "resolved", "kind", "new", "clears", "counter"), SHOWN
)
def test_a_shown_row_opens(
    status: str | None,
    verdict: str | None,
    resolved: datetime | None,
    kind: str,
    new: str | None,
    clears: bool,
    counter: str | None,
) -> None:
    item = row(status, verdict, resolved_at=resolved)
    (transition, cleared, _), outcome = plan(item, shown=True)
    assert transition is not None
    assert (transition.kind, transition.status) == (kind, new)
    assert (transition.resolved_at, transition.resolution_context) == (None, None)
    assert cleared == ([item.id] if clears else [])
    assert outcome.fixed_reopened == (1 if clears else 0)
    counts = {"opened": outcome.opened, "reopened": outcome.reopened}
    assert counts == {name: int(name == counter) for name in counts}


@pytest.mark.parametrize(
    ("status", "verdict", "resolved"),
    [
        ("new", None, None),
        ("analyzing", "analyzing", None),
        ("suppressed", "suppressed", None),
        ("false_positive", "false_positive", None),
    ],
)
def test_a_shown_open_or_unresolved_closed_row_stays(
    status: str, verdict: str | None, resolved: datetime | None
) -> None:
    (transition, cleared, _), outcome = plan(row(status, verdict, resolved_at=resolved), shown=True)
    assert transition is None and cleared == []
    assert outcome.counts()["first_resolution_opened"] == 0


# Shown by no current scan: (status, verdict, resolved_at) -> (kind, status,
# counter).
GONE = [
    (None, None, None, judgment.TRANSITION_FIXED, "fixed", "fixed"),
    (None, "exploitable", None, judgment.TRANSITION_FIXED, "fixed", "fixed"),
    (None, "fixed", None, judgment.TRANSITION_FIXED, "fixed", "fixed"),
    (None, "false_positive", None, judgment.TRANSITION_CLOSED_RESOLVED, "false_positive", "closed"),
    ("new", None, None, judgment.TRANSITION_FIXED, "fixed", "fixed"),
    ("analyzing", "analyzing", None, judgment.TRANSITION_FIXED, "fixed", "fixed"),
    ("suppressed", "suppressed", None, judgment.TRANSITION_CLOSED_RESOLVED, None, "closed"),
]


@pytest.mark.parametrize(("status", "verdict", "resolved", "kind", "new", "counter"), GONE)
def test_a_row_no_current_scan_shows_resolves_as_initial_calc(
    status: str | None,
    verdict: str | None,
    resolved: datetime | None,
    kind: str,
    new: str | None,
    counter: str,
) -> None:
    (transition, cleared, _), outcome = plan(
        row(status, verdict, resolved_at=resolved), shown=False
    )
    assert transition is not None and cleared == []
    assert (transition.kind, transition.status) == (kind, new)
    assert (transition.resolved_at, transition.resolution_context) == (GONE_AT, "initial_calc")
    assert (transition.first_detected_at, transition.sla_started_at) == (DETECTED, STARTED)
    assert (outcome.fixed, outcome.closed_resolved) == (
        int(counter == "fixed"),
        int(counter == "closed"),
    )


@pytest.mark.parametrize(
    ("status", "verdict"),
    [("fixed", None), ("fixed", "fixed"), ("suppressed", "suppressed"), ("not_affected", None)],
)
def test_an_already_resolved_row_stays(status: str, verdict: str | None) -> None:
    (transition, _, _), outcome = plan(row(status, verdict, resolved_at=RESOLVED), shown=False)
    assert transition is None
    assert (outcome.fixed, outcome.closed_resolved) == (0, 0)


def test_a_row_no_unit_ever_showed_stays() -> None:
    item = row(None, "analyzing")
    outcome = FirstResolution()
    result = plan_rows([item], shown=frozenset(), resolved_at={}, opened_at=NOW, outcome=outcome)
    assert result.transitions == [] and result.cleared == []


def test_a_row_without_a_first_detection_opens_at_the_cutover() -> None:
    (transition, _, _), _ = plan(row(None, detected=None), shown=True)
    assert transition is not None
    # The SLA start is kept; the detection falls back to the cutover time.
    assert (transition.first_detected_at, transition.sla_started_at) == (NOW, STARTED)


def test_the_counts_name_every_field_of_the_summary() -> None:
    outcome = FirstResolution(skipped="no_unit_target", units=2, fixed_reopened=1)
    counts = outcome.counts()
    assert counts["first_resolution_skipped"] == "no_unit_target"
    assert (counts["first_resolution_units"], counts["fixed_reopened"]) == (2, 1)
    assert set(counts) == {
        "first_resolution_skipped",
        "first_resolution_units",
        "first_resolution_units_held",
        "first_resolution_held_units",
        "first_resolution_runs_recorded",
        "first_resolution_opened",
        "first_resolution_fixed",
        "first_resolution_closed_resolved",
        "first_resolution_cutover_fixed",
        "fixed_reopened",
        "first_resolution_reopened",
    }


def test_a_fix_resolved_by_the_verdict_move_keeps_its_time_out_of_mttr() -> None:
    """Review note N1: resolved at the cutover by the verdict move (no
    context, the cutover's time), shown by no current scan."""
    item = RowState(uuid.uuid4(), "fixed", "fixed", NOW, DETECTED, STARTED, 3, None)
    (transition, _, _), outcome = plan(item, shown=False)
    assert transition is not None
    assert (transition.kind, transition.status) == (judgment.TRANSITION_FIXED, "fixed")
    assert (transition.resolved_at, transition.resolution_context) == (NOW, "initial_calc")
    assert (outcome.cutover_fixed, outcome.fixed) == (1, 0)


def test_an_earlier_fix_by_a_person_is_not_relabelled() -> None:
    # Resolved before the cutover, by a person: its time is the fix's.
    item = RowState(uuid.uuid4(), "fixed", "fixed", RESOLVED, DETECTED, STARTED, 3, None)
    (transition, _, _), outcome = plan(item, shown=False)
    assert transition is None and outcome.cutover_fixed == 0


def test_a_resolution_is_never_before_the_first_detection() -> None:
    late = datetime(2026, 12, 10, tzinfo=UTC)
    (transition, _, _), _ = plan(row("new", detected=late), shown=False)
    assert transition is not None
    assert transition.resolved_at == late  # GONE_AT (12-01) is earlier


THRESHOLDS = judgment.DropHoldThresholds(min_count=20, ratio=0.5)


@pytest.mark.parametrize(
    ("shows", "shown_before", "would_resolve", "held"),
    [
        (0, 10, 10, "empty_scan"),  # nothing linked, under the minimum anyway
        (0, 0, 0, None),  # nothing before either
        (9, 34, 25, "drop"),  # over both
        (12, 50, 21, None),  # over the minimum, under half
        (30, 34, 19, None),  # half, under the minimum
        (30, 34, 0, None),
    ],
)
def test_a_sudden_drop_holds_the_unit(
    shows: int, shown_before: int, would_resolve: int, held: str | None
) -> None:
    assert (
        unit_hold(
            shows=shows,
            shown_before=shown_before,
            would_resolve=would_resolve,
            thresholds=THRESHOLDS,
        )
        == held
    )


def test_the_pair_states_are_one_vocabulary() -> None:
    """Rule 2: the cutover's states, the admin status schema and the project
    API schema name the same states."""
    from typing import get_args

    from schemas.admin_ops import ScaVerdictPairState
    from schemas.scan import ProjectVerdictCutover
    from services.sca_verdict_cutover import PAIR_STATES, PairState

    project_state = ProjectVerdictCutover.model_fields["state"].annotation
    assert set(PAIR_STATES) == set(get_args(PairState))
    assert set(PAIR_STATES) == set(get_args(ScaVerdictPairState))
    assert set(PAIR_STATES) == set(get_args(project_state))
