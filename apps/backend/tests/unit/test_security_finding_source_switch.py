# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A baseline source switch as a pure function (unit 2a-13), and the
vocabulary of the baseline source setting in every place it is written.

The integration half, through the real routes and ingest path, is
``tests/integration/test_security_check_baseline_source.py``.
"""

from __future__ import annotations

import importlib.util
import typing
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from integrations.sarif.catalog import PACKAGE_CHECK_TYPES
from models.security_check_vocab import (
    BASELINE_SOURCE_CHECK_TYPES,
    BASELINE_SOURCE_ORIGIN_VALUES,
    BASELINE_SOURCE_VALUES,
    RUN_SOURCE_VALUES,
)
from schemas import security_check_read, security_finding_read
from services import security_check_baseline_source as sources
from services import security_finding_judgment as j

T0 = datetime(2026, 12, 1, tzinfo=UTC)
SWITCH = T0 + timedelta(days=5)
UNIT = uuid.UUID(int=1)
OTHER = uuid.UUID(int=2)


def _id(n: int) -> uuid.UUID:
    return uuid.UUID(int=1000 + n)


def _finding(n: int, status: str | None, **values: Any) -> j.FindingRow:
    defaults: dict[str, Any] = {
        "check_type": "sca",
        "rule_id": f"CVE-2026-{n}",
        "first_seen_at": T0,
        "first_seen_baseline_at": T0 + timedelta(hours=1),
        "first_detected_at": T0 if status else None,
        "sla_started_at": T0 if status else None,
    }
    defaults.update(values)
    return j.FindingRow(id=_id(n), status=status, **defaults)


def _target(
    n: int, state: str, *, unit: uuid.UUID = UNIT, at: datetime | None = None
) -> j.TargetState:
    return j.TargetState(
        _id(n),
        unit,
        state,
        hold_reason="drop" if state == j.STATE_HELD else None,
        evidence_received_at=at,
    )


def _switch(
    findings: list[j.FindingRow], targets: list[j.TargetState]
) -> dict[uuid.UUID, j.FindingTransition]:
    result = j.judge_source_switch(
        findings={f.id: f for f in findings}, targets=targets, switched_at=SWITCH
    )
    assert len({t.finding_id for t in result}) == len(result)
    return {t.finding_id: t for t in result}


# ---------------------------------------------------------------------------
# Findings without a state
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", [j.STATE_PRESENT, j.STATE_HELD])
def test_a_finding_a_unit_shows_or_holds_opens_with_the_sla_at_the_switch(state: str) -> None:
    row = _finding(1, None)
    [only] = _switch([row], [_target(1, state)]).values()
    assert (only.kind, only.status, only.first_detected_at, only.sla_started_at) == (
        j.TRANSITION_SOURCE_SWITCH,
        "new",
        T0 + timedelta(hours=1),
        SWITCH,
    )
    assert (only.resolved_at, only.resolution_context, only.reopened_count) == (None, None, 0)


def test_present_in_one_unit_is_enough() -> None:
    row = _finding(1, None)
    result = _switch([row], [_target(1, j.STATE_ABSENT), _target(1, j.STATE_PRESENT, unit=OTHER)])
    assert result[row.id].status == "new"


def test_without_a_baseline_observation_the_first_sighting_is_the_detection() -> None:
    row = _finding(1, None, first_seen_baseline_at=None)
    assert _switch([row], [_target(1, j.STATE_PRESENT)])[row.id].first_detected_at == T0


def test_a_detection_after_the_switch_keeps_its_own_time() -> None:
    """``max`` (D2-10 form): the SLA never starts before the detection."""
    later = SWITCH + timedelta(hours=1)
    row = _finding(1, None, first_seen_baseline_at=later)
    assert _switch([row], [_target(1, j.STATE_PRESENT)])[row.id].sla_started_at == later


@pytest.mark.parametrize("targets", [[], [(j.STATE_ABSENT, UNIT), (j.STATE_ABSENT, OTHER)]])
def test_a_finding_gone_or_never_shown_stays_without_a_state(
    targets: list[tuple[str, uuid.UUID]],
) -> None:
    row = _finding(1, None)
    assert _switch([row], [_target(1, s, unit=u) for s, u in targets]) == {}


def test_secrets_are_left_out() -> None:
    row = _finding(1, None, is_secret=True)
    assert _switch([row], [_target(1, j.STATE_PRESENT)]) == {}


# ---------------------------------------------------------------------------
# Findings that kept a state
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["new", "analyzing", "exploitable"])
def test_an_open_finding_gone_everywhere_is_fixed_at_the_latest_evidence(status: str) -> None:
    row = _finding(1, status)
    early, late = T0 + timedelta(days=2), T0 + timedelta(days=3)
    targets = [
        _target(1, j.STATE_ABSENT, at=early),
        _target(1, j.STATE_ABSENT, unit=OTHER, at=late),
    ]
    item = _switch([row], targets)[row.id]
    assert (item.kind, item.status, item.resolved_at, item.resolution_context) == (
        j.TRANSITION_FIXED,
        "fixed",
        late,
        j.CONTEXT_GENERAL,
    )
    assert (item.sla_started_at, item.reopened_count) == (T0, 0)


def test_without_kept_evidence_the_resolution_is_the_switch() -> None:
    row = _finding(1, "new")
    assert _switch([row], [_target(1, j.STATE_ABSENT)])[row.id].resolved_at == SWITCH


@pytest.mark.parametrize(
    "states",
    [
        [j.STATE_PRESENT],
        [j.STATE_HELD],
        [j.STATE_ABSENT, j.STATE_HELD],
        [j.STATE_ABSENT, j.STATE_PRESENT],
        [],
    ],
)
def test_an_open_finding_not_gone_everywhere_is_left(states: list[str]) -> None:
    row = _finding(1, "analyzing")
    targets = [_target(1, s, unit=uuid.UUID(int=10 + i)) for i, s in enumerate(states)]
    assert _switch([row], targets) == {}


def test_a_fixed_finding_shown_again_reopens_with_its_sla() -> None:
    row = _finding(1, "fixed", resolved_at=T0, resolution_context="general", reopened_count=2)
    item = _switch([row], [_target(1, j.STATE_PRESENT)])[row.id]
    assert (item.kind, item.status, item.resolved_at, item.resolution_context) == (
        j.TRANSITION_REOPEN,
        "new",
        None,
        None,
    )
    assert (item.sla_started_at, item.reopened_count) == (T0, 3)


@pytest.mark.parametrize("state", [j.STATE_ABSENT, j.STATE_HELD])
def test_a_fixed_finding_not_shown_is_left(state: str) -> None:
    row = _finding(1, "fixed", resolved_at=T0, resolution_context="general")
    assert _switch([row], [_target(1, state)]) == {}


@pytest.mark.parametrize("status", ["not_affected", "false_positive", "suppressed"])
def test_a_persons_verdict_records_only_the_resolution(status: str) -> None:
    row = _finding(1, status)
    item = _switch([row], [_target(1, j.STATE_ABSENT, at=T0 + timedelta(days=1))])[row.id]
    assert (item.kind, item.status, item.resolved_at, item.resolution_context) == (
        j.TRANSITION_CLOSED_RESOLVED,
        None,
        T0 + timedelta(days=1),
        j.CONTEXT_GENERAL,
    )


@pytest.mark.parametrize("status", ["not_affected", "false_positive", "suppressed"])
def test_a_persons_verdict_shown_again_records_only_the_count(status: str) -> None:
    row = _finding(1, status, resolved_at=T0, resolution_context="general", reopened_count=1)
    item = _switch([row], [_target(1, j.STATE_PRESENT)])[row.id]
    assert (item.kind, item.status, item.resolved_at, item.reopened_count) == (
        j.TRANSITION_CLOSED_REOPEN,
        None,
        None,
        2,
    )


@pytest.mark.parametrize("status", ["not_affected", "false_positive", "suppressed"])
def test_a_persons_verdict_already_resolved_and_still_gone_is_left(status: str) -> None:
    row = _finding(1, status, resolved_at=T0, resolution_context="general")
    assert _switch([row], [_target(1, j.STATE_ABSENT)]) == {}


def test_each_finding_reads_only_its_own_targets() -> None:
    shown, gone = _finding(1, None), _finding(2, "new")
    result = _switch(
        [shown, gone], [_target(1, j.STATE_PRESENT), _target(2, j.STATE_ABSENT, at=T0)]
    )
    assert (result[shown.id].kind, result[gone.id].kind) == (
        j.TRANSITION_SOURCE_SWITCH,
        j.TRANSITION_FIXED,
    )


def test_the_switch_kind_must_clear_the_resolution() -> None:
    with pytest.raises(ValueError, match="must clear"):
        j.FindingTransition(
            finding_id=_id(1),
            kind=j.TRANSITION_SOURCE_SWITCH,
            status="new",
            first_detected_at=T0,
            sla_started_at=T0,
            resolved_at=T0,
            resolution_context="general",
            reopened_count=0,
        )


# ---------------------------------------------------------------------------
# D2-8 at a switch (security review decision 7)
# ---------------------------------------------------------------------------


def test_a_version_bump_seen_while_secondary_supersedes_at_the_switch() -> None:
    """The old version's finding, open from an earlier baseline period, is
    gone; the new version's, without a state, is shown. As in a run, the new
    one takes the old SLA start and the old resolution is ``superseded``."""
    started = T0 - timedelta(days=30)
    old = _finding(
        1,
        "new",
        package_purl="pkg:pypi/requests@2.31.0",
        vulnerability_ref="CVE-2024-47081",
        sla_started_at=started,
    )
    bumped = _finding(
        2, None, package_purl="pkg:pypi/requests@2.32.0", vulnerability_ref="CVE-2024-47081"
    )
    gone_at = T0 + timedelta(days=2)
    result = _switch([old, bumped], [_target(1, j.STATE_ABSENT, at=gone_at), _target(2, "present")])
    assert (result[old.id].kind, result[old.id].resolution_context) == (
        j.TRANSITION_FIXED,
        j.CONTEXT_SUPERSEDED,
    )
    assert (result[bumped.id].kind, result[bumped.id].sla_started_at) == (
        j.TRANSITION_SOURCE_SWITCH,
        started,
    )


def test_another_vulnerability_does_not_supersede_at_the_switch() -> None:
    old = _finding(1, "new", package_purl="pkg:pypi/a@1", vulnerability_ref="CVE-1")
    other = _finding(2, None, package_purl="pkg:pypi/a@2", vulnerability_ref="CVE-2")
    result = _switch([old, other], [_target(1, j.STATE_ABSENT), _target(2, j.STATE_PRESENT)])
    assert result[old.id].resolution_context == j.CONTEXT_GENERAL
    assert result[other.id].sla_started_at == SWITCH


# ---------------------------------------------------------------------------
# Vocabulary (hardening rule 2)
# ---------------------------------------------------------------------------


_MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "alembic"
    / "versions"
    / "0107_security_check_baseline_source.py"
)


def _migration() -> Any:
    spec = importlib.util.spec_from_file_location("baseline_source_0107", _MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_gates_with_two_sources_are_the_package_gates() -> None:
    assert BASELINE_SOURCE_CHECK_TYPES == PACKAGE_CHECK_TYPES


def test_the_sources_are_the_run_sources() -> None:
    assert set(BASELINE_SOURCE_VALUES) == set(RUN_SOURCE_VALUES)


def test_the_migration_literals_match_the_module() -> None:
    migration = _migration()
    assert migration.BASELINE_SOURCE_VALUES == BASELINE_SOURCE_VALUES
    assert migration.BASELINE_SOURCE_CHECK_TYPES == BASELINE_SOURCE_CHECK_TYPES
    assert migration.BASELINE_SOURCE_ORIGIN_VALUES == BASELINE_SOURCE_ORIGIN_VALUES


def test_the_api_types_match_the_module() -> None:
    assert set(typing.get_args(security_check_read.BaselineSource)) == set(BASELINE_SOURCE_VALUES)
    assert set(typing.get_args(security_finding_read.BaselineSourceValue)) == set(
        BASELINE_SOURCE_VALUES
    )
    summary = security_finding_read.BaselineSourceSummary.model_fields["check_type"].annotation
    assert set(typing.get_args(summary)) == set(BASELINE_SOURCE_CHECK_TYPES)
    assert set(typing.get_args(sources.PackageCheckType)) == set(BASELINE_SOURCE_CHECK_TYPES)
    assert set(typing.get_args(security_check_read.BaselineSourceOrigin)) == set(
        BASELINE_SOURCE_ORIGIN_VALUES
    )
