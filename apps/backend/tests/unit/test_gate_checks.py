# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-08: the pure parts of ``services.gate_checks``.

``sca_blockers`` is held to ``policy_gate._build_reason`` over every
combination of the axis settings: with no critical, the legacy gate fails
exactly when the SCA check names a blocker. So the check keeps every block
of ``evaluate_gate`` except the critical clause it replaces.
"""

from __future__ import annotations

import itertools
import uuid
from collections.abc import Iterable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any, get_args

import pytest

from schemas.action_queue import GateBlockedBy, GateBlocker
from services import policy_gate, sbom_completeness
from services.epss_gate_outcome import epss_gate_blocks
from services.gate_axis_outcome import (
    AXIS_NOT_CONFIGURED,
    AXIS_OUTCOME_VALUES,
    ON_MISSING_DATA_VALUES,
    axis_blocks,
)
from services.gate_checks import (
    CHECK_STATES,
    SeverityCounts,
    _RunRow,
    choose_runs,
    counts_against,
    normalize_commit_sha,
    sca_blockers,
    verdict_of,
)
from services.policy_gate import GateResult, incomplete_scan_blocks
from services.source_match_gate import BlockingLibrary, EvidenceVerdict

T0 = datetime(2026, 12, 19, tzinfo=UTC)


@pytest.mark.parametrize(
    ("block", "counted"),
    [
        ("critical", {"critical"}),
        ("high", {"critical", "high"}),
        ("medium", {"critical", "high", "medium", "unknown"}),
        ("low", {"critical", "high", "medium", "unknown", "low"}),
        ("info", {"critical", "high", "medium", "unknown", "low", "info"}),
    ],
)
def test_severities_counted_against_each_block_severity(block: str, counted: set[str]) -> None:
    every = ("critical", "high", "medium", "low", "info", "unknown")
    assert {s for s in every if counts_against(s, block)} == counted
    counts = SeverityCounts(critical=1, high=2, medium=4, low=8, info=16, unknown=32)
    assert counts.at_or_above(block) == sum(getattr(counts, s) for s in counted)
    assert counts.total == 63


def test_severity_counts_from_a_mapping_ignores_nothing_it_knows() -> None:
    assert SeverityCounts.of({"high": 3, "unknown": 1}) == SeverityCounts(high=3, unknown=1)


@pytest.mark.parametrize(
    ("state", "missing", "verdict"),
    [
        ("pass", "failed", "pass"),
        ("not_applicable", "failed", "pass"),
        ("violation", "pending", "fail"),
        ("baseline_sha_mismatch", "pending", "fail"),
        ("processing", "failed", "pending"),
        ("no_run", "failed", "fail"),
        ("no_run", "pending", "pending"),
    ],
)
def test_verdict_of_each_state(state: str, missing: str, verdict: str) -> None:
    assert verdict_of(state, missing) == verdict  # type: ignore[arg-type]


def test_every_state_has_a_verdict() -> None:
    for state in CHECK_STATES:
        assert verdict_of(state, "failed") in ("pass", "fail", "pending")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("A" * 40, "a" * 40),
        (" " + "b" * 64 + "\n", "b" * 64),
    ],
)
def test_commit_sha_is_normalised(raw: str | None, expected: str | None) -> None:
    assert normalize_commit_sha(raw) == expected


@pytest.mark.parametrize("raw", ["main", "a" * 39, "a" * 41, "g" * 40, ""])
def test_a_commit_that_is_not_a_full_hex_id_is_refused(raw: str) -> None:
    with pytest.raises(ValueError, match="commit_sha"):
        normalize_commit_sha(raw)


# ---------------------------------------------------------------------------
# Run choice
# ---------------------------------------------------------------------------


def run(
    target: str,
    status: str,
    hours: int,
    *,
    tool_failed: bool = False,
    reasons: tuple[str, ...] = (),
    truncated: bool = False,
) -> _RunRow:
    return _RunRow(
        id=uuid.uuid4(),
        check_type="sast",
        scan_target=target,
        processing_status=status,
        tool_execution_failed=tool_failed,
        truncated=truncated,
        received_at=T0 + timedelta(hours=hours),
        baseline_ineligible_reasons=reasons,
    )


def test_the_newest_usable_run_of_each_target_counts() -> None:
    a_old, a_new = run("a", "completed", 0), run("a", "completed", 1)
    a_broken = run("a", "completed", 2, tool_failed=True)
    b = run("b", "completed", 0)
    chosen = choose_runs([a_old, a_new, a_broken, b])
    assert set(chosen.counted) == {a_new, b}
    assert not chosen.in_flight and not chosen.failed_target


def test_a_run_newer_than_the_counted_one_is_in_flight() -> None:
    done = run("a", "completed", 0)
    assert choose_runs([done, run("a", "queued", 1)]).in_flight
    assert choose_runs([done, run("a", "processing", 1)]).in_flight
    # An older one still queued does not hold the newer result back.
    assert not choose_runs([done, run("a", "queued", -1)]).in_flight
    # Another target still being processed does.
    assert choose_runs([done, run("b", "queued", -1)]).in_flight


def test_only_failed_runs_is_a_failed_target() -> None:
    chosen = choose_runs([run("a", "failed", 0), run("a", "completed", 1, tool_failed=True)])
    assert chosen.counted == () and chosen.failed_target and not chosen.in_flight
    assert not choose_runs([]).failed_target


def test_a_failed_target_is_reported_beside_a_passing_one() -> None:
    chosen = choose_runs([run("a", "completed", 0), run("b", "failed", 0)])
    assert len(chosen.counted) == 1 and chosen.failed_target
    # A target whose newer run is still in flight is waiting, not failed.
    waiting = choose_runs([run("a", "completed", 0), run("b", "failed", 0), run("b", "queued", 1)])
    assert waiting.in_flight and not waiting.failed_target


@pytest.mark.parametrize("reason", ["results_missing", "tool_execution_failed"])
def test_a_run_without_evidence_is_not_usable(reason: str) -> None:
    chosen = choose_runs([run("a", "completed", 0, reasons=(reason, "pull_request_trigger"))])
    assert chosen.counted == () and chosen.failed_target
    other = choose_runs([run("a", "completed", 0, reasons=("pull_request_trigger", "truncated"))])
    assert len(other.counted) == 1


def _evidence(**kw: Any) -> Any:
    from services.gate_checks import _Evidence

    return _Evidence(**{"counted": (), "in_flight": False, "failed_target": False, **kw})


@pytest.mark.parametrize(
    ("blocking", "evidence", "commit", "truncated", "expected"),
    [
        (1, {"failed_target": True, "in_flight": True}, True, True, ("violation", None)),
        (0, {"failed_target": True, "in_flight": True}, True, True, ("no_run", "runs_failed")),
        (0, {"in_flight": True}, True, True, ("no_run", "evidence_truncated")),
        (0, {"in_flight": True}, True, False, ("processing", None)),
        (0, {"counted": ("r",)}, True, False, ("pass", None)),
        (0, {}, True, False, ("no_run", None)),
        (0, {}, False, False, ("no_run", "commit_unknown")),
    ],
)
def test_upload_state_precedence(
    blocking: int, evidence: dict[str, Any], commit: bool, truncated: bool, expected: tuple
) -> None:
    from services.gate_checks import _upload_state

    state = _upload_state(
        blocking=blocking,
        found=_evidence(**evidence),
        commit_known=commit,
        truncated_blocks=truncated,
    )
    assert state == expected


# ---------------------------------------------------------------------------
# SCA blockers against the legacy reason
# ---------------------------------------------------------------------------


def _legacy_fails(result: GateResult) -> bool:
    """``evaluate_gate``'s own verdict for ``result``'s values, through the
    function it uses, with the arguments it passes."""
    reason = policy_gate._build_reason(
        result.critical_cve_count,
        result.forbidden_license_count,
        result.epss_gate_count,
        result.epss_threshold,
        result.malicious_component_count,
        epss_blocked=epss_gate_blocks(result.epss_outcome, result.epss_on_missing_data),
        kev_gate_count=result.kev_gate_count,
        kev_blocked=axis_blocks(result.kev_outcome, result.kev_on_missing_data),
        eol_gate_count=result.eol_gate_count,
        eol_blocked=axis_blocks(result.eol_outcome, result.eol_on_missing_data),
        incomplete_scan_blocked=result.incomplete_scan_gate_enabled
        and incomplete_scan_blocks(
            result.incomplete_scan_outcome, result.incomplete_scan_on_unknown
        ),
        incomplete_scan_outcome=result.incomplete_scan_outcome,
        incomplete_scan_basis=result.incomplete_scan_basis,
        source_match=result.source_match,
    )
    return reason is not None


#: (threshold, count) pairs: no threshold counts nothing.
EPSS_SETTINGS: list[tuple[float | None, int]] = [(None, 0), (0.5, 0), (0.5, 3)]


LIBRARY = BlockingLibrary(
    purl="pkg:github/acme/matched@1",
    name="matched",
    version="1",
    licenses=("GPL-3.0-only",),
    forbidden_licenses=("GPL-3.0-only",),
    critical_cves=(),
    malicious=False,
    scan_id=None,
    scan_created_at=None,
)
SOURCE_MATCHES = [
    EvidenceVerdict(reason, release_pending=pending, blocking=blocking)
    for reason in ("no_result", None)
    for pending in (False, True)
    for blocking in ((), (LIBRARY,))
]


def _results() -> list[GateResult]:
    base = GateResult(
        gate="pass",
        reason=None,
        critical_cve_count=0,
        forbidden_license_count=0,
        project_id=uuid.uuid4(),
        scan_id=uuid.uuid4(),
        evaluated_at=T0,
    )
    axis = list(AXIS_OUTCOME_VALUES)
    missing = list(ON_MISSING_DATA_VALUES)
    out: list[GateResult] = []
    combos: Iterable[tuple[Any, ...]] = itertools.product(
        [0, 2],
        EPSS_SETTINGS,
        axis,
        missing,
        [0, 1],
        axis,
        missing,
        [0, 1],
        axis,
        missing,
        [False, True],
        [sbom_completeness.COMPLETE, sbom_completeness.INCOMPLETE, sbom_completeness.UNKNOWN],
        missing,
        [0, 1],
    )
    # The other axes do not read the source match, so it is not crossed with
    # them: every state of it once, with nothing else that blocks.
    out.extend(replace(base, source_match=match) for match in SOURCE_MATCHES)
    for (
        forbidden,
        (threshold, epss_count),
        epss_outcome,
        epss_missing,
        kev_count,
        kev_outcome,
        kev_missing,
        eol_count,
        eol_outcome,
        eol_missing,
        incomplete_enabled,
        incomplete_outcome,
        incomplete_unknown,
        malicious,
    ) in combos:
        if threshold is None and epss_outcome != AXIS_NOT_CONFIGURED:
            continue  # evaluate_gate: no threshold is always not_configured
        out.append(
            GateResult(
                **{
                    **base.__dict__,
                    "forbidden_license_count": forbidden,
                    "epss_threshold": threshold,
                    "epss_gate_count": epss_count,
                    "epss_outcome": epss_outcome,
                    "epss_on_missing_data": epss_missing,
                    "kev_gate_count": kev_count,
                    "kev_outcome": kev_outcome,
                    "kev_on_missing_data": kev_missing,
                    "eol_gate_count": eol_count,
                    "eol_outcome": eol_outcome,
                    "eol_on_missing_data": eol_missing,
                    "incomplete_scan_gate_enabled": incomplete_enabled,
                    "incomplete_scan_outcome": incomplete_outcome,
                    "incomplete_scan_on_unknown": incomplete_unknown,
                    "malicious_component_count": malicious,
                }
            )
        )
    return out


def test_the_sca_blockers_are_the_legacy_gate_without_its_critical_clause() -> None:
    results = _results()
    assert len(results) > 10_000
    seen: set[str] = set()
    for result in results:
        blockers = sca_blockers(result)
        seen.update(blockers)
        assert bool(blockers) == _legacy_fails(result), result
    # Each blocker was reached, so none is dead code the property hides.
    # The response's list and the evaluation's have the same codes.
    assert seen == set(get_args(GateBlocker)) - {"critical"}
    assert sorted(seen) == sorted(set(GateBlockedBy.model_fields) - {"critical"})


def test_a_critical_alone_is_not_a_blocker_the_check_keeps() -> None:
    """The critical clause is the one the policy replaces."""
    result = _results()[0]
    assert sca_blockers(result) == ()
    with_critical = GateResult(**{**result.__dict__, "critical_cve_count": 1})
    assert sca_blockers(with_critical) == ()
    assert _legacy_fails(with_critical)
