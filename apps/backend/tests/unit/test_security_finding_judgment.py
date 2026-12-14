# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The resolution model as pure functions (stage 2a unit 2a-04).

Completion criteria C4 to C12 of the stage 2a plan, judgment part. Where the
repository has recorded tool output (tests/fixtures/sarif), the observed
finding identities come from the real normalizer (hardening rule 3): the
"fixed" runs are the recorded document with whole results removed, which keeps
the real density and rule listing.
"""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from integrations.sarif import NormalizedDocument, normalize_sarif
from models.security_finding_vocab import (
    AUTO_RESOLVABLE_STATUSES,
    HOLD_REASON_RESOLUTION_CONTEXT,
    HOLD_REASON_VALUES,
    HUMAN_CLOSED_STATUSES,
    RESOLUTION_CONTEXT_VALUES,
    TARGET_STATE_VALUES,
)
from services import security_finding_judgment as j
from services.security_check_units import BaselineRun
from tests.unit.integrations.sarif import _fixtures as fx

T0 = datetime(2026, 12, 1, tzinfo=UTC)
THRESHOLDS = j.DropHoldThresholds(min_count=20, ratio=0.5)
UNIT = j.UnitInfo(id=uuid.UUID(int=1))
OTHER_UNIT = uuid.UUID(int=2)


def _id(n: int) -> uuid.UUID:
    return uuid.UUID(int=1000 + n)


def _run(
    n: int,
    *,
    commit: str | None = None,
    hours: int | None = None,
    executed_hours: int | None = None,
    eligible: bool = True,
    version: str | None = "1.0",
    listing: str | None = "not_applicable",
    rules: Iterable[str] | None = None,
) -> j.RunInfo:
    received = T0 + timedelta(hours=n if hours is None else hours)
    executed = None if executed_hours is None else T0 + timedelta(hours=executed_hours)
    return j.RunInfo(
        baseline=BaselineRun(uuid.UUID(int=500 + n), received, executed, commit),
        baseline_eligible=eligible,
        tool_version=version,
        rules_listing=listing,
        evaluated_rule_ids=None if rules is None else frozenset(rules),
    )


def _finding(n: int, status: str | None = "new", **values: Any) -> j.FindingRow:
    defaults: dict[str, Any] = {
        "check_type": "sast",
        "rule_id": "rule.a",
        "first_seen_at": T0,
        "first_detected_at": T0 if status else None,
        "sla_started_at": T0 if status else None,
    }
    defaults.update(values)
    return j.FindingRow(id=_id(n), status=status, **defaults)


def _present(*ids: uuid.UUID, unit: uuid.UUID = UNIT.id) -> list[j.TargetState]:
    return [j.TargetState(i, unit, j.STATE_PRESENT) for i in ids]


def _judge(
    run: j.RunInfo,
    previous: j.RunInfo | None,
    *,
    observed: Iterable[uuid.UUID] = (),
    targets: Iterable[j.TargetState] = (),
    findings: Iterable[j.FindingRow] = (),
    elsewhere: Iterable[uuid.UUID] = (),
    prior: Iterable[j.RunInfo] | None = None,
    unit: j.UnitInfo = UNIT,
    thresholds: j.DropHoldThresholds = THRESHOLDS,
) -> j.UnitJudgment:
    if prior is None:
        prior = [] if previous is None else [previous]
    return j.judge_unit_run(
        unit=unit,
        run=run,
        previous_run=previous,
        prior_runs=[p.baseline for p in prior],
        observed=frozenset(observed),
        targets=list(targets),
        findings={f.id: f for f in findings},
        observed_in_other_active_units=frozenset(elsewhere),
        thresholds=thresholds,
    )


def _kinds(judgment: j.UnitJudgment) -> dict[uuid.UUID, str]:
    return {t.finding_id: t.kind for t in judgment.transitions}


def _states(judgment: j.UnitJudgment) -> dict[uuid.UUID, tuple[str, str | None]]:
    return {c.finding_id: (c.state, c.hold_reason) for c in judgment.target_changes}


# ---------------------------------------------------------------------------
# Vocabulary parity (hardening rule 2)
# ---------------------------------------------------------------------------


def test_constants_are_the_schema_vocabulary() -> None:
    assert {j.STATE_PRESENT, j.STATE_ABSENT, j.STATE_HELD} == set(TARGET_STATE_VALUES)
    holds = {j.HOLD_RULES_LISTING, j.HOLD_TOOL_VERSION_CHANGED, j.HOLD_DROP, j.HOLD_UNIT_RETIRED}
    # initial_calc belongs to the first calculation (2a-06), not to this module.
    assert holds | {"initial_calc"} == set(HOLD_REASON_VALUES)
    contexts = {j.CONTEXT_GENERAL, j.CONTEXT_TOOL_VERSION_CHANGED, j.CONTEXT_SUPERSEDED}
    assert contexts <= set(RESOLUTION_CONTEXT_VALUES)
    # A tool-version hold that resolves on its own uses the context a person's
    # release of the same hold would record.
    assert HOLD_REASON_RESOLUTION_CONTEXT[j.HOLD_TOOL_VERSION_CHANGED] == (
        j.CONTEXT_TOOL_VERSION_CHANGED
    )


# ---------------------------------------------------------------------------
# Order key and the current run (C10, C12, contract 5.3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("prior", "new", "expected"),
    [
        pytest.param([], _run(1, commit="a"), True, id="first-run"),
        pytest.param([_run(1, commit="a")], _run(2, commit="b"), True, id="next-commit"),
        pytest.param(
            [_run(1, commit="a"), _run(2, commit="b")],
            _run(3, commit="b"),
            True,
            id="same-commit-rerun",
        ),
        pytest.param(
            [_run(1, commit="a"), _run(2, commit="b")],
            _run(3, commit="a"),
            False,
            id="old-commit-built-again",
        ),
        pytest.param(
            [_run(2, commit="b", executed_hours=2)],
            _run(3, commit="a", executed_hours=1),
            False,
            id="old-pipeline-arrives-late",
        ),
    ],
)
def test_becomes_current(prior: list[j.RunInfo], new: j.RunInfo, expected: bool) -> None:
    assert j.becomes_current([p.baseline for p in prior], new.baseline) is expected


def test_same_executed_at_is_decided_by_receipt() -> None:
    first = _run(1, commit="a", executed_hours=0)
    second = _run(2, commit="a", executed_hours=0)
    assert j.becomes_current([first.baseline], second.baseline)


def test_becomes_current_rejects_a_run_already_in_history() -> None:
    run = _run(1)
    with pytest.raises(ValueError, match="already"):
        j.becomes_current([run.baseline], run.baseline)


def test_late_old_commit_neither_reopens_nor_resolves() -> None:
    """C12: an old commit that arrives late is recorded, not judged."""
    a, b = _run(1, commit="a"), _run(2, commit="b")
    late = _run(3, commit="a")
    fixed = _finding(1, "fixed", resolved_at=b.received_at, resolution_context="general")
    open_ = _finding(2)
    judgment = _judge(
        late,
        b,
        prior=[a, b],
        observed=[fixed.id],
        targets=[j.TargetState(fixed.id, UNIT.id, j.STATE_ABSENT), *_present(open_.id)],
        findings=[fixed, open_],
    )
    assert judgment == j.UnitJudgment(became_current=False)


def test_same_commit_rerun_is_judged() -> None:
    """C10: the larger order key of the same commit wins."""
    a, b = _run(1, commit="a"), _run(2, commit="b")
    rerun = _run(3, commit="b")
    gone = _finding(1)
    judgment = _judge(rerun, b, prior=[a, b], targets=_present(gone.id), findings=[gone])
    assert judgment.became_current
    assert _kinds(judgment) == {gone.id: j.TRANSITION_FIXED}


def test_previous_run_must_be_the_current_of_history() -> None:
    a, b = _run(1, commit="a"), _run(2, commit="b")
    with pytest.raises(ValueError, match="previous_run"):
        _judge(_run(3, commit="c"), a, prior=[a, b])


def test_targets_of_another_unit_are_refused() -> None:
    with pytest.raises(ValueError, match="another unit"):
        _judge(_run(2), _run(1), targets=_present(_id(1), unit=OTHER_UNIT), findings=[_finding(1)])


def test_unknown_finding_is_refused() -> None:
    with pytest.raises(ValueError, match="no row"):
        _judge(_run(2), _run(1), observed=[_id(9)])


# ---------------------------------------------------------------------------
# Non-baseline runs and pull request observations (C3, C6)
# ---------------------------------------------------------------------------


def test_run_that_is_not_baseline_changes_nothing() -> None:
    fixed = _finding(1, "fixed", resolved_at=T0, resolution_context="general")
    new = _finding(2, None)
    gone = _finding(3)
    judgment = _judge(
        _run(2, eligible=False),
        _run(1),
        observed=[fixed.id, new.id],
        targets=_present(gone.id),
        findings=[fixed, new, gone],
    )
    assert judgment == j.UnitJudgment(became_current=False)


def test_pull_request_only_findings_get_no_state() -> None:
    """C6: a finding never seen in a baseline run stays without state, however
    often pull request runs alternate (they are not baseline runs)."""
    pr_only = _finding(1, None)
    for run in (_run(2, eligible=False), _run(3, eligible=False)):
        assert _judge(run, _run(1), observed=[pr_only.id], findings=[pr_only]).transitions == ()
    # A baseline run that does not show it gives it no state either.
    judgment = _judge(_run(2), _run(1), findings=[pr_only])
    assert judgment.transitions == () and judgment.target_changes == ()


def test_first_sighting_in_a_baseline_run_is_new_at_receipt() -> None:
    """R3: first_detected_at and the SLA start are the run's received_at,
    not executed_at."""
    run = _run(2, executed_hours=1)
    finding = _finding(1, None)
    judgment = _judge(run, _run(1), observed=[finding.id], findings=[finding])
    (transition,) = judgment.transitions
    assert transition.kind == j.TRANSITION_NEW
    assert transition.status == "new"
    assert transition.first_detected_at == transition.sla_started_at == run.received_at
    assert _states(judgment) == {finding.id: (j.STATE_PRESENT, None)}


def test_first_run_of_a_unit_resolves_nothing() -> None:
    finding = _finding(1, None)
    judgment = _judge(_run(1), None, observed=[finding.id], findings=[finding])
    assert _kinds(judgment) == {finding.id: j.TRANSITION_NEW}


# ---------------------------------------------------------------------------
# Units are independent (C4, C5)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("label", ["matrix-branch", "second-lockfile"])
def test_finding_seen_in_another_active_unit_does_not_resolve(label: str) -> None:
    """C4 matrix branches, C5 two lockfiles: each is its own unit, and a
    finding gone from one stays open while another active unit shows it."""
    both = _finding(1, check_type="sca")
    only_here = _finding(2, check_type="sca")
    judgment = _judge(
        _run(2),
        _run(1),
        targets=_present(both.id, only_here.id),
        findings=[both, only_here],
        elsewhere=[both.id],
    )
    assert _states(judgment) == {
        both.id: (j.STATE_ABSENT, None),
        only_here.id: (j.STATE_ABSENT, None),
    }
    assert _kinds(judgment) == {only_here.id: j.TRANSITION_FIXED}


def test_resolution_records_the_run_receipt_and_general_context() -> None:
    run = _run(2, executed_hours=1)
    finding = _finding(1, "exploitable")
    (transition,) = _judge(
        run, _run(1), targets=_present(finding.id), findings=[finding]
    ).transitions
    assert transition.status == "fixed"
    assert transition.resolved_at == run.received_at
    assert transition.resolution_context == j.CONTEXT_GENERAL
    assert transition.sla_started_at == finding.sla_started_at


@pytest.mark.parametrize("status", AUTO_RESOLVABLE_STATUSES)
def test_every_open_status_resolves(status: str) -> None:
    finding = _finding(1, status)
    judgment = _judge(_run(2), _run(1), targets=_present(finding.id), findings=[finding])
    assert _kinds(judgment) == {finding.id: j.TRANSITION_FIXED}


def test_absent_target_is_not_changed_again() -> None:
    finding = _finding(1, "fixed", resolved_at=T0, resolution_context="general")
    judgment = _judge(
        _run(2),
        _run(1),
        targets=[j.TargetState(finding.id, UNIT.id, j.STATE_ABSENT)],
        findings=[finding],
    )
    assert judgment.target_changes == () and judgment.transitions == ()


# ---------------------------------------------------------------------------
# Human verdicts (R10)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", HUMAN_CLOSED_STATUSES)
def test_human_closed_status_is_never_changed(status: str) -> None:
    gone = _finding(1, status)
    judgment = _judge(_run(2), _run(1), targets=_present(gone.id), findings=[gone])
    (resolved,) = judgment.transitions
    assert resolved.kind == j.TRANSITION_CLOSED_RESOLVED
    assert resolved.status is None
    assert resolved.resolved_at == _run(2).received_at

    back = replace(gone, resolved_at=_run(2).received_at, resolution_context="general")
    judgment = _judge(
        _run(3),
        _run(2),
        prior=[_run(1), _run(2)],
        observed=[back.id],
        targets=[j.TargetState(back.id, UNIT.id, j.STATE_ABSENT)],
        findings=[back],
    )
    (reopened,) = judgment.transitions
    assert reopened.kind == j.TRANSITION_CLOSED_REOPEN
    assert reopened.status is None
    assert reopened.reopened_count == 1
    assert reopened.resolved_at is None and reopened.resolution_context is None


def test_human_closed_and_still_present_changes_nothing() -> None:
    finding = _finding(1, "false_positive")
    judgment = _judge(
        _run(2), _run(1), observed=[finding.id], targets=_present(finding.id), findings=[finding]
    )
    assert judgment.transitions == () and judgment.target_changes == ()


def test_human_fixed_reopens_when_still_present() -> None:
    """R10: a person's fixed is recorded, and the next current run that still
    shows the finding moves it back to new."""
    finding = _finding(1, "fixed", resolved_at=T0, resolution_context="general", reopened_count=2)
    judgment = _judge(
        _run(2), _run(1), observed=[finding.id], targets=_present(finding.id), findings=[finding]
    )
    (transition,) = judgment.transitions
    assert transition.kind == j.TRANSITION_REOPEN
    assert transition.status == "new"
    assert transition.reopened_count == 3
    assert transition.resolved_at is None and transition.resolution_context is None
    assert transition.sla_started_at == finding.sla_started_at
    assert judgment.target_changes == ()


def test_auto_fixed_reopens_when_seen_again() -> None:
    finding = _finding(1, "fixed", resolved_at=T0, resolution_context="general")
    judgment = _judge(
        _run(2),
        _run(1),
        observed=[finding.id],
        targets=[j.TargetState(finding.id, UNIT.id, j.STATE_ABSENT)],
        findings=[finding],
    )
    assert _kinds(judgment) == {finding.id: j.TRANSITION_REOPEN}
    assert _states(judgment) == {finding.id: (j.STATE_PRESENT, None)}


# ---------------------------------------------------------------------------
# Rule listing (C7, C8), on recorded output
# ---------------------------------------------------------------------------


def _drop_results(
    document: dict[str, Any], keep: Callable[[dict[str, Any]], bool], *, prune_rules: bool
) -> None:
    """Remove results; with ``prune_rules`` also remove rules no result uses
    and renumber ``ruleIndex`` (what a fired-only tool writes)."""
    run = document["runs"][0]
    run["results"] = [r for r in run["results"] if keep(r)]
    if not prune_rules:
        return
    driver = run["tool"]["driver"]
    used = {r["ruleId"] for r in run["results"]}
    driver["rules"] = [rule for rule in driver["rules"] if rule["id"] in used]
    index = {rule["id"]: i for i, rule in enumerate(driver["rules"])}
    for result in run["results"]:
        if "ruleIndex" in result:
            result["ruleIndex"] = index[result["ruleId"]]


def _set_version(document: dict[str, Any], version: str) -> None:
    document["runs"][0]["tool"]["driver"]["version"] = version


def _variant(name: str, *changes: Callable[[dict[str, Any]], None]) -> NormalizedDocument:
    document = fx.load(name)
    before = json.dumps(document, sort_keys=True)
    for change in changes:
        change(document)
    assert json.dumps(document, sort_keys=True) != before, "the change did not apply"
    return normalize_sarif(fx.encode(document), check_type=fx.ALL_FIXTURES[name])


def _fid(fingerprint: str) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_OID, fingerprint)


class _Recorded:
    """Findings, targets and runs built from a recorded baseline document."""

    def __init__(self, base: NormalizedDocument, check_type: str) -> None:
        self.check_type = check_type
        self.previous = self.run_info(base, 1)
        self.rows = {
            _fid(r.fingerprint): j.FindingRow(
                id=_fid(r.fingerprint),
                check_type=check_type,
                rule_id=r.rule_id,
                status="new",
                first_seen_at=T0,
                first_detected_at=T0,
                sla_started_at=T0,
                package_purl=r.package_purl,
                package_ref=r.package_ref,
                vulnerability_ref=r.vulnerability_ref,
                location_uri=r.location_uri,
                fingerprint_basis=r.fingerprint_basis,
            )
            for r in base.results
        }
        self.targets = _present(*self.rows)

    @staticmethod
    def run_info(document: NormalizedDocument, n: int) -> j.RunInfo:
        summary = document.run
        return _run(
            n,
            version=summary.tool_version,
            listing=summary.rules_listing,
            rules=summary.evaluated_rule_ids,
        )

    @staticmethod
    def observed(document: NormalizedDocument) -> frozenset[uuid.UUID]:
        return frozenset(_fid(r.fingerprint) for r in document.results)

    def add_new(self, document: NormalizedDocument) -> None:
        for r in document.results:
            self.rows.setdefault(
                _fid(r.fingerprint),
                j.FindingRow(
                    id=_fid(r.fingerprint),
                    check_type=self.check_type,
                    rule_id=r.rule_id,
                    status=None,
                    first_seen_at=T0,
                    package_purl=r.package_purl,
                    package_ref=r.package_ref,
                    vulnerability_ref=r.vulnerability_ref,
                    location_uri=r.location_uri,
                    fingerprint_basis=r.fingerprint_basis,
                ),
            )

    def judge(
        self,
        document: NormalizedDocument,
        n: int = 2,
        *,
        previous: j.RunInfo | None = None,
        prior: list[j.RunInfo] | None = None,
        targets: list[j.TargetState] | None = None,
    ) -> tuple[j.RunInfo, j.UnitJudgment]:
        self.add_new(document)
        run = self.run_info(document, n)
        judgment = _judge(
            run,
            previous or self.previous,
            prior=prior,
            observed=self.observed(document),
            targets=self.targets if targets is None else targets,
            findings=self.rows.values(),
        )
        return run, judgment


def test_full_listing_resolves_a_result_whose_rule_is_listed() -> None:
    """C7 full (Semgrep): the rule still runs, so its missing result is fixed."""
    base = fx.normalize(fx.SEMGREP)
    # A resource-based result: removing one of the two identical snippets
    # (line-based) would also re-key its twin (spec 6.5).
    position = next(i for i, r in enumerate(base.results) if r.fingerprint_basis == "resource")
    gone = base.results[position]
    fixed = _variant(fx.SEMGREP, lambda d: d["runs"][0]["results"].pop(position))
    assert _Recorded.observed(fixed) == _Recorded.observed(base) - {_fid(gone.fingerprint)}
    assert _fid(gone.fingerprint) not in _Recorded.observed(fixed)
    assert gone.rule_id in (fixed.run.evaluated_rule_ids or [])
    recorded = _Recorded(base, "sast")
    _, judgment = recorded.judge(fixed)
    assert _kinds(judgment) == {_fid(gone.fingerprint): j.TRANSITION_FIXED}
    assert judgment.holds == ()


def test_full_listing_holds_a_result_whose_rule_left_the_list() -> None:
    """C7 full: the rule id is no longer configured (a renamed rule path)."""
    base = fx.normalize(fx.SEMGREP)
    rule = base.results[0].rule_id

    def rename(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        run["results"] = [r for r in run["results"] if r["ruleId"] != rule]
        for item in run["tool"]["driver"]["rules"]:
            if item["id"] == rule:
                item["id"] = "rules.renamed." + rule

    renamed = _variant(fx.SEMGREP, rename)
    assert renamed.run.rules_listing == "full"
    recorded = _Recorded(base, "sast")
    run, judgment = recorded.judge(renamed)
    gone = {_fid(r.fingerprint) for r in base.results if r.rule_id == rule}
    assert judgment.transitions == ()
    (hold,) = judgment.holds
    assert (hold.reason, set(hold.finding_ids), hold.run_id) == (
        j.HOLD_RULES_LISTING,
        gone,
        run.id,
    )
    assert hold.finding_count == len(gone) == 4
    assert _states(judgment) == {f: (j.STATE_HELD, j.HOLD_RULES_LISTING) for f in gone}


CHECKOV_RULE = "CKV_AWS_145"


def _checkov_fixed(*extra: Callable[[dict[str, Any]], None]) -> NormalizedDocument:
    return _variant(
        fx.CHECKOV,
        lambda d: _drop_results(d, lambda r: r["ruleId"] != CHECKOV_RULE, prune_rules=True),
        *extra,
    )


def test_fired_only_same_version_resolves() -> None:
    """C8 (Checkov): the rule no longer fires, so it is not listed; the tool
    version equals the previous current run's, so the fix is recorded."""
    base = fx.normalize(fx.CHECKOV)
    fixed = _checkov_fixed()
    assert fixed.run.rules_listing == "fired_only"
    assert CHECKOV_RULE not in (fixed.run.evaluated_rule_ids or [])
    recorded = _Recorded(base, "iac")
    _, judgment = recorded.judge(fixed)
    gone = {_fid(r.fingerprint) for r in base.results if r.rule_id == CHECKOV_RULE}
    assert len(gone) == 3
    assert _kinds(judgment) == dict.fromkeys(gone, j.TRANSITION_FIXED)
    assert {t.resolution_context for t in judgment.transitions} == {j.CONTEXT_GENERAL}


def test_fired_only_listed_rule_resolves_despite_a_version_change() -> None:
    """One of three results fixed: the rule still fires, so the listing check
    passes; the resolution is marked tool_version_changed."""
    base = fx.normalize(fx.CHECKOV)
    first = next(r for r in base.results if r.rule_id == CHECKOV_RULE)
    fixed = _variant(
        fx.CHECKOV,
        lambda d: d["runs"][0]["results"].remove(
            next(r for r in d["runs"][0]["results"] if r["ruleId"] == CHECKOV_RULE)
        ),
        lambda d: _set_version(d, "3.4.12"),
    )
    assert CHECKOV_RULE in (fixed.run.evaluated_rule_ids or [])
    recorded = _Recorded(base, "iac")
    _, judgment = recorded.judge(fixed)
    (transition,) = judgment.transitions
    assert transition.finding_id == _fid(first.fingerprint)
    assert transition.resolution_context == j.CONTEXT_TOOL_VERSION_CHANGED


def test_fired_only_version_change_holds_then_resolves() -> None:
    """C8 and spec 6.9: a changed version holds; the next current run with the
    same version resolves at the time of the run that opened the hold; a
    version that changes again keeps holding."""
    base = fx.normalize(fx.CHECKOV)
    recorded = _Recorded(base, "iac")
    gone = {_fid(r.fingerprint) for r in base.results if r.rule_id == CHECKOV_RULE}

    bumped = _checkov_fixed(lambda d: _set_version(d, "3.4.12"))
    hold_run, judgment = recorded.judge(bumped)
    assert judgment.transitions == ()
    (hold,) = judgment.holds
    assert (hold.reason, set(hold.finding_ids)) == (j.HOLD_TOOL_VERSION_CHANGED, gone)

    held_targets = [
        j.TargetState(
            t.finding_id,
            UNIT.id,
            j.STATE_HELD,
            j.HOLD_TOOL_VERSION_CHANGED,
            uuid.UUID(int=77),
            hold_run.received_at,
        )
        if t.finding_id in gone
        else t
        for t in recorded.targets
    ]
    history = [recorded.previous, hold_run]

    # The version changes again: still held, nothing written.
    again = _checkov_fixed(lambda d: _set_version(d, "3.4.13"))
    _, judgment = recorded.judge(again, 3, previous=hold_run, prior=history, targets=held_targets)
    assert judgment.transitions == () and judgment.holds == ()
    assert not any(c.finding_id in gone for c in judgment.target_changes)

    # Same version as the run before: resolved.
    _, judgment = recorded.judge(bumped, 3, previous=hold_run, prior=history, targets=held_targets)
    assert _kinds(judgment) == dict.fromkeys(gone, j.TRANSITION_FIXED)
    assert {t.resolved_at for t in judgment.transitions} == {hold_run.received_at}
    assert {t.resolution_context for t in judgment.transitions} == {j.CONTEXT_TOOL_VERSION_CHANGED}
    assert _states(judgment) == dict.fromkeys(gone, (j.STATE_ABSENT, None))

    # Seen again while held: the hold lets go and the finding stays open.
    _, judgment = recorded.judge(base, 3, previous=hold_run, prior=history, targets=held_targets)
    assert judgment.transitions == ()
    assert _states(judgment) == dict.fromkeys(gone, (j.STATE_PRESENT, None))


@pytest.mark.parametrize(
    ("before", "after"),
    [
        pytest.param(None, None, id="unknown-equals-no-other-unknown"),
        pytest.param("1.0", None, id="known-then-unknown"),
        pytest.param(None, "1.0", id="unknown-then-known"),
    ],
)
def test_unknown_tool_version_holds(before: str | None, after: str | None) -> None:
    finding = _finding(1, rule_id="CKV_X")
    previous = _run(1, version=before, listing="fired_only", rules=["CKV_X"])
    run = _run(2, version=after, listing="fired_only", rules=[])
    judgment = _judge(run, previous, targets=_present(finding.id), findings=[finding])
    assert _states(judgment) == {finding.id: (j.STATE_HELD, j.HOLD_TOOL_VERSION_CHANGED)}


@pytest.mark.parametrize("listing", ["absent", None])
def test_absent_listing_follows_the_version_rule(listing: str | None) -> None:
    finding = _finding(1)
    same = _judge(
        _run(2, listing=listing), _run(1), targets=_present(finding.id), findings=[finding]
    )
    assert _kinds(same) == {finding.id: j.TRANSITION_FIXED}
    changed = _judge(
        _run(2, listing=listing, version="2.0"),
        _run(1),
        targets=_present(finding.id),
        findings=[finding],
    )
    assert _states(changed) == {finding.id: (j.STATE_HELD, j.HOLD_TOOL_VERSION_CHANGED)}


def test_not_applicable_listing_resolves_across_versions_with_a_mark() -> None:
    finding = _finding(1, check_type="sca")
    judgment = _judge(
        _run(2, version="2.0"), _run(1), targets=_present(finding.id), findings=[finding]
    )
    (transition,) = judgment.transitions
    assert transition.resolution_context == j.CONTEXT_TOOL_VERSION_CHANGED


def test_rules_listing_hold_waits_for_a_person() -> None:
    """Only the tool-version hold is looked at again on its own."""
    finding = _finding(1)
    held = j.TargetState(finding.id, UNIT.id, j.STATE_HELD, j.HOLD_RULES_LISTING, _id(50), T0)
    run = _run(2, listing="full", rules=[finding.rule_id])
    judgment = _judge(run, _run(1), targets=[held], findings=[finding])
    assert judgment.target_changes == () and judgment.transitions == ()


# ---------------------------------------------------------------------------
# Drop hold (C9), on recorded output
# ---------------------------------------------------------------------------


def test_sharp_drop_holds_every_resolution_of_the_run() -> None:
    """C9: all 21 Checkov results gone (>= 20 and >= 50% of 21)."""
    base = fx.normalize(fx.CHECKOV)
    assert base.run.result_count == 21
    empty = _variant(fx.CHECKOV, lambda d: _drop_results(d, lambda r: False, prune_rules=True))
    recorded = _Recorded(base, "iac")
    newcomer = _finding(99, None, check_type="iac")
    recorded.rows[newcomer.id] = newcomer
    run = _Recorded.run_info(empty, 2)
    judgment = _judge(
        run,
        recorded.previous,
        observed=[newcomer.id],
        targets=recorded.targets,
        findings=recorded.rows.values(),
    )
    (hold,) = judgment.holds
    assert (hold.reason, hold.finding_count, hold.run_id) == (j.HOLD_DROP, 21, run.id)
    # New findings are still handled as usual.
    assert _kinds(judgment) == {newcomer.id: j.TRANSITION_NEW}


@pytest.mark.parametrize(
    ("gone", "shown", "held"),
    [
        pytest.param(20, 40, True, id="both-limits-met"),
        pytest.param(19, 21, False, id="below-minimum"),
        pytest.param(20, 41, False, id="below-ratio"),
        pytest.param(1, 1, False, id="last-result-fixed"),
    ],
)
def test_drop_hold_needs_both_limits(gone: int, shown: int, held: bool) -> None:
    """The ratio is over the findings the unit showed (its present targets)."""
    findings = [_finding(i) for i in range(shown)]
    judgment = _judge(
        _run(2),
        _run(1),
        observed=[f.id for f in findings[gone:]],
        targets=_present(*(f.id for f in findings)),
        findings=findings,
    )
    if held:
        assert [h.reason for h in judgment.holds] == [j.HOLD_DROP]
        assert judgment.transitions == ()
    else:
        assert judgment.holds == ()
        assert len(judgment.transitions) == gone


def test_drop_hold_is_released_by_reappearance() -> None:
    finding = _finding(1)
    held = j.TargetState(finding.id, UNIT.id, j.STATE_HELD, j.HOLD_DROP, _id(50), T0)
    judgment = _judge(_run(2), _run(1), observed=[finding.id], targets=[held], findings=[finding])
    assert _states(judgment) == {finding.id: (j.STATE_PRESENT, None)}
    assert judgment.transitions == ()


def test_version_change_then_same_version_empty_run_holds_for_drop() -> None:
    """Review M1. Every Checkov result is gone in a run of a new version: all
    21 are held for the version change, none fresh. The next empty run of the
    same version would resolve them all through the re-check; they count
    toward the drop limits instead and move to a drop hold."""
    base = fx.normalize(fx.CHECKOV)
    recorded = _Recorded(base, "iac")
    everything = set(recorded.rows)
    assert len(everything) == 21
    empty = _variant(
        fx.CHECKOV,
        lambda d: _drop_results(d, lambda r: False, prune_rules=True),
        lambda d: _set_version(d, "3.4.12"),
    )

    hold_run, judgment = recorded.judge(empty)
    assert judgment.transitions == ()
    assert [(h.reason, h.finding_count) for h in judgment.holds] == [
        (j.HOLD_TOOL_VERSION_CHANGED, 21)
    ]
    held_targets = [
        j.TargetState(
            t.finding_id,
            UNIT.id,
            j.STATE_HELD,
            j.HOLD_TOOL_VERSION_CHANGED,
            uuid.UUID(int=77),
            hold_run.received_at,
        )
        for t in recorded.targets
    ]

    run, judgment = recorded.judge(
        empty, 3, previous=hold_run, prior=[recorded.previous, hold_run], targets=held_targets
    )
    assert judgment.transitions == ()
    (hold,) = judgment.holds
    assert (hold.reason, set(hold.finding_ids), hold.run_id) == (j.HOLD_DROP, everything, run.id)
    assert _states(judgment) == dict.fromkeys(everything, (j.STATE_HELD, j.HOLD_DROP))


def test_recheck_and_fresh_resolutions_are_counted_together() -> None:
    """12 tool-version holds the re-check would resolve and 10 fresh
    disappearances: neither reaches 20 alone, together they do."""
    rechecked = [_finding(i, rule_id="CKV_X") for i in range(12)]
    fresh = [_finding(100 + i, rule_id="CKV_X") for i in range(10)]
    previous = _run(2, version="2.0", listing="fired_only", rules=[])
    run = _run(3, version="2.0", listing="fired_only", rules=[])
    targets = [
        j.TargetState(f.id, UNIT.id, j.STATE_HELD, j.HOLD_TOOL_VERSION_CHANGED, _id(50), T0)
        for f in rechecked
    ] + _present(*(f.id for f in fresh))
    judgment = _judge(run, previous, targets=targets, findings=[*rechecked, *fresh])
    (hold,) = judgment.holds
    assert (hold.reason, hold.finding_count) == (j.HOLD_DROP, 22)
    assert judgment.transitions == ()

    # Below the minimum the re-check resolves as before, at the hold's time.
    judgment = _judge(run, previous, targets=targets[:12], findings=rechecked)
    assert judgment.holds == ()
    assert _kinds(judgment) == dict.fromkeys((f.id for f in rechecked), j.TRANSITION_FIXED)
    assert {t.resolved_at for t in judgment.transitions} == {T0}


def test_drop_ratio_counts_only_what_the_unit_showed() -> None:
    """Review S1: the denominator is the unit's present targets (plus holds
    this run can resolve), not secrets or holds that wait for a person."""
    gone = [_finding(i) for i in range(20)]
    waiting = [_finding(100 + i) for i in range(100)]
    secrets = [_finding(300 + i, is_secret=True) for i in range(100)]
    targets = [
        *_present(*(f.id for f in gone)),
        *(j.TargetState(f.id, UNIT.id, j.STATE_HELD, j.HOLD_RULES_LISTING) for f in waiting),
        *_present(*(f.id for f in secrets)),
    ]
    judgment = _judge(
        _run(2),
        _run(1),
        observed=[f.id for f in secrets],
        targets=targets,
        findings=[*gone, *waiting, *secrets],
    )
    (hold,) = judgment.holds
    assert (hold.reason, hold.finding_count) == (j.HOLD_DROP, 20)


# ---------------------------------------------------------------------------
# Superseded (D2-8), on recorded output
# ---------------------------------------------------------------------------


def _bump_requests(document: dict[str, Any]) -> None:
    """requests 2.31.0 -> 2.32.0: CVE-2024-35195 is fixed in 2.32.0, the two
    others are not."""
    text = json.dumps(document)
    text = text.replace("requests@2.31.0", "requests@2.32.0").replace(
        "version 2.31.0", "version 2.32.0"
    )
    bumped = json.loads(text)
    run = bumped["runs"][0]
    run["results"] = [r for r in run["results"] if r["ruleId"] != "CVE-2024-35195-requests"]
    document.clear()
    document.update(bumped)


def test_version_bump_supersedes_and_hands_over_the_sla_start() -> None:
    base = fx.normalize(fx.GRYPE_CVE)
    bumped = _variant(fx.GRYPE_CVE, _bump_requests)
    recorded = _Recorded(base, "sca")
    started = T0 - timedelta(days=30)
    for fid, row in list(recorded.rows.items()):
        recorded.rows[fid] = replace(row, sla_started_at=started)

    def old(cve: str) -> uuid.UUID:
        return next(
            _fid(r.fingerprint)
            for r in base.results
            if r.vulnerability_ref == cve and "requests" in (r.package_purl or "")
        )

    def new(cve: str) -> uuid.UUID:
        return next(
            _fid(r.fingerprint)
            for r in bumped.results
            if r.vulnerability_ref == cve and r.package_purl == "pkg:pypi/requests@2.32.0"
        )

    run, judgment = recorded.judge(bumped)
    by_id = {t.finding_id: t for t in judgment.transitions}
    for cve in ("CVE-2024-47081", "CVE-2026-25645"):
        assert by_id[old(cve)].kind == j.TRANSITION_FIXED
        assert by_id[old(cve)].resolution_context == j.CONTEXT_SUPERSEDED
        assert by_id[new(cve)].kind == j.TRANSITION_NEW
        assert by_id[new(cve)].sla_started_at == started
        assert by_id[new(cve)].first_detected_at == run.received_at
    # Fixed by the upgrade, nothing replaces it: an ordinary resolution.
    assert by_id[old("CVE-2024-35195")].resolution_context == j.CONTEXT_GENERAL
    # log4j untouched.
    assert len(judgment.transitions) == 5


def test_a_line_fingerprint_that_moved_hands_over_the_sla_start() -> None:
    """Recorded Semgrep output before and after code moved down three lines
    (unit 2a-12). The two findings whose fingerprint is the line number get
    new identities; the new ones keep the old clock and the old ones are
    superseded, while the two ``resource`` findings simply stay."""
    base = fx.normalize(fx.SEMGREP, gate="sast")
    shifted = fx.normalize(fx.SEMGREP_SHIFT, gate="sast")
    recorded = _Recorded(base, "sast")
    started = T0 - timedelta(days=20)
    for fid, row in list(recorded.rows.items()):
        recorded.rows[fid] = replace(row, sla_started_at=started)
    by_line_before = {r.start_line: _fid(r.fingerprint) for r in base.results}
    by_line_after = {r.start_line: _fid(r.fingerprint) for r in shifted.results}

    run, judgment = recorded.judge(shifted)
    by_id = {t.finding_id: t for t in judgment.transitions}
    for line in (6, 16):
        assert by_id[by_line_before[line]].kind == j.TRANSITION_FIXED
        assert by_id[by_line_before[line]].resolution_context == j.CONTEXT_SUPERSEDED
    for line in (9, 19):
        assert by_id[by_line_after[line]].kind == j.TRANSITION_NEW
        assert by_id[by_line_after[line]].sla_started_at == started
        assert by_id[by_line_after[line]].first_detected_at == run.received_at
    assert len(judgment.transitions) == 4


def test_a_move_needs_a_line_fingerprint_on_the_resolved_side() -> None:
    old = _finding(1, location_uri="a.py", fingerprint_basis="resource")
    new = _finding(2, None, location_uri="a.py", fingerprint_basis="line")
    judgment = _judge(
        _run(2), _run(1), observed=[new.id], targets=_present(old.id), findings=[old, new]
    )
    by_id = {t.finding_id: t for t in judgment.transitions}
    assert by_id[old.id].resolution_context == j.CONTEXT_GENERAL
    assert by_id[new.id].sla_started_at == _run(2).received_at


@pytest.mark.parametrize(
    ("changes", "inherits"),
    [
        ({}, True),
        # A line fingerprint that falls back to ``resource`` once its twin is
        # removed (2a-04 notes) is still the same problem.
        ({"fingerprint_basis": "resource"}, True),
        ({"rule_id": "rule.b"}, False),
        ({"location_uri": "b.py"}, False),
        ({"location_uri": None}, False),
        ({"check_type": "iac"}, False),
        ({"is_secret": True}, False),
    ],
)
def test_a_move_needs_the_same_rule_file_and_gate(changes: dict[str, Any], inherits: bool) -> None:
    started = T0 - timedelta(days=9)
    old = _finding(1, location_uri="a.py", fingerprint_basis="line", sla_started_at=started)
    values: dict[str, Any] = {"location_uri": "a.py", "fingerprint_basis": "line", **changes}
    new = _finding(2, None, **values)
    judgment = _judge(
        _run(2), _run(1), observed=[new.id], targets=_present(old.id), findings=[old, new]
    )
    by_id = {t.finding_id: t for t in judgment.transitions}
    if changes.get("is_secret"):
        # A secret is judged elsewhere (R4): the unit run opens nothing for it.
        assert new.id not in by_id
        assert by_id[old.id].resolution_context == j.CONTEXT_GENERAL
        return
    assert (by_id[new.id].sla_started_at == started) is inherits
    expected = j.CONTEXT_SUPERSEDED if inherits else j.CONTEXT_GENERAL
    assert by_id[old.id].resolution_context == expected


def test_a_move_replaces_only_the_earliest_started_finding() -> None:
    """One to one (security review N3): the earliest-started old finding is
    superseded, the other keeps its resolution for mean time to remediate."""
    early, late = T0 - timedelta(days=30), T0 - timedelta(days=3)
    first = _finding(1, location_uri="a.py", fingerprint_basis="line", sla_started_at=late)
    second = _finding(
        2,
        location_uri="a.py",
        fingerprint_basis="line",
        sla_started_at=None,
        first_detected_at=early,
    )
    new = _finding(3, None, location_uri="a.py", fingerprint_basis="resource")
    judgment = _judge(
        _run(2),
        _run(1),
        observed=[new.id],
        targets=_present(first.id, second.id),
        findings=[first, second, new],
    )
    by_id = {t.finding_id: t for t in judgment.transitions}
    assert by_id[new.id].sla_started_at == early
    assert by_id[second.id].resolution_context == j.CONTEXT_SUPERSEDED
    assert by_id[first.id].resolution_context == j.CONTEXT_GENERAL


def test_two_moves_pair_with_two_old_findings_in_start_order() -> None:
    early, late = T0 - timedelta(days=30), T0 - timedelta(days=3)
    first = _finding(1, location_uri="a.py", fingerprint_basis="line", sla_started_at=late)
    second = _finding(2, location_uri="a.py", fingerprint_basis="line", sla_started_at=early)
    third = _finding(3, location_uri="a.py", fingerprint_basis="line", sla_started_at=late)
    new_a = _finding(4, None, location_uri="a.py", fingerprint_basis="line")
    new_b = _finding(5, None, location_uri="a.py", fingerprint_basis="line")
    judgment = _judge(
        _run(2),
        _run(1),
        observed=[new_a.id, new_b.id],
        targets=_present(first.id, second.id, third.id),
        findings=[first, second, third, new_a, new_b],
    )
    by_id = {t.finding_id: t for t in judgment.transitions}
    # Paired in finding order with the old ones in start order (then id).
    assert (by_id[new_a.id].sla_started_at, by_id[new_b.id].sla_started_at) == (early, late)
    contexts = {old.id: by_id[old.id].resolution_context for old in (first, second, third)}
    assert contexts == {
        first.id: j.CONTEXT_SUPERSEDED,
        second.id: j.CONTEXT_SUPERSEDED,
        third.id: j.CONTEXT_GENERAL,
    }


def test_the_line_basis_is_the_schema_vocabulary() -> None:
    from models.security_check_vocab import FINGERPRINT_BASIS_VALUES

    assert j.FINGERPRINT_LINE in FINGERPRINT_BASIS_VALUES


def test_supersede_needs_the_same_vulnerability_and_gate() -> None:
    old = _finding(1, check_type="sca", package_purl="pkg:pypi/a@1", vulnerability_ref="CVE-1")
    other_cve = _finding(
        2, None, check_type="sca", package_purl="pkg:pypi/a@2", vulnerability_ref="CVE-2"
    )
    judgment = _judge(
        _run(2),
        _run(1),
        observed=[other_cve.id],
        targets=_present(old.id),
        findings=[old, other_cve],
    )
    by_id = {t.finding_id: t for t in judgment.transitions}
    assert by_id[old.id].resolution_context == j.CONTEXT_GENERAL
    assert by_id[other_cve.id].sla_started_at == _run(2).received_at


def test_supersede_is_not_applied_outside_package_gates() -> None:
    old = _finding(1, package_purl="pkg:pypi/a@1", vulnerability_ref="CVE-1")
    new = _finding(2, None, package_purl="pkg:pypi/a@2", vulnerability_ref="CVE-1")
    judgment = _judge(
        _run(2), _run(1), observed=[new.id], targets=_present(old.id), findings=[old, new]
    )
    assert {t.resolution_context for t in judgment.transitions} == {None, j.CONTEXT_GENERAL}


@pytest.mark.parametrize(
    ("purl", "ref", "expected"),
    [
        ("pkg:pypi/requests@2.31.0", None, "purl:pkg:pypi/requests"),
        ("pkg:npm/@scope/name@1.0.0", None, "purl:pkg:npm/@scope/name"),
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            None,
            "purl:pkg:maven/org.apache.logging.log4j/log4j-core",
        ),
        ("pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1", None, "purl:pkg:deb/debian/zlib1g"),
        ("pkg:npm/@unversioned", None, "purl:pkg:npm/@unversioned"),
        (None, "libssl3@3.0.11-1", "ref:libssl3"),
        (None, None, None),
    ],
)
def test_versionless_package_key(purl: str | None, ref: str | None, expected: str | None) -> None:
    assert j.versionless_package_key(purl, ref) == expected


# ---------------------------------------------------------------------------
# Secondary source (R14) and secrets in the unit path (R4)
# ---------------------------------------------------------------------------


def test_secondary_source_gets_no_state() -> None:
    new = _finding(1, None, check_type="sca", is_secondary_source=True)
    gone = _finding(2, "new", check_type="sca", is_secondary_source=True)
    judgment = _judge(
        _run(2), _run(1), observed=[new.id], targets=_present(gone.id), findings=[new, gone]
    )
    assert judgment.transitions == ()
    # The per-unit observation is still kept, for a later source switch.
    assert _states(judgment) == {new.id: (j.STATE_PRESENT, None), gone.id: (j.STATE_ABSENT, None)}


def test_unit_judgment_leaves_secrets_alone() -> None:
    seen = _finding(1, None, check_type="secret_detection", is_secret=True)
    gone = _finding(2, "new", check_type="secret_detection", is_secret=True)
    judgment = _judge(
        _run(2), _run(1), observed=[seen.id], targets=_present(gone.id), findings=[seen, gone]
    )
    assert judgment.became_current
    assert judgment.target_changes == () and judgment.transitions == ()


# ---------------------------------------------------------------------------
# Secrets (C11, R4)
# ---------------------------------------------------------------------------


def _secret(n: int, status: str | None = None, **values: Any) -> j.FindingRow:
    return _finding(
        n,
        status,
        check_type="secret_detection",
        is_secret=True,
        first_seen_at=T0 - timedelta(days=3),
        **values,
    )


def test_secret_first_sighting_in_a_pull_request_run_opens_it() -> None:
    """C11 (1): any completed run, pull request included; the SLA starts at
    first_seen_at. Identities from the recorded Gitleaks pull request scan."""
    document = fx.normalize(fx.GITLEAKS_PR)
    assert document.results
    rows = {
        _fid(r.fingerprint): j.FindingRow(
            id=_fid(r.fingerprint),
            check_type="secret_detection",
            rule_id=r.rule_id,
            status=None,
            first_seen_at=T0 - timedelta(days=3),
            is_secret=True,
        )
        for r in document.results
    }
    judgment = j.judge_secret_run(
        completed=True,
        is_current_baseline=False,
        observed=frozenset(rows),
        findings=rows,
        previously_present=frozenset(),
    )
    assert {t.finding_id for t in judgment.transitions} == set(rows)
    assert {t.kind for t in judgment.transitions} == {j.TRANSITION_NEW}
    assert {t.first_detected_at for t in judgment.transitions} == {T0 - timedelta(days=3)}
    assert {t.sla_started_at for t in judgment.transitions} == {T0 - timedelta(days=3)}
    assert judgment.markers == ()


def test_secret_disappearance_is_only_a_marker() -> None:
    """C11 (2): never fixed automatically. Only a current baseline run marks
    it, and a later one clears the mark."""
    gone = _secret(1, "new")
    stays = _secret(2, "analyzing")

    def run(**values: Any) -> j.SecretJudgment:
        args: dict[str, Any] = {
            "completed": True,
            "is_current_baseline": True,
            "observed": frozenset({stays.id}),
            "findings": {gone.id: gone, stays.id: stays},
            "previously_present": frozenset({gone.id, stays.id}),
        }
        args.update(values)
        return j.judge_secret_run(**args)

    judgment = run()
    assert judgment.transitions == ()
    assert judgment.markers == (j.SecretMarker(gone.id, j.MARKER_NO_LONGER_DETECTED),)
    assert run(is_current_baseline=False).markers == ()
    marked = replace(gone, no_longer_detected=True)
    assert run(findings={gone.id: marked, stays.id: stays}).markers == ()
    back = run(
        observed=frozenset({gone.id, stays.id}),
        findings={gone.id: marked, stays.id: stays},
    )
    assert back.markers == (j.SecretMarker(gone.id, j.MARKER_DETECTED_AGAIN),)
    assert back.transitions == ()


def test_revoked_secret_seen_again_is_not_a_recurrence() -> None:
    """C11 (3)."""
    revoked = _secret(1, "fixed", resolved_at=T0, revocation_confirmed_at=T0)
    judgment = j.judge_secret_run(
        completed=True,
        is_current_baseline=False,
        observed=frozenset({revoked.id}),
        findings={revoked.id: revoked},
        previously_present=frozenset(),
    )
    assert judgment.transitions == ()
    assert judgment.markers == (j.SecretMarker(revoked.id, j.MARKER_REVOKED_VALUE_REDETECTED),)


def test_secret_run_ignores_unfinished_runs_and_other_findings() -> None:
    secret = _secret(1)
    plain = _finding(2, None)
    findings = {secret.id: secret, plain.id: plain}
    unfinished = j.judge_secret_run(
        completed=False,
        is_current_baseline=True,
        observed=frozenset(findings),
        findings=findings,
        previously_present=frozenset(),
    )
    assert unfinished == j.SecretJudgment()
    done = j.judge_secret_run(
        completed=True,
        is_current_baseline=True,
        observed=frozenset(findings),
        findings=findings,
        previously_present=frozenset({plain.id}),
    )
    assert [t.finding_id for t in done.transitions] == [secret.id]
    assert done.markers == ()


# ---------------------------------------------------------------------------
# Retirement (R2)
# ---------------------------------------------------------------------------


def test_units_due_for_retirement() -> None:
    now = T0 + timedelta(days=200)
    units = [
        j.UnitActivity(_id(1), now - timedelta(days=91), retired=False),
        j.UnitActivity(_id(2), now - timedelta(days=90), retired=False),
        j.UnitActivity(_id(3), now - timedelta(days=120), retired=True),
        j.UnitActivity(_id(4), None, retired=False),
    ]
    assert j.units_due_for_retirement(units, now=now, retire_days=90) == [_id(1)]


def test_sweep_holds_findings_seen_only_in_the_retired_unit() -> None:
    retired = j.UnitInfo(UNIT.id, retired=True, current_run_id=_id(60))
    only = _id(1)
    shared = _id(2)
    held_elsewhere = _id(3)
    absent = _id(4)
    targets = [
        *_present(only, shared, held_elsewhere),
        j.TargetState(absent, UNIT.id, j.STATE_ABSENT),
        *_present(shared, unit=OTHER_UNIT),
        j.TargetState(held_elsewhere, OTHER_UNIT, j.STATE_HELD, j.HOLD_DROP),
        j.TargetState(absent, OTHER_UNIT, j.STATE_ABSENT),
    ]
    sweep = j.sweep_retired_units(
        retiring=[retired], active_unit_ids=frozenset({OTHER_UNIT}), targets=targets
    )
    assert [(c.finding_id, c.state, c.hold_reason) for c in sweep.target_changes] == [
        (only, j.STATE_HELD, j.HOLD_UNIT_RETIRED)
    ]
    assert sweep.holds == (j.HoldToOpen(UNIT.id, _id(60), j.HOLD_UNIT_RETIRED, (only,)),)


def test_sweep_of_two_units_ignores_each_other() -> None:
    first = j.UnitInfo(UNIT.id, retired=True, current_run_id=_id(60))
    second = j.UnitInfo(OTHER_UNIT, retired=True, current_run_id=_id(61))
    targets = [*_present(_id(1)), *_present(_id(1), unit=OTHER_UNIT)]
    sweep = j.sweep_retired_units(
        retiring=[first, second], active_unit_ids=frozenset(), targets=targets
    )
    assert {h.unit_id for h in sweep.holds} == {UNIT.id, OTHER_UNIT}


def test_sweep_refuses_inconsistent_input() -> None:
    unit = j.UnitInfo(UNIT.id, retired=True)
    with pytest.raises(ValueError, match="both"):
        j.sweep_retired_units(retiring=[unit], active_unit_ids=frozenset({UNIT.id}), targets=[])
    with pytest.raises(ValueError, match="no current run"):
        j.sweep_retired_units(
            retiring=[unit], active_unit_ids=frozenset(), targets=_present(_id(1))
        )
    assert j.sweep_retired_units(retiring=[unit], active_unit_ids=frozenset(), targets=[]) == (
        j.RetirementSweep()
    )


def test_retired_unit_comes_back_and_judges_what_it_held() -> None:
    retired = j.UnitInfo(UNIT.id, retired=True)
    gone = _finding(1)
    seen = _finding(2)
    targets = [
        j.TargetState(gone.id, UNIT.id, j.STATE_HELD, j.HOLD_UNIT_RETIRED, _id(50), T0),
        j.TargetState(seen.id, UNIT.id, j.STATE_HELD, j.HOLD_UNIT_RETIRED, _id(50), T0),
    ]
    judgment = _judge(
        _run(2), _run(1), unit=retired, observed=[seen.id], targets=targets, findings=[gone, seen]
    )
    assert judgment.unit_reactivated
    assert _kinds(judgment) == {gone.id: j.TRANSITION_FIXED}
    assert _states(judgment) == {
        gone.id: (j.STATE_ABSENT, None),
        seen.id: (j.STATE_PRESENT, None),
    }


def test_retired_unit_comes_back_even_when_the_run_is_not_used() -> None:
    retired = j.UnitInfo(UNIT.id, retired=True)
    a, b = _run(1, commit="a"), _run(2, commit="b")
    judgment = _judge(_run(3, commit="a"), b, prior=[a, b], unit=retired)
    assert judgment == j.UnitJudgment(became_current=False, unit_reactivated=True)
    not_baseline = _judge(_run(3, eligible=False), b, prior=[a, b], unit=retired)
    assert not not_baseline.unit_reactivated


def test_inputs_are_not_mutated() -> None:
    finding = _finding(1)
    targets = _present(finding.id)
    snapshot = copy.deepcopy(targets)
    _judge(_run(2), _run(1), targets=targets, findings=[finding])
    assert targets == snapshot


def test_disappearance_of_a_fixed_or_stateless_finding_writes_no_transition() -> None:
    """A person's fixed that then disappears is already resolved; a finding
    without state that has a target (first calculation pending) stays so."""
    fixed = _finding(1, "fixed", resolved_at=T0, resolution_context="general")
    stateless = _finding(2, None)
    judgment = _judge(
        _run(2), _run(1), targets=_present(fixed.id, stateless.id), findings=[fixed, stateless]
    )
    assert judgment.transitions == ()
    assert _states(judgment) == {
        fixed.id: (j.STATE_ABSENT, None),
        stateless.id: (j.STATE_ABSENT, None),
    }


def test_supersede_without_package_or_start_keeps_values() -> None:
    """No package columns: no key. An old finding with no SLA start hands
    nothing over but is still marked superseded."""
    no_package = _finding(1, check_type="sca", vulnerability_ref="CVE-1")
    old = _finding(
        2,
        check_type="sca",
        package_ref="lib@1",
        vulnerability_ref="CVE-2",
        first_detected_at=None,
        sla_started_at=None,
    )
    new = _finding(3, None, check_type="sca", package_ref="lib@2", vulnerability_ref="CVE-2")
    judgment = _judge(
        _run(2),
        _run(1),
        observed=[new.id],
        targets=_present(no_package.id, old.id),
        findings=[no_package, old, new],
    )
    by_id = {t.finding_id: t for t in judgment.transitions}
    assert by_id[no_package.id].resolution_context == j.CONTEXT_GENERAL
    assert by_id[old.id].resolution_context == j.CONTEXT_SUPERSEDED
    assert by_id[new.id].sla_started_at == _run(2).received_at


# ---------------------------------------------------------------------------
# Resolution columns are always written fresh (2a-03 security review)
# ---------------------------------------------------------------------------


def _apply(row: j.FindingRow, transition: j.FindingTransition) -> j.FindingRow:
    """What 2a-05 writes: every column of the transition, None included."""
    return replace(
        row,
        status=transition.status if transition.status is not None else row.status,
        first_detected_at=transition.first_detected_at,
        sla_started_at=transition.sla_started_at,
        resolved_at=transition.resolved_at,
        resolution_context=transition.resolution_context,
        reopened_count=transition.reopened_count,
    )


@pytest.mark.parametrize("status", ["new", "false_positive"])
def test_resolve_reopen_resolve_writes_fresh_resolution_columns(status: str) -> None:
    """Lifecycle (hardening rule 5): each reopen clears resolved_at and the
    context, each later resolution records its own run's time."""
    row = _finding(1, status)
    history = [_run(1)]
    resolved_times = []
    for n in range(2, 8):
        run = _run(n)
        absent = n % 2 == 0
        target = j.TargetState(row.id, UNIT.id, j.STATE_ABSENT if not absent else j.STATE_PRESENT)
        judgment = _judge(
            run,
            history[-1],
            prior=history,
            observed=[] if absent else [row.id],
            targets=[target],
            findings=[row],
        )
        (transition,) = judgment.transitions
        if absent:
            assert transition.kind in j.RESOLVING_KINDS
            assert transition.resolved_at == run.received_at
            assert transition.resolution_context == j.CONTEXT_GENERAL
            resolved_times.append(transition.resolved_at)
        else:
            assert transition.kind in j.REOPENING_KINDS
            assert transition.resolved_at is None
            assert transition.resolution_context is None
        row = _apply(row, transition)
        history.append(run)
    assert row.reopened_count == 3
    assert len(set(resolved_times)) == 3


def test_stale_resolution_on_an_open_finding_is_replaced() -> None:
    """An open finding that still carries an old resolved_at (rows written
    before this rule) resolves at the new run, not at the old time."""
    stale = _finding(
        1, "analyzing", resolved_at=T0 - timedelta(days=9), resolution_context="drop_hold"
    )
    run = _run(2)
    (transition,) = _judge(run, _run(1), targets=_present(stale.id), findings=[stale]).transitions
    assert (transition.resolved_at, transition.resolution_context) == (
        run.received_at,
        j.CONTEXT_GENERAL,
    )


def _transition(
    kind: str, resolved_at: datetime | None, context: str | None
) -> j.FindingTransition:
    return j.FindingTransition(_id(1), kind, None, T0, T0, resolved_at, context, 0)


@pytest.mark.parametrize("kind", [*j.REOPENING_KINDS, j.TRANSITION_NEW])
@pytest.mark.parametrize(
    ("resolved_at", "context"),
    [(T0, None), (None, "general"), (T0, "general")],
)
def test_reopening_transition_cannot_carry_a_resolution(
    kind: str, resolved_at: datetime | None, context: str | None
) -> None:
    with pytest.raises(ValueError, match="must clear"):
        _transition(kind, resolved_at, context)


@pytest.mark.parametrize("kind", j.RESOLVING_KINDS)
@pytest.mark.parametrize(("resolved_at", "context"), [(None, "general"), (T0, None), (None, None)])
def test_resolving_transition_needs_both_columns(
    kind: str, resolved_at: datetime | None, context: str | None
) -> None:
    with pytest.raises(ValueError, match="needs"):
        _transition(kind, resolved_at, context)


def test_transition_kind_is_closed() -> None:
    with pytest.raises(ValueError, match="unknown"):
        _transition("resolved", T0, "general")
    assert {*j.RESOLVING_KINDS, *j.REOPENING_KINDS, j.TRANSITION_NEW} == {
        j.TRANSITION_NEW,
        j.TRANSITION_FIXED,
        j.TRANSITION_REOPEN,
        j.TRANSITION_CLOSED_RESOLVED,
        j.TRANSITION_CLOSED_REOPEN,
    }


# ---------------------------------------------------------------------------
# Hold release (unit 2a-10)
# ---------------------------------------------------------------------------


def _release(
    findings: dict[uuid.UUID, j.FindingRow], blocked: Iterable[uuid.UUID] = ()
) -> dict[uuid.UUID, j.FindingTransition]:
    transitions = j.judge_hold_release(
        finding_ids=list(findings),
        resolved_at=T0 + timedelta(hours=7),
        context=HOLD_REASON_RESOLUTION_CONTEXT["drop"],
        findings=findings,
        blocked=frozenset(blocked),
    )
    return {t.finding_id: t for t in transitions}


@pytest.mark.parametrize("status", AUTO_RESOLVABLE_STATUSES)
def test_a_release_resolves_an_open_finding_at_the_hold_run_time(status: str) -> None:
    row = _finding(1, status, reopened_count=2)

    [(finding_id, transition)] = _release({row.id: row}).items()

    assert finding_id == row.id
    assert (transition.kind, transition.status) == (j.TRANSITION_FIXED, "fixed")
    assert transition.resolved_at == T0 + timedelta(hours=7)
    assert transition.resolution_context == "drop_hold"
    # Not a recurrence: the count and the SLA start stay.
    assert (transition.reopened_count, transition.sla_started_at) == (2, T0)


@pytest.mark.parametrize("status", HUMAN_CLOSED_STATUSES)
def test_a_release_records_only_the_resolution_of_a_closed_finding(status: str) -> None:
    row = _finding(1, status)

    transition = _release({row.id: row})[row.id]

    assert (transition.kind, transition.status) == (j.TRANSITION_CLOSED_RESOLVED, None)
    assert transition.resolved_at == T0 + timedelta(hours=7)


@pytest.mark.parametrize(
    ("label", "row", "blocked"),
    [
        ("shown by another active unit", _finding(1), True),
        ("secondary source", _finding(1, is_secondary_source=True), False),
        ("no status", _finding(1, None), False),
        ("already fixed", _finding(1, "fixed", resolved_at=T0), False),
        ("closed and already resolved", _finding(1, "false_positive", resolved_at=T0), False),
    ],
)
def test_a_release_leaves_alone(label: str, row: j.FindingRow, blocked: bool) -> None:
    assert _release({row.id: row}, [row.id] if blocked else []) == {}, label


def test_a_release_of_an_unknown_finding_is_refused() -> None:
    with pytest.raises(ValueError):
        j.judge_hold_release(
            finding_ids=[_id(9)],
            resolved_at=T0,
            context="drop_hold",
            findings={},
            blocked=frozenset(),
        )
