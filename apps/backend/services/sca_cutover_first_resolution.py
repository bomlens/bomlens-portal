# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The first resolution of a cut-over SCA pair (stage 2b-10c).

Until a pair is cut over the portal's own scans judge nothing (unit 2b-09a
judges cut-over pairs only), so at the cutover its identity rows carry a
person's verdict and the first detection but no lifecycle a baseline scan
gave them. :func:`resolve_first` gives them one, in the cutover's
transaction, under its locks, after the verdict and the waiting requests have
moved (:func:`services.sca_verdict_cutover.cutover_pair`), and before the
pair's exceptions and SLA are recomputed, so the first read after the commit
sees deadlines for what is open and none for what is gone.

It stands where live judgment will continue (2b-09a hand-off): each verdict
unit is the portal unit key of the scan
(:func:`services.portal_unit_key.unit_scan_target`), its baseline scans are
those of :func:`services.baseline_scan.baseline_scan_condition`, and its
current scan is the one with the largest order key (contract 5.3, as
:func:`services.security_check_units.select_current` orders runs). That scan's
run gets the unit (:func:`services.sca_portal_judgment._mark_run`) and becomes
the unit's current run, and every finding it shows gets a ``present`` target
there, so the next baseline scan of the unit is judged against it like any
later run: what it no longer shows resolves, nothing resolves twice. A current
scan with no run row yet (a scan from before the portal recorded runs) gets
one first (:func:`services.security_check_self_scan.record_self_scan_run`).
A pull request or other branch scan, an uploaded archive, a tag, and a scan
whose target cannot be read stand on nothing here, as in live judgment.

Per identity row of the pair that some baseline scan of a unit has shown
(rows only a pull request scan or an upload saw stay as they are, D2b-7):

* shown by the current scan of a unit: open. A row without a lifecycle opens
  (``new``) with the person's verdict as its status when that verdict is not
  ``fixed``, else ``new`` (2b-09a rule). A row the lifecycle had resolved,
  and a person's closed row with a resolution time, is open again. A
  person's ``fixed`` is cleared (plan 4.0, R10) with one audit row each.
  None of this counts as a recurrence: ``reopened_count`` stays, as the
  portal saw no finding go and come back;
* shown by no current scan: resolved, ``resolution_context`` =
  ``initial_calc`` (left out of mean time to remediate: the time is not when
  the fix happened). An open status becomes ``fixed``; a person's closed
  status stays and gets the resolution time, as live judgment records it.
  The time is that of the unit's first baseline scan after the last one that
  showed the row (the latest such time over the units that showed it). Each
  unit that showed it gets an ``absent`` target.

No drop hold and no rules listing check: there is no earlier judged state to
compare with, and the portal's run has no rule listing (spec 6.9). A unit's
age is not looked at either: an old image's unit is made with its last
receipt and the retirement sweep handles it as any other unit.

A pair whose source in effect is an upload (``sarif_upload``) is judged by
the uploads (D2b-22) and gets no first resolution (``not_portal_judged``); a
pair whose baseline scans all lack a unit target gets none either
(``no_unit_target``): it is cut over all the same (it has a baseline scan,
plan 4.4) and the next baseline scan with a target opens its findings.

Every change gets an audit row from the system actor; the cutover's summary
row carries the counts (:class:`FirstResolution`).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final, Literal

from sqlalchemy import Integer, String, cast, column, func, select, update
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Session

from models import Project, Scan, SecurityCheckRun, SecurityFinding, VulnerabilityFinding
from models.security_finding_vocab import (
    AUTO_RESOLVABLE_STATUSES,
    HUMAN_CLOSED_STATUSES,
    INITIAL_STATUS,
    RESOLVED_STATUS,
)
from services import security_finding_ingest as ingest
from services import security_finding_judgment as judgment
from services.baseline_scan import baseline_scan_condition
from services.portal_unit_key import unit_scan_target
from services.sca_portal_judgment import (
    TOOL_FAMILY,
    VERDICT_CLEARED_REASON,
    _mark_run,
    _observed,
    _prior_runs,
)
from services.sca_verdict import scan_gate, verdict_token_bump
from services.security_check_baseline_source import portal_judges
from services.security_check_self_scan import record_self_scan_run
from services.security_check_units import BaselineRun

F = SecurityFinding
VF = VulnerabilityFinding

#: ``diff.reason`` of the transition audit rows written here.
AUDIT_REASON: Final = "sca_cutover_first_resolution"
#: Resolution context of a first resolution (the stage 2a first calculation's).
INITIAL_CALC: Final = "initial_calc"

SkipReason = Literal["not_portal_judged", "no_unit_target"]


@dataclass
class FirstResolution:
    """What :func:`resolve_first` did, for the cutover's summary row."""

    skipped: SkipReason | None = None
    #: Verdict units with a current baseline scan.
    units: int = 0
    #: Current scans that had no run row and got one.
    runs_recorded: int = 0
    #: Rows without a lifecycle that the current scan shows: opened.
    opened: int = 0
    #: Rows shown by no current scan whose open status became ``fixed``.
    fixed: int = 0
    #: Rows shown by no current scan with a person's closed status, which
    #: got the resolution time.
    closed_resolved: int = 0
    #: Persons' ``fixed`` verdicts a current scan still shows: cleared, and
    #: the row is open.
    fixed_reopened: int = 0
    #: Rows the lifecycle had resolved (or a closed row with a resolution
    #: time) that a current scan still shows, not a person's ``fixed``: open.
    reopened: int = 0
    audit_rows: int = 0

    def counts(self) -> dict[str, Any]:
        return {
            "first_resolution_skipped": self.skipped,
            "first_resolution_units": self.units,
            "first_resolution_runs_recorded": self.runs_recorded,
            "first_resolution_opened": self.opened,
            "first_resolution_fixed": self.fixed,
            "first_resolution_closed_resolved": self.closed_resolved,
            "fixed_reopened": self.fixed_reopened,
            "first_resolution_reopened": self.reopened,
        }


# ---------------------------------------------------------------------------
# The plan for one pair (pure)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RowState:
    """What the plan reads of an identity row."""

    id: uuid.UUID
    status: str | None
    verdict_status: str | None
    resolved_at: datetime | None
    first_detected_at: datetime | None
    sla_started_at: datetime | None
    reopened_count: int


@dataclass
class Plan:
    transitions: list[judgment.FindingTransition] = field(default_factory=list)
    #: Rows whose person's ``fixed`` is cleared.
    cleared: list[uuid.UUID] = field(default_factory=list)


def _opening_status(verdict: str | None) -> str:
    """The status a row opens with: the person's verdict unless ``fixed``."""
    if verdict is None or verdict == RESOLVED_STATUS:
        return INITIAL_STATUS
    return verdict


def plan_rows(
    rows: Iterable[RowState],
    *,
    shown: frozenset[uuid.UUID],
    resolved_at: Mapping[uuid.UUID, datetime],
    opened_at: datetime,
    outcome: FirstResolution,
) -> Plan:
    """The transitions of the module docstring. ``shown``: rows a unit's
    current scan shows. ``resolved_at``: for each row some baseline scan of a
    unit showed and no current scan shows, its resolution time. Rows in
    neither stay. ``opened_at``: the first detection of a row that has none
    (it always has one after the cutover; a guard)."""
    plan = Plan()
    for row in sorted(rows, key=lambda r: r.id):
        verdict, status = row.verdict_status, row.status
        detected = row.first_detected_at or opened_at
        started = row.sla_started_at or detected
        if row.id in shown:
            item: judgment.FindingTransition | None = None
            if status is None:
                item = judgment.FindingTransition(
                    row.id,
                    judgment.TRANSITION_NEW,
                    _opening_status(verdict),
                    detected,
                    started,
                    None,
                    None,
                    row.reopened_count,
                )
                outcome.opened += 1
            elif status == RESOLVED_STATUS:
                item = judgment.FindingTransition(
                    row.id,
                    judgment.TRANSITION_REOPEN,
                    _opening_status(verdict),
                    row.first_detected_at,
                    row.sla_started_at,
                    None,
                    None,
                    row.reopened_count,
                )
                if verdict != RESOLVED_STATUS:
                    outcome.reopened += 1
            elif status in HUMAN_CLOSED_STATUSES and row.resolved_at is not None:
                item = judgment.FindingTransition(
                    row.id,
                    judgment.TRANSITION_CLOSED_REOPEN,
                    None,
                    row.first_detected_at,
                    row.sla_started_at,
                    None,
                    None,
                    row.reopened_count,
                )
                outcome.reopened += 1
            if item is not None:
                plan.transitions.append(item)
            if verdict == RESOLVED_STATUS:
                plan.cleared.append(row.id)
                outcome.fixed_reopened += 1
            continue
        at = resolved_at.get(row.id)
        if at is None:
            continue
        effective = status if status is not None else (verdict or INITIAL_STATUS)
        new_status: str | None
        if effective in AUTO_RESOLVABLE_STATUSES or (status is None and verdict == RESOLVED_STATUS):
            kind, new_status = judgment.TRANSITION_FIXED, RESOLVED_STATUS
            outcome.fixed += 1
        elif effective in HUMAN_CLOSED_STATUSES and (status is None or row.resolved_at is None):
            # A closed row keeps its status; one without a lifecycle gets
            # the person's closed status as it.
            kind = judgment.TRANSITION_CLOSED_RESOLVED
            new_status = verdict if status is None else None
            outcome.closed_resolved += 1
        else:
            # Already resolved.
            continue
        plan.transitions.append(
            judgment.FindingTransition(
                row.id,
                kind,
                new_status,
                detected,
                started,
                at,
                INITIAL_CALC,
                row.reopened_count,
            )
        )
    return plan


# ---------------------------------------------------------------------------
# The units of the pair
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _BaselineScan:
    scan_id: uuid.UUID
    run_id: uuid.UUID | None
    executed_at: datetime
    received_at: datetime

    @property
    def order_key(self) -> tuple[datetime, datetime, uuid.UUID]:
        # Contract 5.3 as BaselineRun.order_key, over the times the scan's
        # run row holds (record_self_scan_run): executed at its creation,
        # received at its completion.
        return BaselineRun(self.scan_id, self.received_at, self.executed_at, None).order_key


def _units(
    session: Session, project_id: uuid.UUID, check_type: str
) -> dict[str, list[_BaselineScan]]:
    """The pair's succeeded baseline scans by unit target, in order."""
    rows = session.execute(
        select(
            Scan.id,
            cast(Scan.kind, String),
            Scan.scan_metadata,
            Scan.input_document,
            Scan.created_at,
            func.coalesce(Scan.completed_at, Scan.created_at),
            SecurityCheckRun.id,
            SecurityCheckRun.executed_at,
            SecurityCheckRun.received_at,
        )
        .join(Project, Project.id == Scan.project_id)
        .outerjoin(SecurityCheckRun, SecurityCheckRun.scan_id == Scan.id)
        .where(
            Scan.project_id == project_id,
            scan_gate(Scan.kind) == check_type,
            Scan.status == "succeeded",
            baseline_scan_condition(
                kind=Scan.kind,
                metadata=Scan.scan_metadata,
                scan_ref=Scan.ref,
                default_branch=Project.default_branch,
            ),
        )
    ).all()
    units: dict[str, list[_BaselineScan]] = {}
    for scan_id, kind, metadata, document, created, completed, run_id, executed, received in rows:
        target = unit_scan_target(kind, scan_metadata=metadata, input_document=document)
        if target is None:
            continue
        units.setdefault(target, []).append(
            _BaselineScan(
                scan_id,
                run_id,
                executed if run_id is not None else created,
                received if run_id is not None else completed,
            )
        )
    for scans in units.values():
        scans.sort(key=lambda s: s.order_key)
    return dict(sorted(units.items()))


def _current_run(
    session: Session, scan: _BaselineScan, outcome: FirstResolution
) -> SecurityCheckRun:
    """The run row of a unit's current scan, recorded when it has none."""
    if scan.run_id is None:
        loaded = session.get(Scan, scan.scan_id)
        if loaded is None:  # pragma: no cover - read under the locks
            raise RuntimeError("a baseline scan went away under the judgment lock")
        record_self_scan_run(session, loaded)
        outcome.runs_recorded += 1
    return session.execute(
        select(SecurityCheckRun)
        .where(SecurityCheckRun.scan_id == scan.scan_id)
        .execution_options(populate_existing=True)
    ).scalar_one()


def _last_sightings(
    session: Session, units: Mapping[str, Sequence[_BaselineScan]]
) -> dict[uuid.UUID, dict[str, int]]:
    """Per identity row: per unit that showed it, the position of the last
    baseline scan of the unit that did. One grouped statement over a VALUES
    list of the scans."""
    targets = list(units)
    data = [
        (scan.scan_id, index, position)
        for index, target in enumerate(targets)
        for position, scan in enumerate(units[target])
    ]
    if not data:
        return {}
    scans = sql_values(
        column("scan_id", PG_UUID(as_uuid=True)),
        column("unit_index", Integer()),
        column("position", Integer()),
        name="first_resolution_scans",
    ).data(data)
    found: dict[uuid.UUID, dict[str, int]] = {}
    for finding_id, index, position in session.execute(
        select(VF.security_finding_id, scans.c.unit_index, func.max(scans.c.position))
        .join(scans, scans.c.scan_id == VF.scan_id)
        .where(VF.security_finding_id.is_not(None))
        .group_by(VF.security_finding_id, scans.c.unit_index)
    ):
        found.setdefault(finding_id, {})[targets[index]] = int(position)
    return found


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def resolve_first(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    audit: ingest.AuditBatch,
    *,
    now: datetime,
    in_time: Callable[[], None] = lambda: None,
) -> FirstResolution:
    """The first resolution of one pair (module docstring). The caller holds
    the pair's judgment lock, has set its cutover time, and commits or rolls
    back. ``in_time`` raises when the cutover's budget is spent."""
    outcome = FirstResolution()
    if not portal_judges(session, project_id, check_type):
        outcome.skipped = "not_portal_judged"
        return outcome
    units = _units(session, project_id, check_type)
    if not units:
        outcome.skipped = "no_unit_target"
        return outcome

    shown: set[uuid.UUID] = set()
    #: The first unit (by target) whose current scan shows a row: where its
    #: audit row points.
    shown_anchor: dict[uuid.UUID, str] = {}
    targets: list[judgment.TargetChange] = []
    unit_ids: dict[str, uuid.UUID] = {}
    current_runs: dict[str, uuid.UUID] = {}
    context: dict[str, dict[str, Any]] = {}
    for target, scans in units.items():
        in_time()
        current = scans[-1]
        run = _current_run(session, current, outcome)
        _mark_run(session, run, target)
        prior = _prior_runs(session, run)
        baseline = BaselineRun(run.id, run.received_at, run.executed_at, run.commit_sha)
        plan = ingest.UnitPlan(
            tool_family=TOOL_FAMILY,
            scan_target=target,
            run=baseline,
            eligible=True,
            prior_runs=prior,
            becomes_current=judgment.becomes_current(prior, baseline),
            start_judgment=False,
            awaiting_initial_calc=False,
        )
        if not plan.becomes_current:
            # The current scan is the newest baseline scan of the unit, and
            # no run of the unit was judged before the cutover (2b-09a judges
            # cut-over pairs only): a later judged run means the rows were
            # edited by hand. Refuse rather than guess.
            raise RuntimeError(f"a later run of unit {target!r} was judged before the cutover")
        unit = ingest._locked_unit(session, run, plan)
        ingest._keep_unit(session, unit, run, plan)
        unit_ids[target] = unit.id
        current_runs[target] = run.id
        context[target] = {
            "scan_id": current.scan_id,
            "run_id": run.id,
            "unit_id": unit.id,
            "scan_target": target,
        }
        existing = {t.finding_id: t.state for t in ingest._unit_targets(session, unit.id)}
        for finding_id in sorted(_observed(session, current.scan_id)):
            shown.add(finding_id)
            shown_anchor.setdefault(finding_id, target)
            if existing.get(finding_id) != judgment.STATE_PRESENT:
                targets.append(
                    judgment.TargetChange(
                        finding_id,
                        unit.id,
                        existing.get(finding_id),
                        judgment.STATE_PRESENT,
                        None,
                        run.id,
                    )
                )
    outcome.units = len(units)
    in_time()

    sightings = _last_sightings(session, units)
    resolved_at: dict[uuid.UUID, datetime] = {}
    anchor: dict[uuid.UUID, str] = {}
    for finding_id, by_unit in sightings.items():
        if finding_id in shown:
            continue
        times: list[tuple[datetime, str]] = []
        for target, position in by_unit.items():
            # The current scan does not show it, so a later scan exists.
            resolving = units[target][position + 1]
            times.append((resolving.received_at, target))
            targets.append(
                judgment.TargetChange(
                    finding_id,
                    unit_ids[target],
                    None,
                    judgment.STATE_ABSENT,
                    None,
                    current_runs[target],
                )
            )
        at, target = max(times)
        resolved_at[finding_id] = at
        anchor[finding_id] = target

    loaded = list(
        session.execute(
            select(F)
            .where(F.project_id == project_id, F.check_type == check_type)
            .order_by(F.id)
            .execution_options(populate_existing=True)
        ).scalars()
    )
    states = [
        RowState(
            row.id,
            row.status,
            row.verdict_status,
            row.resolved_at,
            row.first_detected_at,
            row.sla_started_at,
            row.reopened_count,
        )
        for row in loaded
    ]
    plan_result = plan_rows(
        states,
        shown=frozenset(shown),
        resolved_at=resolved_at,
        opened_at=now,
        outcome=outcome,
    )
    in_time()
    ingest.write_targets(session, project_id, check_type, targets, {})
    findings = {row.id: ingest.finding_row(row, secondary=False) for row in loaded}

    def where(item: judgment.FindingTransition) -> dict[str, Any]:
        target = shown_anchor.get(item.finding_id) or anchor.get(item.finding_id)
        return {
            **(context[target] if target is not None else {}),
            "event": "first_resolution",
            "system_action": True,
        }

    before = len(audit.rows)
    ingest.write_finding_transitions(
        session,
        project_id,
        check_type,
        plan_result.transitions,
        findings,
        audit,
        reason=AUDIT_REASON,
        context=where,
    )
    _clear_fixed(
        session,
        project_id,
        check_type,
        plan_result.cleared,
        audit,
        now,
        anchor=shown_anchor,
        context=context,
    )
    outcome.audit_rows = len(audit.rows) - before
    return outcome


def _clear_fixed(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    finding_ids: Sequence[uuid.UUID],
    audit: ingest.AuditBatch,
    now: datetime,
    *,
    anchor: Mapping[uuid.UUID, str],
    context: Mapping[str, Mapping[str, Any]],
) -> None:
    """Clear the persons' ``fixed`` a current scan still shows (R10). A
    person-owned column changes, so the row's ``If-Match`` token moves
    (unit 2b-10e, :func:`services.sca_verdict.verdict_token_bump`)."""
    if not finding_ids:
        return
    cleared: list[uuid.UUID] = []
    for start in range(0, len(finding_ids), ingest.BATCH_SIZE):
        cleared.extend(
            session.execute(
                update(F)
                .where(
                    F.id.in_(list(finding_ids[start : start + ingest.BATCH_SIZE])),
                    F.project_id == project_id,
                    F.check_type == check_type,
                    F.verdict_status == RESOLVED_STATUS,
                )
                .values(
                    verdict_status=None,
                    verdict_changed_at=verdict_token_bump(now),
                    updated_at=func.now(),
                )
                .returning(F.id),
                execution_options={"synchronize_session": False},
            ).scalars()
        )
    if len(cleared) != len(finding_ids):
        raise RuntimeError(
            f"person's verdict changed under the judgment lock "
            f"({len(cleared)} of {len(finding_ids)} cleared)"
        )
    for finding_id in sorted(cleared):
        audit.add(
            "update",
            F.__tablename__,
            finding_id,
            {
                "reason": VERDICT_CLEARED_REASON,
                "project_id": project_id,
                "check_type": check_type,
                **context[anchor[finding_id]],
                "event": "first_resolution",
                "previous_verdict_status": RESOLVED_STATUS,
                "verdict_status": None,
                "system_action": True,
            },
        )


__all__ = [
    "AUDIT_REASON",
    "INITIAL_CALC",
    "FirstResolution",
    "Plan",
    "RowState",
    "plan_rows",
    "resolve_first",
]
