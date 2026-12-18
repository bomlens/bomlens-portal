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
current scan is the one :func:`services.security_check_units.select_current`
picks from their runs (contract 5.3: order key, and a rebuilt old commit does
not take over), as live judgment picks it. That scan's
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

* a row the cutover's verdict move resolved at the cutover (a person's
  ``fixed`` on a tracked row: resolved now, no context) that no current scan
  shows keeps its resolution time and gets ``initial_calc``: the time is the
  cutover's, not the fix's.

A resolution time is never earlier than the row's first detection.

A sudden drop holds the unit (security review of 2b-10c, S1), with the
thresholds live judgment uses (``SECURITY_CHECK_DROP_HOLD_MIN`` and
``_RATIO``, plan D2-11), measured against what the unit's baseline scans
before its current one showed within ``SECURITY_CHECK_TARGET_RETIRE_DAYS``
of it (stage 2b-16b; counted over every earlier scan, a project that fixed
everything long ago was held for ever): when the current scan links no row
while those scans linked some, or when the rows they showed that no current
scan shows reach both thresholds against the rows they showed. A held unit
is left alone: its run is not marked, it gets no unit row
and no target, and no row it shows or showed is opened or resolved through it
(a row another unit's current scan shows still opens through that unit). The
other units proceed. The summary names the held units; the next baseline scan
of the unit is judged live as a first run. There is no rules listing check
(the portal's run has none, spec 6.9), and a unit's age is not looked at: an
old image's unit is made with its last receipt and the retirement sweep
handles it as any other unit.

A pair with a run already marked with the portal's unit (live judgment ran
before the cutover, which it does not do, or rows were edited by hand) is
refused whole (:class:`UnitAlreadyJudged`, the pair state
``unit_already_judged``): what the units already hold cannot be guessed.

A pair whose source in effect is an upload (``sarif_upload``) is judged by
the uploads (D2b-22) and gets no first resolution (``not_portal_judged``); a
pair whose baseline scans all lack a unit target gets none either
(``no_unit_target``), and neither does a pair whose every unit is held: the
cutover refuses both and rolls them back (stage 2b-12b, plan M1), so they
stay on the scan rows until a baseline scan with a target, or one that is
not a sudden drop, arrives.

Every change gets an audit row from the system actor; the cutover's summary
row carries the counts (:class:`FirstResolution`).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Final, Literal

from sqlalchemy import Integer, String, cast, column, exists, func, select, update
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from core.config import (
    security_check_drop_hold_min,
    security_check_drop_hold_ratio,
    security_check_target_retire_days,
)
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
)
from services.sca_verdict import scan_gate, verdict_token_bump
from services.security_check_baseline_source import portal_judges
from services.security_check_self_scan import SELF_SCAN, record_self_scan_run
from services.security_check_units import BaselineRun, select_current

F = SecurityFinding
VF = VulnerabilityFinding
R = SecurityCheckRun

#: ``diff.reason`` of the transition audit rows written here.
AUDIT_REASON: Final = "sca_cutover_first_resolution"
#: Resolution context of a first resolution (the stage 2a first calculation's).
INITIAL_CALC: Final = "initial_calc"

SkipReason = Literal["not_portal_judged", "no_unit_target"]
HoldReason = Literal["empty_scan", "drop"]


class UnitAlreadyJudged(Exception):
    """A run of the pair already carries the portal's unit (module
    docstring); the cutover refuses the pair."""


def judged_run_condition(project_id: Any, check_type: Any) -> ColumnElement[bool]:
    """A run of the pair marked with a portal verdict unit. Before the
    cutover there is none; the pair state ``unit_already_judged`` and
    :func:`resolve_first` read this one rule."""
    return exists().where(
        R.project_id == project_id,
        R.check_type == check_type,
        R.source == SELF_SCAN,
        R.tool_family == TOOL_FAMILY,
    )


@dataclass
class UnitResult:
    """One verdict unit's part of the first resolution (``--dry-run`` lists
    them)."""

    scan_target: str
    scan_id: uuid.UUID
    #: Rows the unit's current scan links.
    shows: int
    #: Rows the unit's baseline scans before the current one linked within
    #: ``SECURITY_CHECK_TARGET_RETIRE_DAYS`` of it (stage 2b-16b, see
    #: :func:`unit_hold`).
    shown_before: int
    #: Rows some baseline scan of the unit showed that no current scan
    #: shows: what it would resolve.
    would_resolve: int
    held: HoldReason | None = None
    #: Of ``shown_before``, rows no current scan shows: the sudden drop
    #: :func:`unit_hold` weighs.
    dropped: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "scan_target": self.scan_target,
            "scan_id": str(self.scan_id),
            "shows": self.shows,
            "shown_before": self.shown_before,
            "would_resolve": self.would_resolve,
            "held": self.held,
            "dropped": self.dropped,
        }


@dataclass
class FirstResolution:
    """What :func:`resolve_first` did, for the cutover's summary row."""

    skipped: SkipReason | None = None
    #: Verdict units resolved from their current baseline scan.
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
    #: Rows the verdict move resolved at the cutover that no current scan
    #: shows: their resolution is marked ``initial_calc``.
    cutover_fixed: int = 0
    #: Persons' ``fixed`` verdicts a current scan still shows: cleared, and
    #: the row is open.
    fixed_reopened: int = 0
    #: Rows the lifecycle had resolved (or a closed row with a resolution
    #: time) that a current scan still shows, not a person's ``fixed``: open.
    reopened: int = 0
    audit_rows: int = 0
    #: Every unit with a current baseline scan, held ones included.
    by_unit: list[UnitResult] = field(default_factory=list)

    @property
    def held_units(self) -> list[str]:
        return [unit.scan_target for unit in self.by_unit if unit.held is not None]

    def counts(self) -> dict[str, Any]:
        return {
            "first_resolution_skipped": self.skipped,
            "first_resolution_units": self.units,
            "first_resolution_units_held": len(self.held_units),
            "first_resolution_held_units": self.held_units,
            "first_resolution_runs_recorded": self.runs_recorded,
            "first_resolution_opened": self.opened,
            "first_resolution_fixed": self.fixed,
            "first_resolution_closed_resolved": self.closed_resolved,
            "first_resolution_cutover_fixed": self.cutover_fixed,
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
    resolution_context: str | None = None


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
    neither stay. ``opened_at``: the cutover's moment; the first detection of
    a row that has none (it always has one after the cutover; a guard), and
    the resolution time the verdict move gave a person's ``fixed``."""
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
        if row.first_detected_at is not None and at < row.first_detected_at:
            # Never resolved before it was first detected (review note N5).
            at = row.first_detected_at
        effective = status if status is not None else (verdict or INITIAL_STATUS)
        new_status: str | None
        if (
            status == RESOLVED_STATUS
            and row.resolution_context is None
            and row.resolved_at == opened_at
        ):
            # The verdict move resolved it at the cutover (a person's fixed on
            # a tracked row): keep the time, leave it out of MTTR (N1).
            kind, new_status, at = judgment.TRANSITION_FIXED, RESOLVED_STATUS, opened_at
            outcome.cutover_fixed += 1
        elif effective in AUTO_RESOLVABLE_STATUSES or (
            status is None and verdict == RESOLVED_STATUS
        ):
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


def unit_hold(
    *,
    shows: int,
    shown_before: int,
    would_resolve: int,
    thresholds: judgment.DropHoldThresholds,
) -> HoldReason | None:
    """Whether a unit's first resolution is held (module docstring, S1).

    ``shown_before`` is what the unit's baseline scans before its current
    one showed within ``SECURITY_CHECK_TARGET_RETIRE_DAYS`` of it and
    ``would_resolve`` the part of it no current scan shows: a unit whose
    findings were all fixed longer ago than that is not a sudden drop now,
    and two empty scans in a row do not hide one (stage 2b-16b)."""
    if shows == 0 and shown_before > 0:
        return "empty_scan"
    if judgment._drop_triggered(would_resolve, shown_before, thresholds):
        return "drop"
    return None


# ---------------------------------------------------------------------------
# The units of the pair
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _BaselineScan:
    scan_id: uuid.UUID
    run_id: uuid.UUID | None
    executed_at: datetime
    received_at: datetime
    commit_sha: str | None

    @property
    def run(self) -> BaselineRun:
        """The scan as live judgment orders it: its run row (times written
        by record_self_scan_run: executed at its creation, received at its
        completion), or those times under the scan's id when it has none."""
        return BaselineRun(
            self.run_id or self.scan_id, self.received_at, self.executed_at, self.commit_sha
        )


@dataclass
class _Unit:
    target: str
    #: Baseline scans by order key.
    scans: list[_BaselineScan]
    current: _BaselineScan
    position: int


def _units(session: Session, project_id: uuid.UUID, check_type: str) -> dict[str, _Unit]:
    """The pair's succeeded baseline scans by unit target, each unit's
    current scan picked as live judgment picks its run."""
    rows = session.execute(
        select(
            Scan.id,
            cast(Scan.kind, String),
            Scan.scan_metadata,
            Scan.input_document,
            Scan.created_at,
            func.coalesce(Scan.completed_at, Scan.created_at),
            R.id,
            R.executed_at,
            R.received_at,
            R.commit_sha,
        )
        .join(Project, Project.id == Scan.project_id)
        .outerjoin(R, R.scan_id == Scan.id)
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
    grouped: dict[str, list[_BaselineScan]] = {}
    for (
        scan_id,
        kind,
        metadata,
        document,
        created,
        completed,
        run_id,
        executed,
        received,
        commit_sha,
    ) in rows:
        target = unit_scan_target(kind, scan_metadata=metadata, input_document=document)
        if target is None:
            continue
        grouped.setdefault(target, []).append(
            _BaselineScan(
                scan_id,
                run_id,
                executed if run_id is not None else created,
                received if run_id is not None else completed,
                commit_sha if run_id is not None else None,
            )
        )
    units: dict[str, _Unit] = {}
    for target, scans in sorted(grouped.items()):
        scans.sort(key=lambda s: s.run.order_key)
        chosen = select_current([scan.run for scan in scans]).current.id
        position = next(i for i, scan in enumerate(scans) if scan.run.id == chosen)
        units[target] = _Unit(target, scans, scans[position], position)
    return units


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
        select(R).where(R.scan_id == scan.scan_id).execution_options(populate_existing=True)
    ).scalar_one()


def _sightings(
    session: Session, units: Mapping[str, _Unit]
) -> dict[uuid.UUID, dict[str, tuple[int, int]]]:
    """Per identity row: per unit that showed it, the positions of the first
    and the last baseline scan of the unit that did. One grouped statement
    over a VALUES list of the scans."""
    targets = list(units)
    data = [
        (scan.scan_id, index, position)
        for index, target in enumerate(targets)
        for position, scan in enumerate(units[target].scans)
    ]
    if not data:  # pragma: no cover - a unit has a scan
        return {}
    scans = sql_values(
        column("scan_id", PG_UUID(as_uuid=True)),
        column("unit_index", Integer()),
        column("position", Integer()),
        name="first_resolution_scans",
    ).data(data)
    found: dict[uuid.UUID, dict[str, tuple[int, int]]] = {}
    for finding_id, index, first, last in session.execute(
        select(
            VF.security_finding_id,
            scans.c.unit_index,
            func.min(scans.c.position),
            func.max(scans.c.position),
        )
        .join(scans, scans.c.scan_id == VF.scan_id)
        .where(VF.security_finding_id.is_not(None))
        .group_by(VF.security_finding_id, scans.c.unit_index)
    ):
        found.setdefault(finding_id, {})[targets[index]] = (int(first), int(last))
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
    back. ``in_time`` raises when the cutover's budget is spent. Raises
    :class:`UnitAlreadyJudged` for a pair with a run already marked."""
    outcome = FirstResolution()
    if session.execute(select(judged_run_condition(project_id, check_type))).scalar():
        raise UnitAlreadyJudged(f"{project_id}:{check_type}")
    if not portal_judges(session, project_id, check_type):
        outcome.skipped = "not_portal_judged"
        return outcome
    units = _units(session, project_id, check_type)
    if not units:
        outcome.skipped = "no_unit_target"
        return outcome

    observed = {target: _observed(session, unit.current.scan_id) for target, unit in units.items()}
    every_shown: set[uuid.UUID] = set().union(*observed.values())
    sightings = _sightings(session, units)
    thresholds = judgment.DropHoldThresholds(
        min_count=security_check_drop_hold_min(), ratio=security_check_drop_hold_ratio()
    )
    retire = timedelta(days=security_check_target_retire_days())
    held: set[str] = set()
    for target, unit in units.items():
        would_resolve = 0
        for finding_id, by_unit in sightings.items():
            if (
                target in by_unit
                and finding_id not in observed[target]
                and finding_id not in every_shown
            ):
                would_resolve += 1
        # What the unit showed before: every finding its baseline scans
        # ordered before the current one linked, within
        # SECURITY_CHECK_TARGET_RETIRE_DAYS of the current scan (stage 2b-16b,
        # security review). Unbounded, a unit that fixed everything long ago
        # was held for ever; only the previous scan, a large scan followed
        # by two empty ones would resolve everything at the cutover.
        window_start = unit.current.received_at - retire
        previous: frozenset[uuid.UUID] = frozenset().union(
            *(
                _observed(session, scan.scan_id)
                for scan in unit.scans[: unit.position]
                if scan.received_at >= window_start
            )
        )
        dropped = len(previous - every_shown)
        result = UnitResult(
            target,
            unit.current.scan_id,
            len(observed[target]),
            len(previous),
            would_resolve,
            unit_hold(
                shows=len(observed[target]),
                shown_before=len(previous),
                would_resolve=dropped,
                thresholds=thresholds,
            ),
            dropped=dropped,
        )
        outcome.by_unit.append(result)
        if result.held is not None:
            held.add(target)
    active = {target: unit for target, unit in units.items() if target not in held}

    shown: set[uuid.UUID] = set()
    #: The first unit (by target) whose current scan shows a row: where its
    #: audit row points.
    shown_anchor: dict[uuid.UUID, str] = {}
    targets: list[judgment.TargetChange] = []
    unit_ids: dict[str, uuid.UUID] = {}
    current_runs: dict[str, uuid.UUID] = {}
    context: dict[str, dict[str, Any]] = {}
    for target, unit in active.items():
        in_time()
        current = unit.current
        run = _current_run(session, current, outcome)
        _mark_run(session, run, target)
        # No run of the pair carries a unit yet (refused above), so the unit
        # has no prior run and this one is its current run.
        baseline = BaselineRun(run.id, run.received_at, run.executed_at, run.commit_sha)
        plan = ingest.UnitPlan(
            tool_family=TOOL_FAMILY,
            scan_target=target,
            run=baseline,
            eligible=True,
            prior_runs=(),
            becomes_current=True,
            start_judgment=False,
            awaiting_initial_calc=False,
        )
        row = ingest._locked_unit(session, run, plan)
        ingest._keep_unit(session, row, run, plan)
        unit_ids[target] = row.id
        current_runs[target] = run.id
        context[target] = {
            "scan_id": current.scan_id,
            "run_id": run.id,
            "unit_id": row.id,
            "scan_target": target,
        }
        existing = {t.finding_id: t.state for t in ingest._unit_targets(session, row.id)}
        for finding_id in sorted(observed[target]):
            shown.add(finding_id)
            shown_anchor.setdefault(finding_id, target)
            if existing.get(finding_id) != judgment.STATE_PRESENT:
                targets.append(
                    judgment.TargetChange(
                        finding_id,
                        row.id,
                        existing.get(finding_id),
                        judgment.STATE_PRESENT,
                        None,
                        run.id,
                    )
                )
    outcome.units = len(active)
    in_time()

    resolved_at: dict[uuid.UUID, datetime] = {}
    anchor: dict[uuid.UUID, str] = {}
    for finding_id, by_unit in sightings.items():
        if finding_id in every_shown or any(target in held for target in by_unit):
            # Shown somewhere (a held unit's current scan included), or a
            # held unit showed it: nothing resolves it here.
            continue
        times: list[tuple[datetime, str]] = []
        for target, (_, last) in by_unit.items():
            unit = units[target]
            # The first baseline scan of the unit after the last one that
            # showed it; the current scan when none is later (a rebuilt old
            # commit that did not take over showed it last).
            later = unit.scans[last + 1] if last + 1 < len(unit.scans) else unit.current
            times.append((later.received_at, target))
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
            row.resolution_context,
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
    "UnitAlreadyJudged",
    "UnitResult",
    "judged_run_condition",
    "unit_hold",
    "Plan",
    "RowState",
    "plan_rows",
    "resolve_first",
]
