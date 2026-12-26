# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""First state calculation of the finding layer (stage 2a, unit 2a-06). Sync
SQLAlchemy.

A ``(project_id, check_type)`` pair with baseline history from before
``SECURITY_FINDING_STATES_ENABLED`` has no first-calculation flag, and live
judgment skips it (R1). This module finishes such a pair in one transaction,
holding the judgment lock, and sets the flag at the end so live ingestion
takes over. A pair whose flag is already set when the lock is taken is left
alone, which is what makes a second pass, a concurrent pass, or a pass racing
a live ingest change nothing.

Per pair:

1. The verdict units are rebuilt from the surviving baseline runs (contract
   5.3, :func:`services.security_check_units.select_current`): current run,
   previous current run, and the runs that became current when they arrived
   ("current-making" runs). Missing unit rows are created.
2. R3: ``first_seen_baseline_at`` and ``last_seen_baseline_*`` are
   recomputed from the current-making runs whose occurrences survive, at
   their ``received_at``. A value no surviving run can explain came from a
   run retention removed and is kept, since that run cannot be judged again.
3. Every non-secret finding a current baseline run has seen gets a status
   (posture plan, "첫 상태 계산"; R2 decides the conservative part):

   * shown by the current run of an active unit: ``new``, ``present`` there;
   * shown only by the current run of an inactive unit: ``new``, held
     (``initial_calc``) in that unit;
   * shown by no current run: ``fixed`` (``resolution_context`` =
     ``initial_calc``, ``resolved_at`` = receipt of the first current-making
     run after the last one that showed it) only when that last run still
     exists with its occurrences, its unit is active, the next run's
     occurrences exist too, and the rules listing check of spec 6.9 passes
     between those two runs. Otherwise ``new`` and held (``initial_calc``):
     a person decides. No drop hold: there is no earlier state to compare.

   A finding no current baseline run has seen stays without a status
   (pull request observation). Secondary-source findings stay without one
   too (R14).
4. Secrets (R4): every secret still without a status becomes ``new``; the
   targets carry "no longer detected" as in live ingestion.
5. D2-10: an open finding's SLA starts at ``max(first detection, deploy
   time)``. The deploy time is the time this calculation sets the pair's flag
   (``security_check_judgment_states.initial_calc_completed_at``, the
   transaction's ``now()``): the moment the pair's states start to be kept.

Every status change and every hold gets one audit row through the ingest
path's writers (R13, redaction included), and the flag gets one with the
counts. Changes to the baseline observation columns ride on the finding's
transition row; a finding whose columns change without a status change is
counted in the flag row, as ingestion counts them in its run row.
"""

from __future__ import annotations

import time
import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import Table, bindparam, exists, func, select, union, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.config import security_finding_states_enabled
from core.db import sync_session_scope
from models import (
    SecurityCheckJudgmentState,
    SecurityCheckResult,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingTarget,
)
from models.security_finding_vocab import INITIAL_STATUS, RESOLVED_STATUS
from models.sync_state import SYNC_SKIPPED_DISABLED
from services import security_finding_judgment as judgment
from services.security_check_baseline_source import (
    freeze_automatic,
    notify_recorded_self_scan,
    portal_observation_condition,
)
from services.security_check_ingest_service import acquire_judgment_lock
from services.security_check_self_scan import SELF_SCAN
from services.security_check_units import (
    BaselineRun,
    current_making,
    is_active,
    select_current,
)
from services.security_finding_ingest import (
    BATCH_SIZE,
    AuditBatch,
    finding_row,
    flag_set,
    is_secondary_source,
    is_secret_finding,
    set_flag,
    team_of,
    write_finding_transitions,
    write_holds,
    write_targets,
)

log = structlog.get_logger("security_finding.initial_calc")

#: Hold reason and resolution context of this calculation.
INITIAL_CALC = "initial_calc"

#: ``reason`` of the audit rows written here.
AUDIT_REASON_TRANSITION = "security_finding_initial_calc"
AUDIT_REASON_COMPLETED = "security_finding_initial_calc_completed"

UnitKey = tuple[str | None, str]


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


@dataclass
class PairResult:
    """What :func:`calculate_pair` did for one pair."""

    skipped: bool = False
    units_created: int = 0
    opened: int = 0
    fixed: int = 0
    held: int = 0
    holds_opened: int = 0
    secrets_opened: int = 0
    baseline_recomputed: int = 0
    without_state: int = 0
    without_unit: int = 0
    audit_rows: int = 0
    #: The source the calculation recorded (``freeze_automatic``), if any.
    baseline_source_recorded: str | None = None

    def counts(self) -> dict[str, int]:
        return {
            "units_created": self.units_created,
            "opened": self.opened,
            "fixed": self.fixed,
            "held": self.held,
            "holds_opened": self.holds_opened,
            "secrets_opened": self.secrets_opened,
            "baseline_recomputed": self.baseline_recomputed,
            "without_state": self.without_state,
            "without_unit": self.without_unit,
        }


@dataclass
class RunSummary:
    """What :func:`run_initial_calc` did over every waiting pair."""

    enabled: bool = True
    pairs: int = 0
    pairs_calculated: int = 0
    pairs_skipped: int = 0
    failed_checks: int = 0
    #: Pairs not started because the time budget ran out; the next pass
    #: takes them. Not a failure.
    pairs_left: int = 0
    totals: dict[str, int] = field(default_factory=dict)

    @property
    def unfinished(self) -> bool:
        return self.pairs_left > 0

    def as_dict(self) -> dict[str, Any]:
        if not self.enabled:
            return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
        return {
            "enabled": True,
            "pairs": self.pairs,
            "pairs_calculated": self.pairs_calculated,
            "pairs_skipped": self.pairs_skipped,
            "failed_checks": self.failed_checks,
            "pairs_left": self.pairs_left,
            "unfinished": self.unfinished,
            **self.totals,
        }


# ---------------------------------------------------------------------------
# Which pairs wait
# ---------------------------------------------------------------------------


def pairs_awaiting(session: Session) -> list[tuple[uuid.UUID, str]]:
    """Pairs with baseline history and no flag (R1), as live ingestion reads
    history: a baseline run, or a finding a baseline run has seen."""
    run = SecurityCheckRun
    finding = SecurityFinding
    state = SecurityCheckJudgmentState
    history = union(
        select(run.project_id, run.check_type).where(run.baseline_eligible.is_(True)),
        select(finding.project_id, finding.check_type).where(
            finding.first_seen_baseline_at.is_not(None)
        ),
    ).subquery()
    flagged = exists().where(
        state.project_id == history.c.project_id,
        state.check_type == history.c.check_type,
        state.initial_calc_completed_at.is_not(None),
    )
    rows = session.execute(
        select(history.c.project_id, history.c.check_type)
        .where(~flagged)
        .order_by(history.c.project_id, history.c.check_type)
    ).all()
    return [(project_id, check_type) for project_id, check_type in rows]


# ---------------------------------------------------------------------------
# Units rebuilt from the surviving baseline runs
# ---------------------------------------------------------------------------


@dataclass
class _Unit:
    key: UnitKey
    runs: list[SecurityCheckRun]
    #: Arrival order (contract 5.3 replays in it).
    arrival: list[BaselineRun]
    current: uuid.UUID
    previous: uuid.UUID | None
    #: Runs that became the unit's current run when they arrived, in arrival
    #: order. The current run is the last of them.
    current_making: list[uuid.UUID]
    last_received_at: datetime
    row: SecurityCheckUnit | None = None
    active: bool = True


def _baseline(run: SecurityCheckRun) -> BaselineRun:
    return BaselineRun(run.id, run.received_at, run.executed_at, run.commit_sha)


def _arrival(runs: Sequence[BaselineRun]) -> list[BaselineRun]:
    return sorted(runs, key=lambda r: (r.received_at, r.id))


def _build_unit(key: UnitKey, runs: list[SecurityCheckRun]) -> _Unit:
    arrival = _arrival([_baseline(r) for r in runs])
    making = current_making(arrival)
    selection = select_current(arrival)
    current = selection.current
    before = arrival[: arrival.index(current)]
    previous = select_current(before).current.id if before else None
    if making[-1] != current.id:  # pragma: no cover - select_current replays the same
        raise RuntimeError("the current run is not the last current-making run")
    return _Unit(
        key=key,
        runs=runs,
        arrival=arrival,
        current=current.id,
        previous=previous,
        current_making=making,
        last_received_at=selection.last_received_at,
    )


def _load_units(session: Session, project_id: uuid.UUID, check_type: str) -> dict[UnitKey, _Unit]:
    run = SecurityCheckRun
    grouped: dict[UnitKey, list[SecurityCheckRun]] = defaultdict(list)
    for row in session.execute(
        select(run).where(
            run.project_id == project_id,
            run.check_type == check_type,
            run.baseline_eligible.is_(True),
        )
    ).scalars():
        grouped[(row.tool_family, row.scan_target)].append(row)
    return {key: _build_unit(key, runs) for key, runs in sorted(grouped.items(), key=_sort_key)}


def _sort_key(item: tuple[UnitKey, Any]) -> tuple[str, str]:
    (family, target), _ = item
    return (family or "", target)


def _keep_unit_rows(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    units: dict[UnitKey, _Unit],
    now: datetime,
) -> int:
    """Create the missing unit rows, lock them all, and decide activity.

    A stored row's retirement, or its absence, wins over the computed
    activity, as in retention (R2). A row live ingestion kept while the pair
    waited stands on the same runs; one whose current run differs (it cannot
    under the lock, unless rows were edited by hand) is moved to the
    computed one so live judgment continues from what was judged here.
    """
    unit = SecurityCheckUnit
    created = 0
    for item in units.values():
        family, target = item.key
        inserted = session.execute(
            pg_insert(unit)
            .values(
                id=uuid.uuid4(),
                project_id=project_id,
                check_type=check_type,
                tool_family=family,
                scan_target=target,
                current_run_id=item.current,
                previous_current_run_id=item.previous,
                last_baseline_received_at=item.last_received_at,
            )
            .on_conflict_do_nothing(constraint="uq_security_check_units_unit")
            .returning(unit.id)
        ).scalar_one_or_none()
        row = session.execute(
            select(unit)
            .where(
                unit.project_id == project_id,
                unit.check_type == check_type,
                unit.tool_family.is_not_distinct_from(family),
                unit.scan_target == target,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one()
        if inserted is not None:
            created += 1
            item.active = is_active(select_current(item.arrival), now)
        else:
            item.active = row.retired_at is None
            values: dict[str, Any] = {}
            if row.current_run_id != item.current:
                values.update(current_run_id=item.current, previous_current_run_id=item.previous)
            if row.last_baseline_received_at is None or (
                row.last_baseline_received_at < item.last_received_at
            ):
                values["last_baseline_received_at"] = item.last_received_at
            if values:
                session.execute(
                    update(unit).where(unit.id == row.id).values(**values, updated_at=func.now()),
                    execution_options={"synchronize_session": False},
                )
                session.refresh(row)
        item.row = row
    return created


# ---------------------------------------------------------------------------
# Occurrences
# ---------------------------------------------------------------------------


def _observations(
    session: Session, project_id: uuid.UUID, check_type: str
) -> dict[uuid.UUID, set[uuid.UUID]]:
    """Finding ids per baseline run that still has its occurrences."""
    result = SecurityCheckResult
    run = SecurityCheckRun
    seen: dict[uuid.UUID, set[uuid.UUID]] = defaultdict(set)
    for run_id, finding_id in session.execute(
        select(result.run_id, result.finding_id)
        .join(run, run.id == result.run_id)
        .where(
            run.project_id == project_id,
            run.check_type == check_type,
            run.baseline_eligible.is_(True),
        )
        .distinct()
    ):
        seen[run_id].add(finding_id)
    return seen


def _content_known(run: SecurityCheckRun, seen: dict[uuid.UUID, set[uuid.UUID]]) -> bool:
    """Whether the run's occurrences are all still there: retention's step 1
    removes them and keeps the run row (``results_stored`` stays)."""
    return run.results_stored == 0 or run.id in seen


# ---------------------------------------------------------------------------
# One pair
# ---------------------------------------------------------------------------


@dataclass
class _Plan:
    """What the pair's calculation writes."""

    columns: list[dict[str, Any]] = field(default_factory=list)
    transitions: list[judgment.FindingTransition] = field(default_factory=list)
    #: Audit context per finding id.
    context: dict[uuid.UUID, dict[str, Any]] = field(default_factory=dict)
    targets: list[judgment.TargetChange] = field(default_factory=list)
    #: ``(unit key, run id)`` to the findings held there.
    holds: dict[tuple[UnitKey, uuid.UUID], list[uuid.UUID]] = field(
        default_factory=lambda: defaultdict(list)
    )
    #: Findings whose columns changed without a status change.
    recomputed_only: int = 0
    #: Every active unit's current run still has its occurrences.
    currents_known: bool = True


def calculate_pair(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    task_id: str | None = None,
) -> PairResult:
    """The first state calculation of one pair. The caller commits.

    Takes the judgment lock first and does nothing when the flag is already
    set, so it is safe against itself and against live ingestion.
    """
    acquire_judgment_lock(session, project_id, check_type)
    if flag_set(session, project_id, check_type):
        return PairResult(skipped=True)

    now: datetime = session.execute(select(func.now())).scalar_one()
    # The source in effect is recorded before the plan reads it: a portal
    # scan finishing while the plan is built must not leave the findings
    # judged as the baseline and the gate recorded as secondary.
    recorded = freeze_automatic(session, project_id, check_type, now)
    secondary = is_secondary_source(session, project_id, check_type)
    units = _load_units(session, project_id, check_type)
    result = PairResult(baseline_source_recorded=recorded)
    result.units_created = _keep_unit_rows(session, project_id, check_type, units, now)
    seen = _observations(session, project_id, check_type)

    run_by_id = {run.id: run for item in units.values() for run in item.runs}
    unit_of_run = {run.id: key for key, item in units.items() for run in item.runs}
    making = {run_id for item in units.values() for run_id in item.current_making}
    order = {b.id: b.order_key for item in units.values() for b in item.arrival}
    earliest_receipt = min((r.received_at for r in run_by_id.values()), default=None)

    # Observers per finding: every surviving baseline run with occurrences,
    # and those of them that became current when they arrived.
    observers: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    for run_id, finding_ids in seen.items():
        if run_id not in run_by_id:  # pragma: no cover - same filter as the runs
            continue
        for finding_id in finding_ids:
            observers[finding_id].append(run_id)

    existing_targets = _existing_targets(session, project_id, check_type)
    plan = _Plan(
        # Retention keeps an active unit's current run with its occurrences;
        # if one lost them anyway, absence from it proves nothing.
        currents_known=all(
            _content_known(run_by_id[item.current], seen) for item in units.values() if item.active
        )
    )
    findings = list(
        session.execute(
            select(SecurityFinding)
            .where(
                SecurityFinding.project_id == project_id,
                SecurityFinding.check_type == check_type,
                # Stage 2b-02: a row only the portal's own scan has seen is
                # not the uploads' finding to calculate.
                ~portal_observation_condition(project_id, check_type),
            )
            .order_by(SecurityFinding.id)
        ).scalars()
    )
    rows: dict[uuid.UUID, judgment.FindingRow] = {}
    for finding in findings:
        all_observers = observers.get(finding.id, [])
        current_observers = [r for r in all_observers if r in making]
        first, last_at, last_run = _recompute(
            finding, current_observers, run_by_id, order, earliest_receipt
        )
        changed = (first, last_at, last_run) != (
            finding.first_seen_baseline_at,
            finding.last_seen_baseline_at,
            finding.last_seen_baseline_run_id,
        )
        if changed:
            plan.columns.append(
                {
                    "p_id": finding.id,
                    "p_first": first,
                    "p_last_at": last_at,
                    "p_last_run": last_run,
                }
            )
        rows[finding.id] = finding_row(finding, secondary=secondary)
        before = len(plan.transitions)
        if is_secret_finding(finding):
            _plan_secret(finding, units, seen, existing_targets, now, plan, result)
        elif finding.status is not None:
            # No path writes a status for a waiting pair; one written anyway
            # (by hand) is left as it is.
            pass
        elif first is None:
            result.without_state += 1
        elif secondary:
            # R14: no status. The targets are kept as live ingestion keeps
            # them for the secondary source.
            _plan_secondary(finding, units, seen, plan)
        else:
            _plan_finding(
                finding,
                first,
                last_run,
                units,
                seen,
                unit_of_run,
                order,
                all_observers,
                now,
                plan,
                result,
            )
        transitioned = len(plan.transitions) > before
        if transitioned:
            plan.context[finding.id].update(
                previous_first_seen_baseline_at=finding.first_seen_baseline_at,
                first_seen_baseline_at=first,
                previous_last_seen_baseline_at=finding.last_seen_baseline_at,
                last_seen_baseline_at=last_at,
                last_seen_baseline_run_id=last_run,
                task_id=task_id,
            )
        elif changed:
            plan.recomputed_only += 1
        if changed:
            result.baseline_recomputed += 1

    audit = AuditBatch(team_of(session, project_id))
    _write_columns(session, plan.columns)
    hold_ids = _write_holds(session, units, plan, audit)
    result.holds_opened = len(hold_ids)
    write_targets(session, project_id, check_type, plan.targets, hold_ids)
    write_finding_transitions(
        session,
        project_id,
        check_type,
        plan.transitions,
        rows,
        audit,
        reason=AUDIT_REASON_TRANSITION,
        context=lambda item: plan.context[item.finding_id],
    )
    # The deadlines of the findings that just got a state (unit 2a-12).
    from services.security_finding_sla import log_pause_ends, refresh_pair

    log_pause_ends(
        refresh_pair(session, project_id, check_type, today=now.astimezone(UTC).date()),
        cause="initial_calc",
    )
    # The source was recorded above; this records nothing more.
    set_flag(session, project_id, check_type, now)
    audit.add(
        "create",
        "security_check_judgment_states",
        f"{project_id}:{check_type}",
        {
            "reason": AUDIT_REASON_COMPLETED,
            "project_id": project_id,
            "check_type": check_type,
            "initial_calc_completed_at": now,
            "secondary_source": secondary,
            "baseline_source_recorded": recorded,
            "recomputed_without_transition": plan.recomputed_only,
            "task_id": task_id,
            **result.counts(),
        },
    )
    result.audit_rows = audit.flush(session)
    return result


def _existing_targets(
    session: Session, project_id: uuid.UUID, check_type: str
) -> dict[tuple[uuid.UUID, uuid.UUID], str]:
    target = SecurityFindingTarget
    return {
        (finding_id, unit_id): state
        for finding_id, unit_id, state in session.execute(
            select(target.finding_id, target.unit_id, target.state).where(
                target.project_id == project_id, target.check_type == check_type
            )
        )
    }


def _recompute(
    finding: SecurityFinding,
    current_observers: list[uuid.UUID],
    run_by_id: dict[uuid.UUID, SecurityCheckRun],
    order: dict[uuid.UUID, tuple[datetime, datetime, uuid.UUID]],
    earliest_receipt: datetime | None,
) -> tuple[datetime | None, datetime | None, uuid.UUID | None]:
    """R3: ``(first_seen_baseline_at, last_seen_baseline_at,
    last_seen_baseline_run_id)`` from the current-making runs that saw it.

    A stored value no surviving run explains came from a removed run: a first
    sighting earlier than every surviving baseline run, or a last sighting
    whose run is gone (the FK set it NULL) and later than any surviving one.
    Such a value is kept; its run cannot be judged again.
    """
    first: datetime | None = None
    last_at: datetime | None = None
    last_run: uuid.UUID | None = None
    if current_observers:
        first = min(run_by_id[r].received_at for r in current_observers)
        last_run = max(current_observers, key=lambda r: order[r])
        last_at = run_by_id[last_run].received_at

    stored_first = finding.first_seen_baseline_at
    if stored_first is not None and (earliest_receipt is None or stored_first < earliest_receipt):
        first = stored_first if first is None else min(first, stored_first)

    stored_last = finding.last_seen_baseline_at
    if (
        stored_last is not None
        and finding.last_seen_baseline_run_id is None
        and (last_at is None or stored_last > last_at)
    ):
        last_at, last_run = stored_last, None
    if first is not None and last_at is None:
        # Kept from a removed run, last seen there too.
        last_at = first
    if first is None:
        last_at, last_run = None, None
    return first, last_at, last_run


def _new_transition(
    finding: SecurityFinding, detected: datetime, now: datetime
) -> judgment.FindingTransition:
    """``new`` with the SLA from ``max(first detection, deploy time)`` (D2-10)."""
    return judgment.FindingTransition(
        finding_id=finding.id,
        kind=judgment.TRANSITION_NEW,
        status=INITIAL_STATUS,
        first_detected_at=detected,
        sla_started_at=max(detected, now),
        resolved_at=None,
        resolution_context=None,
        reopened_count=finding.reopened_count,
    )


def _plan_secret(
    finding: SecurityFinding,
    units: dict[UnitKey, _Unit],
    seen: dict[uuid.UUID, set[uuid.UUID]],
    existing: dict[tuple[uuid.UUID, uuid.UUID], str],
    now: datetime,
    plan: _Plan,
    result: PairResult,
) -> None:
    """R4: every secret without a status opens; its targets say where the
    current run still shows it ("no longer detected" when none does)."""
    for item in units.values():
        assert item.row is not None
        current_shows = finding.id in seen.get(item.current, set())
        shown_before = any(
            finding.id in seen.get(run.id, set()) for run in item.runs if run.id != item.current
        )
        if current_shows:
            state = judgment.STATE_PRESENT
        elif shown_before:
            state = judgment.STATE_ABSENT
        else:
            continue
        if existing.get((finding.id, item.row.id)) == state:
            continue
        plan.targets.append(
            judgment.TargetChange(
                finding.id,
                item.row.id,
                existing.get((finding.id, item.row.id)),
                state,
                None,
                item.current,
            )
        )
    if finding.status is None:
        plan.transitions.append(_new_transition(finding, finding.first_seen_at, now))
        plan.context[finding.id] = {"run_id": None, "unit_id": None}
        result.secrets_opened += 1


def _plan_secondary(
    finding: SecurityFinding,
    units: dict[UnitKey, _Unit],
    seen: dict[uuid.UUID, set[uuid.UUID]],
    plan: _Plan,
) -> None:
    for item in units.values():
        if finding.id in seen.get(item.current, set()):
            assert item.row is not None
            plan.targets.append(
                judgment.TargetChange(
                    finding.id, item.row.id, None, judgment.STATE_PRESENT, None, item.current
                )
            )


def _plan_finding(
    finding: SecurityFinding,
    first: datetime,
    last_run: uuid.UUID | None,
    units: dict[UnitKey, _Unit],
    seen: dict[uuid.UUID, set[uuid.UUID]],
    unit_of_run: dict[uuid.UUID, UnitKey],
    order: dict[uuid.UUID, tuple[datetime, datetime, uuid.UUID]],
    all_observers: list[uuid.UUID],
    now: datetime,
    plan: _Plan,
    result: PairResult,
) -> None:
    """Status, targets and holds of one non-secret finding (module docstring)."""
    showing = [item for item in units.values() if finding.id in seen.get(item.current, set())]
    active_showing = [item for item in showing if item.active]

    def target(item: _Unit, state: str, run_id: uuid.UUID, held: bool = False) -> None:
        assert item.row is not None
        plan.targets.append(
            judgment.TargetChange(
                finding.id, item.row.id, None, state, INITIAL_CALC if held else None, run_id
            )
        )
        if held:
            plan.holds[(item.key, run_id)].append(finding.id)

    def open_(item: _Unit, run_id: uuid.UUID, *, held: bool) -> None:
        plan.transitions.append(_new_transition(finding, first, now))
        plan.context[finding.id] = _context(item, run_id, INITIAL_CALC if held else None)
        if held:
            result.held += 1
        else:
            result.opened += 1

    if showing:
        for item in showing:
            if item.active:
                target(item, judgment.STATE_PRESENT, item.current)
            elif active_showing:
                # An active unit decides it; the retirement sweep leaves a
                # finding shown elsewhere alone.
                target(item, judgment.STATE_PRESENT, item.current)
            else:
                target(item, judgment.STATE_HELD, item.current, held=True)
        anchor = active_showing[0] if active_showing else showing[0]
        open_(anchor, anchor.current, held=not active_showing)
        return

    # Shown by no current run: fixed only on the conservative conditions (R2).
    if last_run is not None:
        item = units[unit_of_run[last_run]]
        position = item.current_making.index(last_run)
        # The first current-making run after the last sighting. It exists:
        # the current run is current-making, arrived later and does not show
        # the finding.
        resolving = item.current_making[position + 1]
        resolving_run = next(r for r in item.runs if r.id == resolving)
        last = next(r for r in item.runs if r.id == last_run)
        fixable = (
            item.active
            and plan.currents_known
            and _content_known(resolving_run, seen)
            and judgment.rules_listing_hold(
                finding.rule_id, _run_info(resolving_run), _run_info(last)
            )
            is None
        )
        if fixable:
            assert item.row is not None
            target(item, judgment.STATE_ABSENT, resolving)
            plan.transitions.append(
                judgment.FindingTransition(
                    finding_id=finding.id,
                    kind=judgment.TRANSITION_FIXED,
                    status=RESOLVED_STATUS,
                    first_detected_at=first,
                    # D2-10 is for open findings; a resolved one keeps its
                    # first detection.
                    sla_started_at=first,
                    resolved_at=resolving_run.received_at,
                    resolution_context=INITIAL_CALC,
                    reopened_count=finding.reopened_count,
                )
            )
            plan.context[finding.id] = _context(item, resolving, None)
            result.fixed += 1
            return
        target(item, judgment.STATE_HELD, resolving, held=True)
        open_(item, resolving, held=True)
        return

    # The last sighting's run is gone. Hold in the unit that last showed it
    # among the surviving runs, else in the unit with the newest current run
    # (an active one first), so a person sees it.
    fallback = _fallback_unit(units, unit_of_run, order, all_observers)
    if fallback is None:
        # No unit at all: nothing to hold it in. It stays without a status;
        # a later baseline run that shows it opens it.
        result.without_unit += 1
        return
    target(fallback, judgment.STATE_HELD, fallback.current, held=True)
    open_(fallback, fallback.current, held=True)


def _context(item: _Unit, run_id: uuid.UUID, hold_reason: str | None) -> dict[str, Any]:
    """Where a transition's audit row points: the run and unit that decided
    it. The run's own ``scan_target_raw`` goes along, so the redaction of a
    key cut out of a credential sees what it came from."""
    assert item.row is not None
    run = next(r for r in item.runs if r.id == run_id)
    return {
        "run_id": run_id,
        "unit_id": item.row.id,
        "scan_target": run.scan_target,
        "scan_target_raw": run.scan_target_raw,
        "hold_reason": hold_reason,
    }


def _fallback_unit(
    units: dict[UnitKey, _Unit],
    unit_of_run: dict[uuid.UUID, UnitKey],
    order: dict[uuid.UUID, tuple[datetime, datetime, uuid.UUID]],
    observers: list[uuid.UUID],
) -> _Unit | None:
    if observers:
        return units[unit_of_run[max(observers, key=lambda r: order[r])]]
    if not units:
        return None
    return max(units.values(), key=lambda item: (item.active, order[item.current]))


def _run_info(run: SecurityCheckRun) -> judgment.RunInfo:
    rules = run.evaluated_rule_ids
    return judgment.RunInfo(
        baseline=_baseline(run),
        baseline_eligible=bool(run.baseline_eligible),
        tool_version=run.tool_version,
        rules_listing=run.rules_listing,
        evaluated_rule_ids=frozenset(rules) if rules is not None else None,
    )


def _write_columns(session: Session, columns: list[dict[str, Any]]) -> None:
    if not columns:
        return
    table: Table = SecurityFinding.__table__  # type: ignore[assignment]
    c = table.c
    statement = (
        update(table)
        .where(c.id == bindparam("p_id"))
        .values(
            first_seen_baseline_at=bindparam("p_first"),
            last_seen_baseline_at=bindparam("p_last_at"),
            last_seen_baseline_run_id=bindparam("p_last_run"),
            updated_at=func.now(),
        )
    )
    for start in range(0, len(columns), BATCH_SIZE):
        session.execute(statement, columns[start : start + BATCH_SIZE])


def _write_holds(
    session: Session, units: dict[UnitKey, _Unit], plan: _Plan, audit: AuditBatch
) -> dict[tuple[uuid.UUID, uuid.UUID, str], uuid.UUID]:
    hold_ids: dict[tuple[uuid.UUID, uuid.UUID, str], uuid.UUID] = {}
    for (key, run_id), finding_ids in sorted(plan.holds.items(), key=lambda kv: str(kv[0][1])):
        item = units[key]
        assert item.row is not None
        hold_ids.update(
            write_holds(
                session,
                item.row,
                [judgment.HoldToOpen(item.row.id, run_id, INITIAL_CALC, tuple(finding_ids))],
                audit,
            )
        )
    return hold_ids


# ---------------------------------------------------------------------------
# Every waiting pair
# ---------------------------------------------------------------------------


def run_initial_calc(*, budget_seconds: float, task_id: str | None = None) -> RunSummary:
    """Every waiting pair, one transaction each. A pair that fails is logged
    by error type only and left for the next pass; the others go on.

    No pair is started once ``budget_seconds`` have passed (as retention
    does); the pairs left are counted and the next pass takes them. A pair
    already started runs to its end: its transaction is all or nothing.
    """
    if not security_finding_states_enabled():
        return RunSummary(enabled=False)
    deadline = time.monotonic() + budget_seconds
    with sync_session_scope() as session:
        pairs = pairs_awaiting(session)
        session.rollback()
    summary = RunSummary(pairs=len(pairs))
    for index, (project_id, check_type) in enumerate(pairs):
        if time.monotonic() >= deadline:
            summary.pairs_left = len(pairs) - index
            break
        try:
            with sync_session_scope() as session:
                result = calculate_pair(session, project_id, check_type, task_id=task_id)
                session.commit()
        except Exception as exc:  # noqa: BLE001 - one pair must not stop the rest
            summary.failed_checks += 1
            log.error(
                "security_finding.initial_calc.failed",
                project_id=str(project_id),
                check_type=check_type,
                # The type only: a database error's text carries statement
                # parameters, among them scan targets.
                error_type=type(exc).__name__,
            )
            continue
        if result.skipped:
            summary.pairs_skipped += 1
            continue
        if result.baseline_source_recorded == SELF_SCAN:
            # After the commit: the uploads became secondary without anyone
            # choosing it. Best effort.
            notify_recorded_self_scan(project_id, check_type)
        summary.pairs_calculated += 1
        for name, value in result.counts().items():
            summary.totals[name] = summary.totals.get(name, 0) + value
        log.info(
            "security_finding.initial_calc.pair",
            project_id=str(project_id),
            check_type=check_type,
            **result.counts(),
        )
    return summary


__all__ = [
    "AUDIT_REASON_COMPLETED",
    "AUDIT_REASON_TRANSITION",
    "INITIAL_CALC",
    "PairResult",
    "RunSummary",
    "calculate_pair",
    "pairs_awaiting",
    "run_initial_calc",
]
