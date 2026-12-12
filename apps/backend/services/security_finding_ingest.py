# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stage 2a judgment on the ingest path (unit 2a-05). Sync SQLAlchemy.

:func:`services.security_check_ingest_service._complete` calls this inside
the ``(project_id, check_type)`` judgment lock, in the transaction that
completes the run, and only while ``SECURITY_FINDING_STATES_ENABLED`` is on.
With the flag off nothing here runs and ingestion is what it was in stage 1.

Two calls per run:

1. :func:`plan_run`, before the occurrences are written. It works out the
   run's verdict unit, whether the run becomes the unit's current baseline run
   (contract 5.3, :func:`services.security_check_units.select_current`), and
   whether the pair still waits for its first state calculation (R1). The
   ingest writes ``first_seen_baseline_at`` and ``last_seen_baseline_*`` only
   for a run that becomes current (R3); every time is a ``received_at``.
2. :func:`apply_run`, after the run row is completed. It keeps the unit row
   (``security_check_units``: current and previous current run, last baseline
   receipt, a retired unit coming back) and, when the pair is judged live,
   runs :func:`services.security_finding_judgment.judge_unit_run` and writes
   its target rows.

R1. The first-calculation flag is per ``(project_id, check_type)``, the key
of the lock (``security_check_judgment_states``). A pair with no flag and no
baseline history gets the flag now and is judged from this run on. A pair
with history but no flag is not judged live: the first state calculation
(unit 2a-06) finishes it. The unit row is kept either way, so that task
starts from the current runs.

Target rows are never deleted (the app role has no DELETE on them); a change
is an update of ``state``. Writes are Core statements, so a process where the
API's audit listener is installed records nothing twice.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

import structlog
from sqlalchemy import exists, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from models import (
    SecurityCheckJudgmentState,
    SecurityCheckResult,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
)
from services import security_finding_judgment as judgment
from services.security_check_units import BaselineRun, select_current

log = structlog.get_logger("security_finding.ingest")

#: Rows written or read per statement.
BATCH_SIZE = 1000

SECRET_CHECK_TYPE = "secret_detection"  # noqa: S105 - a gate name

#: Until unit 2a-05's settings land, the plan's defaults (D2-11).
DEFAULT_THRESHOLDS = judgment.DropHoldThresholds(min_count=20, ratio=0.5)


@dataclass(frozen=True)
class UnitPlan:
    """What :func:`plan_run` decided before the occurrences are written."""

    tool_family: str | None
    scan_target: str
    run: BaselineRun
    eligible: bool
    #: The unit's other completed baseline runs.
    prior_runs: tuple[BaselineRun, ...]
    #: ``run`` becomes the unit's current baseline run (eligible runs only).
    becomes_current: bool
    #: R1: no flag and no baseline history; set the flag and judge now.
    start_judgment: bool
    #: R1: history but no flag; leave the pair to the first calculation.
    awaiting_initial_calc: bool

    @property
    def observes_baseline(self) -> bool:
        """R3: whether the run updates the baseline observation columns."""
        return self.eligible and self.becomes_current


@dataclass
class Outcome:
    """What :func:`apply_run` did, for the log line."""

    judged: bool = False
    unit_id: uuid.UUID | None = None
    became_current: bool = False
    unit_reactivated: bool = False
    target_changes: int = 0
    counts: dict[str, int] = field(default_factory=dict)

    def as_log(self) -> dict[str, Any]:
        return {
            "judged": self.judged,
            "unit_id": str(self.unit_id) if self.unit_id else None,
            "became_current": self.became_current,
            "unit_reactivated": self.unit_reactivated,
            "target_changes": self.target_changes,
            **self.counts,
        }


# ---------------------------------------------------------------------------
# Plan
# ---------------------------------------------------------------------------


def _baseline_run(run: SecurityCheckRun) -> BaselineRun:
    return BaselineRun(run.id, run.received_at, run.executed_at, run.commit_sha)


def _unit_prior_runs(
    session: Session, run: SecurityCheckRun, tool_family: str | None
) -> tuple[BaselineRun, ...]:
    """Every other baseline run of the unit, whatever its receipt.

    ``baseline_eligible`` is TRUE only on a completed run (CHECK
    ``ck_security_check_runs_eligible_is_clean``), so it is the one filter.

    A run received later but processed earlier is included: ``select_current``
    orders by arrival itself, so the answer is the one a later reading gives.
    """
    other = SecurityCheckRun
    rows = session.execute(
        select(other.id, other.received_at, other.executed_at, other.commit_sha).where(
            other.project_id == run.project_id,
            other.check_type == run.check_type,
            other.tool_family.is_not_distinct_from(tool_family),
            other.scan_target == run.scan_target,
            other.baseline_eligible.is_(True),
            other.id != run.id,
        )
    )
    return tuple(BaselineRun(*row) for row in rows)


def _flag_set(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    state = SecurityCheckJudgmentState
    return (
        session.execute(
            select(state.initial_calc_completed_at).where(
                state.project_id == project_id, state.check_type == check_type
            )
        ).scalar_one_or_none()
        is not None
    )


def _has_baseline_history(session: Session, run: SecurityCheckRun) -> bool:
    """A completed baseline run of the pair other than ``run``, or a finding a
    baseline run has seen (its runs may have been removed by retention). Read
    before ``run``'s occurrences are written."""
    other = SecurityCheckRun
    finding = SecurityFinding
    statement = select(
        or_(
            exists().where(
                other.project_id == run.project_id,
                other.check_type == run.check_type,
                other.baseline_eligible.is_(True),
                other.id != run.id,
            ),
            exists().where(
                finding.project_id == run.project_id,
                finding.check_type == run.check_type,
                finding.first_seen_baseline_at.is_not(None),
            ),
        )
    )
    return bool(session.execute(statement).scalar())


def plan_run(
    session: Session, run: SecurityCheckRun, *, tool_family: str | None, eligible: bool
) -> UnitPlan:
    """Decide, before :func:`persist_results`, what the run is to the judgment.

    ``tool_family`` comes from the normalized document: the run row gets it
    only when it is completed. The caller holds the judgment lock.
    """
    baseline = _baseline_run(run)
    prior = _unit_prior_runs(session, run, tool_family) if eligible else ()
    current = eligible and judgment.becomes_current(prior, baseline)
    flag = _flag_set(session, run.project_id, run.check_type)
    history = False if flag else _has_baseline_history(session, run)
    return UnitPlan(
        tool_family=tool_family,
        scan_target=run.scan_target,
        run=baseline,
        eligible=eligible,
        prior_runs=prior,
        becomes_current=current,
        start_judgment=not flag and not history,
        awaiting_initial_calc=not flag and history,
    )


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def _run_info(row: SecurityCheckRun) -> judgment.RunInfo:
    rules = row.evaluated_rule_ids
    return judgment.RunInfo(
        baseline=_baseline_run(row),
        baseline_eligible=bool(row.baseline_eligible),
        tool_version=row.tool_version,
        rules_listing=row.rules_listing,
        evaluated_rule_ids=frozenset(rules) if rules is not None else None,
        result_count=row.result_count,
    )


def _observed(session: Session, run_id: uuid.UUID) -> frozenset[uuid.UUID]:
    return frozenset(
        session.execute(
            select(SecurityCheckResult.finding_id)
            .where(SecurityCheckResult.run_id == run_id)
            .distinct()
        ).scalars()
    )


def _chunks(items: Sequence[Any]) -> Iterable[Sequence[Any]]:
    for start in range(0, len(items), BATCH_SIZE):
        yield items[start : start + BATCH_SIZE]


def _finding_rows(
    session: Session, ids: Iterable[uuid.UUID], *, secondary: bool
) -> dict[uuid.UUID, judgment.FindingRow]:
    finding = SecurityFinding
    rows: dict[uuid.UUID, judgment.FindingRow] = {}
    for batch in _chunks(sorted(set(ids))):
        for row in session.execute(select(finding).where(finding.id.in_(batch))).scalars():
            is_secret = row.check_type == SECRET_CHECK_TYPE or row.secret_category
            rows[row.id] = judgment.FindingRow(
                id=row.id,
                check_type=row.check_type,
                rule_id=row.rule_id,
                status=row.status,
                first_seen_at=row.first_seen_at,
                first_detected_at=row.first_detected_at,
                sla_started_at=row.sla_started_at,
                resolved_at=row.resolved_at,
                resolution_context=row.resolution_context,
                reopened_count=row.reopened_count,
                is_secret=is_secret,
                is_secondary_source=secondary and not is_secret,
                revocation_confirmed_at=row.revocation_confirmed_at,
                package_purl=row.package_purl,
                package_ref=row.package_ref,
                vulnerability_ref=row.vulnerability_ref,
            )
    return rows


def _unit_targets(session: Session, unit_id: uuid.UUID) -> list[judgment.TargetState]:
    target = SecurityFindingTarget
    hold = SecurityFindingHold
    hold_run = SecurityCheckRun
    rows = session.execute(
        select(
            target.finding_id,
            target.state,
            target.hold_reason,
            target.hold_id,
            hold_run.received_at,
        )
        .outerjoin(hold, hold.id == target.hold_id)
        .outerjoin(hold_run, hold_run.id == hold.run_id)
        .where(target.unit_id == unit_id)
    )
    return [
        judgment.TargetState(
            finding_id=finding_id,
            unit_id=unit_id,
            state=state,
            hold_reason=reason,
            hold_id=hold_id,
            hold_run_received_at=received_at,
        )
        for finding_id, state, reason, hold_id, received_at in rows
    ]


def _seen_in_other_active_units(
    session: Session, run: SecurityCheckRun, unit_id: uuid.UUID
) -> frozenset[uuid.UUID]:
    target = SecurityFindingTarget
    unit = SecurityCheckUnit
    return frozenset(
        session.execute(
            select(target.finding_id)
            .join(unit, unit.id == target.unit_id)
            .where(
                unit.project_id == run.project_id,
                unit.check_type == run.check_type,
                unit.id != unit_id,
                unit.retired_at.is_(None),
                target.state.in_((judgment.STATE_PRESENT, judgment.STATE_HELD)),
            )
            .distinct()
        ).scalars()
    )


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------


def _start_judgment(session: Session, run: SecurityCheckRun) -> None:
    """R1: set the flag of a pair without baseline history."""
    state = SecurityCheckJudgmentState
    statement = pg_insert(state).values(
        project_id=run.project_id,
        check_type=run.check_type,
        initial_calc_completed_at=func.now(),
    )
    session.execute(
        statement.on_conflict_do_update(
            constraint="pk_security_check_judgment_states",
            set_={
                "initial_calc_completed_at": func.coalesce(
                    state.__table__.c.initial_calc_completed_at,
                    statement.excluded.initial_calc_completed_at,
                ),
                "updated_at": func.now(),
            },
        )
    )


def _locked_unit(session: Session, run: SecurityCheckRun, plan: UnitPlan) -> SecurityCheckUnit:
    """The unit row of an eligible run, made on its first baseline run."""
    unit = SecurityCheckUnit
    session.execute(
        pg_insert(unit)
        .values(
            id=uuid.uuid4(),
            project_id=run.project_id,
            check_type=run.check_type,
            tool_family=plan.tool_family,
            scan_target=plan.scan_target,
        )
        .on_conflict_do_nothing(constraint="uq_security_check_units_unit")
    )
    return session.execute(
        select(unit)
        .where(
            unit.project_id == run.project_id,
            unit.check_type == run.check_type,
            unit.tool_family.is_not_distinct_from(plan.tool_family),
            unit.scan_target == plan.scan_target,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()


def _keep_unit(
    session: Session, unit: SecurityCheckUnit, run: SecurityCheckRun, plan: UnitPlan
) -> bool:
    """Current and previous current run, last receipt, retirement. Returns
    whether a retired unit came back (any baseline run brings it back)."""
    values: dict[str, Any] = {
        "last_baseline_received_at": func.greatest(
            SecurityCheckUnit.last_baseline_received_at, run.received_at
        ),
        "updated_at": func.now(),
    }
    reactivated = unit.retired_at is not None
    if reactivated:
        values.update(
            retired_at=None, retired_kind=None, retired_reason=None, retired_by_user_id=None
        )
    if plan.becomes_current:
        previous = select_current(plan.prior_runs).current.id if plan.prior_runs else None
        values.update(current_run_id=run.id, previous_current_run_id=previous)
    session.execute(
        update(SecurityCheckUnit).where(SecurityCheckUnit.id == unit.id).values(**values),
        execution_options={"synchronize_session": False},
    )
    return reactivated


def _write_targets(
    session: Session,
    run: SecurityCheckRun,
    changes: Sequence[judgment.TargetChange],
    hold_ids: dict[tuple[uuid.UUID, uuid.UUID, str], uuid.UUID],
) -> None:
    target = SecurityFindingTarget
    rows = [
        {
            "id": uuid.uuid4(),
            "finding_id": change.finding_id,
            "unit_id": change.unit_id,
            "project_id": run.project_id,
            "check_type": run.check_type,
            "state": change.state,
            "hold_reason": change.hold_reason,
            "hold_id": (
                hold_ids.get((change.unit_id, change.evidence_run_id, change.hold_reason))
                if change.hold_reason is not None
                else None
            ),
            "evidence_run_id": change.evidence_run_id,
        }
        for change in changes
    ]
    for batch in _chunks(rows):
        statement = pg_insert(target)
        new = statement.excluded
        session.execute(
            statement.on_conflict_do_update(
                constraint="uq_security_finding_targets_finding_unit",
                set_={
                    "state": new.state,
                    "hold_reason": new.hold_reason,
                    "hold_id": new.hold_id,
                    "evidence_run_id": new.evidence_run_id,
                    "changed_at": func.now(),
                },
            ),
            list(batch),
        )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def apply_run(session: Session, run: SecurityCheckRun, plan: UnitPlan) -> Outcome:
    """Unit bookkeeping and live judgment for a completed ``run``.

    The caller holds the judgment lock, has written the occurrences and the
    completed run row, and commits.
    """
    outcome = Outcome()
    if plan.start_judgment:
        _start_judgment(session, run)
    if not plan.eligible:
        return outcome

    unit = _locked_unit(session, run, plan)
    outcome.unit_id = unit.id
    outcome.became_current = plan.becomes_current
    if not plan.awaiting_initial_calc:
        outcome.judged = True
        _judge_unit(session, run, plan, unit, outcome)
    outcome.unit_reactivated = _keep_unit(session, unit, run, plan)
    return outcome


def _judge_unit(
    session: Session,
    run: SecurityCheckRun,
    plan: UnitPlan,
    unit: SecurityCheckUnit,
    outcome: Outcome,
) -> None:
    previous_run: judgment.RunInfo | None = None
    if plan.prior_runs:
        previous_id = select_current(plan.prior_runs).current.id
        previous_row = session.get(SecurityCheckRun, previous_id)
        if previous_row is None:  # pragma: no cover - read under the lock
            raise RuntimeError("the previous current run is gone")
        previous_run = _run_info(previous_row)

    observed = _observed(session, run.id)
    targets = _unit_targets(session, unit.id)
    findings = _finding_rows(
        session, [*observed, *(t.finding_id for t in targets)], secondary=False
    )
    result = judgment.judge_unit_run(
        unit=judgment.UnitInfo(id=unit.id, retired=unit.retired_at is not None),
        run=_run_info(run),
        previous_run=previous_run,
        prior_runs=plan.prior_runs,
        observed=observed,
        targets=targets,
        findings=findings,
        observed_in_other_active_units=_seen_in_other_active_units(session, run, unit.id),
        thresholds=DEFAULT_THRESHOLDS,
    )
    _write_targets(session, run, result.target_changes, {})
    outcome.target_changes = len(result.target_changes)


__all__ = [
    "BATCH_SIZE",
    "DEFAULT_THRESHOLDS",
    "Outcome",
    "UnitPlan",
    "apply_run",
    "plan_run",
]
