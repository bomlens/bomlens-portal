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
   what it decides: target rows, hold rows (rules listing, tool version,
   sharp drop), finding transitions, and the closing of a hold whose
   findings all left it. Secrets are judged for every completed run,
   whatever the unit or the flag (R4), with
   :func:`~services.security_finding_judgment.judge_secret_run`; their
   "no longer detected" mark lives in their target rows. An SCA or container
   upload to a gate the portal scans itself is the secondary source and gets
   no state (R14).

Every change gets one explicit audit row (R13): a transition, a hold opened
or emptied, the flag set, a unit brought back. The judgment module's
transitions are written column for column, ``None`` included, and only over
the status read under the lock; a row that changed anyway fails the run.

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
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Table, cast, column, exists, func, insert, or_, select, update
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.audit import get_audit_context, mask_sensitive_columns
from core.config import security_check_drop_hold_min, security_check_drop_hold_ratio
from models import (
    AuditLog,
    Project,
    SecurityCheckJudgmentState,
    SecurityCheckResult,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    TransitionApproval,
)
from models.security_finding_vocab import EPISODE_FIRST_DETECTED, EPISODE_RECURRED
from services import finding_exception_apply as exception_apply
from services import security_check_baseline_source as baseline_source
from services import security_finding_judgment as judgment
from services.finding_episodes import SOURCE_SCAN, EpisodeEvent, record_episodes
from services.security_check_units import BaselineRun, select_current
from services.security_finding_sla import is_open

#: Rows written or read per statement.
BATCH_SIZE = 1000

SECRET_CHECK_TYPE = "secret_detection"  # noqa: S105 - a gate name

#: The ``tool_family`` of the portal's own verdict units, defined with the
#: baseline source rule that tells the two paths apart.
PORTAL_TOOL_FAMILY = baseline_source.PORTAL_TOOL_FAMILY

#: ``request_id`` of the audit rows written here.
AUDIT_REQUEST_ID = "security_finding_judgment"

HOLD_OPEN = "open"
HOLD_RELEASED = "released"
HOLD_DISMISSED = "dismissed"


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
    transitions: int = 0
    holds_opened: int = 0
    holds_closed: int = 0
    #: Findings whose recorded exception changed (unit 2a-11).
    exception_changes: int = 0
    audit_rows: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    #: The source the start of judging recorded (``set_flag``), if any.
    baseline_source_recorded: str | None = None

    def as_log(self) -> dict[str, Any]:
        return {
            "judged": self.judged,
            "unit_id": str(self.unit_id) if self.unit_id else None,
            "became_current": self.became_current,
            "unit_reactivated": self.unit_reactivated,
            "target_changes": self.target_changes,
            "transitions": self.transitions,
            "holds_opened": self.holds_opened,
            "holds_closed": self.holds_closed,
            "exception_changes": self.exception_changes,
            "audit_rows": self.audit_rows,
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


def flag_set(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    """Whether the pair's first state calculation is done (R1). Read it under
    the judgment lock."""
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
    flag = flag_set(session, run.project_id, run.check_type)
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
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    ids: Iterable[uuid.UUID],
    *,
    secondary: bool,
) -> dict[uuid.UUID, judgment.FindingRow]:
    """The pair's findings among ``ids``; a finding of another pair is not
    read (and the judgment then refuses the id it does not know)."""
    finding = SecurityFinding
    rows: dict[uuid.UUID, judgment.FindingRow] = {}
    for batch in _chunks(sorted(set(ids))):
        for row in session.execute(
            select(finding)
            .where(
                finding.id.in_(batch),
                finding.project_id == project_id,
                finding.check_type == check_type,
                # Stage 2b-02: never judge a row only the portal's own scan
                # has seen while the portal does not judge the pair.
                ~baseline_source.portal_observation_condition(project_id, check_type),
            )
            # An API session may have read the row before the lock.
            .execution_options(populate_existing=True)
        ).scalars():
            rows[row.id] = finding_row(row, secondary=secondary)
    return rows


def is_secret_finding(row: SecurityFinding) -> bool:
    return row.check_type == SECRET_CHECK_TYPE or bool(row.secret_category)


def finding_row(row: SecurityFinding, *, secondary: bool) -> judgment.FindingRow:
    """What the judgment reads from a finding row."""
    is_secret = is_secret_finding(row)
    return judgment.FindingRow(
        id=row.id,
        check_type=row.check_type,
        rule_id=row.rule_id,
        status=row.status,
        first_seen_at=row.first_seen_at,
        first_detected_at=row.first_detected_at,
        first_seen_baseline_at=row.first_seen_baseline_at,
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
        location_uri=row.location_uri,
        fingerprint_basis=row.fingerprint_basis,
    )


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
                # A unit of the portal's own scans (stage 2b-09a) is judged
                # by its own path; it never holds an upload's resolution.
                unit.tool_family.is_distinct_from(PORTAL_TOOL_FAMILY),
                target.state.in_((judgment.STATE_PRESENT, judgment.STATE_HELD)),
            )
            .distinct()
        ).scalars()
    )


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------


def set_flag(
    session: Session, project_id: uuid.UUID, check_type: str, at: datetime | None = None
) -> str | None:
    """R1: set the pair's flag, from now on judged live. A flag already set
    keeps its time. ``at`` defaults to the transaction's ``now()``.

    An SCA or container gate also gets the baseline source then in effect
    recorded, so only a Team Admin changes it from here on
    (:func:`services.security_check_baseline_source.freeze_automatic`).
    Returns the source recorded by this call, if any."""
    state = SecurityCheckJudgmentState
    statement = pg_insert(state).values(
        project_id=project_id,
        check_type=check_type,
        initial_calc_completed_at=at if at is not None else func.now(),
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
    return baseline_source.freeze_automatic(session, project_id, check_type, at)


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


def write_targets(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    changes: Sequence[judgment.TargetChange],
    hold_ids: dict[tuple[uuid.UUID, uuid.UUID, str], uuid.UUID],
) -> None:
    """Upsert one target row per change; a held one names its hold.

    A held change whose hold was not opened raises: a held target without its
    hold row would never reach a person (alerts and decisions go by hold).
    """
    target = SecurityFindingTarget
    rows = []
    for change in changes:
        hold_id = (
            hold_ids.get((change.unit_id, change.evidence_run_id, change.hold_reason))
            if change.hold_reason is not None
            else None
        )
        if change.state == judgment.STATE_HELD and hold_id is None:
            raise RuntimeError(
                f"held target of finding {change.finding_id} has no hold "
                f"({change.hold_reason} for run {change.evidence_run_id})"
            )
        rows.append(
            {
                "id": uuid.uuid4(),
                "finding_id": change.finding_id,
                "unit_id": change.unit_id,
                "project_id": project_id,
                "check_type": check_type,
                "state": change.state,
                "hold_reason": change.hold_reason,
                "hold_id": hold_id,
                "evidence_run_id": change.evidence_run_id,
            }
        )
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
# Holds, transitions and their audit rows
# ---------------------------------------------------------------------------


def _json(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, list | tuple):
        return [_json(item) for item in value]
    return value


class AuditBatch:
    """Explicit audit rows, one per change (R13), inserted together.

    The audit listener is not installed on worker sessions, and the finding
    layer is excluded from it anyway, so every row is written here. Each diff
    goes through :func:`core.audit.mask_sensitive_columns`, which redacts
    ``scan_target``, ``scan_target_raw`` and ``ticket_url``.
    """

    def __init__(
        self,
        team_id: uuid.UUID | None,
        *,
        actor_user_id: uuid.UUID | None = None,
        request_id: str = AUDIT_REQUEST_ID,
        ip: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        """``actor_user_id``, ``request_id``, ``ip`` and ``user_agent`` name a
        person's request (:meth:`for_request`); the defaults are the worker's."""
        self.team_id = team_id
        self.actor_user_id = actor_user_id
        self.request_id = request_id
        self.ip = ip
        self.user_agent = user_agent
        self.rows: list[dict[str, Any]] = []

    @classmethod
    def for_request(cls, team_id: uuid.UUID | None, actor_user_id: uuid.UUID) -> AuditBatch:
        """A batch for a person's request: the request id, address and user
        agent the middleware bound, as the audit listener's rows carry."""
        context = get_audit_context()
        return cls(
            team_id,
            actor_user_id=actor_user_id,
            request_id=str(context.get("request_id") or AUDIT_REQUEST_ID),
            ip=context.get("ip"),
            user_agent=context.get("user_agent"),
        )

    def add(self, action: str, table: str, target_id: object, diff: dict[str, Any]) -> None:
        masked = mask_sensitive_columns(diff)
        self.rows.append(
            {
                "id": uuid.uuid4(),
                "actor_user_id": self.actor_user_id,
                "group_id": self.team_id,
                "action": action,
                "target_table": table,
                "target_id": str(target_id),
                "request_id": self.request_id,
                "ip": self.ip,
                "user_agent": self.user_agent,
                "diff": {key: _json(value) for key, value in masked.items()},
            }
        )

    def flush(self, session: Session) -> int:
        for batch in _chunks(self.rows):
            session.execute(insert(AuditLog), list(batch))
        written, self.rows = len(self.rows), []
        return written


def team_of(session: Session, project_id: uuid.UUID) -> uuid.UUID | None:
    return session.execute(
        select(Project.team_id).where(Project.id == project_id)
    ).scalar_one_or_none()


def unit_diff(unit: SecurityCheckUnit) -> dict[str, Any]:
    """Who the unit is, for an audit row. ``scan_target`` is redacted there."""
    return {
        "project_id": unit.project_id,
        "check_type": unit.check_type,
        "unit_id": unit.id,
        "tool_family": unit.tool_family,
        "scan_target": unit.scan_target,
    }


def write_holds(
    session: Session,
    unit: SecurityCheckUnit,
    holds: Sequence[judgment.HoldToOpen],
    audit: AuditBatch,
) -> dict[tuple[uuid.UUID, uuid.UUID, str], uuid.UUID]:
    """Open the hold rows; ``(unit, run, reason)`` to hold id."""
    hold = SecurityFindingHold
    ids: dict[tuple[uuid.UUID, uuid.UUID, str], uuid.UUID] = {}
    for item in holds:
        hold_id = session.execute(
            pg_insert(hold)
            .values(
                id=uuid.uuid4(),
                project_id=unit.project_id,
                check_type=unit.check_type,
                unit_id=item.unit_id,
                run_id=item.run_id,
                reason=item.reason,
                finding_count=item.finding_count,
            )
            .on_conflict_do_nothing(constraint="uq_security_finding_holds_unit_run_reason")
            .returning(hold.id)
        ).scalar_one_or_none()
        if hold_id is None:
            # Already opened for this run and reason (a run is judged once;
            # defensive). Only a hold still open is reused: a decided one is
            # a person's record, and putting new findings under it would make
            # them look decided. Raising leaves the transaction to roll back.
            # Decision: no path writes a second hold for the same unit, run
            # and reason today; when a person's release can make a retired
            # unit's targets present again without a new current run, the key
            # needs a generation instead.
            hold_id, status = session.execute(
                select(hold.id, hold.status)
                .where(
                    hold.unit_id == item.unit_id,
                    hold.run_id == item.run_id,
                    hold.reason == item.reason,
                )
                .with_for_update()
            ).one()
            if status != HOLD_OPEN:
                raise RuntimeError(
                    f"hold {hold_id} ({item.reason}) for this unit and run is already "
                    f"{status}; a decided hold is not reopened"
                )
        else:
            audit.add(
                "create",
                "security_finding_holds",
                hold_id,
                {
                    "reason": "security_finding_hold_opened",
                    **unit_diff(unit),
                    "hold_reason": item.reason,
                    "run_id": item.run_id,
                    "finding_count": item.finding_count,
                    "status": HOLD_OPEN,
                },
            )
        ids[(item.unit_id, item.run_id, item.reason)] = hold_id
    return ids


def close_emptied_holds(
    session: Session,
    unit: SecurityCheckUnit,
    left: dict[uuid.UUID, bool],
    audit: AuditBatch,
) -> int:
    """Close the open holds whose findings all left them.

    ``left``: hold id to whether a finding left it by resolving. Such a hold
    is ``released`` (its resolutions are recorded, for a tool-version hold
    by the re-check); one whose findings all came back is ``dismissed``.
    Either way nobody decided, so ``decided_by_user_id`` stays NULL, and a
    request to release the hold that was still waiting is closed with it
    (:func:`reject_pending_hold_approvals`).
    """
    if not left:
        return 0
    hold = SecurityFindingHold
    target = SecurityFindingTarget
    still_held = exists().where(target.hold_id == hold.id, target.state == judgment.STATE_HELD)
    emptied = session.execute(
        select(hold.id, hold.reason)
        .where(hold.id.in_(list(left)), hold.status == HOLD_OPEN, ~still_held)
        .with_for_update()
    ).all()
    for hold_id, reason in emptied:
        status = HOLD_RELEASED if left[hold_id] else HOLD_DISMISSED
        session.execute(
            update(hold)
            .where(hold.id == hold_id, hold.status == HOLD_OPEN)
            .values(status=status, decided_at=func.now(), updated_at=func.now()),
            execution_options={"synchronize_session": False},
        )
        audit.add(
            "update",
            "security_finding_holds",
            hold_id,
            {
                "reason": "security_finding_hold_emptied",
                **unit_diff(unit),
                "hold_reason": reason,
                "previous_status": HOLD_OPEN,
                "status": status,
            },
        )
    reject_pending_hold_approvals(
        session,
        [hold_id for hold_id, _ in emptied],
        note=HOLD_EMPTIED_NOTE,
        audit=audit,
    )
    return len(emptied)


#: ``decision_note`` of a release request closed because its hold closed
#: without a person: an upload, or retention, emptied it.
HOLD_EMPTIED_NOTE = "closed without a decision: the hold emptied before anybody decided"


def reject_pending_hold_approvals(
    session: Session,
    hold_ids: Sequence[uuid.UUID],
    *,
    note: str,
    audit: AuditBatch,
) -> int:
    """Close the release requests still waiting on holds that just closed.

    A closed hold cannot be approved (``ApprovalSubjectState``), so a request
    left pending could only ever be rejected; closing it here leaves no
    request that looks answerable and is not, and never an approved one that
    applied nothing. There is no ``cancelled`` state: the row becomes
    ``rejected`` with nobody as the decider and ``note`` as the reason. A
    request being approved while it releases its hold is not among them: the
    approval flushes its decision (``approved``) before the release runs. One
    audit row each (the
    update is a Core statement, which the listener does not see).
    """
    if not hold_ids:
        return 0
    approval = TransitionApproval
    statement = (
        update(approval)
        .where(approval.hold_id.in_(list(hold_ids)), approval.state == "pending")
        .values(state="rejected", decided_at=func.now(), decision_note=note)
        .returning(approval.id, approval.hold_id)
    )
    closed = session.execute(statement, execution_options={"synchronize_session": False}).all()
    for approval_id, hold_id in closed:
        audit.add(
            "update",
            "transition_approvals",
            approval_id,
            {
                "reason": "transition_approval_closed_with_hold",
                "hold_id": hold_id,
                "previous_state": "pending",
                "state": "rejected",
                "decision_note": note,
            },
        )
    return len(closed)


def _left_holds(
    changes: Sequence[judgment.TargetChange], targets: Sequence[judgment.TargetState]
) -> dict[uuid.UUID, bool]:
    """Holds a changed target leaves, and whether it left by resolving.

    A target moving to another hold leaves its old one as well (a re-checked
    tool-version hold or a retired unit's hold that becomes a drop hold): the
    new hold always belongs to this run, so it is never the old one.
    """
    by_finding = {(t.finding_id, t.unit_id): t for t in targets}
    left: dict[uuid.UUID, bool] = {}
    for change in changes:
        before = by_finding.get((change.finding_id, change.unit_id))
        if before is None or before.hold_id is None:
            continue
        left[before.hold_id] = left.get(before.hold_id, False) or (
            change.state == judgment.STATE_ABSENT
        )
    return left


_STATUS_TYPE = SecurityFinding.__table__.c.status.type


#: Columns of a transition, in the order of the ``VALUES`` rows.
_TRANSITION_COLUMNS = (
    "id",
    "status",
    "first_detected_at",
    "sla_started_at",
    "resolved_at",
    "resolution_context",
    "reopened_count",
)


def _transition_statement(
    project_id: uuid.UUID, check_type: str, rows: Sequence[tuple[Any, ...]]
) -> Any:
    """One ``UPDATE ... FROM (VALUES ...) ... RETURNING id`` for a chunk.

    Each row is ``(expected, *_TRANSITION_COLUMNS)``. A finding is written only
    when its status is still the one read under the lock; the ids returned are
    the rows written, which the caller counts. This holds on both drivers:
    asyncpg reports no row count for an executemany, and the count of a
    single statement with ``RETURNING`` does not depend on the driver.
    """
    table: Table = SecurityFinding.__table__  # type: ignore[assignment]
    c = table.c
    data = sql_values(
        column("expected", _STATUS_TYPE),
        *(column(name, c[name].type) for name in _TRANSITION_COLUMNS),
        name="transitions",
    ).data(list(rows))
    v = data.c

    def typed(name: str) -> Any:
        # The VALUES column takes its type from the rows; an all-NULL column
        # is text, so every value is cast to the column it is written to.
        return cast(v[name], c[name].type)

    return (
        update(table)
        .where(
            c.id == typed("id"),
            c.project_id == project_id,
            c.check_type == check_type,
            # Read under the lock; a mismatch means another writer skipped it.
            c.status.is_not_distinct_from(cast(v.expected, _STATUS_TYPE)),
        )
        .values(
            # None keeps the status: a person closed it.
            status=func.coalesce(typed("status"), c.status),
            first_detected_at=typed("first_detected_at"),
            sla_started_at=typed("sla_started_at"),
            resolved_at=typed("resolved_at"),
            resolution_context=typed("resolution_context"),
            reopened_count=typed("reopened_count"),
            updated_at=func.now(),
        )
        .returning(c.id)
    )


def write_transitions(
    session: Session,
    run: SecurityCheckRun,
    transitions: Sequence[judgment.FindingTransition],
    findings: dict[uuid.UUID, judgment.FindingRow],
    audit: AuditBatch,
    *,
    unit: SecurityCheckUnit | None,
) -> int:
    """:func:`write_finding_transitions` for the transitions one run made."""
    context = {
        "run_id": run.id,
        "unit_id": unit.id if unit is not None else None,
        "scan_target": run.scan_target,
        "scan_target_raw": run.scan_target_raw,
        "task_id": run.ingest_task_id,
    }
    return write_finding_transitions(
        session,
        run.project_id,
        run.check_type,
        transitions,
        findings,
        audit,
        reason="security_finding_judged",
        context=lambda _item: context,
        at=run.received_at,
    )


def write_finding_transitions(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    transitions: Sequence[judgment.FindingTransition],
    findings: dict[uuid.UUID, judgment.FindingRow],
    audit: AuditBatch,
    *,
    reason: str,
    context: Callable[[judgment.FindingTransition], dict[str, Any]],
    at: datetime | None = None,
    opened_by_rematch: bool = False,
    by_config: bool = False,
) -> int:
    """Write every state column of each transition, ``None`` included, and one
    audit row per transition (``reason``, plus what ``context`` returns for
    it). Raises when a row changed under the lock.

    The finding episode record follows in the same transaction
    (:func:`services.finding_episodes.record_episodes`): ``at`` is when an
    opening happened (the run's receipt; now when None), a resolution keeps
    its own ``resolved_at``. ``opened_by_rematch`` marks what a rematch of a
    judged scan opened; ``by_config`` says a baseline source switch made the
    transitions (its closes are left out of time to remediate)."""
    if not transitions:
        return 0
    rows: list[tuple[Any, ...]] = []
    for item in transitions:
        before = findings[item.finding_id]
        rows.append(
            (
                before.status,
                item.finding_id,
                item.status,
                item.first_detected_at,
                item.sla_started_at,
                item.resolved_at,
                item.resolution_context,
                item.reopened_count,
            )
        )
        audit.add(
            "update",
            "security_findings",
            item.finding_id,
            {
                "reason": reason,
                "transition": item.kind,
                "project_id": project_id,
                "check_type": check_type,
                "rule_id": before.rule_id,
                **context(item),
                "previous_status": before.status,
                "status": item.status if item.status is not None else before.status,
                "previous_resolved_at": before.resolved_at,
                "resolved_at": item.resolved_at,
                "previous_resolution_context": before.resolution_context,
                "resolution_context": item.resolution_context,
                "previous_reopened_count": before.reopened_count,
                "reopened_count": item.reopened_count,
                "first_detected_at": item.first_detected_at,
                "sla_started_at": item.sla_started_at,
            },
        )
    written = 0
    for batch in _chunks(rows):
        returned = len(session.execute(_transition_statement(project_id, check_type, batch)).all())
        if returned != len(batch):
            raise RuntimeError(
                f"security finding state changed under the judgment lock "
                f"({returned} of {len(batch)} written)"
            )
        written += returned
    opened_at = at if at is not None else datetime.now(tz=UTC)
    record_episodes(
        session,
        [
            EpisodeEvent(
                finding_id=item.finding_id,
                was_open=is_open(
                    check_type,
                    findings[item.finding_id].status,
                    findings[item.finding_id].resolved_at,
                ),
                source=SOURCE_SCAN,
                at=opened_at,
                cause=_EPISODE_CAUSE.get(item.kind),
                opened_by_rematch=opened_by_rematch,
                by_config=by_config,
            )
            for item in transitions
        ],
    )
    return written


#: The episode a transition opens, if it opens one
#: (:mod:`services.finding_episodes`).
_EPISODE_CAUSE: dict[str, str] = {
    judgment.TRANSITION_NEW: EPISODE_FIRST_DETECTED,
    judgment.TRANSITION_SOURCE_SWITCH: EPISODE_FIRST_DETECTED,
    judgment.TRANSITION_REOPEN: EPISODE_RECURRED,
    judgment.TRANSITION_CLOSED_REOPEN: EPISODE_RECURRED,
}


# ---------------------------------------------------------------------------
# Secrets (R4)
# ---------------------------------------------------------------------------


def _secret_targets(
    session: Session, project_id: uuid.UUID, check_type: str, finding_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[tuple[uuid.UUID, str]]]:
    """``(unit_id, state)`` of each secret finding's targets in the pair."""
    target = SecurityFindingTarget
    found: dict[uuid.UUID, list[tuple[uuid.UUID, str]]] = {}
    for batch in _chunks(sorted(set(finding_ids))):
        for finding_id, unit_id, state in session.execute(
            select(target.finding_id, target.unit_id, target.state).where(
                target.finding_id.in_(batch),
                target.project_id == project_id,
                target.check_type == check_type,
            )
        ):
            found.setdefault(finding_id, []).append((unit_id, state))
    return found


def _judge_secrets(
    session: Session,
    run: SecurityCheckRun,
    plan: UnitPlan,
    unit: SecurityCheckUnit | None,
    observed: frozenset[uuid.UUID],
    audit: AuditBatch,
    outcome: Outcome,
) -> None:
    """Every completed run, whatever its unit or the pair's flag (R4).

    The markers have no column (2a-04): a secret's targets carry them. A
    current baseline run marks what it shows ``present`` in its unit and what
    the unit showed before and no longer does ``absent``; "no longer
    detected" is a secret whose targets are all ``absent``.
    """
    is_current = plan.observes_baseline and unit is not None
    present_before: set[uuid.UUID] = set()
    if is_current and unit is not None:
        target = SecurityFindingTarget
        present_before = set(
            session.execute(
                select(target.finding_id).where(
                    target.unit_id == unit.id, target.state == judgment.STATE_PRESENT
                )
            ).scalars()
        )
    rows = _finding_rows(
        session, run.project_id, run.check_type, [*observed, *present_before], secondary=False
    )
    secrets = {fid: row for fid, row in rows.items() if row.is_secret}
    if not secrets:
        return
    targets = _secret_targets(session, run.project_id, run.check_type, secrets)
    for fid, row in secrets.items():
        states = [state for _, state in targets.get(fid, [])]
        gone = bool(states) and all(state == judgment.STATE_ABSENT for state in states)
        secrets[fid] = replace(row, no_longer_detected=gone)
    result = judgment.judge_secret_run(
        completed=True,
        is_current_baseline=is_current,
        observed=frozenset(fid for fid in observed if fid in secrets),
        findings=secrets,
        previously_present=frozenset(fid for fid in present_before if fid in secrets),
    )
    outcome.transitions += write_transitions(
        session, run, result.transitions, secrets, audit, unit=unit
    )
    for marker in result.markers:
        outcome.counts[f"secret_{marker.kind}"] = outcome.counts.get(f"secret_{marker.kind}", 0) + 1
    if is_current and unit is not None:
        in_unit = {fid for fid in present_before if fid in secrets}
        changes = [
            judgment.TargetChange(fid, unit.id, None, judgment.STATE_PRESENT, None, run.id)
            for fid in sorted(secrets)
            if fid in observed and fid not in in_unit
        ] + [
            judgment.TargetChange(fid, unit.id, None, judgment.STATE_ABSENT, None, run.id)
            for fid in sorted(in_unit - observed)
        ]
        write_targets(session, run.project_id, run.check_type, changes, {})


# ---------------------------------------------------------------------------
# Secondary source (contract 10, R14)
# ---------------------------------------------------------------------------


def is_secondary_source(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    """Whether the pair's uploads are the secondary source (contract 10): an
    SCA or container gate whose baseline source is the portal's own scan,
    pinned by a Team Admin or by the automatic rule. Their findings get no
    state (R14). :mod:`services.security_check_baseline_source` holds the
    rule, in SQL, for every caller."""
    return baseline_source.is_secondary_source(session, project_id, check_type)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def apply_run(session: Session, run: SecurityCheckRun, plan: UnitPlan) -> Outcome:
    """Unit bookkeeping and live judgment for a completed ``run``.

    The caller holds the judgment lock, has written the occurrences and the
    completed run row, and commits.
    """
    outcome = Outcome()
    audit = AuditBatch(team_of(session, run.project_id))
    if plan.start_judgment:
        # R1: a pair without baseline history. The judgment below reads the
        # source recorded here; the flag itself is set after it.
        recorded = baseline_source.freeze_automatic(session, run.project_id, run.check_type)
        outcome.baseline_source_recorded = recorded
        audit.add(
            "create",
            "security_check_judgment_states",
            f"{run.project_id}:{run.check_type}",
            {
                "reason": "security_finding_judgment_started",
                "project_id": run.project_id,
                "check_type": run.check_type,
                "run_id": run.id,
                "baseline_source_recorded": recorded,
            },
        )
    observed = _observed(session, run.id)
    unit: SecurityCheckUnit | None = None
    if plan.eligible:
        unit = _locked_unit(session, run, plan)
        outcome.unit_id = unit.id
        outcome.became_current = plan.becomes_current
        if not plan.awaiting_initial_calc:
            outcome.judged = True
            _judge_unit(session, run, plan, unit, observed, audit, outcome)
        outcome.unit_reactivated = _keep_unit(session, unit, run, plan)
        if outcome.unit_reactivated:
            audit.add(
                "update",
                "security_check_units",
                unit.id,
                {
                    "reason": "security_check_unit_reactivated",
                    **unit_diff(unit),
                    "run_id": run.id,
                    "previous_retired_at": unit.retired_at,
                    "previous_retired_kind": unit.retired_kind,
                },
            )
    _judge_secrets(session, run, plan, unit, observed, audit, outcome)
    outcome.exception_changes = apply_exceptions(session, run.project_id, run.check_type, audit)
    outcome.audit_rows = audit.flush(session)
    if plan.start_judgment:
        # Last: the pair's state row is locked after its finding rows
        # (services.priority_debt).
        set_flag(session, run.project_id, run.check_type)
    return outcome


def apply_exceptions(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    audit: AuditBatch,
    *,
    cause: str = "ingest",
) -> int:
    """Record approved exceptions on the pair's findings (unit 2a-11, R11).

    A finding this run created, or one a run brought back, gets the exception
    that covers it now; an exception past its last day is not applied anew,
    and a gate whose uploads are the secondary source records none (R14).
    The whole pair is recomputed because that is what the approval, the
    revocation and the expiry do, so every path gives the same answer. The
    caller holds the pair's judgment lock. Also called when a gate's baseline
    source changes (``cause="baseline_source_switched"``).
    """
    changes = exception_apply.recompute_pair(
        session, project_id, check_type, today=datetime.now(tz=UTC).date()
    )
    audit.rows.extend(
        exception_apply.audit_rows(
            changes,
            groups={project_id: audit.team_id} if audit.team_id else {},
            actor_id=audit.actor_user_id,
            request_id=audit.request_id,
            ip=audit.ip,
            user_agent=audit.user_agent,
            cause=cause,
            exception_id=None,
        )
    )
    return len(changes)


def _judge_unit(
    session: Session,
    run: SecurityCheckRun,
    plan: UnitPlan,
    unit: SecurityCheckUnit,
    observed: frozenset[uuid.UUID],
    audit: AuditBatch,
    outcome: Outcome,
) -> None:
    previous_run: judgment.RunInfo | None = None
    if plan.prior_runs:
        previous_id = select_current(plan.prior_runs).current.id
        previous_row = session.get(SecurityCheckRun, previous_id)
        if previous_row is None:  # pragma: no cover - read under the lock
            raise RuntimeError("the previous current run is gone")
        previous_run = _run_info(previous_row)

    targets = _unit_targets(session, unit.id)
    findings = _finding_rows(
        session,
        run.project_id,
        run.check_type,
        [*observed, *(t.finding_id for t in targets)],
        secondary=is_secondary_source(session, run.project_id, run.check_type),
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
        thresholds=judgment.DropHoldThresholds(
            min_count=security_check_drop_hold_min(), ratio=security_check_drop_hold_ratio()
        ),
    )
    hold_ids = write_holds(session, unit, result.holds, audit)
    write_targets(session, run.project_id, run.check_type, result.target_changes, hold_ids)
    outcome.target_changes = len(result.target_changes)
    outcome.holds_opened = len(result.holds)
    outcome.holds_closed = close_emptied_holds(
        session, unit, _left_holds(result.target_changes, targets), audit
    )
    outcome.transitions += write_transitions(
        session, run, result.transitions, findings, audit, unit=unit
    )


__all__ = [
    "AUDIT_REQUEST_ID",
    "BATCH_SIZE",
    "AuditBatch",
    "Outcome",
    "UnitPlan",
    "apply_run",
    "HOLD_EMPTIED_NOTE",
    "close_emptied_holds",
    "finding_row",
    "flag_set",
    "is_secondary_source",
    "is_secret_finding",
    "plan_run",
    "reject_pending_hold_approvals",
    "set_flag",
    "team_of",
    "unit_diff",
    "write_finding_transitions",
    "write_holds",
    "write_targets",
    "write_transitions",
]
