# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Retention of security check data. Sync SQLAlchemy, for the Celery worker.

Four steps per ``(project_id, check_type)``, each in batches:

1. Results and cleaned copies of old upload runs. A run keeps them while it is
   among the newest ``SECURITY_CHECK_RESULT_KEEP_RUNS`` completed runs of its
   verdict unit and ref, or younger than
   ``SECURITY_CHECK_RESULT_RETENTION_DAYS``. The run row stays.
2. Finished run rows older than ``SECURITY_CHECK_RUN_RETENTION_DAYS``,
   including the portal's own scan records whose scan is gone. The newest scan
   record of a project and check is kept: whether a check has ever been scanned
   by the portal decides which source it is judged from (D1-3).
3. Findings no occurrence points at: one no baseline run has seen after the
   result window (secret findings excepted), one a baseline run has seen after
   the run window. A finding with a status also has to be closed (``fixed``
   or closed by a person) and have been resolved
   ``SECURITY_FINDING_RESOLVED_RETENTION_DAYS`` ago; an open one stays
   whatever its ``resolved_at`` (a reopened finding keeps the old value).
   Whatever its status, a
   finding is kept while an exception or a two-person approval names it, an
   exception is recorded as covering it, or one of its targets is held:
   those are the evidence of a decision (stage 2a, R6).
4. Rule rows nothing points at.
5. With ``SECURITY_FINDING_STATES_ENABLED`` on, open holds that no longer
   hold any target (:func:`close_empty_holds_of`).

Steps 1 and 2 leave alone the runs
:func:`services.security_check_units.select_current` keeps for an active verdict
unit, whatever their age; their results then protect the findings and rules.
A unit with a stored row is active while that row is not retired; without one
its activity is computed from its last baseline run (R2). Step 1 also leaves
alone the runs of open holds, whose release reads them. Both steps leave alone
the runs a head gate verdict inside the repost window stands on (unit 4-10,
:func:`services.gate_verdict_retention.pinned_run_ids`). Step 2 keeps every run
a ``RESTRICT`` FK points at (any hold's run, each unit's current and previous
current run, retired or not), whose removal would fail the batch; such a run
may still lose its content in step 1. The FKs handled are listed in
:data:`RESTRICT_FOREIGN_KEYS`, which a test compares with the database.

Each batch is one transaction holding the same ``(project_id, check_type)``
lock as ingestion, and decides what is protected inside it. Files are removed
after the commit; one left behind by a crash is removed by the reclaim task,
because no run points at it any more.

Upload rejection buckets older than two days are removed as well.

A pass visits only the pairs one of the steps could change
(:func:`_checks_with_work`, stage 2b-03): the portal's own scans give most
projects sca and container pairs that hold only linked identity rows.
"""

from __future__ import annotations

import math
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import and_, delete, exists, func, not_, or_, select, union, update
from sqlalchemy.orm import Session

from core.config import (
    security_check_result_keep_runs,
    security_check_result_retention_days,
    security_check_run_retention_days,
    security_finding_resolved_retention_days,
    security_finding_states_enabled,
)
from core.db import sync_session_scope
from models import (
    FindingException,
    SecurityCheckResult,
    SecurityCheckRule,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityCheckUploadRejection,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    TransitionApproval,
    VulnerabilityFinding,
)
from models.security_finding_vocab import (
    HUMAN_CLOSED_STATUSES,
    RESOLVED_STATUS,
    TARGET_STATE_HELD,
)
from services import security_check_files as files
from services.gate_verdict_retention import pinned_run_ids, run_pinned_by_verdict
from services.security_check_ingest_service import TERMINAL_STATUSES, acquire_judgment_lock
from services.security_check_units import (
    BaselineRun,
    UnitSelection,
    is_active,
    removable,
    select_current,
)

log = structlog.get_logger("security_check.retention")

#: Runs, and findings or rule rows, handled by one transaction.
RUN_BATCH = 50
ROW_BATCH = 2000
#: Refusals are shown for 24 hours.
REJECTION_KEEP_HOURS = 48
#: Statuses with which a finding may go once resolved for the window.
CLOSED_STATUSES: tuple[str, ...] = (RESOLVED_STATUS, *HUMAN_CLOSED_STATUSES)
#: Hold status whose run step 1 keeps (its release reads the run).
OPEN_HOLD_STATUS = "open"

#: Every FK into ``security_findings`` or ``security_check_runs`` that refuses
#: a delete (``RESTRICT`` / ``NO ACTION``), and so must have a guard here.
#: ``tests/integration/test_security_finding_retention.py`` compares this with
#: ``pg_constraint``: a new one fails that test until it is handled.
RESTRICT_FOREIGN_KEYS: frozenset[str] = frozenset(
    {
        # delete_old_findings: named_by_exception, named_by_approval,
        # linked_by_scan
        "fk_finding_exceptions_security_finding",
        "transition_approvals_security_finding_id_fkey",
        "fk_vulnerability_findings_security_finding",
        # _referenced_run_ids
        "fk_security_finding_holds_run",
        "fk_security_check_units_current_run",
        "fk_security_check_units_previous_current_run",
    }
)


class StorageMissing(Exception):
    """The storage root is not there, so a file cannot be removed with its row."""


@dataclass
class Summary:
    runs_pruned: int = 0
    runs_deleted: int = 0
    findings_deleted: int = 0
    rules_deleted: int = 0
    rejections_deleted: int = 0
    #: Open holds left with nothing to hold (step 5).
    holds_closed: int = 0
    #: True when the time budget ran out; the next pass continues.
    unfinished: bool = False
    failed_checks: int = 0
    #: Pairs visited, and pairs left alone because no step could change them.
    checks_visited: int = 0
    checks_skipped: int = 0
    #: True when the selection failed and every pair was visited.
    selection_failed: bool = False

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _active_units(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> list[tuple[list[BaselineRun], UnitSelection]]:
    run = SecurityCheckRun
    rows = session.execute(
        select(
            run.tool_family,
            run.scan_target,
            run.id,
            run.received_at,
            run.executed_at,
            run.commit_sha,
        ).where(
            run.project_id == project_id,
            run.check_type == check_type,
            run.baseline_eligible.is_(True),
        )
    )
    units: dict[tuple[str | None, str], list[BaselineRun]] = {}
    for family, target, run_id, received_at, executed_at, commit_sha in rows:
        units.setdefault((family, target), []).append(
            BaselineRun(run_id, received_at, executed_at, commit_sha)
        )
    unit = SecurityCheckUnit
    stored = {
        (family, target): retired_at is None
        for family, target, retired_at in session.execute(
            select(unit.tool_family, unit.scan_target, unit.retired_at).where(
                unit.project_id == project_id, unit.check_type == check_type
            )
        )
    }
    active = []
    for key, runs in units.items():
        selection = select_current(runs)
        # A stored retirement, or its absence, wins over the computed one (R2).
        if stored.get(key, is_active(selection, now)):
            active.append((runs, selection))
    return active


def _referenced_run_ids(session: Session, project_id: uuid.UUID, check_type: str) -> set[uuid.UUID]:
    """Runs a ``RESTRICT`` FK keeps: removing one would fail the batch.

    A hold's run, and each unit's current and previous current run, retired
    unit or not.
    """
    unit = SecurityCheckUnit
    hold = SecurityFindingHold
    statement = union(
        select(hold.run_id).where(hold.project_id == project_id, hold.check_type == check_type),
        select(unit.current_run_id).where(
            unit.project_id == project_id,
            unit.check_type == check_type,
            unit.current_run_id.is_not(None),
        ),
        select(unit.previous_current_run_id).where(
            unit.project_id == project_id,
            unit.check_type == check_type,
            unit.previous_current_run_id.is_not(None),
        ),
    )
    return set(session.execute(statement).scalars())


def _open_hold_run_ids(session: Session, project_id: uuid.UUID, check_type: str) -> set[uuid.UUID]:
    hold = SecurityFindingHold
    statement = select(hold.run_id).where(
        hold.project_id == project_id,
        hold.check_type == check_type,
        hold.status == OPEN_HOLD_STATUS,
    )
    return set(session.execute(statement).scalars())


def protected_run_ids(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> set[uuid.UUID]:
    """Runs whose content step 1 keeps: what each active verdict unit stands
    on, the runs of open holds and the evidence of live gate verdicts. Step 2
    keeps more (:func:`_referenced_run_ids`)."""
    protected = _open_hold_run_ids(session, project_id, check_type)
    protected |= pinned_run_ids(session, project_id, now)
    for _, selection in _active_units(session, project_id, check_type, now):
        protected |= selection.keep
    return protected


def _require_storage(paths: list[str | None]) -> None:
    if any(paths) and not files.security_check_directory().is_dir():
        raise StorageMissing()


def prune_run_content(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> list[uuid.UUID]:
    """Step 1, one batch: the runs whose results and copy were removed."""
    run = SecurityCheckRun
    ranked = (
        select(
            run.id,
            run.received_at,
            run.document_path,
            func.row_number()
            .over(
                partition_by=(run.tool_family, run.scan_target, run.ref),
                order_by=(run.received_at.desc(), run.id.desc()),
            )
            .label("newness"),
        )
        .where(
            run.project_id == project_id,
            run.check_type == check_type,
            run.source == "sarif_upload",
            run.processing_status == "completed",
        )
        .subquery()
    )
    has_results = exists(
        select(SecurityCheckResult.id).where(SecurityCheckResult.run_id == ranked.c.id)
    )
    candidates = select(ranked.c.id).where(
        ranked.c.newness > security_check_result_keep_runs(),
        ranked.c.received_at < now - timedelta(days=security_check_result_retention_days()),
        or_(ranked.c.document_path.is_not(None), has_results),
    )
    protected = protected_run_ids(session, project_id, check_type, now)
    wanted = [i for i in session.execute(candidates).scalars() if i not in protected]
    if not wanted:
        return []
    # Unit 4-10: a run a verdict is being written on is held FOR KEY SHARE
    # and skipped; the pin is checked again in the UPDATE, whose snapshot
    # follows the lock, before any result is removed. ``content_pruned_at``
    # tells a later verdict the run's content is gone (a success refuses it).
    locked = session.execute(
        select(run.id, run.document_path)
        .where(
            run.id.in_(wanted[:RUN_BATCH]),
            run.processing_status == "completed",
            ~run_pinned_by_verdict(now),
        )
        .with_for_update(skip_locked=True)
    ).all()
    if not locked:
        return []
    _require_storage([row.document_path for row in locked])
    ids = list(
        session.execute(
            update(run)
            .where(run.id.in_([row.id for row in locked]), ~run_pinned_by_verdict(now))
            .values(document_path=None, cleaned_document_sha256=None, content_pruned_at=now)
            .returning(run.id),
            execution_options={"synchronize_session": False},
        ).scalars()
    )
    if ids:
        session.execute(delete(SecurityCheckResult).where(SecurityCheckResult.run_id.in_(ids)))
    return ids


def _state_run_ids(session: Session, project_id: uuid.UUID, check_type: str) -> set[uuid.UUID]:
    """Rows the state of a check is read from: the newest success of each source
    and the newest finished run. Without them a long silent check would read as
    never run, or a failed one as passing."""
    run = SecurityCheckRun
    of_check = (run.project_id == project_id, run.check_type == check_type)
    newest = (run.received_at.desc(), run.id.desc())
    successes = (
        select(run.id)
        .where(
            *of_check,
            run.processing_status == "completed",
            run.tool_execution_failed.is_(False),
        )
        .distinct(run.source)
        .order_by(run.source, *newest)
    )
    attempt = (
        select(run.id)
        .where(*of_check, run.processing_status.in_(TERMINAL_STATUSES))
        .order_by(*newest)
        .limit(1)
    )
    return set(session.execute(successes).scalars()) | set(session.execute(attempt).scalars())


def delete_old_runs(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> list[uuid.UUID]:
    """Step 2, one batch: the run rows removed."""
    run = SecurityCheckRun
    units = _active_units(session, project_id, check_type, now)
    keep = _state_run_ids(session, project_id, check_type)
    keep |= _referenced_run_ids(session, project_id, check_type)
    keep |= pinned_run_ids(session, project_id, now)
    for _, selection in units:
        keep |= selection.keep
    while True:
        statement = (
            select(run.id, run.document_path)
            .where(
                run.project_id == project_id,
                run.check_type == check_type,
                run.processing_status.in_(TERMINAL_STATUSES),
                run.received_at < now - timedelta(days=security_check_run_retention_days()),
                ~run_pinned_by_verdict(now),
            )
            .order_by(run.received_at, run.id)
            .limit(RUN_BATCH)
            # A failed run being sent again is locked by the upload; leave it.
            .with_for_update(skip_locked=True)
        )
        if keep:
            statement = statement.where(run.id.not_in(keep))
        locked = session.execute(statement).all()
        if not locked:
            return []
        ids = [row.id for row in locked]
        # A row that is not a protected one may still be what keeps the current
        # run current.
        for runs, _ in units:
            of_unit = {r.id for r in runs} & set(ids)
            if not of_unit:
                continue
            needed = of_unit - removable(runs, of_unit)
            keep |= needed
            ids = [i for i in ids if i not in needed]
        # A batch of nothing but needed rows must not hide the ones after it.
        if ids:
            break
    removed = set(ids)
    _require_storage([row.document_path for row in locked if row.id in removed])
    # Unit 4-10: the pin is checked again here, after the lock (``keep`` was
    # read before the loop).
    return list(
        session.execute(
            delete(run).where(run.id.in_(ids), ~run_pinned_by_verdict(now)).returning(run.id),
            execution_options={"synchronize_session": False},
        ).scalars()
    )


def _removable_finding_condition(now: datetime) -> Any:
    """Step 3's condition on a ``security_findings`` row, without its pair."""
    finding = SecurityFinding
    referenced = exists(
        select(SecurityCheckResult.id).where(SecurityCheckResult.finding_id == finding.id)
    )
    # Evidence of a decision, in any status. The first two are RESTRICT FKs;
    # the last two are not, so only this keeps them.
    named_by_exception = exists(
        select(FindingException.id).where(FindingException.security_finding_id == finding.id)
    )
    named_by_approval = exists(
        select(TransitionApproval.id).where(TransitionApproval.security_finding_id == finding.id)
    )
    covered_by_exception = exists(
        select(FindingException.id).where(FindingException.id == finding.active_exception_id)
    )
    held = exists(
        select(SecurityFindingTarget.id).where(
            SecurityFindingTarget.finding_id == finding.id,
            SecurityFindingTarget.state == TARGET_STATE_HELD,
        )
    )
    # A portal scan's snapshot row links its identity row (stage 2b, D2b-24).
    # The FK refuses the delete at commit, and such a row has no observation
    # here and often no status, so without this the batch would fail. It
    # goes once its scans do.
    linked_by_scan = exists(
        select(VulnerabilityFinding.id).where(
            VulnerabilityFinding.security_finding_id == finding.id
        )
    )
    # A finding with a status goes only once it is closed and has been
    # resolved for the window. An open one stays however old its resolved_at:
    # a reopened finding keeps the value of its earlier resolution.
    stateless_or_long_resolved = or_(
        finding.status.is_(None),
        and_(
            finding.status.in_(CLOSED_STATUSES),
            finding.resolved_at
            < now - timedelta(days=security_finding_resolved_retention_days()),
        ),
    )
    never_baseline = and_(
        finding.first_seen_baseline_at.is_(None),
        finding.last_seen_at < now - timedelta(days=security_check_result_retention_days()),
        # A secret seen only on a pull request was still exposed.
        finding.check_type != "secret_detection",
        finding.secret_category.is_(False),
    )
    long_gone = and_(
        finding.first_seen_baseline_at.is_not(None),
        finding.last_seen_at < now - timedelta(days=security_check_run_retention_days()),
    )
    return and_(
        or_(never_baseline, long_gone),
        not_(referenced),
        stateless_or_long_resolved,
        not_(named_by_exception),
        not_(named_by_approval),
        not_(covered_by_exception),
        not_(held),
        not_(linked_by_scan),
    )


def delete_old_findings(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> int:
    """Step 3, one batch. A finding with an occurrence left is never removed,
    nor one a decision record, a held target or a scan's snapshot row stands
    on."""
    finding = SecurityFinding
    batch = (
        select(finding.id)
        .where(
            finding.project_id == project_id,
            finding.check_type == check_type,
            _removable_finding_condition(now),
        )
        .limit(ROW_BATCH)
    )
    removed = session.execute(
        delete(finding).where(finding.id.in_(batch)).returning(finding.id),
        execution_options={"synchronize_session": False},
    )
    return len(removed.all())


def _unused_rule_condition() -> Any:
    rule = SecurityCheckRule
    result = SecurityCheckResult
    return and_(
        not_(exists(select(result.id).where(result.rule_info_id == rule.id))),
        not_(exists(select(result.id).where(result.message_rule_id == rule.id))),
    )


def delete_unused_rules(session: Session, project_id: uuid.UUID, check_type: str) -> int:
    """Step 4, one batch. The caller holds the lock ingestion writes rules under."""
    rule = SecurityCheckRule
    batch = (
        select(rule.id)
        .where(
            rule.project_id == project_id,
            rule.check_type == check_type,
            _unused_rule_condition(),
        )
        .limit(ROW_BATCH)
    )
    removed = session.execute(
        delete(rule).where(rule.id.in_(batch)).returning(rule.id),
        execution_options={"synchronize_session": False},
    )
    return len(removed.all())


def close_empty_holds_of(session: Session, project_id: uuid.UUID, check_type: str) -> int:
    """Step 5. Open holds with no held target left (unit 2a-10): a finding
    leaves the hold only through the judgment or a person, but a target row
    also goes with its finding. Dismissed by nobody, with an audit row, and
    their waiting release requests closed. The caller holds the lock."""
    from services.security_finding_holds import close_empty_holds
    from services.security_finding_ingest import AuditBatch, team_of

    audit = AuditBatch(team_of(session, project_id))
    closed = close_empty_holds(session, project_id, check_type, audit)
    audit.flush(session)
    return closed


def _locked_batch(
    project_id: uuid.UUID, check_type: str, step: Callable[[Session, datetime], Any]
) -> Any:
    with sync_session_scope() as session:
        acquire_judgment_lock(session, project_id, check_type)
        now = session.execute(select(func.now())).scalar_one()
        outcome = step(session, now)
        session.commit()
        return outcome


def _prune_check(
    project_id: uuid.UUID,
    check_type: str,
    summary: Summary,
    out_of_time: Callable[[], bool],
) -> None:
    def content(session: Session, now: datetime) -> list[uuid.UUID]:
        return prune_run_content(session, project_id, check_type, now)

    def runs(session: Session, now: datetime) -> list[uuid.UUID]:
        return delete_old_runs(session, project_id, check_type, now)

    def findings(session: Session, now: datetime) -> int:
        return delete_old_findings(session, project_id, check_type, now)

    def rules(session: Session, _now: datetime) -> int:
        return delete_unused_rules(session, project_id, check_type)

    def empty_holds(session: Session, _now: datetime) -> int:
        return close_empty_holds_of(session, project_id, check_type)

    for run_step, field in ((content, "runs_pruned"), (runs, "runs_deleted")):
        while True:
            if out_of_time():
                summary.unfinished = True
                return
            ids = _locked_batch(project_id, check_type, run_step)
            if not ids:
                break
            for run_id in ids:
                files.remove_cleaned_copy(project_id, run_id)
            setattr(summary, field, getattr(summary, field) + len(ids))
    for row_step, field in ((findings, "findings_deleted"), (rules, "rules_deleted")):
        while True:
            if out_of_time():
                summary.unfinished = True
                return
            count = _locked_batch(project_id, check_type, row_step)
            setattr(summary, field, getattr(summary, field) + count)
            if count < ROW_BATCH:
                break
    if security_finding_states_enabled():
        if out_of_time():
            summary.unfinished = True
            return
        summary.holds_closed += _locked_batch(project_id, check_type, empty_holds)


def _checks() -> list[tuple[uuid.UUID, str]]:
    """Every ``(project_id, check_type)`` holding anything."""
    tables: tuple[Any, ...] = (SecurityCheckRun, SecurityFinding, SecurityCheckRule)
    statement = union(*(select(t.project_id, t.check_type) for t in tables))
    with sync_session_scope() as session:
        return sorted((row[0], row[1]) for row in session.execute(statement))


#: How far past the start of a pass the selection looks (stage 2b-03): a pair
#: is selected when a row would be old enough at any time the pass can still
#: reach, so selecting never removes less than visiting every pair.
SELECTION_SLACK_CAP = timedelta(days=1)


def _checks_with_work(budget_seconds: float) -> list[tuple[uuid.UUID, str]]:
    """The pairs one of the five steps could change, a superset of the pairs
    :func:`_prune_check` changes when it visits every pair (stage 2b-03).

    Every portal scan now creates the finding layer rows of its sca or
    container pair, so most pairs hold nothing but linked identity rows, and
    the locked transactions of a visit cost about 20 ms each. Each step's
    candidate condition is taken without the parts computed per pair (the
    newest runs a verdict unit keeps, the runs a ``RESTRICT`` FK keeps), and
    its time limits are taken at the latest moment the pass can reach, so
    every pair a visit would change is selected.
    """
    run = SecurityCheckRun
    slack = (
        SELECTION_SLACK_CAP
        if math.isinf(budget_seconds)
        else min(SELECTION_SLACK_CAP, timedelta(seconds=budget_seconds + 60))
    )
    with sync_session_scope() as session:
        now = session.execute(select(func.now())).scalar_one() + slack
        has_results = exists(
            select(SecurityCheckResult.id).where(SecurityCheckResult.run_id == run.id)
        )
        content = select(run.project_id, run.check_type).where(
            run.source == "sarif_upload",
            run.processing_status == "completed",
            run.received_at < now - timedelta(days=security_check_result_retention_days()),
            or_(run.document_path.is_not(None), has_results),
        )
        runs = select(run.project_id, run.check_type).where(
            run.processing_status.in_(TERMINAL_STATUSES),
            run.received_at < now - timedelta(days=security_check_run_retention_days()),
        )
        findings = select(SecurityFinding.project_id, SecurityFinding.check_type).where(
            _removable_finding_condition(now)
        )
        rules = select(SecurityCheckRule.project_id, SecurityCheckRule.check_type).where(
            _unused_rule_condition()
        )
        parts: list[Any] = [content, runs, findings, rules]
        if security_finding_states_enabled():
            hold = SecurityFindingHold
            parts.append(
                select(hold.project_id, hold.check_type).where(hold.status == OPEN_HOLD_STATUS)
            )
        return sorted((row[0], row[1]) for row in session.execute(union(*parts)))


def delete_old_rejections() -> int:
    table = SecurityCheckUploadRejection
    with sync_session_scope() as session:
        removed = session.execute(
            delete(table)
            .where(table.bucket_start < func.now() - timedelta(hours=REJECTION_KEEP_HOURS))
            .returning(table.id),
            execution_options={"synchronize_session": False},
        )
        count = len(removed.all())
        session.commit()
        return count


def run_retention(
    *, budget_seconds: float, reraise: tuple[type[BaseException], ...] = ()
) -> Summary:
    """One pass. A project that fails is logged and the others still run.

    ``reraise`` names exceptions that must end the pass (the task time limit).
    """
    summary = Summary()
    deadline = time.monotonic() + budget_seconds

    def out_of_time() -> bool:
        return time.monotonic() >= deadline

    summary.rejections_deleted = delete_old_rejections()
    try:
        selected = _checks_with_work(budget_seconds)
    except reraise:
        raise
    except Exception as exc:  # noqa: BLE001 - the selection only saves time
        # Visiting every pair removes the same rows, only slower.
        log.warning("security_check.retention.selection_failed", error_type=type(exc).__name__)
        summary.selection_failed = True
        selected = _checks()
    summary.checks_skipped = len(set(_checks()) - set(selected))
    for project_id, check_type in selected:
        if out_of_time():
            summary.unfinished = True
            break
        summary.checks_visited += 1
        try:
            _prune_check(project_id, check_type, summary, out_of_time)
        except reraise:
            raise
        except Exception as exc:  # noqa: BLE001 - counted and reported
            summary.failed_checks += 1
            log.error(
                "security_check.retention.failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
            )
    return summary


__all__ = [
    "CLOSED_STATUSES",
    "OPEN_HOLD_STATUS",
    "REJECTION_KEEP_HOURS",
    "ROW_BATCH",
    "RESTRICT_FOREIGN_KEYS",
    "RUN_BATCH",
    "StorageMissing",
    "Summary",
    "delete_old_findings",
    "delete_old_rejections",
    "delete_old_runs",
    "delete_unused_rules",
    "protected_run_ids",
    "prune_run_content",
    "run_retention",
]
