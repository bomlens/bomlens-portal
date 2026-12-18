# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Moving a cut-over pair's SCA verdict back to the scan rows (stage 2b-10d).

The way back from :func:`services.sca_verdict_cutover.cutover_pair` before
the contract (plan 4.4, D2b-16). :func:`reverse_pair` undoes one pair, in one
transaction under the same two locks the cutover takes (the pair's judgment
lock, then its cutover lock), so no verdict write, scan save or SARIF ingest
of the pair interleaves with it, and a scan save that gives up waiting
retries instead of deferring its link (:func:`services.sca_identity_link.
acquire_pair_lock`). After it the pair is what it was before the cutover, and
:func:`~services.sca_verdict_cutover.cutover_pair` can cut it over again from
the start.

What one reverse sync does, in order:

1. ``sca_verdict_cutover_at`` is cleared first. The write ban trigger of unit
   2b-12 (``vulnerability_findings_refuse_cutover_verdict_write``, migration
   0110) refuses a write of the moved snapshot columns while the pair's
   cutover time is set, and reads it in the same transaction, so every write
   below is one the trigger allows once it is attached.
2. Each identity row's person's verdict goes back to the snapshot rows of
   the pair linked to it: the status is ``coalesce(verdict_status, 'new')``
   (a person's verdict only, never an automatic resolution), with the
   analysis columns, the analyst, the assignment, ``committed_due_on`` as
   ``due_on``, the ticket and its last check, and the first detection where
   the identity row has one. A row whose columns already hold these is not
   written; a row that is gets a new ``updated_at``, which is the ``If-Match``
   token of a pair not cut over. Which rows (stage 2b-12b): every row saved
   after the cutover (the rescan inheritance was off, so it carries
   nothing), and, for an identity whose verdict or ownership changed after
   the cutover (a person's write, or live judgment's R10, by its audit
   rows), every linked row, the rows of past and pull request scans
   included (plan 4.4), as the rescan inheritance would have carried the
   change. A row from before the cutover of an identity nothing changed
   keeps its own columns (the write ban kept them), so a past scan reads as
   it did before the cutover, an older scan's conflicting verdict included.

   Before that, the persons' ``fixed`` verdicts the first resolution cleared
   (a current scan still showed the package, R10) come back on their
   identity rows, read from its audit rows (``event: first_resolution``),
   unless something changed the verdict since: the cutover's own clearing is
   not a person's decision, and without this the round trip would turn a
   past scan's ``fixed`` into ``new``.
3. Waiting two-person requests on an identity row of the pair that the
   cutover moved there (its audit rows name them), that were opened after the
   cutover, or that name a row only the portal observes (no request can name
   one before the cutover) go back to the most recent snapshot row linked to
   the identity (``finding_id``). An identity with no snapshot row left: a row
   a SARIF upload observes keeps its request (a stage 2a request is valid on
   it before the cutover), any other is an orphan, rejected and recorded in an
   audit row and in the output. One open request per snapshot row, as the
   cutover keeps one per identity row: the most recent stays. Decided
   requests stay on the identity row, as the cutover leaves decided requests
   where they are (unit 2b-10b): on a snapshot row the record would go with
   the row at retention (``finding_id`` cascades), on the identity row it is
   kept (``RESTRICT``), and a cutover again finds them where it left them.
4. The portal's judgment of the pair is undone: the targets, holds and verdict
   units of the portal's tool family (the first resolution's and live
   judgment's), and the unit marking of the pair's runs (``tool_family``,
   ``scan_target`` back to what a recorded run has), so a cutover after this
   is not refused as ``unit_already_judged``. A hold a two-person request
   names refuses the pair (``hold_approval_recorded``): the record of who
   agreed must not go, and the hold cannot go without it.
5. The identity rows: the columns only the cutover and the verdict accessor
   write (``verdict_status``, ``analysis_state``, ``analysis_source``,
   ``vex_origin``, ``committed_due_on``) are cleared on every row. A row only
   the portal observes (``observed_by`` without ``sarif``) holds nothing a
   SARIF upload gave it, so it also loses the analysis, analyst, assignment
   and ticket columns, and its lifecycle (``status``, the resolution,
   ``reopened_count``, the first detection, the SLA columns): it came from
   the cutover and the portal's judgment, and a later cutover gives it again
   from the start (4.2 and the first resolution), so no stale automatic
   ``fixed`` survives into it. A row a SARIF upload also observes keeps its
   lifecycle: before the cutover its uploads may have judged it, and on the
   pair not cut over the uploads are a secondary source that writes no
   status, so the status stays until the pair's source becomes the uploads,
   when the switch catches it up from the uploads' own targets (reopens what
   they still show, resolves what they no longer show, keeps the SLA start,
   :func:`services.security_finding_judgment.judge_source_switch`), or until
   a cutover again, whose first resolution gives it its lifecycle afresh.
   A row whose person-owned columns change gets a new
   ``verdict_changed_at`` (unit 2b-10e).
6. The pair's exceptions and SLA are recomputed under the lock
   (:func:`services.security_finding_ingest.apply_exceptions`), as on the
   cutover.
7. One audit row per identity row that changed, per request moved, kept or
   orphaned, per hold and unit removed, and one summary row for the pair
   with the counts. Every one carries ``system_action: true``.

The daily consistency check (:mod:`services.sca_verdict_consistency`)
counts what it counts from the database each time, so there is no stored
baseline to reset: once this commits, the pair is counted as a pair not cut
over, whose identity rows hold no person's verdict.

A dry run does all of it and rolls back, waiting for every lock
:data:`services.sca_verdict_cutover.LOCK_TIMEOUT_SECONDS` at most: the
counts are those of a run. A pair that is not cut over is left
(``not_cut_over``), so running it again does nothing.

An archived project is reversed too, as a system action (D2b-21).

Time: the pair's budget (:data:`services.sca_verdict_cutover.PAIR_SECONDS`)
is checked between steps, and after the locks every statement is bounded by
what is left of it (``statement_timeout``); a statement past it rolls the
pair back as ``time_budget``.
"""

from __future__ import annotations

import math
import time
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final, Literal

import structlog
from sqlalchemy import (
    String,
    and_,
    cast,
    column,
    delete,
    exists,
    func,
    literal,
    or_,
    select,
    update,
)
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    AuditLog,
    Project,
    Scan,
    ScaVerdictCutoverArming,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    TransitionApproval,
    VulnerabilityFinding,
)
from models.security_finding_vocab import INITIAL_STATUS, OBSERVED_BY_SARIF, RESOLVED_STATUS
from services import sca_verdict_cutover as cutover
from services.sca_portal_judgment import TOOL_FAMILY, VERDICT_CLEARED_REASON
from services.sca_verdict import scan_gate, verdict_token_bump
from services.security_check_self_scan import SELF_SCAN

log = structlog.get_logger("services.sca_verdict_reverse_sync")

VF = VulnerabilityFinding
F = SecurityFinding
J = SecurityCheckJudgmentState
TA = TransitionApproval
R = SecurityCheckRun
U = SecurityCheckUnit
H = SecurityFindingHold
T = SecurityFindingTarget

#: ``diff.reason`` of every audit row a reverse sync writes.
AUDIT_REASON: Final = "sca_verdict_reverse_sync"
BATCH_SIZE: Final = cutover.BATCH_SIZE
#: ``decision_note`` of a waiting request rejected because its finding has no
#: scan row left to hold it.
ORPHAN_NOTE: Final = (
    "closed without a decision: the verdict moved back to the scan rows and "
    "no scan row of this finding is left to hold the request"
)
#: ``decision_note`` of a waiting request closed because a more recent one
#: waits on the same scan row.
DUPLICATE_NOTE: Final = cutover.DUPLICATE_REQUEST_NOTE

#: Columns only the cutover and the verdict accessor write on an identity
#: row (migration 0110): cleared on every row of the pair.
CUTOVER_ONLY_COLUMNS: Final = (
    "verdict_status",
    "analysis_state",
    "analysis_source",
    "vex_origin",
    "committed_due_on",
)
#: Stage 2a columns a SARIF upload's finding may hold from a person's write
#: before the cutover; cleared only on a row the portal alone observes.
PERSON_2A_COLUMNS: Final = (
    "analysis_justification",
    "analyst_user_id",
    "analyzed_at",
    "assignee_user_id",
    "ticket_url",
    "ticket_key",
    "ticket_status",
    "ticket_resolved",
    "ticket_checked_at",
    "ticket_check_error",
)
#: The lifecycle the cutover and the portal's judgment give a row, and what
#: each column goes back to.
LIFECYCLE_DEFAULTS: Final[dict[str, Any]] = {
    "status": None,
    "resolved_at": None,
    "resolution_context": None,
    "reopened_count": 0,
    "first_detected_at": None,
    "sla_started_at": None,
    "due_on": None,
    "sla_paused_on": None,
    "sla_paused_until": None,
    "sla_paused_days": 0,
    "source_switched_at": None,
}

#: Keys of an identity row's audit diff that name a person-owned column: an
#: audit row after the cutover carrying one means the verdict or ownership
#: changed since (step 2). The ticket check columns are not among them: a
#: check is not a decision, and the next check refreshes them.
PERSON_AUDIT_KEYS: Final = (
    "verdict_status",
    "analysis_state",
    "analysis_justification",
    "analysis_source",
    "vex_origin",
    "analyst_user_id",
    "analyzed_at",
    "assignee_user_id",
    "committed_due_on",
    "ticket_url",
    "ticket_key",
)

Outcome = Literal["reversed", "not_cut_over", "skipped", "busy", "failed"]
SkipReason = Literal["hold_approval_recorded", "time_budget"]


class ReverseRefused(Exception):
    """The pair cannot be moved back in this pass; nothing was written."""

    def __init__(self, reason: SkipReason, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


@dataclass
class PairReverse:
    project_id: uuid.UUID
    check_type: str
    outcome: Outcome = "reversed"
    reason: SkipReason | None = None
    dry_run: bool = False
    archived: bool = False
    #: The cutover time the reverse sync cleared.
    cutover_at: datetime | None = None
    identities: int = 0
    #: Persons' ``fixed`` verdicts the first resolution cleared, restored.
    verdicts_restored: int = 0
    snapshot_rows_written: int = 0
    #: Identity rows whose person's verdict or ownership was cleared.
    verdicts_cleared: int = 0
    #: Identity rows whose lifecycle was cleared.
    lifecycle_cleared: int = 0
    approvals_moved_back: int = 0
    approvals_kept_on_finding: int = 0
    approvals_orphaned: int = 0
    #: Waiting requests rejected: orphans and duplicates on one scan row.
    approvals_rejected: int = 0
    targets_removed: int = 0
    holds_removed: int = 0
    units_removed: int = 0
    runs_unmarked: int = 0
    exception_changes: int = 0
    audit_rows: int = 0
    #: Requests left without a scan row: ``(approval id, identity id)``.
    orphans: list[tuple[uuid.UUID, uuid.UUID]] = field(default_factory=list, repr=False)

    def as_dict(self) -> dict[str, Any]:
        return {
            "project_id": str(self.project_id),
            "check_type": self.check_type,
            "outcome": self.outcome,
            "reason": self.reason,
            "dry_run": self.dry_run,
            "archived": self.archived,
            "identities": self.identities,
            "verdicts_restored": self.verdicts_restored,
            "snapshot_rows_written": self.snapshot_rows_written,
            "verdicts_cleared": self.verdicts_cleared,
            "lifecycle_cleared": self.lifecycle_cleared,
            "approvals_moved_back": self.approvals_moved_back,
            "approvals_kept_on_finding": self.approvals_kept_on_finding,
            "approvals_orphaned": self.approvals_orphaned,
            "approvals_rejected": self.approvals_rejected,
            "targets_removed": self.targets_removed,
            "holds_removed": self.holds_removed,
            "units_removed": self.units_removed,
            "runs_unmarked": self.runs_unmarked,
            "exception_changes": self.exception_changes,
            "audit_rows": self.audit_rows,
        }


@dataclass
class ReverseSummary:
    dry_run: bool = False
    pairs_reversed: int = 0
    pairs_busy: int = 0
    pairs_failed: int = 0
    skipped: dict[str, int] = field(default_factory=dict)
    unfinished: bool = False
    pairs: list[PairReverse] = field(default_factory=list, repr=False)

    def add(self, outcome: PairReverse) -> None:
        self.pairs.append(outcome)
        if outcome.outcome == "reversed":
            self.pairs_reversed += 1
        elif outcome.outcome == "busy":
            self.pairs_busy += 1
        elif outcome.outcome == "failed":
            self.pairs_failed += 1
        elif outcome.reason is not None:
            self.skipped[outcome.reason] = self.skipped.get(outcome.reason, 0) + 1

    def as_dict(self) -> dict[str, Any]:
        totals: dict[str, int] = {}
        for pair in self.pairs:
            for name, value in pair.as_dict().items():
                if isinstance(value, int) and not isinstance(value, bool):
                    totals[name] = totals.get(name, 0) + value
        return {
            "dry_run": self.dry_run,
            "pairs_reversed": self.pairs_reversed,
            "pairs_busy": self.pairs_busy,
            "pairs_failed": self.pairs_failed,
            **{f"skipped_{reason}": count for reason, count in sorted(self.skipped.items())},
            **totals,
            "unfinished": self.unfinished,
        }


# ---------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------


def _pair_scans(project_id: uuid.UUID, check_type: str) -> Any:
    return and_(Scan.project_id == project_id, scan_gate(Scan.kind) == check_type)


def _changed_since(since: datetime) -> Any:
    """An identity row (``F``) whose person-owned columns an audit row after
    the cutover names (:data:`PERSON_AUDIT_KEYS`). Strictly after: the
    cutover's own rows, its first resolution's included, carry its
    transaction's time."""
    return exists().where(
        AuditLog.target_table == F.__tablename__,
        AuditLog.target_id == cast(F.id, String),
        AuditLog.created_at > since,
        AuditLog.diff.has_any(cast(list(PERSON_AUDIT_KEYS), ARRAY(String))),
    )


def _restore_first_resolution(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    since: datetime,
    now: datetime,
) -> list[uuid.UUID]:
    """Step 2, first part: the persons' ``fixed`` the first resolution cleared
    (its audit rows, ``event: first_resolution``, written with the cutover),
    back on the identity rows nobody changed since and that hold no verdict.
    The token moves: a person-owned column changes."""
    cleared = select(AuditLog.target_id).where(
        AuditLog.target_table == F.__tablename__,
        AuditLog.diff["reason"].astext == VERDICT_CLEARED_REASON,
        AuditLog.diff["event"].astext == "first_resolution",
        AuditLog.diff["project_id"].astext == str(project_id),
        AuditLog.diff["check_type"].astext == check_type,
        AuditLog.created_at >= since,
    )
    restored = session.execute(
        update(F)
        .where(
            cast(F.id, String).in_(cleared),
            F.project_id == project_id,
            F.check_type == check_type,
            F.verdict_status.is_(None),
            ~_changed_since(since),
        )
        .values(
            verdict_status=RESOLVED_STATUS,
            verdict_changed_at=verdict_token_bump(now),
            updated_at=func.now(),
        )
        .returning(F.id),
        execution_options={"synchronize_session": False},
    ).scalars()
    return sorted(restored)


def _copy_back(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime, since: datetime
) -> int:
    """Step 2: the identity rows' person's verdict onto their snapshot rows
    (module docstring: rows saved after the cutover, and every row of an
    identity changed since). One ``UPDATE ... FROM`` for the pair; returns
    the rows written."""
    status_type = VF.__table__.c.status.type
    person_status = func.coalesce(F.verdict_status, cast(literal(INITIAL_STATUS), status_type))
    targets: dict[str, Any] = {
        "status": person_status,
        "analysis_state": F.analysis_state,
        "analysis_justification": F.analysis_justification,
        "analysis_source": F.analysis_source,
        "vex_origin": F.vex_origin,
        "analyst_user_id": F.analyst_user_id,
        "analyzed_at": F.analyzed_at,
        "assignee_user_id": F.assignee_user_id,
        "due_on": F.committed_due_on,
        "ticket_url": F.ticket_url,
        "ticket_key": F.ticket_key,
        "ticket_status": F.ticket_status,
        "ticket_resolved": F.ticket_resolved,
        "ticket_checked_at": F.ticket_checked_at,
        "ticket_check_error": F.ticket_check_error,
        "first_detected_at": func.coalesce(F.first_detected_at, VF.first_detected_at),
    }
    differs = or_(*(getattr(VF, name).is_distinct_from(value) for name, value in targets.items()))
    result = session.execute(
        update(VF)
        .where(
            VF.security_finding_id == F.id,
            F.project_id == project_id,
            F.check_type == check_type,
            VF.scan_id == Scan.id,
            _pair_scans(project_id, check_type),
            differs,
            or_(VF.created_at > since, _changed_since(since)),
        )
        .values(**targets, updated_at=now),
        execution_options={"synchronize_session": False},
    )
    return int(result.rowcount)


@dataclass(frozen=True)
class _Request:
    approval_id: uuid.UUID
    identity_id: uuid.UUID
    state: str
    created_at: datetime


@dataclass(frozen=True)
class _ApprovalChange:
    request: _Request
    event: Literal["approval_moved_back", "approval_kept_on_finding", "approval_orphaned"]
    #: The snapshot row it now names (moved back).
    finding_id: uuid.UUID | None = None
    #: Rejected by this sync: an orphan waiting, or a duplicate on its row.
    rejected: bool = False
    note: str | None = None


def _moved_by_cutover(session: Session, project_id: uuid.UUID, check_type: str) -> set[uuid.UUID]:
    """Requests the cutover moved or closed on this pair, by its audit rows."""
    ids = session.execute(
        select(AuditLog.target_id).where(
            AuditLog.target_table == TA.__tablename__,
            AuditLog.diff["reason"].astext == cutover.AUDIT_REASON,
            AuditLog.diff["project_id"].astext == str(project_id),
            AuditLog.diff["check_type"].astext == check_type,
        )
    ).scalars()
    found: set[uuid.UUID] = set()
    for value in ids:
        try:
            found.add(uuid.UUID(str(value)))
        except ValueError:  # pragma: no cover - the cutover writes uuids
            continue
    return found


#: ``diff.event`` of the summary audit row of a cutover and of a finalize.
CUTOVER_EVENTS: Final = ("pair_cut_over", "pair_finalized")


def _cutover_started(
    session: Session, project_id: uuid.UUID, check_type: str, cutover_at: datetime
) -> datetime:
    """When the pair's last cutover ran, on the database's clock: its summary
    audit row's ``created_at``. A request's ``created_at`` is the database's
    clock too, while ``sca_verdict_cutover_at`` is the cutover process's, which
    may run seconds apart. ``cutover_at`` when audit retention removed the row."""
    found = session.execute(
        select(func.max(AuditLog.created_at)).where(
            AuditLog.target_table == J.__tablename__,
            AuditLog.target_id == f"{project_id}:{check_type}",
            AuditLog.diff["reason"].astext == cutover.AUDIT_REASON,
            # A finalized pair's summary row too (stage 2b-16b).
            AuditLog.diff["event"].astext.in_(CUTOVER_EVENTS),
        )
    ).scalar_one_or_none()
    return found or cutover_at


def _move_approvals_back(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    cutover_at: datetime,
    sarif_observed: dict[uuid.UUID, bool],
    outcome: PairReverse,
) -> list[_ApprovalChange]:
    """Step 3 (module docstring)."""
    if not sarif_observed:
        return []
    moved = _moved_by_cutover(session, project_id, check_type)
    since = _cutover_started(session, project_id, check_type, cutover_at)
    pair_identities = select(F.id).where(F.project_id == project_id, F.check_type == check_type)
    requests = [
        _Request(row[0], row[1], str(row[2]), row[3])
        for row in session.execute(
            select(TA.id, TA.security_finding_id, TA.state, TA.created_at)
            .where(TA.security_finding_id.in_(pair_identities), TA.state == "pending")
            .order_by(TA.id)
            .with_for_update()
        ).all()
    ]
    reverting = [
        r
        for r in requests
        if r.state == "pending"
        and (
            r.created_at >= since
            or r.approval_id in moved
            or not sarif_observed.get(r.identity_id, False)
        )
    ]
    if not reverting:
        return []
    identities = sorted({r.identity_id for r in reverting})
    latest: dict[uuid.UUID, uuid.UUID] = {}
    for start in range(0, len(identities), BATCH_SIZE):
        for identity_id, row_id in session.execute(
            select(VF.security_finding_id, VF.id)
            .join(Scan, Scan.id == VF.scan_id)
            .where(
                VF.security_finding_id.in_(identities[start : start + BATCH_SIZE]),
                _pair_scans(project_id, check_type),
            )
            .distinct(VF.security_finding_id)
            .order_by(VF.security_finding_id, VF.created_at.desc(), VF.id.desc())
        ).all():
            latest[identity_id] = row_id

    changes: list[_ApprovalChange] = []
    waiting_on_row: dict[uuid.UUID, list[tuple[datetime, str, uuid.UUID, _Request | None]]] = {}
    for request in reverting:
        row_id = latest.get(request.identity_id)
        if row_id is not None:
            changes.append(_ApprovalChange(request, "approval_moved_back", finding_id=row_id))
            waiting_on_row.setdefault(row_id, []).append(
                (request.created_at, str(request.approval_id), request.approval_id, request)
            )
        elif sarif_observed.get(request.identity_id, False):
            changes.append(_ApprovalChange(request, "approval_kept_on_finding"))
        else:
            changes.append(
                _ApprovalChange(
                    request,
                    "approval_orphaned",
                    rejected=True,
                    note=ORPHAN_NOTE,
                )
            )
    # Requests already waiting on those scan rows compete with the ones that
    # come back: one open request per row, the most recent stays.
    if waiting_on_row:
        rows = sorted(waiting_on_row)
        for start in range(0, len(rows), BATCH_SIZE):
            for approval_id, row_id, created_at in session.execute(
                select(TA.id, TA.finding_id, TA.created_at)
                .where(TA.finding_id.in_(rows[start : start + BATCH_SIZE]), TA.state == "pending")
                .order_by(TA.id)
                .with_for_update()
            ).all():
                waiting_on_row[row_id].append((created_at, str(approval_id), approval_id, None))
    duplicates: set[uuid.UUID] = set()
    already_there: list[uuid.UUID] = []
    for competing in waiting_on_row.values():
        kept = max(competing, key=lambda item: (item[0], item[1]))
        for item in competing:
            if item is kept:
                continue
            if item[3] is None:
                already_there.append(item[2])
            else:
                duplicates.add(item[2])
    changes = [
        _ApprovalChange(c.request, c.event, c.finding_id, True, DUPLICATE_NOTE)
        if c.request.approval_id in duplicates
        else c
        for c in changes
    ]

    # Close first, so a request that comes back takes a free open slot.
    if already_there:
        result = session.execute(
            update(TA)
            .where(TA.id.in_(already_there), TA.state == "pending")
            .values(
                state="rejected",
                decided_by_user_id=None,
                decided_at=func.now(),
                decision_note=DUPLICATE_NOTE,
            ),
            execution_options={"synchronize_session": False},
        )
        if result.rowcount != len(already_there):
            raise RuntimeError("a waiting request changed under the judgment lock")
    rejecting = [c for c in changes if c.rejected]
    for start in range(0, len(rejecting), BATCH_SIZE):
        batch = rejecting[start : start + BATCH_SIZE]
        notes = sql_values(
            column("approval_id", PG_UUID(as_uuid=True)),
            column("note", String()),
            name="rejected_approvals",
        ).data([(c.request.approval_id, c.note) for c in batch])
        result = session.execute(
            update(TA)
            .where(TA.id == notes.c.approval_id, TA.state == "pending")
            .values(
                state="rejected",
                decided_by_user_id=None,
                decided_at=func.now(),
                decision_note=notes.c.note,
            ),
            execution_options={"synchronize_session": False},
        )
        if result.rowcount != len(batch):
            raise RuntimeError("a waiting request changed under the judgment lock")
    moving = [c for c in changes if c.event == "approval_moved_back"]
    for start in range(0, len(moving), BATCH_SIZE):
        batch = moving[start : start + BATCH_SIZE]
        targets = sql_values(
            column("approval_id", PG_UUID(as_uuid=True)),
            column("finding_id", PG_UUID(as_uuid=True)),
            name="moved_back_approvals",
        ).data([(c.request.approval_id, c.finding_id) for c in batch])
        result = session.execute(
            update(TA)
            .where(TA.id == targets.c.approval_id)
            .values(finding_id=targets.c.finding_id, security_finding_id=None),
            execution_options={"synchronize_session": False},
        )
        if result.rowcount != len(batch):
            raise RuntimeError("a request changed under the judgment lock")

    outcome.approvals_moved_back = len(moving)
    outcome.approvals_kept_on_finding = sum(
        1 for c in changes if c.event == "approval_kept_on_finding"
    )
    orphaned = [c for c in changes if c.event == "approval_orphaned"]
    outcome.approvals_orphaned = len(orphaned)
    outcome.orphans = [(c.request.approval_id, c.request.identity_id) for c in orphaned]
    outcome.approvals_rejected = len(rejecting) + len(already_there)
    return changes


def _approval_audit(change: _ApprovalChange) -> dict[str, Any]:
    request = change.request
    diff: dict[str, Any] = {
        "event": change.event,
        "previous_state": request.state,
        "previous_security_finding_id": request.identity_id,
    }
    if change.finding_id is not None:
        diff.update(finding_id=change.finding_id, security_finding_id=None)
    if change.rejected:
        diff.update(state="rejected", decision_note=change.note)
    return diff


@dataclass(frozen=True)
class _Removed:
    table: str
    row_id: uuid.UUID
    diff: dict[str, Any]


def _undo_portal_judgment(
    session: Session, project_id: uuid.UUID, check_type: str, outcome: PairReverse
) -> list[_Removed]:
    """Step 4: the portal's units, their targets and holds, and the run
    marking. The caller has checked no request names a hold."""
    units = session.execute(
        select(U.id, U.scan_target, U.current_run_id, U.retired_at)
        .where(U.project_id == project_id, U.check_type == check_type, U.tool_family == TOOL_FAMILY)
        .order_by(U.id)
        .with_for_update()
    ).all()
    removed: list[_Removed] = []
    unit_ids = [row[0] for row in units]
    if unit_ids:
        targets_by_unit: dict[uuid.UUID, int] = {
            unit_id: int(count)
            for unit_id, count in session.execute(
                select(T.unit_id, func.count()).where(T.unit_id.in_(unit_ids)).group_by(T.unit_id)
            ).all()
        }
        outcome.targets_removed = int(
            session.execute(
                delete(T).where(T.unit_id.in_(unit_ids)),
                execution_options={"synchronize_session": False},
            ).rowcount
        )
        holds = session.execute(
            select(
                H.id,
                H.unit_id,
                H.run_id,
                H.reason,
                H.status,
                H.decided_by_user_id,
                H.decided_at,
                H.finding_count,
                H.created_at,
                H.last_alerted_at,
            )
            .where(H.unit_id.in_(unit_ids))
            .order_by(H.id)
            .with_for_update()
        ).all()
        if holds:
            session.execute(
                delete(H).where(H.id.in_([hold.id for hold in holds])),
                execution_options={"synchronize_session": False},
            )
        outcome.holds_removed = len(holds)
        for hold in holds:
            # The whole row: the audit row is the only record left of it.
            removed.append(
                _Removed(
                    H.__tablename__,
                    hold.id,
                    {
                        "event": "hold_removed",
                        "unit_id": hold.unit_id,
                        "run_id": hold.run_id,
                        "hold_reason": hold.reason,
                        "previous_status": hold.status,
                        "decided_by_user_id": hold.decided_by_user_id,
                        "decided_at": hold.decided_at,
                        "finding_count": hold.finding_count,
                        "created_at": hold.created_at,
                        "last_alerted_at": hold.last_alerted_at,
                    },
                )
            )
        session.execute(
            delete(U).where(U.id.in_(unit_ids)), execution_options={"synchronize_session": False}
        )
        outcome.units_removed = len(unit_ids)
        for unit_id, scan_target, current_run_id, retired_at in units:
            removed.append(
                _Removed(
                    U.__tablename__,
                    unit_id,
                    {
                        "event": "unit_removed",
                        "tool_family": TOOL_FAMILY,
                        "scan_target": scan_target,
                        "current_run_id": current_run_id,
                        "retired_at": retired_at,
                        "targets_removed": targets_by_unit.get(unit_id, 0),
                    },
                )
            )
    outcome.runs_unmarked = int(
        session.execute(
            update(R)
            .where(
                R.project_id == project_id,
                R.check_type == check_type,
                R.source == SELF_SCAN,
                R.tool_family == TOOL_FAMILY,
            )
            .values(tool_family=None, scan_target="", updated_at=func.now()),
            execution_options={"synchronize_session": False},
        ).rowcount
    )
    return removed


_IDENTITY_COLUMNS: Final = (
    "id",
    "observed_by",
    *CUTOVER_ONLY_COLUMNS,
    *PERSON_2A_COLUMNS,
    *LIFECYCLE_DEFAULTS,
)


@dataclass(frozen=True)
class _Cleared:
    finding_id: uuid.UUID
    #: Columns set back (only those that held something).
    columns: tuple[str, ...]
    person: bool
    lifecycle: bool
    previous_verdict_status: str | None
    previous_status: str | None


def _identity_rows(session: Session, project_id: uuid.UUID, check_type: str) -> list[Any]:
    return list(
        session.execute(
            select(*(getattr(F, name) for name in _IDENTITY_COLUMNS))
            .where(F.project_id == project_id, F.check_type == check_type)
            .order_by(F.id)
            .with_for_update()
        ).all()
    )


def _plan_clearing(rows: Iterable[Any]) -> list[_Cleared]:
    """Step 5's columns per identity row (module docstring)."""
    planned: list[_Cleared] = []
    for row in rows:
        portal_only = OBSERVED_BY_SARIF not in (row.observed_by or [])
        person_names = (*CUTOVER_ONLY_COLUMNS, *(PERSON_2A_COLUMNS if portal_only else ()))
        person = [name for name in person_names if getattr(row, name) is not None]
        lifecycle: list[str] = []
        if portal_only:
            lifecycle = [
                name
                for name, default in LIFECYCLE_DEFAULTS.items()
                if getattr(row, name) != default
            ]
        if person or lifecycle:
            planned.append(
                _Cleared(
                    row.id,
                    tuple(person + lifecycle),
                    bool(person),
                    bool(lifecycle),
                    row.verdict_status,
                    row.status,
                )
            )
    return planned


def _clear_identity_rows(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    planned: Sequence[_Cleared],
    now: datetime,
) -> None:
    """Write step 5. One statement per batch and shape: every column a row
    lists goes back to its default; the person-owned ones move the row's
    ``If-Match`` token (:func:`services.sca_verdict.verdict_token_bump`)."""
    defaults = {
        **dict.fromkeys(CUTOVER_ONLY_COLUMNS),
        **dict.fromkeys(PERSON_2A_COLUMNS),
        **LIFECYCLE_DEFAULTS,
    }
    by_shape: dict[tuple[tuple[str, ...], bool], list[uuid.UUID]] = {}
    for item in planned:
        by_shape.setdefault((item.columns, item.person), []).append(item.finding_id)
    for (names, person), ids in sorted(by_shape.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        values: dict[str, Any] = {name: defaults[name] for name in names}
        values["updated_at"] = func.now()
        if person:
            values["verdict_changed_at"] = verdict_token_bump(now)
        for start in range(0, len(ids), BATCH_SIZE):
            batch = ids[start : start + BATCH_SIZE]
            result = session.execute(
                update(F)
                .where(F.id.in_(batch), F.project_id == project_id, F.check_type == check_type)
                .values(values),
                execution_options={"synchronize_session": False},
            )
            if result.rowcount != len(batch):
                raise RuntimeError("an identity row changed under the judgment lock")


def _hold_requests(session: Session, project_id: uuid.UUID, check_type: str) -> int:
    return int(
        session.execute(
            select(func.count())
            .select_from(TA)
            .join(H, H.id == TA.hold_id)
            .join(U, U.id == H.unit_id)
            .where(
                U.project_id == project_id,
                U.check_type == check_type,
                U.tool_family == TOOL_FAMILY,
            )
        ).scalar_one()
    )


#: Shared with the cutover (:func:`services.sca_verdict_cutover.bound_statements`).
_bound_statements = cutover.bound_statements
_is_cancelled = cutover.is_statement_cancelled


# ---------------------------------------------------------------------------
# One pair
# ---------------------------------------------------------------------------


def reverse_pair(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    now: datetime | None = None,
    dry_run: bool = False,
    budget_seconds: float = cutover.PAIR_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    invoked_by: str = "script",
    operator: str | None = None,
) -> PairReverse:
    """Move one pair back (module docstring), in the session's transaction.

    Takes the pair's judgment and cutover locks (:class:`services.
    sca_verdict_cutover.CutoverBusy` when they are not free in time) and
    commits, or with ``dry_run`` rolls back. A refusal and any error roll
    back too: a pair goes back whole or not at all.

    ``operator`` names the person who ran it (the script's ``--operator``,
    by default the OS account), recorded in the summary audit row: a rollback
    is a system action, but somebody decided it.
    """
    from services import security_finding_ingest as ingest

    started = clock()
    outcome = PairReverse(project_id, check_type, dry_run=dry_run)

    def in_time() -> None:
        if clock() - started > budget_seconds:
            raise ReverseRefused("time_budget", f"over {budget_seconds} seconds")

    try:
        cutover._lock(session, project_id, check_type, dry_run=dry_run)
        _bound_statements(session, budget_seconds - (clock() - started))
        state = session.execute(
            select(Project.archived_at, Project.team_id, J.sca_verdict_cutover_at)
            .select_from(Project)
            .outerjoin(J, and_(J.project_id == Project.id, J.check_type == check_type))
            .where(Project.id == project_id)
            .with_for_update(read=True, of=Project)
        ).one_or_none()
        if state is None or state[2] is None:
            outcome.outcome = "not_cut_over"
            session.rollback()
            return outcome
        archived_at, team_id, cutover_at = state
        outcome.archived = archived_at is not None
        outcome.cutover_at = cutover_at
        if _hold_requests(session, project_id, check_type):
            raise ReverseRefused(
                "hold_approval_recorded", "a two-person request names a hold of the pair"
            )
        moment = now or datetime.now(tz=UTC)
        audit = ingest.AuditBatch(team_id)
        since = _cutover_started(session, project_id, check_type, cutover_at)
        # 2a. The persons' fixed the first resolution cleared, back first, so
        # the clearing below records them as the verdict it moves back.
        restored = _restore_first_resolution(session, project_id, check_type, since, moment)
        outcome.verdicts_restored = len(restored)
        identities = _identity_rows(session, project_id, check_type)
        outcome.identities = len(identities)
        sarif_observed = {
            row.id: OBSERVED_BY_SARIF in (row.observed_by or []) for row in identities
        }

        # 1. The cutover time first (the write ban of 2b-12 reads it).
        session.execute(
            update(J)
            .where(J.project_id == project_id, J.check_type == check_type)
            .values(
                sca_verdict_cutover_at=None,
                # A finalized pair (stage 2b-16b) is moved back the same way.
                sca_verdict_finalized_reason=None,
                sca_verdict_cutover_refusal=None,
                sca_verdict_cutover_refused_at=None,
                sca_verdict_cutover_refusal_basis=None,
                updated_at=func.now(),
            ),
            execution_options={"synchronize_session": False},
        )
        # A pair is not cut over again: the installation has not converged
        # any more, so a new pair starts on the scan rows (stage 2b-16b).
        session.execute(
            update(ScaVerdictCutoverArming)
            .where(ScaVerdictCutoverArming.converged_at.is_not(None))
            .values(converged_at=None),
            execution_options={"synchronize_session": False},
        )
        in_time()
        # 2. The verdict back onto the snapshot rows.
        outcome.snapshot_rows_written = _copy_back(session, project_id, check_type, moment, since)
        in_time()
        # 3. The two-person requests.
        approvals = _move_approvals_back(
            session, project_id, check_type, cutover_at, sarif_observed, outcome
        )
        in_time()
        # 4. The portal's judgment.
        removed = _undo_portal_judgment(session, project_id, check_type, outcome)
        in_time()
        # 5. The identity rows.
        planned = _plan_clearing(identities)
        _clear_identity_rows(session, project_id, check_type, planned, moment)
        outcome.verdicts_cleared = sum(1 for item in planned if item.person)
        outcome.lifecycle_cleared = sum(1 for item in planned if item.lifecycle)
        in_time()
        # 6. Exceptions and the SLA of a pair not cut over.
        before = len(audit.rows)
        outcome.exception_changes = ingest.apply_exceptions(
            session, project_id, check_type, audit, cause=AUDIT_REASON
        )
        for caused in audit.rows[before:]:
            caused["diff"] = {**(caused.get("diff") or {}), "system_action": True}
        in_time()

        if dry_run:
            outcome.audit_rows = len(audit.rows) + len(planned) + len(approvals) + len(removed) + 1
            session.rollback()
            log.info("sca_verdict_reverse_sync.pair", **outcome.as_dict())
            return outcome

        # 7. Audit.
        common = {
            "reason": AUDIT_REASON,
            "project_id": project_id,
            "check_type": check_type,
            "system_action": True,
        }
        restored_ids = set(restored)
        for item in planned:
            diff: dict[str, Any] = {"event": "verdict_moved_back", "cleared": list(item.columns)}
            if item.finding_id in restored_ids:
                # The first resolution had cleared this person's fixed; it is
                # the verdict that went back to the scan rows.
                diff["first_resolution_fixed_restored"] = True
            if item.previous_verdict_status is not None:
                # The key the verdict history panel reads.
                diff = {
                    "verdict_status": None,
                    "previous_verdict_status": item.previous_verdict_status,
                    **diff,
                }
            if item.lifecycle:
                diff.update(status=None, previous_status=item.previous_status)
            audit.add("update", F.__tablename__, item.finding_id, {**diff, **common})
        for change in approvals:
            audit.add(
                "update",
                TA.__tablename__,
                change.request.approval_id,
                {**_approval_audit(change), **common, "invoked_by": invoked_by},
            )
        for gone in removed:
            audit.add("delete", gone.table, gone.row_id, {**gone.diff, **common})
        audit.add(
            "update",
            J.__tablename__,
            f"{project_id}:{check_type}",
            {
                "event": "pair_reversed",
                "invoked_by": invoked_by,
                "operator": operator,
                "sca_verdict_cutover_at": None,
                "previous_sca_verdict_cutover_at": cutover_at,
                **{k: v for k, v in outcome.as_dict().items() if k not in ("outcome", "reason")},
                "orphaned_approval_ids": [str(a) for a, _ in outcome.orphans],
                **common,
            },
        )
        outcome.audit_rows = audit.flush(session)
        in_time()
    except ReverseRefused as refused:
        session.rollback()
        outcome.outcome = "skipped"
        outcome.reason = refused.reason
        log.warning("sca_verdict_reverse_sync.skipped", **outcome.as_dict())
        return outcome
    except BaseException as exc:
        session.rollback()
        if cutover._is_busy(exc):
            raise cutover.CutoverBusy(f"{project_id}:{check_type}") from exc
        if _is_cancelled(exc):
            # One statement ran past what was left of the budget.
            outcome.outcome = "skipped"
            outcome.reason = "time_budget"
            log.warning("sca_verdict_reverse_sync.skipped", **outcome.as_dict())
            return outcome
        raise
    session.commit()
    log.info("sca_verdict_reverse_sync.pair", **outcome.as_dict())
    if outcome.orphans:
        log.warning(
            "sca_verdict_reverse_sync.orphaned_approvals",
            project_id=str(project_id),
            check_type=check_type,
            approval_ids=[str(a) for a, _ in outcome.orphans],
        )
    return outcome


# ---------------------------------------------------------------------------
# A pass
# ---------------------------------------------------------------------------


def cut_over_pairs(
    session: Session,
    project_ids: Sequence[uuid.UUID] | None = None,
    check_types: Sequence[str] | None = None,
) -> list[tuple[uuid.UUID, str]]:
    """The cut-over pairs, oldest cutover first (``None`` is every one)."""
    statement = select(J.project_id, J.check_type).where(J.sca_verdict_cutover_at.is_not(None))
    if project_ids is not None:
        statement = statement.where(J.project_id.in_(list(project_ids)))
    if check_types is not None:
        statement = statement.where(J.check_type.in_(list(check_types)))
    statement = statement.order_by(J.sca_verdict_cutover_at, J.project_id, J.check_type)
    return [(row[0], str(row[1])) for row in session.execute(statement).all()]


def run_reverse(
    *,
    project_ids: Sequence[uuid.UUID] | None,
    check_types: Sequence[str] | None = None,
    dry_run: bool = False,
    budget_seconds: float = math.inf,
    pair_seconds: float = cutover.PAIR_SECONDS,
    reraise: tuple[type[BaseException], ...] = (),
    clock: Callable[[], float] = time.monotonic,
    invoked_by: str = "script",
    operator: str | None = None,
) -> ReverseSummary:
    """Move every cut-over pair of ``project_ids`` back (``None``: every
    pair). A busy pair is left for the next run; a failure is logged and
    counted and the pass goes on."""
    summary = ReverseSummary(dry_run=dry_run)
    deadline = clock() + budget_seconds
    with sync_session_scope() as session:
        pairs = cut_over_pairs(session, project_ids, check_types)
    for project_id, check_type in pairs:
        if clock() >= deadline:
            summary.unfinished = True
            break
        try:
            with sync_session_scope() as session:
                outcome = reverse_pair(
                    session,
                    project_id,
                    check_type,
                    dry_run=dry_run,
                    budget_seconds=pair_seconds,
                    clock=clock,
                    invoked_by=invoked_by,
                    operator=operator,
                )
        except reraise:
            raise
        except cutover.CutoverBusy:
            outcome = PairReverse(project_id, check_type, outcome="busy", dry_run=dry_run)
            log.warning(
                "sca_verdict_reverse_sync.busy", project_id=str(project_id), check_type=check_type
            )
        except Exception as exc:  # noqa: BLE001 - counted, the pass goes on
            outcome = PairReverse(project_id, check_type, outcome="failed", dry_run=dry_run)
            log.error(
                "sca_verdict_reverse_sync.failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
                exc_info=True,
            )
        summary.add(outcome)
    return summary


__all__ = [
    "AUDIT_REASON",
    "CUTOVER_ONLY_COLUMNS",
    "DUPLICATE_NOTE",
    "LIFECYCLE_DEFAULTS",
    "ORPHAN_NOTE",
    "PERSON_2A_COLUMNS",
    "PairReverse",
    "ReverseRefused",
    "ReverseSummary",
    "cut_over_pairs",
    "reverse_pair",
    "run_reverse",
]
