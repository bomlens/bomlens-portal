# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The cutover of a pair's SCA verdict to the finding layer (stage 2b-10a).

Until a pair ``(project, gate)`` of a package gate (``sca``, ``container``)
is cut over, a person's verdict, the assignment and ticket and the first
detection of its findings live on every scan's snapshot rows
(``vulnerability_findings``); after, on the one identity row each snapshot
row links to (``security_findings``), and
``security_check_judgment_states.sca_verdict_cutover_at`` says which
(:mod:`services.sca_verdict`). :func:`cutover_pair` moves one pair, in one
transaction under the pair's judgment lock, the lock every writer of the
pair takes first (the verdict accessor, the scan save, the SARIF ingest), so
no write lands on the old layer after the move and none is lost before it.

When a pair is cut over (plan 4.4, D2b-6, D2b-9, D2b-21):

* the finding workflow is on (``SECURITY_FINDING_STATES_ENABLED``): with it
  off the finding layer neither resolves nor runs an SLA, so the pair stays
  on the snapshot rows and the SCA sweep (``states_disabled``);
* the pair has a succeeded baseline scan
  (:func:`services.baseline_scan.baseline_scan_condition`); a pair without
  one would have neither resolution nor SLA after the move, so it stays
  (``no_baseline_scan``) and the project API and the admin status say to set
  the default branch. A source pair with only uploaded archives stays as
  ``upload_only`` and is not told to (stage 2b-12b);
* that scan is current (stage 2b-12b): the pair's latest succeeded scan is a
  baseline scan, or its latest baseline scan finished within
  ``SECURITY_CHECK_TARGET_RETIRE_DAYS``; else it stays as
  ``stale_baseline_scan`` and is told to check the default branch;
* its first resolution can stand on a unit (stage 2b-12b, plan M1): a pair
  whose baseline scans all lack a unit target (``no_unit_target``), or whose
  every unit the first resolution holds for a sudden drop (``units_held``),
  is rolled back and stays; the refusal is recorded on the pair's state row
  and holds until a scan of the pair finishes or the project changes;
* an archived project is cut over too, as a system action (D2b-21): its
  rows take no person's write, but the move is not one.

What one cutover does, in order:

1. a pair still under package rule 1 is recomputed first
   (:func:`services.sca_identity_backfill.recompute_pair`), so a cut-over pair
   is never pending and its uncapped relink path is never taken;
2. every snapshot row of the pair is linked, or the pair is refused (2b-02
   hand-off): the scans holding unlinked rows are linked here, up to
   :data:`LINK_SCAN_CAP`; more, or a row the link cannot identify, leaves the
   pair for the next pass (``unlinked_rows``) and writes nothing;
3. the verdict, the assignment and ticket and the first detection are written
   to each identity row by the rules of plan 4.2 (below);
4. every identity row of the pair gets a new ``If-Match`` token
   (``verdict_changed_at``, unit 2b-10e): the SCA API's token switches from
   the snapshot row's ``updated_at`` to it, and an identity row made in the
   same transaction as its first snapshot row holds the same ``now()`` in
   both, so a drawer opened before the move could otherwise save against a
   verdict the move just replaced;
5. ``sca_verdict_cutover_at`` is set, the pair gets its first resolution
   (:mod:`services.sca_cutover_first_resolution`, unit 2b-10c: per verdict
   unit with a current baseline scan, what it shows opens, a person's
   ``fixed`` it still shows is reopened, the rest resolves as
   ``initial_calc``), and then the pair's exceptions and SLA are recomputed
   under the same lock (:func:`services.security_finding_ingest.
   apply_exceptions`, which runs :func:`services.security_finding_sla.
   refresh_pair`), so the first read after the commit sees the deadline the
   finding layer gives it;
6. one audit row per identity row whose verdict or ownership changed, or
   whose candidates disagreed, with ``verdict_status`` when it changed (the
   verdict history panel reads it, 2b-08a hand-off), and one summary row for
   the pair with the counts (D2b-14). A row whose clock columns alone moved
   gets none, as the SLA refresh writes none; the summary counts it. The
   conflict rows are the per-identity rows, not a separate capped list: the
   history of every identity needs its row.

The rules (plan 4.2, decisions recorded in the stage 2b plan, section 13):

* **Verdict** (D2b-2). The candidates are the decided snapshot rows (a status
  other than ``new``) linked to the identity, and the identity row's own
  person's verdict: ``verdict_status``, or for a row the stage 2a write path
  decided before unit 2b-08a (a status a person chose, analysed, with no
  ``verdict_status``) that status, a ``fixed`` only when it carries no
  resolution context (an automatic resolution always does). The winner is
  the latest by ``analyzed_at`` (a candidate without one ranks latest, as the
  rescan inheritance ranks it) then ``created_at``. It becomes
  ``verdict_status`` and the analysis columns. A row tracked by the
  lifecycle (``status`` NOT NULL) that is not automatically resolved also
  gets it as ``status`` (D2b-23). Candidates that disagree (another status or
  justification) are a conflict: the losers go in the identity's audit row.
  This also fills ``verdict_status`` for the rows stage 2a wrote with a
  person's ``fixed`` and no verdict (2a hand-off), so the accessor does not
  take them for an automatic resolution.
* **Assignment and ticket** (D2b-3). The snapshot row of the latest scan
  holding the identity, NULLs included (an unassignment is an answer), with
  the ticket and its last check moving together; ``due_on`` becomes
  ``committed_due_on``. When that row carries nothing and the identity row
  has an assignment of its own (a stage 2a assignment), the identity row
  keeps it: an empty snapshot row cannot tell an unassignment from never
  having been assigned. Both set and different is a conflict, recorded.
* **First detection** (2b-09b hand-off). ``first_detected_at`` is the
  earliest ``coalesce(first_detected_at, created_at)`` of the linked snapshot
  rows, which is what the SCA sweep read (each row already carries the
  project-wide earliest), so the two sweeps split the pair's alerts at the
  cutover by the same deadline. ``sla_started_at`` is the earliest of the
  rows in baseline scans, or of its own, whichever is earlier; NULL when only
  pull request scans saw it (D2b-7).
* ``vex_origin`` keeps at most 4096 bytes on the identity row (0110): an
  older, larger snapshot value keeps its known provenance keys, each cut to
  256 bytes, and is marked ``truncated``.

* **Two-person requests** (plan 4.2, D2b-11, unit 2b-10b). Every request
  still waiting on a snapshot row of the pair (``finding_id``) moves to the
  identity row that row links to (``security_finding_id``), in this
  transaction, so no request is left naming a scan row of a cut-over pair
  and a decision waiting on the lock meanwhile finds the row gone from its
  path (404) instead of deciding it twice. One open request per finding:
  when an identity ends up with more than one (requests on its rows in
  several scans, or one already on the identity row), the most recent by
  ``created_at`` stays open and the others are closed as ``rejected`` with
  nobody as the decider and :data:`DUPLICATE_REQUEST_NOTE` as the reason,
  as a hold that closes rejects its requests (2a-10). Decided requests move
  too (stage 2b-16b, ``approvals_decided_moved``), state and decider kept:
  on the snapshot row the scan's retention removed them with it
  (``ON DELETE CASCADE``), and the contract drops ``finding_id``. One audit
  row per moved or closed request; the summary counts them
  (``approvals_moved``, ``approvals_rejected``).

The summary row also carries the first resolution's counts
(``first_resolution_*``, and ``fixed_reopened`` for the persons' ``fixed``
verdicts it reopened), so the preview (``--dry-run``) shows them too; its
audit rows are its own (:mod:`services.sca_cutover_first_resolution`).

Each run also counts the findings whose read pinned to a scan that is not a
baseline scan changes (``gate_read_changes``; ``gate_fixed_read_new`` for a
person's ``fixed`` that reads ``new`` on such a scan after the move, plan
4.0): what a pull request's or release branch's build gate will see
differently.

A dry run does the cutover up to its audit rows and rolls it back, and waits
for every lock :data:`LOCK_TIMEOUT_SECONDS` at most: the counts are those of
a real run, and nothing of the move is written; the one thing a dry run
records is a refusal only a new scan ends (``no_unit_target``,
``units_held``), on the pair's state row. Running a cut-over pair again does nothing
(``already``).

**Finalize** (stage 2b-16b, :func:`finalize_pair`). A pair the cutover
refuses for a reason a pass cannot end by itself (:data:`FINALIZABLE_STATES`)
gets steps 1 to 4 and the requests, and ``sca_verdict_cutover_at`` with
``sca_verdict_finalized_reason``; no first resolution and no SLA start. It
counts as cut over from then on, and its next baseline scan is judged live.
The script runs it on demand (``--finalize``); the beat runs it for a pair
left for the same reason for ``SCA_VERDICT_FINALIZE_AFTER_DAYS``
(:func:`run_finalize`), and :mod:`services.sca_verdict_new_pair` starts a new
pair finalized once the installation has converged.

Every audit row a cutover writes, the exception rows it causes included,
carries ``system_action: true``; the summary row names what invoked it.

Locks: the judgment lock, then the pair's cutover lock (a scan save that
gives up waiting while a cutover runs retries instead of committing unlinked
rows, :func:`services.sca_identity_link.acquire_pair_lock`), both waited for
:data:`LOCK_TIMEOUT_SECONDS`; every lock after them
:data:`ROW_LOCK_TIMEOUT_SECONDS`; the whole pair :data:`PAIR_SECONDS`, checked
between steps and between the scans it links, and every statement after the
locks by what is left of it (``statement_timeout``): a statement past it
rolls the pair back as ``time_budget``.
"""

from __future__ import annotations

import json
import math
import re
import time
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final, Literal

import structlog
from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
    String,
    Text,
    and_,
    case,
    cast,
    column,
    exists,
    false,
    func,
    literal,
    or_,
    select,
    true,
    update,
)
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql import Select
from sqlalchemy.sql.elements import ColumnElement

from core.audit import mask_sensitive_columns
from core.config import security_check_target_retire_days, security_finding_states_enabled
from core.db import sync_session_scope
from core.pii_mask import redact_url_userinfo
from models import (
    Project,
    Scan,
    SecurityCheckJudgmentState,
    SecurityFinding,
    TransitionApproval,
    VulnerabilityFinding,
)
from models.security_finding_vocab import (
    HUMAN_CLOSED_STATUSES,
    INITIAL_STATUS,
    RESOLVED_STATUS,
    SCA_VERDICT_CUTOVER_REFUSALS,
    SCA_VERDICT_NEW_PAIR,
    VERDICT_READ_SCAN_PINNED,
)
from services.baseline_scan import baseline_scan_condition, uploaded_archive_condition
from services.sca_cutover_first_resolution import (
    FirstResolution,
    UnitAlreadyJudged,
    judged_run_condition,
    resolve_first,
)
from services.sca_verdict import (
    is_auto_resolved,
    lifecycle_resolution,
    scan_gate,
    verdict_select,
    verdict_token_bump,
)

log = structlog.get_logger("services.sca_verdict_cutover")

VF = VulnerabilityFinding
F = SecurityFinding
J = SecurityCheckJudgmentState
TA = TransitionApproval

#: ``diff.reason`` of every audit row the cutover writes.
AUDIT_REASON: Final = "sca_verdict_cutover"
#: Rows per statement.
BATCH_SIZE: Final = 1000
#: How long a cutover waits for the pair's judgment lock before it leaves the
#: pair to the next pass. A scan save or a person's write holds it briefly.
LOCK_TIMEOUT_SECONDS: Final = 2
#: Scans with unlinked rows the cutover links itself; more and the pair waits
#: for the link backfill (:mod:`tasks.sca_identity_backfill`).
LINK_SCAN_CAP: Final = 50
#: Every other lock the cutover waits for after the judgment lock (the
#: project row ``FOR SHARE``, the identity rows ``FOR UPDATE``): the whole
#: transaction waits a bounded time, and a wait that runs out leaves the pair
#: busy for the next pass.
ROW_LOCK_TIMEOUT_SECONDS: Final = 10
#: Default time one pair may take; past it the pair is rolled back and left
#: (``time_budget``). Kept well under the wait of a scan save for the
#: judgment lock (``security_check_ingest_lock_timeout_seconds``, 120 s), so a
#: save that waits behind a cutover gets the lock once the cutover ends
#: instead of timing out while it commits (security review of 2b-10a, S2;
#: ``tests/unit/test_sca_verdict_cutover_bounds.py``).
PAIR_SECONDS: Final = 60.0
#: ``decision_note`` of a waiting request the cutover closes because a more
#: recent one waits on the same finding (unit 2b-10b).
DUPLICATE_REQUEST_NOTE: Final = (
    "closed without a decision: a more recent request waits on the same finding, "
    "and a finding keeps one open request"
)
#: Losing candidates listed in one conflict audit row; the row counts the rest.
CONFLICT_LOSERS_LISTED: Final = 20
#: ``vex_origin`` limits of the identity row (migration 0110, VEX import).
VEX_ORIGIN_MAX_BYTES: Final = 4096
_VEX_FIELD_MAX_BYTES: Final = 256
_VEX_ORIGIN_KEYS: Final = (
    "format",
    "document_id",
    "author",
    "timestamp",
    "vex_status",
    "imported_at",
)

#: What a pair is, as ``--check``, the metric and the admin status read it.
#: ``cut_over`` is done; every other value is a pair left and why (stage
#: 2b-12b added the last four):
#:
#: * ``upload_only``: a source pair whose succeeded scans are all uploaded
#:   archives, which are never baseline scans; setting the default branch
#:   does not help, so it is not in the default branch hints;
#: * ``stale_baseline_scan``: the pair has a baseline scan, but its latest
#:   succeeded scan is not one and its latest baseline scan finished more than
#:   ``SECURITY_CHECK_TARGET_RETIRE_DAYS`` ago, so a first resolution would
#:   stand on a scan the default branch moved past;
#: * ``no_unit_target``: no baseline scan of the pair has a verdict unit
#:   target (an SBOM without a subject, an image without a readable
#:   reference), so the pair would have neither resolution nor SLA (plan M1);
#: * ``units_held``: the first resolution held every unit for a sudden drop.
#:
#: The last two are known only by trying the pair; the attempt records them
#: (:data:`models.security_finding_vocab.SCA_VERDICT_CUTOVER_REFUSALS`) and
#: they hold until a scan of the pair finishes or the project changes
#: (:func:`refusal_whens`).
PAIR_STATES: Final = (
    "cut_over",
    "pending",
    "unlinked_rows",
    "no_baseline_scan",
    "stale_baseline_scan",
    "upload_only",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
)
PairState = Literal[
    "cut_over",
    "pending",
    "unlinked_rows",
    "no_baseline_scan",
    "stale_baseline_scan",
    "upload_only",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
]
#: States that tell the project to check its default branch (the project
#: API's ``needs_default_branch`` and the admin status's list).
DEFAULT_BRANCH_STATES: Final = ("no_baseline_scan", "stale_baseline_scan")
#: States a pass tries to cut over.
_ATTEMPTED_STATES: Final = frozenset({"pending", "unlinked_rows"})
#: States a finalize takes (stage 2b-16b): every state that keeps a pair from
#: the cutover for a reason a pass cannot end by itself. ``pending`` and
#: ``unlinked_rows`` are the cutover's own; the link backfill ends the second.
FINALIZABLE_STATES: Final = (
    "upload_only",
    "no_baseline_scan",
    "stale_baseline_scan",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
)

Outcome = Literal["cut_over", "finalized", "already", "skipped", "busy", "failed"]
SkipReason = Literal[
    "pending",
    "states_disabled",
    "no_baseline_scan",
    "stale_baseline_scan",
    "upload_only",
    "no_unit_target",
    "units_held",
    "unlinked_rows",
    "time_budget",
    "unit_already_judged",
]

#: The first resolution's counts a pass sums (:class:`CutoverSummary`).
_FIRST_RESOLUTION_TOTALS: Final = tuple(
    name for name, value in FirstResolution().counts().items() if isinstance(value, int)
)

#: Statuses only a person sets on a finding of a pair not cut over.
_PERSON_SET_STATUSES: Final = frozenset({"analyzing", "exploitable", *HUMAN_CLOSED_STATUSES})

#: The ownership columns by snapshot name, and the identity row's name.
_OWNERSHIP: Final = (
    ("assignee_user_id", "assignee_user_id"),
    ("due_on", "committed_due_on"),
    ("ticket_url", "ticket_url"),
    ("ticket_key", "ticket_key"),
    ("ticket_status", "ticket_status"),
    ("ticket_resolved", "ticket_resolved"),
    ("ticket_checked_at", "ticket_checked_at"),
    ("ticket_check_error", "ticket_check_error"),
)
_VERDICT_FIELDS: Final = (
    "analysis_state",
    "analysis_justification",
    "analysis_source",
    "vex_origin",
    "analyst_user_id",
    "analyzed_at",
)


class CutoverBusy(Exception):
    """The pair's judgment lock was not free in time."""


class CutoverRefused(Exception):
    """The pair cannot be cut over in this pass; nothing was written."""

    def __init__(self, reason: SkipReason, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# What a cutover did
# ---------------------------------------------------------------------------


@dataclass
class PairCutover:
    project_id: uuid.UUID
    check_type: str
    outcome: Outcome = "cut_over"
    reason: SkipReason | None = None
    dry_run: bool = False
    archived: bool = False
    cutover_at: datetime | None = None
    #: Identity rows of the pair the move looked at.
    identities: int = 0
    #: Identity rows whose ``verdict_status`` the move set or changed.
    verdicts_transferred: int = 0
    #: Of those, rows whose lifecycle ``status`` moved with it.
    lifecycle_written: int = 0
    #: Identity rows whose candidates disagreed.
    conflicts: int = 0
    ownership_transferred: int = 0
    ownership_conflicts: int = 0
    first_detection_written: int = 0
    #: The first resolution (2b-10c): what it did, or why it did nothing.
    first_resolution: FirstResolution = field(default_factory=FirstResolution)
    scans_linked: int = 0
    rows_linked: int = 0
    recomputed: bool = False
    #: Waiting requests moved from a snapshot row to its identity row.
    approvals_moved: int = 0
    #: Waiting requests closed because a more recent one waits on the same
    #: identity row (moved ones included).
    approvals_rejected: int = 0
    #: Decided requests moved from a snapshot row to its identity row (stage
    #: 2b-16b), so no record is lost with the scan row.
    approvals_decided_moved: int = 0
    #: Why the pair was finalized (``outcome == "finalized"``).
    finalized_reason: str | None = None
    #: Findings whose read pinned to a scan that is not a baseline scan (the
    #: build gate's, a pull request comment's) changes with the move, and of
    #: those, a person's ``fixed`` that reads ``new`` there after it (stage
    #: 2b-12b, plan 4.0).
    gate_read_changes: int = 0
    gate_fixed_read_new: int = 0
    audit_rows: int = 0
    #: The identity rows the verdict move wrote (step 3).
    written_ids: list[uuid.UUID] = field(default_factory=list, repr=False)

    def as_dict(self) -> dict[str, Any]:
        return {
            "project_id": str(self.project_id),
            "check_type": self.check_type,
            "outcome": self.outcome,
            "reason": self.reason,
            "dry_run": self.dry_run,
            "archived": self.archived,
            "identities": self.identities,
            "verdicts_transferred": self.verdicts_transferred,
            "lifecycle_written": self.lifecycle_written,
            "conflicts": self.conflicts,
            "ownership_transferred": self.ownership_transferred,
            "ownership_conflicts": self.ownership_conflicts,
            "first_detection_written": self.first_detection_written,
            **self.first_resolution.counts(),
            "scans_linked": self.scans_linked,
            "rows_linked": self.rows_linked,
            "recomputed": self.recomputed,
            "approvals_moved": self.approvals_moved,
            "approvals_rejected": self.approvals_rejected,
            "approvals_decided_moved": self.approvals_decided_moved,
            "finalized_reason": self.finalized_reason,
            "gate_read_changes": self.gate_read_changes,
            "gate_fixed_read_new": self.gate_fixed_read_new,
            "audit_rows": self.audit_rows,
        }


@dataclass
class CutoverSummary:
    dry_run: bool = False
    pairs_cut_over: int = 0
    #: Pairs finalized (stage 2b-16b), and by the state they were left in.
    pairs_finalized: int = 0
    finalized: dict[str, int] = field(default_factory=dict)
    pairs_already: int = 0
    pairs_busy: int = 0
    pairs_failed: int = 0
    skipped: dict[str, int] = field(default_factory=dict)
    verdicts_transferred: int = 0
    conflicts: int = 0
    ownership_transferred: int = 0
    ownership_conflicts: int = 0
    #: The first resolution's counts, summed (``first_resolution_*`` and
    #: ``fixed_reopened``, as :meth:`FirstResolution.counts` names them).
    first_resolution: dict[str, int] = field(default_factory=dict)
    approvals_moved: int = 0
    approvals_rejected: int = 0
    approvals_decided_moved: int = 0
    gate_read_changes: int = 0
    gate_fixed_read_new: int = 0
    #: The pass ran out of its budget before every pair.
    unfinished: bool = False
    pairs: list[PairCutover] = field(default_factory=list, repr=False)

    def add(self, outcome: PairCutover) -> None:
        self.pairs.append(outcome)
        if outcome.outcome == "cut_over":
            self.pairs_cut_over += 1
        elif outcome.outcome == "finalized":
            self.pairs_finalized += 1
            reason = outcome.finalized_reason or "unknown"
            self.finalized[reason] = self.finalized.get(reason, 0) + 1
        elif outcome.outcome == "already":
            self.pairs_already += 1
        elif outcome.outcome == "busy":
            self.pairs_busy += 1
        elif outcome.outcome == "failed":
            self.pairs_failed += 1
        elif outcome.reason is not None:
            self.skipped[outcome.reason] = self.skipped.get(outcome.reason, 0) + 1
        if outcome.outcome not in ("cut_over", "finalized"):
            # A pair left moved nothing (a refusal rolls back): its counts
            # stay on the pair, for the preview's lines, out of the totals.
            return
        self.verdicts_transferred += outcome.verdicts_transferred
        self.conflicts += outcome.conflicts
        self.ownership_transferred += outcome.ownership_transferred
        self.ownership_conflicts += outcome.ownership_conflicts
        for name, value in outcome.first_resolution.counts().items():
            if isinstance(value, int):
                self.first_resolution[name] = self.first_resolution.get(name, 0) + value
        self.approvals_moved += outcome.approvals_moved
        self.approvals_rejected += outcome.approvals_rejected
        self.approvals_decided_moved += outcome.approvals_decided_moved
        self.gate_read_changes += outcome.gate_read_changes
        self.gate_fixed_read_new += outcome.gate_fixed_read_new

    def as_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "pairs_cut_over": self.pairs_cut_over,
            "pairs_finalized": self.pairs_finalized,
            **{f"finalized_{reason}": count for reason, count in sorted(self.finalized.items())},
            "pairs_already": self.pairs_already,
            "pairs_busy": self.pairs_busy,
            "pairs_failed": self.pairs_failed,
            # Always present: a pair that runs past its budget every pass is
            # the beat's one way to never finish (tasks.sca_verdict_cutover).
            "pairs_time_budget": self.skipped.get("time_budget", 0),
            **{f"skipped_{reason}": count for reason, count in sorted(self.skipped.items())},
            "verdicts_transferred": self.verdicts_transferred,
            "conflicts": self.conflicts,
            "ownership_transferred": self.ownership_transferred,
            "ownership_conflicts": self.ownership_conflicts,
            **{name: self.first_resolution.get(name, 0) for name in _FIRST_RESOLUTION_TOTALS},
            "approvals_moved": self.approvals_moved,
            "approvals_rejected": self.approvals_rejected,
            "approvals_decided_moved": self.approvals_decided_moved,
            "gate_read_changes": self.gate_read_changes,
            "gate_fixed_read_new": self.gate_fixed_read_new,
            "unfinished": self.unfinished,
        }


# ---------------------------------------------------------------------------
# The pairs and their state
# ---------------------------------------------------------------------------


def _pair_scans(project_id: Any, check_type: Any, scan: Any = Scan) -> Any:
    return and_(scan.project_id == project_id, scan_gate(scan.kind) == check_type)


def _baseline(scan: Any, project: Any) -> ColumnElement[bool]:
    return baseline_scan_condition(
        kind=scan.kind,
        metadata=scan.scan_metadata,
        scan_ref=scan.ref,
        default_branch=project.default_branch,
    )


def baseline_whens(project_id: Any, check_type: Any) -> list[tuple[ColumnElement[bool], str]]:
    """The pair states that come from its scans alone (:data:`PAIR_STATES`),
    in the order they are told: ``upload_only``, ``no_baseline_scan``,
    ``stale_baseline_scan``. Over a pair's columns (the pair states) or one
    pair's values (the cutover's check under the lock), so both read one
    rule. ``SECURITY_CHECK_TARGET_RETIRE_DAYS`` is read at each call."""
    retire = timedelta(days=security_check_target_retire_days())
    upload = aliased(Scan)
    uploaded = exists().where(
        _pair_scans(project_id, check_type, upload),
        upload.status == "succeeded",
        uploaded_archive_condition(kind=upload.kind, metadata=upload.scan_metadata),
    )
    other = aliased(Scan)
    not_uploaded = exists().where(
        _pair_scans(project_id, check_type, other),
        other.status == "succeeded",
        ~uploaded_archive_condition(kind=other.kind, metadata=other.scan_metadata),
    )
    any_scan, any_project = aliased(Scan), aliased(Project)
    has_baseline = exists().where(
        _pair_scans(project_id, check_type, any_scan),
        any_scan.status == "succeeded",
        any_project.id == any_scan.project_id,
        _baseline(any_scan, any_project),
    )
    recent_scan, recent_project = aliased(Scan), aliased(Project)
    recent_baseline = exists().where(
        _pair_scans(project_id, check_type, recent_scan),
        recent_scan.status == "succeeded",
        recent_project.id == recent_scan.project_id,
        _baseline(recent_scan, recent_project),
        func.coalesce(recent_scan.completed_at, recent_scan.created_at) >= func.now() - retire,
    )
    # The pair's latest succeeded scan, ordered as the current-state resolver
    # orders scans (services.scan_resolution), and whether it is a baseline scan.
    latest_scan, latest_project = aliased(Scan), aliased(Project)
    latest_is_baseline = (
        select(_baseline(latest_scan, latest_project))
        .where(
            _pair_scans(project_id, check_type, latest_scan),
            latest_scan.status == "succeeded",
            latest_project.id == latest_scan.project_id,
        )
        .order_by(
            latest_scan.created_at.desc(),
            latest_scan.completed_at.desc().nulls_last(),
            latest_scan.id.desc(),
        )
        .limit(1)
        .scalar_subquery()
    )
    return [
        (and_(uploaded, ~not_uploaded), "upload_only"),
        (~has_baseline, "no_baseline_scan"),
        (
            and_(~recent_baseline, ~func.coalesce(latest_is_baseline, false())),
            "stale_baseline_scan",
        ),
    ]


def refusal_basis(project_id: Any, check_type: Any) -> ColumnElement[Any]:
    """The latest finish time of the pair's succeeded scans or change of its
    project: what a recorded refusal saw, and what ends it once it moves.
    Both are written by the application, so the basis is compared with
    itself, never with the database's clock."""
    scan = aliased(Scan)
    finished = (
        select(func.max(func.coalesce(scan.completed_at, scan.created_at)))
        .where(_pair_scans(project_id, check_type, scan), scan.status == "succeeded")
        .scalar_subquery()
    )
    project = aliased(Project)
    changed = select(project.updated_at).where(project.id == project_id).scalar_subquery()
    return func.greatest(finished, changed)


def refusal_whens(project_id: Any, check_type: Any) -> list[tuple[ColumnElement[bool], str]]:
    """The recorded refusals (:data:`models.security_finding_vocab.
    SCA_VERDICT_CUTOVER_REFUSALS`) that still hold: no succeeded scan of the
    pair finished, and the project did not change, past the refusal's basis
    (:func:`refusal_basis`). Reads ``security_check_judgment_states`` as
    ``J`` joined to the pair."""
    holds = and_(
        J.sca_verdict_cutover_refusal_basis.is_not(None),
        func.coalesce(
            refusal_basis(project_id, check_type) <= J.sca_verdict_cutover_refusal_basis, false()
        ),
    )
    return [
        (and_(holds, J.sca_verdict_cutover_refusal == refusal), refusal)
        for refusal in SCA_VERDICT_CUTOVER_REFUSALS
    ]


def pair_states_select(
    *, states_enabled: bool, project_ids: Sequence[uuid.UUID] | None = None
) -> Select[Any]:
    """``(project_id, check_type, state)`` of every pair of a package gate
    (:data:`PAIR_STATES`). A pair exists once a scan of its kind succeeded
    or holds findings; an archived project's pairs are pairs too.

    One statement, for the sync and the async session alike (``--check``,
    the metric, the project API, the admin status)."""
    gate = scan_gate(Scan.kind)
    has_rows = exists().where(VF.scan_id == Scan.id)
    pairs = (
        select(Scan.project_id.label("project_id"), gate.label("check_type"))
        .where(gate.is_not(None), or_(Scan.status == "succeeded", has_rows))
        .distinct()
    )
    if project_ids is not None:
        pairs = pairs.where(Scan.project_id.in_(list(project_ids)))
    pair = pairs.subquery("package_pairs")

    unlinked_scan = aliased(Scan)
    unlinked_row = aliased(VF)
    has_unlinked = exists().where(
        _pair_scans(pair.c.project_id, pair.c.check_type, unlinked_scan),
        unlinked_row.scan_id == unlinked_scan.id,
        unlinked_row.security_finding_id.is_(None),
    )
    whens: list[tuple[Any, str]] = [(J.sca_verdict_cutover_at.is_not(None), "cut_over")]
    if not states_enabled:
        whens.append((true(), "states_disabled"))
    whens += [
        *baseline_whens(pair.c.project_id, pair.c.check_type),
        # A run already carries a portal unit: the first resolution cannot
        # know what the unit holds (2b-10c review, N6).
        (judged_run_condition(pair.c.project_id, pair.c.check_type), "unit_already_judged"),
        *refusal_whens(pair.c.project_id, pair.c.check_type),
        (has_unlinked, "unlinked_rows"),
    ]
    state = case(*whens, else_=literal("pending"))
    return (
        select(pair.c.project_id, pair.c.check_type, state.label("state"))
        .select_from(pair)
        .outerjoin(J, and_(J.project_id == pair.c.project_id, J.check_type == pair.c.check_type))
        .order_by(pair.c.project_id, pair.c.check_type)
    )


def pair_states(
    session: Session, project_ids: Sequence[uuid.UUID] | None = None
) -> list[tuple[uuid.UUID, str, str]]:
    rows = session.execute(
        pair_states_select(
            states_enabled=security_finding_states_enabled(), project_ids=project_ids
        )
    ).all()
    return [(row[0], str(row[1]), str(row[2])) for row in rows]


def count_states(rows: Iterable[Sequence[Any]]) -> dict[str, int]:
    """Pairs by state, every state present (zero included). ``rows`` are
    ``(project_id, check_type, state)``."""
    counts = dict.fromkeys(PAIR_STATES, 0)
    for row in rows:
        state = str(row[2])
        counts[state] = counts.get(state, 0) + 1
    return counts


def remaining(session: Session, project_ids: Sequence[uuid.UUID] | None = None) -> dict[str, int]:
    """What ``--check`` reports: the pairs left, by why. Empty when none is."""
    counts = count_states(pair_states(session, project_ids))
    return {state: count for state, count in counts.items() if state != "cut_over" and count}


def _finalized_select(project_ids: Sequence[uuid.UUID] | None = None) -> Select[Any]:
    statement = (
        select(J.sca_verdict_finalized_reason, func.count())
        .where(J.sca_verdict_finalized_reason.is_not(None))
        .group_by(J.sca_verdict_finalized_reason)
    )
    if project_ids is not None:
        statement = statement.where(J.project_id.in_(list(project_ids)))
    return statement


def finalized_counts(
    session: Session, project_ids: Sequence[uuid.UUID] | None = None
) -> dict[str, int]:
    """Finalized pairs by the reason they were finalized for (stage 2b-16b).
    They are ``cut_over`` in :func:`pair_states`: their verdict reads from
    the finding layer like any cut-over pair's."""
    return {str(row[0]): int(row[1]) for row in session.execute(_finalized_select(project_ids))}


async def finalized_counts_async(session: AsyncSession) -> dict[str, int]:
    """:func:`finalized_counts` for the admin status."""
    rows = (await session.execute(_finalized_select())).all()
    return {str(row[0]): int(row[1]) for row in rows}


async def old_kind_approvals_async(session: AsyncSession) -> int:
    """:func:`old_kind_approvals` for the admin status."""
    return int(
        (
            await session.execute(
                select(func.count()).select_from(TA).where(TA.finding_id.is_not(None))
            )
        ).scalar_one()
    )


#: Pairs the admin status lists by name; the total counts the rest.
DEFAULT_BRANCH_LISTED: Final = 200


async def project_pair_states(
    session: AsyncSession, project_id: uuid.UUID
) -> list[tuple[str, str]]:
    """``(check_type, state)`` of one project's pairs, for the project API."""
    rows = await session.execute(
        pair_states_select(
            states_enabled=security_finding_states_enabled(), project_ids=[project_id]
        )
    )
    return [(str(row[1]), str(row[2])) for row in rows.all()]


@dataclass(frozen=True)
class DefaultBranchNeeded:
    project_id: uuid.UUID
    project_name: str
    team_id: uuid.UUID
    check_type: str
    default_branch: str | None
    #: One of :data:`DEFAULT_BRANCH_STATES`.
    state: str = "no_baseline_scan"


async def cutover_status(
    session: AsyncSession,
) -> tuple[dict[str, int], list[DefaultBranchNeeded], int]:
    """The admin status: pairs by state, and the pairs whose default branch
    needs a look (:data:`DEFAULT_BRANCH_STATES`: none of its scans is a
    baseline scan, or its baseline scans are stale; oldest project first,
    :data:`DEFAULT_BRANCH_LISTED` at most) with their total. ``upload_only``
    pairs are not listed: no default branch makes an upload a baseline scan."""
    states = pair_states_select(states_enabled=security_finding_states_enabled()).subquery()
    counts = count_states(
        (row[0], row[1], str(row[2]))
        for row in (
            await session.execute(select(states.c.project_id, states.c.check_type, states.c.state))
        ).all()
    )
    needed = (
        select(
            Project.id,
            Project.name,
            Project.team_id,
            states.c.check_type,
            Project.default_branch,
        )
        .join(states, states.c.project_id == Project.id)
        .add_columns(states.c.state)
        .where(states.c.state.in_(DEFAULT_BRANCH_STATES))
        .order_by(Project.created_at, Project.id, states.c.check_type)
        .limit(DEFAULT_BRANCH_LISTED)
    )
    listed = [
        DefaultBranchNeeded(row[0], str(row[1]), row[2], str(row[3]), row[4], str(row[5]))
        for row in (await session.execute(needed)).all()
    ]
    return counts, listed, sum(counts.get(name, 0) for name in DEFAULT_BRANCH_STATES)


# ---------------------------------------------------------------------------
# The rules (module docstring)
# ---------------------------------------------------------------------------

_EARLIEST = datetime.min.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Candidate:
    """One person's verdict competing for an identity row."""

    status: str
    analysis_state: str | None
    analysis_justification: str | None
    analysis_source: str | None
    vex_origin: Any
    analyst_user_id: uuid.UUID | None
    analyzed_at: datetime | None
    created_at: datetime
    #: Deterministic last tiebreak: the snapshot row id, or "" for the
    #: identity row's own verdict.
    tiebreak: str
    layer: Literal["snapshot", "finding"]

    def order(self) -> tuple[int, datetime, datetime, str]:
        """Ascending order of the rescan inheritance (``analyzed_at`` with a
        missing one last, then ``created_at``): the last one wins."""
        missing = self.analyzed_at is None
        return (1 if missing else 0, self.analyzed_at or _EARLIEST, self.created_at, self.tiebreak)

    def opinion(self) -> tuple[str, str | None]:
        return (self.status, self.analysis_justification)

    def describe(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "analysis_justification": self.analysis_justification,
            "analyst_user_id": self.analyst_user_id,
            "analyzed_at": self.analyzed_at,
            "layer": self.layer,
        }


def winner(candidates: Sequence[Candidate]) -> Candidate | None:
    return max(candidates, key=Candidate.order) if candidates else None


def person_verdict_of_finding(
    *,
    status: str | None,
    verdict_status: str | None,
    resolution_context: str | None,
    analyzed_at: datetime | None,
) -> str | None:
    """The person's verdict an identity row holds before the cutover:
    ``verdict_status``, or the status a stage 2a person's write left on a
    row without one (module docstring)."""
    if verdict_status is not None:
        return verdict_status
    if status is None or analyzed_at is None:
        return None
    if status in _PERSON_SET_STATUSES:
        return status
    if status == RESOLVED_STATUS and resolution_context is None:
        return status
    return None


def bounded_vex_origin(value: Any) -> dict[str, Any] | None:
    """``vex_origin`` as the identity row can hold it (module docstring)."""
    if value is None:
        return None

    def size(obj: Any) -> int:
        return len(json.dumps(obj, ensure_ascii=False, separators=(", ", ": ")).encode("utf-8"))

    if isinstance(value, dict) and size(value) <= VEX_ORIGIN_MAX_BYTES:
        return value

    def cut(text: Any) -> Any:
        if not isinstance(text, str):
            return text if isinstance(text, int | float | bool) or text is None else None
        encoded = text.encode("utf-8")
        if len(encoded) <= _VEX_FIELD_MAX_BYTES:
            return text
        return encoded[:_VEX_FIELD_MAX_BYTES].decode("utf-8", errors="ignore")

    source = value if isinstance(value, dict) else {}
    kept = {key: cut(source.get(key)) for key in _VEX_ORIGIN_KEYS if key in source}
    kept["truncated"] = True
    while size(kept) > VEX_ORIGIN_MAX_BYTES and len(kept) > 1:  # pragma: no cover - six short keys
        kept.pop(next(k for k in kept if k != "truncated"))
    return kept


# ---------------------------------------------------------------------------
# Reads (through the verdict accessor: the pair is not cut over yet, so the
# view reads the snapshot columns)
# ---------------------------------------------------------------------------


def _pair_view(project_id: uuid.UUID, check_type: str) -> Any:
    """Every linked snapshot row of the pair with its verdict columns."""
    return (
        verdict_select(VERDICT_READ_SCAN_PINNED)
        .add_columns(
            VF.security_finding_id.label("finding_id"),
            VF.created_at.label("row_created_at"),
            cast(VF.id, String).label("row_key"),
            VF.id.label("row_id"),
            Scan.id.label("pair_scan_id"),
            baseline_scan_condition(
                kind=Scan.kind,
                metadata=Scan.scan_metadata,
                scan_ref=Scan.ref,
                default_branch=Project.default_branch,
            ).label("in_baseline_scan"),
            Scan.status.label("scan_status"),
        )
        .where(
            _pair_scans(project_id, check_type),
            VF.security_finding_id.is_not(None),
        )
        .subquery("cutover_rows")
    )


def _snapshot_candidates(session: Session, view: Any) -> dict[uuid.UUID, list[Candidate]]:
    """The distinct decided verdicts of the linked rows, per identity. Copies
    a rescan carried are one verdict: they share every verdict column."""
    keys = (
        view.c.finding_id,
        view.c.status,
        view.c.analysis_state,
        view.c.analysis_justification,
        view.c.analysis_source,
        view.c.vex_origin,
        view.c.analyst_user_id,
        view.c.analyzed_at,
    )
    found: dict[uuid.UUID, list[Candidate]] = {}
    for row in session.execute(
        select(*keys, func.max(view.c.row_created_at), func.max(view.c.row_key))
        .where(cast(view.c.status, String) != INITIAL_STATUS)
        .group_by(*keys)
    ):
        found.setdefault(row[0], []).append(
            Candidate(
                status=str(row[1]),
                analysis_state=row[2],
                analysis_justification=row[3],
                analysis_source=row[4],
                vex_origin=row[5],
                analyst_user_id=row[6],
                analyzed_at=row[7],
                created_at=row[8],
                tiebreak=row[9],
                layer="snapshot",
            )
        )
    return found


def _latest_ownership(session: Session, view: Any) -> dict[uuid.UUID, dict[str, Any]]:
    """The ownership columns of the latest row of each identity (D2b-3)."""
    names = [name for name, _ in _OWNERSHIP]
    rows = session.execute(
        select(view.c.finding_id, *(view.c[name] for name in names))
        .distinct(view.c.finding_id)
        .order_by(view.c.finding_id, view.c.row_created_at.desc(), view.c.row_id.desc())
    )
    return {row[0]: dict(zip(names, row[1:], strict=True)) for row in rows}


def _first_detection(
    session: Session, view: Any
) -> dict[uuid.UUID, tuple[datetime | None, datetime | None]]:
    """Per identity: the earliest detection of its rows, and of its rows in
    succeeded baseline scans."""
    detected = func.coalesce(view.c.first_detected_at, view.c.row_created_at)
    in_baseline = and_(view.c.in_baseline_scan, cast(view.c.scan_status, String) == "succeeded")
    rows = session.execute(
        select(
            view.c.finding_id,
            func.min(detected),
            func.min(detected).filter(in_baseline),
        ).group_by(view.c.finding_id)
    )
    return {row[0]: (row[1], row[2]) for row in rows}


_FINDING_COLUMNS = (
    F.id,
    F.status,
    F.verdict_status,
    F.resolved_at,
    F.resolution_context,
    F.analysis_state,
    F.analysis_justification,
    F.analysis_source,
    F.vex_origin,
    F.analyst_user_id,
    F.analyzed_at,
    F.created_at,
    F.first_detected_at,
    F.sla_started_at,
    *(getattr(F, finding_name) for _, finding_name in _OWNERSHIP),
)


def _identity_rows(session: Session, project_id: uuid.UUID, check_type: str) -> list[Any]:
    """The pair's identity rows, locked. The judgment lock keeps every writer
    out; the row locks keep out anything that does not take it."""
    return list(
        session.execute(
            select(*_FINDING_COLUMNS)
            .where(F.project_id == project_id, F.check_type == check_type)
            .order_by(F.id)
            .with_for_update()
        ).all()
    )


# ---------------------------------------------------------------------------
# One pair
# ---------------------------------------------------------------------------


@dataclass
class _Planned:
    finding_id: uuid.UUID
    values: dict[str, Any]
    audit: dict[str, Any]
    #: Some column changes (a plan may only audit a disagreement).
    writes: bool


def _plan(
    row: Any,
    snapshot: Sequence[Candidate],
    ownership: dict[str, Any] | None,
    detection: tuple[datetime | None, datetime | None] | None,
    *,
    now: datetime,
    outcome: PairCutover,
    start_sla: bool = True,
) -> _Planned | None:
    """The new columns of one identity row, and its audit diff. None when
    nothing changes and nothing disagreed. ``start_sla`` False (a finalize,
    stage 2b-16b) leaves ``sla_started_at`` as it is: the pair's SLA starts
    at its first live baseline judgment."""
    current = {column.key: getattr(row, column.key) for column in _FINDING_COLUMNS}
    values = dict(current)
    audit: dict[str, Any] = {}

    # The verdict.
    own = person_verdict_of_finding(
        status=row.status,
        verdict_status=row.verdict_status,
        resolution_context=row.resolution_context,
        analyzed_at=row.analyzed_at,
    )
    candidates = list(snapshot)
    if own is not None:
        candidates.append(
            Candidate(
                status=own,
                analysis_state=row.analysis_state,
                analysis_justification=row.analysis_justification,
                analysis_source=row.analysis_source,
                vex_origin=row.vex_origin,
                analyst_user_id=row.analyst_user_id,
                analyzed_at=row.analyzed_at,
                created_at=row.created_at,
                tiebreak="",
                layer="finding",
            )
        )
    chosen = winner(candidates)
    if chosen is not None:
        values["verdict_status"] = chosen.status
        if chosen.layer == "snapshot":
            for name in _VERDICT_FIELDS:
                values[name] = getattr(chosen, name)
            values["vex_origin"] = bounded_vex_origin(chosen.vex_origin)
        tracked = row.status is not None
        if tracked and not is_auto_resolved(row.status, own) and row.status != chosen.status:
            values["status"] = chosen.status
            values.update(lifecycle_resolution(chosen.status, now))
            audit["status"] = chosen.status
            audit["previous_status"] = row.status
            outcome.lifecycle_written += 1
        if chosen.status != row.verdict_status:
            # The key the verdict history reads (2b-08a hand-off).
            audit = {"verdict_status": chosen.status, **audit}
            audit["previous_verdict_status"] = row.verdict_status
            audit["verdict_from"] = chosen.layer
            audit["analyst_user_id"] = chosen.analyst_user_id
            audit["analyzed_at"] = chosen.analyzed_at
            outcome.verdicts_transferred += 1
        if len({c.opinion() for c in candidates}) > 1:
            losers = sorted(
                (c for c in candidates if c is not chosen), key=Candidate.order, reverse=True
            )
            audit["conflict"] = {
                "candidates": len(candidates),
                "losers": [c.describe() for c in losers[:CONFLICT_LOSERS_LISTED]],
                "losers_not_listed": max(0, len(losers) - CONFLICT_LOSERS_LISTED),
            }
            outcome.conflicts += 1

    # The assignment and ticket.
    if ownership is not None:
        theirs = {finding_name: ownership[name] for name, finding_name in _OWNERSHIP}
        mine = {finding_name: current[finding_name] for _, finding_name in _OWNERSHIP}
        snapshot_holds = any(v is not None for v in theirs.values())
        mine_holds = any(v is not None for v in mine.values())
        if snapshot_holds or not mine_holds:
            if theirs != mine:
                values.update(theirs)
                # Nested, so masked here: the batch masks top-level keys only.
                audit["ownership"] = _masked_ownership(theirs)
                outcome.ownership_transferred += 1
                if mine_holds:
                    audit["ownership_previous"] = _masked_ownership(mine)
                    outcome.ownership_conflicts += 1

    # The first detection.
    if detection is not None:
        detected, baseline = detection
        if detected is not None and detected != current["first_detected_at"]:
            values["first_detected_at"] = detected
        starts = [t for t in (baseline, current["sla_started_at"]) if t is not None]
        if starts and start_sla:
            values["sla_started_at"] = min(starts)
        if (
            values["first_detected_at"] != current["first_detected_at"]
            or values["sla_started_at"] != current["sla_started_at"]
        ):
            outcome.first_detection_written += 1
            # Clock columns alone get no audit row of their own (as the SLA
            # refresh writes none); the summary row counts them.
            if audit:
                audit["first_detected_at"] = values["first_detected_at"]
                audit["sla_started_at"] = values["sla_started_at"]

    writes = values != current
    if not writes and not audit:
        return None
    return _Planned(row.id, values, audit, writes)


_WRITTEN_TYPES: dict[str, Any] = {
    "verdict_status": F.__table__.c.verdict_status.type,
    "status": F.__table__.c.status.type,
    "analysis_state": String(),
    "analysis_justification": Text(),
    "analysis_source": Text(),
    "vex_origin": JSONB(none_as_null=True),  # type: ignore[no-untyped-call]
    "analyst_user_id": PG_UUID(as_uuid=True),
    "analyzed_at": DateTime(timezone=True),
    "resolved_at": DateTime(timezone=True),
    "resolution_context": String(),
    "assignee_user_id": PG_UUID(as_uuid=True),
    "committed_due_on": Date(),
    "ticket_url": String(),
    "ticket_key": String(),
    "ticket_status": String(),
    "ticket_resolved": Boolean(),
    "ticket_checked_at": DateTime(timezone=True),
    "ticket_check_error": Text(),
    "first_detected_at": DateTime(timezone=True),
    "sla_started_at": DateTime(timezone=True),
}


def _write(
    session: Session, project_id: uuid.UUID, check_type: str, planned: Sequence[_Planned]
) -> None:
    """One ``UPDATE ... FROM (VALUES ...)`` per :data:`BATCH_SIZE` rows.

    Every value travels as text and is cast back in ``SET``: a ``VALUES``
    column takes its type from the rows, and one that is NULL in every row of
    a batch would be ``text`` and refused by an enum, a date or a JSONB
    column."""
    names = list(_WRITTEN_TYPES)
    for start in range(0, len(planned), BATCH_SIZE):
        batch = planned[start : start + BATCH_SIZE]
        rows = sql_values(
            column("finding_id", PG_UUID(as_uuid=True)),
            *(column(name, Text()) for name in names),
            name="cutover_values",
        ).data([(item.finding_id, *(_text(item.values[name]) for name in names)) for item in batch])
        result = session.execute(
            update(F)
            .where(
                F.id == rows.c.finding_id,
                F.project_id == project_id,
                F.check_type == check_type,
            )
            .values({name: cast(rows.c[name], _WRITTEN_TYPES[name]) for name in names}),
            execution_options={"synchronize_session": False},
        )
        if result.rowcount != len(batch):
            raise RuntimeError("an identity row changed under the judgment lock")


def _renew_tokens(
    session: Session, project_id: uuid.UUID, check_type: str, moment: datetime
) -> None:
    """Move the ``If-Match`` token of every identity row of the pair (module
    docstring, step 4). The rows are already locked (:func:`_identity_rows`);
    one statement for the pair."""
    session.execute(
        update(F)
        .where(F.project_id == project_id, F.check_type == check_type)
        .values(verdict_changed_at=verdict_token_bump(moment)),
        execution_options={"synchronize_session": False},
    )


_URL_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+")


def _masked_ownership(values: dict[str, Any]) -> dict[str, Any]:
    """Ownership values for an audit diff: ``ticket_url`` as every audit row
    masks it, and each URL inside the free-text ``ticket_check_error`` (an
    error a tracker returned may quote the URL it was asked) the same way."""
    masked = mask_sensitive_columns(values)
    error = masked.get("ticket_check_error")
    if isinstance(error, str):
        masked["ticket_check_error"] = _URL_TOKEN.sub(
            lambda m: redact_url_userinfo(m.group(0)), error
        )
    return masked


def _jsonable(value: Any) -> Any:
    """Audit diff values as JSON (nested ones too)."""
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_jsonable(item) for item in value]
    return value


def _text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, dict | list):
        return json.dumps(value)
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _is_busy(exc: BaseException) -> bool:
    orig = getattr(exc, "orig", None)
    code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    return isinstance(exc, DBAPIError) and code in ("55P03", "40P01")


def bound_statements(session: Session, remaining_seconds: float) -> None:
    """Bound every later statement of the transaction by what is left of the
    pair's budget (``statement_timeout``, local to the transaction). The
    checks between steps cannot stop one long statement (a large pair's
    snapshot read or verdict write is one statement), and the scan saves
    waiting for the judgment lock wait for all of it. The cutover and the
    reverse sync both bound themselves so."""
    if math.isinf(remaining_seconds):
        return
    milliseconds = max(1, int(remaining_seconds * 1000))
    session.execute(select(func.set_config("statement_timeout", f"{milliseconds}ms", True)))


def is_statement_cancelled(exc: BaseException) -> bool:
    """A statement cancelled by ``statement_timeout`` (57014)."""
    orig = getattr(exc, "orig", None)
    code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    return isinstance(exc, DBAPIError) and code == "57014"


def _lock(
    session: Session, project_id: uuid.UUID, check_type: str, *, dry_run: bool = False
) -> None:
    """The pair's judgment lock, then its cutover lock (a save whose wait
    for the judgment lock runs out while this cutover runs reads it and
    retries instead of deferring its link, :func:`services.sca_identity_link.
    acquire_pair_lock`). Both waits are :data:`LOCK_TIMEOUT_SECONDS`; every
    lock after them waits :data:`ROW_LOCK_TIMEOUT_SECONDS` to the end of the
    transaction, or :data:`LOCK_TIMEOUT_SECONDS` in a dry run (a preview
    should not hold up the pair's scan saves)."""
    from services.sca_identity_link import acquire_cutover_lock
    from services.security_check_ingest_service import (
        _JUDGMENT_LOCK_SQL,
        _judgment_lock_params,
    )

    try:
        session.execute(
            select(func.set_config("lock_timeout", f"{LOCK_TIMEOUT_SECONDS * 1000}ms", True))
        )
        session.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(project_id, check_type))
        acquire_cutover_lock(session, project_id, check_type)
    except DBAPIError as exc:
        if _is_busy(exc):
            raise CutoverBusy(f"{project_id}:{check_type}") from exc
        raise
    rows = LOCK_TIMEOUT_SECONDS if dry_run else ROW_LOCK_TIMEOUT_SECONDS
    session.execute(select(func.set_config("lock_timeout", f"{rows * 1000}ms", True)))


def _scan_refusal(session: Session, project_id: uuid.UUID, check_type: str) -> SkipReason | None:
    """The state from the pair's scans that keeps it (:func:`baseline_whens`),
    read under the pair's lock, or None when its scans let it move."""
    found = session.execute(
        select(case(*baseline_whens(project_id, check_type), else_=literal(None, String)))
    ).scalar()
    return None if found is None else found


def _record_refusal(session: Session, project_id: uuid.UUID, check_type: str, reason: str) -> None:
    """Keep a refusal only a new scan ends (:data:`models.security_finding_vocab.
    SCA_VERDICT_CUTOVER_REFUSALS`) on the pair's state row, after the
    cutover's own transaction rolled back, in one of its own (a dry run's
    too: it is an observation, not a move). A pair cut over meanwhile keeps
    no record. A failure is logged: the pair is only tried again sooner."""
    basis = refusal_basis(project_id, check_type)
    try:
        session.execute(
            pg_insert(J)
            .values(
                project_id=project_id,
                check_type=check_type,
                sca_verdict_cutover_refusal=reason,
                sca_verdict_cutover_refused_at=func.now(),
                sca_verdict_cutover_refusal_basis=basis,
            )
            .on_conflict_do_update(
                constraint="pk_security_check_judgment_states",
                set_={
                    "sca_verdict_cutover_refusal": reason,
                    "sca_verdict_cutover_refused_at": func.now(),
                    "sca_verdict_cutover_refusal_basis": basis,
                    "updated_at": func.now(),
                },
                where=J.sca_verdict_cutover_at.is_(None),
            )
        )
        session.commit()
    except Exception as exc:  # noqa: BLE001 - the refusal itself stands
        session.rollback()
        log.warning(
            "sca_verdict_cutover.refusal_not_recorded",
            project_id=str(project_id),
            check_type=check_type,
            reason=reason,
            error_type=type(exc).__name__,
        )


def _gate_reads(
    session: Session, project_id: uuid.UUID, check_type: str, outcome: PairCutover
) -> None:
    """Count the findings whose read pinned to a scan that is not a baseline
    scan changes with the move (stage 2b-12b). The snapshot rows keep their
    own columns through the move, so in the move's transaction, once the
    cutover time is set, the accessor's ``scan_pinned`` read beside the
    snapshot row's own ``status`` is the read before and after."""
    view = (
        verdict_select(VERDICT_READ_SCAN_PINNED)
        .add_columns(
            VF.status.label("snapshot_status"),
            VF.security_finding_id.label("finding_id"),
            _baseline(Scan, Project).label("in_baseline_scan"),
        )
        .where(_pair_scans(project_id, check_type), VF.security_finding_id.is_not(None))
        .subquery("gate_reads")
    )
    other = and_(
        ~view.c.in_baseline_scan,
        cast(view.c.status, String) != cast(view.c.snapshot_status, String),
    )
    changed, fixed_new = session.execute(
        select(
            func.count(func.distinct(view.c.finding_id)).filter(other),
            func.count(func.distinct(view.c.finding_id)).filter(
                other,
                cast(view.c.snapshot_status, String) == RESOLVED_STATUS,
                cast(view.c.status, String) == INITIAL_STATUS,
            ),
        )
    ).one()
    outcome.gate_read_changes = int(changed)
    outcome.gate_fixed_read_new = int(fixed_new)


def _link_unlinked(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    outcome: PairCutover,
    in_time: Callable[[], None],
) -> None:
    """Link the pair's unlinked rows here, or refuse the pair (2b-02 hand-off)."""
    from services.sca_identity_backfill import _scan_time
    from services.sca_identity_link import PairLock, link_scan_findings

    scans = list(
        session.execute(
            select(VF.scan_id)
            .join(Scan, Scan.id == VF.scan_id)
            .where(_pair_scans(project_id, check_type), VF.security_finding_id.is_(None))
            .distinct()
            .order_by(VF.scan_id)
        ).scalars()
    )
    if len(scans) > LINK_SCAN_CAP:
        raise CutoverRefused("unlinked_rows", f"{len(scans)} scans hold unlinked rows")
    for scan_id in scans:
        in_time()
        result = link_scan_findings(
            session,
            scan_uuid=scan_id,
            lock=PairLock(scan_id, project_id, check_type, "held"),
            observed_at=_scan_time(session, scan_id),
        )
        outcome.scans_linked += 1
        outcome.rows_linked += result.linked
    left = session.execute(
        select(func.count())
        .select_from(VF)
        .join(Scan, Scan.id == VF.scan_id)
        .where(_pair_scans(project_id, check_type), VF.security_finding_id.is_(None))
    ).scalar_one()
    if left:
        raise CutoverRefused("unlinked_rows", f"{left} rows could not be linked")


@dataclass(frozen=True)
class _WaitingRequest:
    approval_id: uuid.UUID
    identity_id: uuid.UUID
    created_at: datetime
    #: The snapshot row it names, or None for a request on the identity row.
    snapshot_id: uuid.UUID | None

    def order(self) -> tuple[datetime, str]:
        return (self.created_at, str(self.approval_id))


@dataclass(frozen=True)
class _ApprovalChange:
    request: _WaitingRequest
    #: The request left open on the identity, when this one is closed.
    kept: uuid.UUID | None


def _old_kind_requests(session: Session, project_id: uuid.UUID, check_type: str) -> list[Any]:
    """Every request on a snapshot row of the pair, waiting or decided, locked:
    ``(id, identity row, created_at, snapshot row, state)``. One read for
    both moves (:func:`_transfer_approvals`, :func:`_move_decided_approvals`)."""
    return list(
        session.execute(
            select(TA.id, VF.security_finding_id, TA.created_at, TA.finding_id, TA.state)
            .join(VF, VF.id == TA.finding_id)
            .join(Scan, Scan.id == VF.scan_id)
            .where(_pair_scans(project_id, check_type))
            .order_by(TA.id)
            .with_for_update(of=TA)
        ).all()
    )


def _transfer_approvals(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    outcome: PairCutover,
    requests: Sequence[Any] | None = None,
) -> list[_ApprovalChange]:
    """Move the requests waiting on the pair's snapshot rows to the identity
    rows, one open request per identity (module docstring). Runs after every
    snapshot row is linked; returns what changed, for the audit rows.
    ``requests`` are the pair's :func:`_old_kind_requests` when read already."""
    if requests is None:
        requests = _old_kind_requests(session, project_id, check_type)
    waiting = [row for row in requests if str(row[4]) == "pending"]
    if not waiting:
        return []
    old = [_WaitingRequest(row[0], row[1], row[2], row[3]) for row in waiting]
    if any(item.identity_id is None for item in old):
        # Every row is linked by now (step 2), under the lock.
        raise RuntimeError("a waiting request names a snapshot row with no identity row")
    linked_identities = (
        select(VF.security_finding_id)
        .join(Scan, Scan.id == VF.scan_id)
        .join(TA, TA.finding_id == VF.id)
        .where(_pair_scans(project_id, check_type), TA.state == "pending")
    )
    on_identity = [
        _WaitingRequest(row[0], row[1], row[2], None)
        for row in session.execute(
            select(TA.id, TA.security_finding_id, TA.created_at)
            .where(TA.state == "pending", TA.security_finding_id.in_(linked_identities))
            .order_by(TA.id)
            .with_for_update()
        ).all()
    ]
    by_identity: dict[uuid.UUID, list[_WaitingRequest]] = {}
    for item in (*old, *on_identity):
        by_identity.setdefault(item.identity_id, []).append(item)
    changes: list[_ApprovalChange] = []
    for requests in by_identity.values():
        kept = max(requests, key=_WaitingRequest.order)
        for item in requests:
            if item is not kept:
                changes.append(_ApprovalChange(item, kept.approval_id))
            elif item.snapshot_id is not None:
                changes.append(_ApprovalChange(item, None))
    closing = [change for change in changes if change.kept is not None]
    moving = [change for change in changes if change.kept is None]
    # The closed ones first: the request left open takes the identity's one
    # open slot (``uq_transition_approvals_open_security_finding``) only once
    # no other pending row holds it.
    for batch_of, close in ((closing, True), (moving, False)):
        for start in range(0, len(batch_of), BATCH_SIZE):
            batch = batch_of[start : start + BATCH_SIZE]
            rows = sql_values(
                column("approval_id", PG_UUID(as_uuid=True)),
                column("identity_id", PG_UUID(as_uuid=True)),
                name="moved_approvals",
            ).data([(c.request.approval_id, c.request.identity_id) for c in batch])
            values: dict[str, Any] = {"finding_id": None, "security_finding_id": rows.c.identity_id}
            if close:
                values.update(
                    state="rejected",
                    decided_by_user_id=None,
                    decided_at=func.now(),
                    decision_note=DUPLICATE_REQUEST_NOTE,
                )
            result = session.execute(
                update(TA).where(TA.id == rows.c.approval_id, TA.state == "pending").values(values),
                execution_options={"synchronize_session": False},
            )
            if result.rowcount != len(batch):
                raise RuntimeError("a waiting request changed under the judgment lock")
    outcome.approvals_moved = sum(1 for c in changes if c.request.snapshot_id is not None)
    outcome.approvals_rejected = len(closing)
    return changes


def _approval_audit(change: _ApprovalChange) -> dict[str, Any]:
    request = change.request
    diff: dict[str, Any] = {
        "event": "approval_moved" if change.kept is None else "approval_closed_as_duplicate",
        "security_finding_id": request.identity_id,
    }
    if request.snapshot_id is not None:
        diff["previous_finding_id"] = request.snapshot_id
        diff["finding_id"] = None
    if change.kept is not None:
        diff.update(
            previous_state="pending",
            state="rejected",
            decision_note=DUPLICATE_REQUEST_NOTE,
            kept_approval_id=change.kept,
        )
    return diff


@dataclass(frozen=True)
class _DecidedMove:
    approval_id: uuid.UUID
    identity_id: uuid.UUID
    snapshot_id: uuid.UUID
    state: str


def _move_decided_approvals(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    outcome: PairCutover,
    requests: Sequence[Any] | None = None,
) -> list[_DecidedMove]:
    """Move the decided requests on the pair's snapshot rows to the identity
    rows those rows link to (stage 2b-16b). A decided request named only its
    snapshot row (``finding_id``, ``ON DELETE CASCADE``), so the scan's
    retention removed the record of who agreed with the row; on the identity
    row (``RESTRICT``, kept by the finding retention while a request names
    it) it stays, and nothing is left for the contract to drop. Nothing else
    of the request changes: its state, decider, note and times are the
    record. A request on a row with no identity row yet is left (the pair is
    then not cut over: every row is linked by the cutover and the finalize,
    and a cut-over pair's saves link theirs). Idempotent: a moved request
    names no snapshot row. The caller holds the pair's judgment lock;
    ``requests`` are the pair's :func:`_old_kind_requests` when read already."""
    if requests is None:
        requests = _old_kind_requests(session, project_id, check_type)
    moves = [
        _DecidedMove(row[0], row[1], row[3], str(row[4]))
        for row in requests
        if str(row[4]) != "pending" and row[1] is not None
    ]
    for start in range(0, len(moves), BATCH_SIZE):
        batch = moves[start : start + BATCH_SIZE]
        values = sql_values(
            column("approval_id", PG_UUID(as_uuid=True)),
            column("identity_id", PG_UUID(as_uuid=True)),
            name="moved_decided_approvals",
        ).data([(move.approval_id, move.identity_id) for move in batch])
        result = session.execute(
            update(TA)
            .where(TA.id == values.c.approval_id, TA.finding_id.is_not(None))
            .values(finding_id=None, security_finding_id=values.c.identity_id),
            execution_options={"synchronize_session": False},
        )
        if result.rowcount != len(batch):
            raise RuntimeError("a decided request changed under the judgment lock")
    outcome.approvals_decided_moved = len(moves)
    return moves


def _decided_audit(move: _DecidedMove) -> dict[str, Any]:
    return {
        "event": "approval_moved",
        "security_finding_id": move.identity_id,
        "previous_finding_id": move.snapshot_id,
        "finding_id": None,
        "state": move.state,
    }


def old_kind_approvals(session: Session, project_ids: Sequence[uuid.UUID] | None = None) -> int:
    """Requests that still name a snapshot row (``finding_id``): what
    ``--check`` counts beside the pairs left (stage 2b-16b). The contract
    drops the column, so each must be on its identity row first."""
    statement = select(func.count()).select_from(TA).where(TA.finding_id.is_not(None))
    if project_ids is not None:
        statement = (
            statement.join(VF, VF.id == TA.finding_id)
            .join(Scan, Scan.id == VF.scan_id)
            .where(Scan.project_id.in_(list(project_ids)))
        )
    return int(session.execute(statement).scalar_one())


def _move(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    outcome: PairCutover,
    audit: Any,
    in_time: Callable[[], None],
    moment: datetime,
    *,
    start_sla: bool,
) -> tuple[list[_Planned], list[_ApprovalChange], list[_DecidedMove]]:
    """Steps 1 to 4 of the module docstring and the requests, shared by the
    cutover and the finalize (stage 2b-16b): package rule 2, every snapshot
    row linked (or :class:`CutoverRefused`), the verdict, assignment, ticket
    and first detection written to the identity rows, their ``If-Match``
    tokens moved, and the waiting and decided requests moved to them. The
    caller holds the pair's locks."""
    from services.sca_identity_backfill import pair_pending, recompute_pair

    # 1. Package rule 2 first.
    in_time()
    if pair_pending(session, project_id, check_type):
        recompute_pair(session, project_id, check_type, audit, link_scans_here=True)
        outcome.recomputed = True
    in_time()
    # 2. Every snapshot row linked, or refuse.
    _link_unlinked(session, project_id, check_type, outcome, in_time)
    in_time()

    # 3. The move.
    view = _pair_view(project_id, check_type)
    candidates = _snapshot_candidates(session, view)
    ownership = _latest_ownership(session, view)
    detection = _first_detection(session, view)
    in_time()
    identities = _identity_rows(session, project_id, check_type)
    outcome.identities = len(identities)
    planned: list[_Planned] = []
    for row in identities:
        item = _plan(
            row,
            candidates.get(row.id, ()),
            ownership.get(row.id),
            detection.get(row.id),
            now=moment,
            outcome=outcome,
            start_sla=start_sla,
        )
        if item is not None:
            planned.append(item)
    changed = [item for item in planned if item.writes]
    _write(session, project_id, check_type, changed)
    outcome.written_ids = [item.finding_id for item in changed]
    _renew_tokens(session, project_id, check_type, moment)
    in_time()
    # 3b. The two-person requests, to the identity rows: the waiting ones
    # (2b-10b) and the decided ones (2b-16b).
    requests = _old_kind_requests(session, project_id, check_type)
    approvals = _transfer_approvals(session, project_id, check_type, outcome, requests)
    decided = _move_decided_approvals(session, project_id, check_type, outcome, requests)
    in_time()
    return planned, approvals, decided


def _audit_move(
    audit: Any,
    project_id: uuid.UUID,
    check_type: str,
    planned: Sequence[_Planned],
    approvals: Sequence[_ApprovalChange],
    decided: Sequence[_DecidedMove],
    *,
    invoked_by: str,
    event: str,
    outcome: PairCutover,
) -> None:
    """The audit rows of a cutover or a finalize (module docstring, step 6):
    one per identity row with a change or a disagreement, one per moved or
    closed request, and the pair's summary row (``event``)."""
    system = {"system_action": True}
    for item in planned:
        if item.audit:
            audit.add(
                "update",
                F.__tablename__,
                item.finding_id,
                {
                    **_jsonable(item.audit),
                    "reason": AUDIT_REASON,
                    "project_id": project_id,
                    "check_type": check_type,
                    **system,
                },
            )
    for diff, approval_id in (
        *((_approval_audit(c), c.request.approval_id) for c in approvals),
        *((_decided_audit(m), m.approval_id) for m in decided),
    ):
        audit.add(
            "update",
            TA.__tablename__,
            approval_id,
            {
                **_jsonable(diff),
                "reason": AUDIT_REASON,
                "project_id": project_id,
                "check_type": check_type,
                "invoked_by": invoked_by,
                **system,
            },
        )
    audit.add(
        "update",
        J.__tablename__,
        f"{project_id}:{check_type}",
        {
            "reason": AUDIT_REASON,
            "event": event,
            "invoked_by": invoked_by,
            "sca_verdict_cutover_at": outcome.cutover_at,
            **{
                k: v
                for k, v in outcome.as_dict().items()
                if k not in ("outcome", "reason", "audit_rows")
            },
            **system,
        },
    )


def cutover_pair(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    now: datetime | None = None,
    dry_run: bool = False,
    budget_seconds: float = PAIR_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    invoked_by: str = "script",
) -> PairCutover:
    """Cut one pair over (module docstring), in the session's transaction.

    ``invoked_by`` names what started it (``script``, or ``beat`` for
    :mod:`tasks.sca_verdict_cutover`) in the summary audit row. Every audit row of a cutover is a
    system action: no person decided it.

    Takes the pair's judgment lock (:class:`CutoverBusy` when it is not free
    in :data:`LOCK_TIMEOUT_SECONDS`) and commits, or with ``dry_run`` rolls
    back. A refusal (:class:`CutoverRefused`) and any error roll back too:
    a pair is moved whole or not at all.
    """
    from services import security_finding_ingest as ingest

    started = clock()
    outcome = PairCutover(project_id, check_type, dry_run=dry_run)

    def in_time() -> None:
        if clock() - started > budget_seconds:
            raise CutoverRefused("time_budget", f"over {budget_seconds} seconds")

    try:
        if not security_finding_states_enabled():
            raise CutoverRefused("states_disabled")
        _lock(session, project_id, check_type, dry_run=dry_run)
        # Each statement gets the whole budget: the locks took at most
        # LOCK_TIMEOUT_SECONDS of it, which the save's wait already allows
        # for, and the checks between steps keep the pair to the budget.
        bound_statements(session, budget_seconds)
        state = session.execute(
            select(Project.archived_at, Project.team_id, J.sca_verdict_cutover_at)
            .select_from(Project)
            .outerjoin(J, and_(J.project_id == Project.id, J.check_type == check_type))
            .where(Project.id == project_id)
            .with_for_update(read=True, of=Project)
        ).one_or_none()
        if state is None:
            raise CutoverRefused("no_baseline_scan", "the project is gone")
        archived_at, team_id, cutover_at = state
        outcome.archived = archived_at is not None
        if cutover_at is not None:
            outcome.outcome = "already"
            outcome.cutover_at = cutover_at
            session.rollback()
            return outcome
        scan_refusal = _scan_refusal(session, project_id, check_type)
        if scan_refusal is not None:
            raise CutoverRefused(scan_refusal)
        audit = ingest.AuditBatch(team_id)
        moment = now or datetime.now(tz=UTC)
        planned, approvals, decided = _move(
            session, project_id, check_type, outcome, audit, in_time, moment, start_sla=True
        )

        # 4. The cutover time, then exceptions and the SLA of the cut-over pair.
        outcome.cutover_at = session.execute(
            pg_insert(J)
            .values(project_id=project_id, check_type=check_type, sca_verdict_cutover_at=moment)
            .on_conflict_do_update(
                constraint="pk_security_check_judgment_states",
                set_={
                    "sca_verdict_cutover_at": moment,
                    # A refusal an earlier attempt recorded is over.
                    "sca_verdict_cutover_refusal": None,
                    "sca_verdict_cutover_refused_at": None,
                    "sca_verdict_cutover_refusal_basis": None,
                    "sca_verdict_left_state": None,
                    "sca_verdict_left_since": None,
                    "updated_at": func.now(),
                },
            )
            .returning(J.sca_verdict_cutover_at)
        ).scalar_one()
        # 5. The first resolution (2b-10c), before the SLA reads the statuses.
        in_time()
        try:
            outcome.first_resolution = resolve_first(
                session, project_id, check_type, audit, now=moment, in_time=in_time
            )
        except UnitAlreadyJudged as judged:
            raise CutoverRefused("unit_already_judged", str(judged)) from judged
        resolved = outcome.first_resolution
        # Plan M1: a pair the first resolution could not stand on (no unit
        # target, or every unit held for a sudden drop) would be cut over with
        # neither resolution nor SLA; it stays (stage 2b-12b).
        if resolved.skipped == "no_unit_target":
            raise CutoverRefused("no_unit_target")
        if resolved.by_unit and resolved.units == 0:
            raise CutoverRefused("units_held", ", ".join(resolved.held_units))
        in_time()
        before = len(audit.rows)
        ingest.apply_exceptions(session, project_id, check_type, audit, cause=AUDIT_REASON)
        # The exception rows the cutover caused are the cutover's too.
        for caused in audit.rows[before:]:
            caused["diff"] = {**(caused.get("diff") or {}), "system_action": True}
        in_time()
        _gate_reads(session, project_id, check_type, outcome)

        if dry_run:
            # The counts are known: let the lock go without building the
            # audit rows a run would write (it would write these many).
            outcome.audit_rows = (
                len(audit.rows)
                + sum(1 for i in planned if i.audit)
                + len(approvals)
                + len(decided)
                + 1
            )
            session.rollback()
            log.info("sca_verdict_cutover.pair", **outcome.as_dict())
            return outcome

        # 6. Audit.
        _audit_move(
            audit,
            project_id,
            check_type,
            planned,
            approvals,
            decided,
            invoked_by=invoked_by,
            event="pair_cut_over",
            outcome=outcome,
        )
        outcome.audit_rows = audit.flush(session)
        in_time()
    except CutoverRefused as refused:
        session.rollback()
        outcome.outcome = "skipped"
        outcome.reason = refused.reason
        if refused.reason in SCA_VERDICT_CUTOVER_REFUSALS:
            _record_refusal(session, project_id, check_type, refused.reason)
        log.info("sca_verdict_cutover.skipped", **outcome.as_dict())
        return outcome
    except BaseException as exc:
        session.rollback()
        if _is_busy(exc):
            raise CutoverBusy(f"{project_id}:{check_type}") from exc
        if is_statement_cancelled(exc):
            # One statement ran past what was left of the budget.
            outcome.outcome = "skipped"
            outcome.reason = "time_budget"
            log.warning("sca_verdict_cutover.skipped", **outcome.as_dict())
            return outcome
        raise
    session.commit()
    log.info("sca_verdict_cutover.pair", **outcome.as_dict())
    return outcome


# ---------------------------------------------------------------------------
# The finalize (stage 2b-16b)
# ---------------------------------------------------------------------------


def _pair_state(session: Session, project_id: uuid.UUID, check_type: str) -> str | None:
    """The pair's state (:data:`PAIR_STATES`) read now, or None when the
    project has no such pair."""
    for _, gate, state in session.execute(
        pair_states_select(
            states_enabled=security_finding_states_enabled(), project_ids=[project_id]
        )
    ).all():
        if str(gate) == check_type:
            return str(state)
    return None


def finalize_pair(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    now: datetime | None = None,
    dry_run: bool = False,
    budget_seconds: float = PAIR_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    invoked_by: str = "script",
    reason: str | None = None,
) -> PairCutover:
    """Finalize one pair the cutover refuses (module docstring of the
    script, stage 2b-16b), in the session's transaction.

    Under the same locks as :func:`cutover_pair`, and only while the pair's
    state read under them is one of :data:`FINALIZABLE_STATES` (else the
    pair is ``skipped`` with that state as its reason, ``pending`` included:
    that pair is the cutover's). It does steps 1 to 4 of the cutover
    (package rule 2, the link, the verdict, assignment, ticket and first
    detection, the ``If-Match`` tokens) and moves the waiting and decided
    two-person requests, then sets ``sca_verdict_cutover_at`` with
    ``sca_verdict_finalized_reason``. It does not:

    * give the pair a first resolution: no unit, no target, no run marked,
      nothing opened or resolved, so an identity row without a lifecycle
      keeps ``status`` NULL, the meaning of a pull-request-only finding
      (D2b-7), and every read takes ``coalesce(status, verdict_status,
      'new')``;
    * start an SLA: ``sla_started_at`` stays as it is.

    The pair counts as cut over from then on: its next baseline scan is
    judged live (2b-09a) as a unit's first run, which opens what it shows
    and starts its SLA. With the finding workflow on, the pair's exceptions
    are recomputed as the cutover does (``security_finding_ingest.
    apply_exceptions``), since its portal rows now count as findings; the
    SLA refresh in it only touches rows that already have a status.

    ``reason`` is recorded as the finalized reason instead of the state
    (``new_pair``, :mod:`services.sca_verdict_new_pair`). An archived project
    is finalized too, as a system action (D2b-21). A dry run does all of it
    and rolls back.
    """
    from services import security_finding_ingest as ingest

    started = clock()
    outcome = PairCutover(project_id, check_type, dry_run=dry_run)

    def in_time() -> None:
        if clock() - started > budget_seconds:
            raise CutoverRefused("time_budget", f"over {budget_seconds} seconds")

    try:
        _lock(session, project_id, check_type, dry_run=dry_run)
        bound_statements(session, budget_seconds)
        state = session.execute(
            select(Project.archived_at, Project.team_id, J.sca_verdict_cutover_at)
            .select_from(Project)
            .outerjoin(J, and_(J.project_id == Project.id, J.check_type == check_type))
            .where(Project.id == project_id)
            .with_for_update(read=True, of=Project)
        ).one_or_none()
        if state is None:
            raise CutoverRefused("no_baseline_scan", "the project is gone")
        archived_at, team_id, cutover_at = state
        outcome.archived = archived_at is not None
        if cutover_at is not None:
            outcome.outcome = "already"
            outcome.cutover_at = cutover_at
            session.rollback()
            return outcome
        pair_state = _pair_state(session, project_id, check_type)
        if pair_state not in FINALIZABLE_STATES:
            left = pair_state if pair_state is not None else "no_baseline_scan"
            raise CutoverRefused(left, "not a state a finalize takes")  # type: ignore[arg-type]
        outcome.finalized_reason = reason or pair_state
        audit = ingest.AuditBatch(team_id)
        moment = now or datetime.now(tz=UTC)
        planned, approvals, decided = _move(
            session, project_id, check_type, outcome, audit, in_time, moment, start_sla=False
        )
        outcome.cutover_at = session.execute(
            pg_insert(J)
            .values(
                project_id=project_id,
                check_type=check_type,
                sca_verdict_cutover_at=moment,
                sca_verdict_finalized_reason=outcome.finalized_reason,
            )
            .on_conflict_do_update(
                constraint="pk_security_check_judgment_states",
                set_={
                    "sca_verdict_cutover_at": moment,
                    "sca_verdict_finalized_reason": outcome.finalized_reason,
                    "sca_verdict_cutover_refusal": None,
                    "sca_verdict_cutover_refused_at": None,
                    "sca_verdict_cutover_refusal_basis": None,
                    "sca_verdict_left_state": None,
                    "sca_verdict_left_since": None,
                    "updated_at": func.now(),
                },
            )
            .returning(J.sca_verdict_cutover_at)
        ).scalar_one()
        in_time()
        # What the build gate reads differently on scans that are not
        # baseline scans (a person's fixed reads open there), as a cutover
        # counts it, so --finalize --dry-run shows it too.
        _gate_reads(session, project_id, check_type, outcome)
        in_time()
        if security_finding_states_enabled():
            before = len(audit.rows)
            ingest.apply_exceptions(session, project_id, check_type, audit, cause=AUDIT_REASON)
            for caused in audit.rows[before:]:
                caused["diff"] = {**(caused.get("diff") or {}), "system_action": True}
            in_time()
        outcome.outcome = "finalized"
        if dry_run:
            outcome.audit_rows = (
                len(audit.rows)
                + sum(1 for i in planned if i.audit)
                + len(approvals)
                + len(decided)
                + 1
            )
            session.rollback()
            log.info("sca_verdict_cutover.finalized", **outcome.as_dict())
            return outcome
        _audit_move(
            audit,
            project_id,
            check_type,
            planned,
            approvals,
            decided,
            invoked_by=invoked_by,
            event="pair_finalized",
            outcome=outcome,
        )
        outcome.audit_rows = audit.flush(session)
        in_time()
    except CutoverRefused as refused:
        session.rollback()
        outcome.outcome = "skipped"
        outcome.reason = refused.reason
        outcome.finalized_reason = None
        log.info("sca_verdict_cutover.finalize_skipped", **outcome.as_dict())
        return outcome
    except BaseException as exc:
        session.rollback()
        if _is_busy(exc):
            raise CutoverBusy(f"{project_id}:{check_type}") from exc
        if is_statement_cancelled(exc):
            outcome.outcome = "skipped"
            outcome.reason = "time_budget"
            outcome.finalized_reason = None
            log.warning("sca_verdict_cutover.finalize_skipped", **outcome.as_dict())
            return outcome
        raise
    session.commit()
    log.info("sca_verdict_cutover.finalized", **outcome.as_dict())
    return outcome


def record_left_states(session: Session, states: Sequence[tuple[uuid.UUID, str, str]]) -> None:
    """Keep the state each pair is left in and since when it has been in it
    unchanged (``sca_verdict_left_state``, ``sca_verdict_left_since``, the
    database's clock), for the beat's finalize. A pair whose state changed
    starts again; a cut-over pair is not touched. One statement per
    :data:`BATCH_SIZE` pairs; the caller commits."""
    left = [(p, g, s) for p, g, s in states if s != "cut_over"]
    for start in range(0, len(left), BATCH_SIZE):
        batch = left[start : start + BATCH_SIZE]
        insert = pg_insert(J).values(
            [
                {
                    "project_id": project_id,
                    "check_type": check_type,
                    "sca_verdict_left_state": state,
                    "sca_verdict_left_since": func.now(),
                }
                for project_id, check_type, state in batch
            ]
        )
        changed = J.sca_verdict_left_state.is_distinct_from(insert.excluded.sca_verdict_left_state)
        session.execute(
            insert.on_conflict_do_update(
                constraint="pk_security_check_judgment_states",
                set_={
                    "sca_verdict_left_state": insert.excluded.sca_verdict_left_state,
                    "sca_verdict_left_since": case(
                        (changed, func.now()), else_=J.sca_verdict_left_since
                    ),
                    "updated_at": case((changed, func.now()), else_=J.updated_at),
                },
                where=J.sca_verdict_cutover_at.is_(None),
            )
        )


def _settled_pairs(session: Session, after_days: int) -> set[tuple[uuid.UUID, str]]:
    """Pairs left in the same finalizable state for ``after_days`` or more."""
    rows = session.execute(
        select(J.project_id, J.check_type).where(
            J.sca_verdict_cutover_at.is_(None),
            J.sca_verdict_left_state.in_(FINALIZABLE_STATES),
            J.sca_verdict_left_since <= func.now() - timedelta(days=after_days),
        )
    ).all()
    return {(row[0], str(row[1])) for row in rows}


def _empty_pairs(
    session: Session, project_ids: Sequence[uuid.UUID] | None
) -> set[tuple[uuid.UUID, str]]:
    """Pairs of a package gate none of whose scans holds a snapshot row:
    nothing on the scan rows to move."""
    gate = scan_gate(Scan.kind)
    holds = exists().where(VF.scan_id == Scan.id)
    statement = (
        select(Scan.project_id, gate)
        .where(gate.is_not(None))
        .group_by(Scan.project_id, gate)
        .having(~func.bool_or(holds))
    )
    if project_ids is not None:
        statement = statement.where(Scan.project_id.in_(list(project_ids)))
    return {(row[0], str(row[1])) for row in session.execute(statement).all()}


def run_finalize(
    *,
    project_ids: Sequence[uuid.UUID] | None = None,
    dry_run: bool = False,
    after_days: int | None = None,
    budget_seconds: float = math.inf,
    pair_seconds: float = PAIR_SECONDS,
    reraise: tuple[type[BaseException], ...] = (),
    clock: Callable[[], float] = time.monotonic,
    invoked_by: str = "script",
    states: Sequence[tuple[uuid.UUID, str, str]] | None = None,
) -> CutoverSummary:
    """Finalize every pair left in one of :data:`FINALIZABLE_STATES`
    (``project_ids`` narrows the pass). The script passes no ``after_days``
    and takes every such pair; the beat passes
    ``SCA_VERDICT_FINALIZE_AFTER_DAYS`` and takes the pairs left in the same
    state that long (:func:`record_left_states`), and, once the installation
    has converged (:func:`converged`), a pair with nothing on the scan rows
    at once (recorded as ``new_pair``). Pairs in other states are counted as
    skipped by their state; ``cut_over`` ones not at all."""
    summary = CutoverSummary(dry_run=dry_run)
    deadline = clock() + budget_seconds
    with sync_session_scope() as session:
        if states is None:
            states = pair_states(session, project_ids)
        settled: set[tuple[uuid.UUID, str]] | None = None
        empty: set[tuple[uuid.UUID, str]] = set()
        if after_days is not None:
            settled = _settled_pairs(session, after_days)
            if converged(session):
                empty = _empty_pairs(session, project_ids)
    for project_id, check_type, state in states:
        if state == "cut_over":
            continue
        if state not in FINALIZABLE_STATES:
            if settled is not None:
                # The beat: the cutover half of its run reported this pair.
                continue
            reason: SkipReason = state  # type: ignore[assignment]
            summary.add(
                PairCutover(
                    project_id, check_type, outcome="skipped", reason=reason, dry_run=dry_run
                )
            )
            continue
        new_pair = (project_id, check_type) in empty
        if settled is not None and (project_id, check_type) not in settled and not new_pair:
            continue
        if clock() >= deadline:
            summary.unfinished = True
            break
        try:
            with sync_session_scope() as session:
                outcome = finalize_pair(
                    session,
                    project_id,
                    check_type,
                    dry_run=dry_run,
                    budget_seconds=pair_seconds,
                    clock=clock,
                    invoked_by=invoked_by,
                    reason=SCA_VERDICT_NEW_PAIR if new_pair else None,
                )
        except reraise:
            raise
        except CutoverBusy:
            outcome = PairCutover(project_id, check_type, outcome="busy", dry_run=dry_run)
            log.warning(
                "sca_verdict_cutover.finalize_busy",
                project_id=str(project_id),
                check_type=check_type,
            )
        except Exception as exc:  # noqa: BLE001 - counted, the pass goes on
            outcome = PairCutover(project_id, check_type, outcome="failed", dry_run=dry_run)
            log.error(
                "sca_verdict_cutover.finalize_failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
                exc_info=True,
            )
        summary.add(outcome)
    return summary


@dataclass
class ApprovalMoves:
    """What :func:`run_approval_moves` did."""

    pairs: int = 0
    moved: int = 0
    busy: int = 0
    failed: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "approval_move_pairs": self.pairs,
            "approvals_decided_moved": self.moved,
            "approval_move_busy": self.busy,
            "approval_move_failed": self.failed,
        }


def _pairs_with_old_kind_approvals(
    session: Session, project_ids: Sequence[uuid.UUID] | None
) -> list[tuple[uuid.UUID, str]]:
    """Cut-over pairs with a request still naming a snapshot row."""
    gate = scan_gate(Scan.kind)
    statement = (
        select(Scan.project_id, gate)
        .select_from(TA)
        .join(VF, VF.id == TA.finding_id)
        .join(Scan, Scan.id == VF.scan_id)
        .join(
            J,
            and_(
                J.project_id == Scan.project_id,
                J.check_type == gate,
                J.sca_verdict_cutover_at.is_not(None),
            ),
        )
        .distinct()
        .order_by(Scan.project_id, gate)
    )
    if project_ids is not None:
        statement = statement.where(Scan.project_id.in_(list(project_ids)))
    return [(row[0], str(row[1])) for row in session.execute(statement).all()]


def move_pair_approvals(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    invoked_by: str = "script",
) -> int:
    """The one-off over a pair cut over before stage 2b-16b: move its decided
    requests to the identity rows (:func:`_move_decided_approvals`) under the
    pair's locks, with an audit row each, and commit. A pair not cut over is
    left to its cutover or finalize, which move them too. Returns how many
    moved; raises :class:`CutoverBusy` when the lock is not free."""
    from services import security_finding_ingest as ingest

    try:
        _lock(session, project_id, check_type)
        row = session.execute(
            select(Project.team_id, J.sca_verdict_cutover_at)
            .select_from(Project)
            .outerjoin(J, and_(J.project_id == Project.id, J.check_type == check_type))
            .where(Project.id == project_id)
        ).one_or_none()
        if row is None or row[1] is None:
            session.rollback()
            return 0
        outcome = PairCutover(project_id, check_type)
        moves = _move_decided_approvals(session, project_id, check_type, outcome)
        if not moves:
            session.rollback()
            return 0
        audit = ingest.AuditBatch(row[0])
        for move in moves:
            audit.add(
                "update",
                TA.__tablename__,
                move.approval_id,
                {
                    **_jsonable(_decided_audit(move)),
                    "reason": AUDIT_REASON,
                    "project_id": project_id,
                    "check_type": check_type,
                    "invoked_by": invoked_by,
                    "system_action": True,
                },
            )
        audit.flush(session)
    except BaseException as exc:
        session.rollback()
        if _is_busy(exc):
            raise CutoverBusy(f"{project_id}:{check_type}") from exc
        raise
    session.commit()
    return len(moves)


def run_approval_moves(
    *,
    project_ids: Sequence[uuid.UUID] | None = None,
    reraise: tuple[type[BaseException], ...] = (),
    invoked_by: str = "script",
) -> ApprovalMoves:
    """:func:`move_pair_approvals` over every cut-over pair that still has a
    request naming a snapshot row. Once none is left this is one SELECT."""
    result = ApprovalMoves()
    with sync_session_scope() as session:
        targets = _pairs_with_old_kind_approvals(session, project_ids)
    for project_id, check_type in targets:
        result.pairs += 1
        try:
            with sync_session_scope() as session:
                result.moved += move_pair_approvals(
                    session, project_id, check_type, invoked_by=invoked_by
                )
        except reraise:
            raise
        except CutoverBusy:
            result.busy += 1
        except Exception as exc:  # noqa: BLE001 - counted, the pass goes on
            result.failed += 1
            log.error(
                "sca_verdict_cutover.approval_move_failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
                exc_info=True,
            )
    return result


def converged(session: Session) -> bool:
    """Whether a pass has found every pair cut over or finalized
    (``sca_verdict_cutover_arming.converged_at``, stage 2b-16b)."""
    from models import ScaVerdictCutoverArming

    return bool(
        session.execute(
            select(ScaVerdictCutoverArming.converged_at.is_not(None)).where(
                ScaVerdictCutoverArming.id == 1
            )
        ).scalar()
    )


def mark_converged(session: Session) -> bool:
    """Record that the installation converged, when it is armed (the marker
    row exists) and no pair is left (:func:`remaining`); kept until a reverse
    sync moves a pair back (:mod:`services.sca_verdict_reverse_sync`).
    Returns whether it is converged now. The caller commits."""
    from models import ScaVerdictCutoverArming

    if remaining(session):
        return converged(session)
    result = session.execute(
        update(ScaVerdictCutoverArming)
        .where(ScaVerdictCutoverArming.id == 1)
        .values(converged_at=func.coalesce(ScaVerdictCutoverArming.converged_at, func.now()))
        .returning(ScaVerdictCutoverArming.converged_at)
    ).first()
    return result is not None


# ---------------------------------------------------------------------------
# A pass
# ---------------------------------------------------------------------------


def run_cutover(
    *,
    project_ids: Sequence[uuid.UUID] | None = None,
    dry_run: bool = False,
    budget_seconds: float = math.inf,
    pair_seconds: float = PAIR_SECONDS,
    reraise: tuple[type[BaseException], ...] = (),
    clock: Callable[[], float] = time.monotonic,
    invoked_by: str = "script",
    retry_refused: bool = False,
    states: Sequence[tuple[uuid.UUID, str, str]] | None = None,
) -> CutoverSummary:
    """Cut over every pair that can be (``project_ids`` narrows the pass).

    A pair whose state says it cannot (no baseline scan, the finding workflow
    off) is counted by its reason without a transaction; a busy pair is left
    to the next pass; a failure is logged and counted and the pass goes on.
    ``reraise`` names exceptions that must end the pass (a task's time limit).
    ``retry_refused`` tries a pair whose recorded refusal still holds
    (``no_unit_target``, ``units_held``) again: the script does, so an
    operator sees what it finds now; the beat does not. ``states`` passes
    the pair states the caller already read.
    """
    summary = CutoverSummary(dry_run=dry_run)
    deadline = clock() + budget_seconds
    attempted = _ATTEMPTED_STATES | (
        frozenset(SCA_VERDICT_CUTOVER_REFUSALS) if retry_refused else frozenset()
    )
    if states is None:
        with sync_session_scope() as session:
            states = pair_states(session, project_ids)
    for project_id, check_type, state in states:
        if state == "cut_over":
            continue
        if state not in attempted:
            reason: SkipReason = state  # type: ignore[assignment]
            summary.add(
                PairCutover(
                    project_id, check_type, outcome="skipped", reason=reason, dry_run=dry_run
                )
            )
            continue
        if clock() >= deadline:
            summary.unfinished = True
            break
        try:
            with sync_session_scope() as session:
                outcome = cutover_pair(
                    session,
                    project_id,
                    check_type,
                    dry_run=dry_run,
                    budget_seconds=pair_seconds,
                    clock=clock,
                    invoked_by=invoked_by,
                )
        except reraise:
            raise
        except CutoverBusy:
            outcome = PairCutover(project_id, check_type, outcome="busy", dry_run=dry_run)
            log.warning(
                "sca_verdict_cutover.busy", project_id=str(project_id), check_type=check_type
            )
        except Exception as exc:  # noqa: BLE001 - counted, the pass goes on
            outcome = PairCutover(project_id, check_type, outcome="failed", dry_run=dry_run)
            log.error(
                "sca_verdict_cutover.failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
                exc_info=True,
            )
        summary.add(outcome)
    return summary


__all__ = [
    "AUDIT_REASON",
    "ApprovalMoves",
    "FINALIZABLE_STATES",
    "converged",
    "finalize_pair",
    "finalized_counts",
    "finalized_counts_async",
    "mark_converged",
    "move_pair_approvals",
    "old_kind_approvals",
    "old_kind_approvals_async",
    "record_left_states",
    "run_approval_moves",
    "run_finalize",
    "BATCH_SIZE",
    "CONFLICT_LOSERS_LISTED",
    "Candidate",
    "CutoverBusy",
    "CutoverRefused",
    "CutoverSummary",
    "LINK_SCAN_CAP",
    "LOCK_TIMEOUT_SECONDS",
    "PAIR_SECONDS",
    "PAIR_STATES",
    "PairCutover",
    "PairState",
    "VEX_ORIGIN_MAX_BYTES",
    "bound_statements",
    "bounded_vex_origin",
    "count_states",
    "DEFAULT_BRANCH_LISTED",
    "DEFAULT_BRANCH_STATES",
    "DefaultBranchNeeded",
    "refusal_basis",
    "baseline_whens",
    "refusal_whens",
    "cutover_pair",
    "cutover_status",
    "project_pair_states",
    "pair_states",
    "pair_states_select",
    "is_statement_cancelled",
    "person_verdict_of_finding",
    "remaining",
    "run_cutover",
    "winner",
]
