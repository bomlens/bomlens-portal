# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The one place that reads and writes an SCA or container finding's verdict.

Stage 2b, unit 2b-04 (units plan revision 2, section 4.0, 4.3, D2b-5,
D2b-18, D2b-23), contracted in 2b-17. The verdict of a package finding (a
person's status, the analysis columns, the analyst, the assignment, the
ticket and its last check, the first detection) lives on the finding
layer's identity row (``security_findings``) that each scan snapshot row
(``vulnerability_findings``) links to. Until 0.31.0 it lived on the snapshot
rows of a pair not cut over; migration 0117 dropped those columns once every
pair was cut over or finalized, and their last values are kept in
``vulnerability_finding_verdict_archive``.

Read side
---------
:func:`verdict_view` is a SQL selectable with one row per snapshot row and
the effective verdict columns, named as on the snapshot row. A caller keeps
choosing its rows from ``vulnerability_findings`` (the scan defines the
scope) and joins the view on ``vulnerability_finding_id`` for the verdict.
It is one flat ``SELECT`` with outer joins, which PostgreSQL pulls up into
the caller's query, so it adds no statement per row.

The read mode is a required argument (:data:`VERDICT_READ_MODES`):

* ``scan_pinned``: a person's verdict, ``coalesce(verdict_status, 'new')``
  of the linked identity row, so a finding nobody decided on is open, and so
  is a snapshot row not linked (yet): it reads ``new``, never NULL, so
  ``status NOT IN (...)`` keeps it. The lifecycle (automatic ``fixed``,
  recurrence) is never seen, and ``resolved_at`` is NULL: a version bump on
  the default branch must not close the old version's finding in a pull
  request's scan. One exception (unit 2b-10a): a person's ``fixed`` reads
  ``new`` on a scan that is not a baseline scan
  (:func:`services.baseline_scan.baseline_scan_condition`). A person who
  fixed the package on the default branch has said nothing about a pull
  request or release branch that still has the old version, so its gate and
  exports keep the finding open there. Its ``analysis_state`` and
  ``analysis_justification`` read NULL there.
* ``current``: the lifecycle ``status`` of the identity row, automatic
  resolution included; for a row outside the workflow (status NULL, a
  pull-request-only finding or a finalized pair's row before its next
  baseline scan) the person's verdict, else ``new``.

The view's ``due_on`` is the date a person committed to, the identity row's
``committed_due_on``, not the SLA deadline ``due_on`` (which
:func:`services.security_finding_sla.refresh_pair` derives and the view
gives as ``sla_due_on``).

:func:`open_condition` and :func:`closed_condition` answer "open" per gate
from :data:`models.security_finding_vocab.SLA_OPEN_STATUSES_BY_GATE`: for the
package gates ``suppressed`` counts as open while ``resolved_at`` is NULL,
which in ``scan_pinned`` mode is always. Neither ever evaluates to NULL.

Write side
----------
:func:`locked_pair` takes the pair's judgment lock (bounded by
``lock_timeout``; a wait that runs out, or a deadlock, raises
:class:`~services.security_check_project_errors.FindingBusy`, which the
routes answer 503 with ``Retry-After``) and reads the project's group and
archive time under it. The :class:`LockedPair` it yields loads the identity
rows of the subjects, each under a row lock, and writes them: a verdict
(:meth:`LockedPair.write`) or the assignment, deadline, ticket and ticket
check (:meth:`LockedPair.write_ownership`). The scan save takes the same
lock. :func:`write_verdicts` is the all-or-nothing form for a list of
snapshot rows.

The current value a transition is checked from is
``coalesce(verdict_status, 'new')`` (D2b-23), so a pull-request-only finding
and an automatically resolved one take a person's verdict too.
``verdict_status`` is always written; the lifecycle ``status`` (with
``resolved_at`` and ``resolution_context``) only while the row is tracked
(``status`` NOT NULL) and not automatically resolved (``status = 'fixed'``
without a person's ``fixed``). An automatically resolved row keeps its
status and resolution time.

The ``If-Match`` token of the SCA API is the view's ``verdict_token``, the
identity row's ``verdict_changed_at`` (unit 2b-10e). Every write here that
changes a person's verdict or ownership moves it (:func:`verdict_token_bump`);
outside this module only the stage 2a assignment write does. A ticket check
(``touch=False``) and a scan save do not, so either one between a drawer's
read and its save is not a conflict.

Every change writes one explicit audit row; ``security_findings`` is outside
the listener, so its rows follow the stage 2a write service's shape (R13).

The SCA API (``services.vulnerability_service``, ``services.
ticket_status_service``) and the stage 2a write service's package rows
(``services.security_finding_write_service``) write through here (unit
2b-08a). Authorization, an archived project, the grade a target needs and
the justification a target needs are the caller's; the transition matrix is
checked from the value read under the lock, through ``check``.

Import order: this module imports no service that will import it. The
modules that will (``vulnerability_service``, ``policy_gate`` and the ingest
service that imports it) are imported inside the functions that need them.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

import structlog
from sqlalchemy import (
    Date,
    DateTime,
    Integer,
    Text,
    and_,
    case,
    cast,
    func,
    insert,
    literal,
    not_,
    null,
    or_,
    select,
    true,
    update,
)
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import Select
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.sql.selectable import Subquery

from core.audit import get_audit_context, mask_sensitive_columns
from core.config import security_finding_api_lock_timeout_seconds
from models import (
    AuditLog,
    Project,
    Scan,
    SecurityCheckJudgmentState,
    SecurityFinding,
    VulnerabilityFinding,
)
from models.security_check_vocab import CHECK_TYPE_BY_SCAN_KIND
from models.security_finding_vocab import (
    AUTO_RESOLVABLE_STATUSES,
    FINDING_STATUS_VALUES,
    INITIAL_STATUS,
    OPEN_WHILE_UNRESOLVED_STATUSES,
    PACKAGE_CHECK_TYPES,
    RESOLVED_STATUS,
    SLA_OPEN_STATUSES_BY_GATE,
    VERDICT_READ_CURRENT,
    VERDICT_READ_MODES,
    VERDICT_READ_SCAN_PINNED,
)
from services.baseline_scan import baseline_scan_condition
from services.security_check_project_errors import FindingBusy

log = structlog.get_logger("services.sca_verdict")

VF = VulnerabilityFinding
F = SecurityFinding
J = SecurityCheckJudgmentState

ReadMode = Literal["scan_pinned", "current"]

#: The step :func:`verdict_token_bump` moves a token by at least: the
#: smallest a ``timestamptz`` holds.
_TOKEN_STEP = timedelta(microseconds=1)


def verdict_token_bump(now: datetime) -> ColumnElement[datetime]:
    """The new ``security_findings.verdict_changed_at`` of a row whose
    person's verdict or ownership changes: ``now``, or one microsecond past
    the old value when that is not earlier. A change always moves the token,
    even when two writes read the same clock or a writer's clock is behind
    the last one's, so a token read before the change never matches after.
    """
    return func.greatest(literal(now, DateTime(timezone=True)), F.verdict_changed_at + _TOKEN_STEP)

# ---------------------------------------------------------------------------
# The moving columns
# ---------------------------------------------------------------------------

#: A person's verdict on the snapshot row. ``analysis_response`` is not one:
#: it is Trivy's own entry for the match, a scan observation the rematch
#: refreshes, and it stays on the snapshot.
VERDICT_COLUMNS: tuple[str, ...] = (
    "status",
    "analysis_state",
    "analysis_justification",
    "analysis_source",
    "vex_origin",
    "analyst_user_id",
    "analyzed_at",
)
#: Who fixes it, by when, where the work is tracked.
ASSIGNMENT_COLUMNS: tuple[str, ...] = ("assignee_user_id", "due_on", "ticket_url", "ticket_key")
#: The last ticket status check (``services.ticket_status_service``).
TICKET_CHECK_COLUMNS: tuple[str, ...] = (
    "ticket_status",
    "ticket_resolved",
    "ticket_checked_at",
    "ticket_check_error",
)
#: Every snapshot column that moved to the identity row at the cutover, and
#: the set migration 0117 dropped from ``vulnerability_findings``
#: (``DROPPED_COLUMNS`` there, held equal by a test). The view still gives
#: each under this name; ``tests/unit/test_judgment_read_sites.py`` holds that
#: nothing refers to one of them on ``VulnerabilityFinding``.
MOVED_SNAPSHOT_COLUMNS: tuple[str, ...] = (
    *VERDICT_COLUMNS,
    *ASSIGNMENT_COLUMNS,
    *TICKET_CHECK_COLUMNS,
    "first_detected_at",
)
#: The identity row column each moved snapshot column reads.
#: The person's status is ``verdict_status`` (``status`` is the lifecycle),
#: the person's date is ``committed_due_on`` (``due_on`` is the SLA's).
FINDING_COLUMN_OF: dict[str, str] = {
    **{name: name for name in MOVED_SNAPSHOT_COLUMNS},
    "status": "verdict_status",
    "due_on": "committed_due_on",
}

# ---------------------------------------------------------------------------
# Which call site reads in which mode (plan 4.0)
# ---------------------------------------------------------------------------

#: The read modes each recorded call site uses, or will use once it reads
#: through this module (units 2b-05a to 2b-10a). A site that only writes, or
#: whose read goes away instead (the rescan inheritance), has none.
#: ``tests/unit/test_judgment_read_sites.py`` holds this table equal to the
#: ``read_modes`` of ``judgment_read_sites.json`` for a site still to move,
#: and to the modes of its view calls for a site that moved.
SITE_READ_MODES: dict[str, frozenset[str]] = {
    # The build gate, PR comment and SARIF filter answer for one scan.
    "api/v1/policy_gate.py": frozenset({VERDICT_READ_SCAN_PINNED}),
    "services/policy_gate.py": frozenset({VERDICT_READ_SCAN_PINNED}),
    # Scan to scan comparison and trends treat a scan as a fixed snapshot.
    "services/project_diff_service.py": frozenset({VERDICT_READ_SCAN_PINNED}),
    "services/dashboard_trends_service.py": frozenset({VERDICT_READ_SCAN_PINNED}),
    # Exports of a named scan.
    "services/sbom_export.py": frozenset({VERDICT_READ_SCAN_PINNED}),
    "services/vex_export.py": frozenset({VERDICT_READ_SCAN_PINNED}),
    # The self-scan run record keeps the counts of that scan.
    "services/security_check_self_scan.py": frozenset({VERDICT_READ_SCAN_PINNED}),
    # The action queue's gate-blocked bucket lists the builds the gate blocks,
    # so it reads as the gate does; its KEV deadline bucket is work owed now.
    "services/action_queue_service.py": frozenset(
        {VERDICT_READ_SCAN_PINNED, VERDICT_READ_CURRENT}
    ),
    # Questions about the project now.
    "services/inventory_service.py": frozenset({VERDICT_READ_CURRENT}),
    "services/iso18974_evidence_service.py": frozenset({VERDICT_READ_CURRENT}),
    "services/metrics_service.py": frozenset({VERDICT_READ_CURRENT}),
    "services/remediation_service.py": frozenset({VERDICT_READ_CURRENT}),
    "services/search_results_service.py": frozenset({VERDICT_READ_CURRENT}),
    # Upgrade clusters: the work now, or a pinned past scan as the gate reads it.
    "services/upgrade_cluster_service.py": frozenset(
        {VERDICT_READ_CURRENT, VERDICT_READ_SCAN_PINNED}
    ),
    "tasks/vuln_sla_sweep.py": frozenset({VERDICT_READ_CURRENT}),
    # VEX import plans each move from the value the write checks it from.
    "services/vex_import.py": frozenset({VERDICT_READ_SCAN_PINNED}),
    # The triage API: the current scan's list and detail read the lifecycle,
    # a past scan's list and CSV the person's verdict.
    "services/vulnerability_service.py": frozenset(
        {VERDICT_READ_SCAN_PINNED, VERDICT_READ_CURRENT}
    ),
    # The ticket check reads the finding's ticket as it is now.
    "services/ticket_status_service.py": frozenset({VERDICT_READ_CURRENT}),
}


def _check_mode(mode: str) -> None:
    if mode not in VERDICT_READ_MODES:
        raise ValueError(f"read mode must be one of {VERDICT_READ_MODES}, not {mode!r}")


def _check_gate(check_type: str) -> None:
    if check_type not in PACKAGE_CHECK_TYPES:
        raise ValueError(
            f"the SCA verdict exists for the package gates {PACKAGE_CHECK_TYPES}, "
            f"not {check_type!r}"
        )


# ---------------------------------------------------------------------------
# Read side
# ---------------------------------------------------------------------------

_STATUS_TYPE = F.__table__.c.verdict_status.type


def _new_status() -> ColumnElement[Any]:
    return cast(literal(INITIAL_STATUS), _STATUS_TYPE)


def scan_gate(scan_kind: Any) -> ColumnElement[Any]:
    """The gate of a scan kind: :data:`CHECK_TYPE_BY_SCAN_KIND` as a ``CASE``
    (NULL for a kind it does not name).

    The same mapping as the database's ``security_check_type_of_scan_kind``
    (migration 0110), which the link triggers use; a contract test holds the
    two equal. The reads do not call the function: it carries a ``SET
    search_path``, which keeps PostgreSQL from inlining it, so a join on it
    calls it once per row (about three times the cost of a read over 200
    scans, measured for unit 2b-05a).
    """
    kind = cast(scan_kind, Text)
    return case(
        *((kind == name, literal(gate)) for name, gate in CHECK_TYPE_BY_SCAN_KIND.items())
    )


#: The analysis columns that explain a person's ``fixed``.
_FIXED_ANALYSIS = frozenset(set(VERDICT_COLUMNS) - {"status"})


def verdict_select(mode: ReadMode) -> Select[Any]:
    """The statement behind :func:`verdict_view`, for a caller that wants to
    add its own ``WHERE`` before making it a subquery."""
    _check_mode(mode)
    gate = scan_gate(Scan.kind)

    new = _new_status()
    #: A person's ``fixed`` read as ``new`` on a scan that is not a baseline
    #: scan (module docstring): its analysis is the reason for ``fixed`` and
    #: does not go out with ``new`` (an export would state a fix beside an
    #: open finding), so it reads NULL there too.
    overridden: ColumnElement[bool] | None = None
    if mode == VERDICT_READ_SCAN_PINNED:
        baseline = baseline_scan_condition(
            kind=Scan.kind,
            metadata=Scan.scan_metadata,
            scan_ref=Scan.ref,
            default_branch=Project.default_branch,
            pins=Scan,
        )
        overridden = and_(F.verdict_status == RESOLVED_STATUS, not_(baseline))

    def pick(name: str) -> ColumnElement[Any]:
        on_identity: ColumnElement[Any] = getattr(F, FINDING_COLUMN_OF[name])
        if name == "first_detected_at":
            # The cutover wrote the earliest detection of the scan rows; a
            # finding the link made since (a new pair, a new package) has its
            # first sighting instead, which a rescan keeps, so its SCA
            # deadline does not restart with each scan row (stage 2b-17).
            on_identity = func.coalesce(F.first_detected_at, F.first_seen_at)
        if overridden is not None and name in _FIXED_ANALYSIS:
            on_identity = case((overridden, null()), else_=on_identity)
        return on_identity

    no_count = cast(null(), Integer)
    if overridden is not None:
        on_finding: ColumnElement[Any] = case(
            (overridden, new),
            else_=func.coalesce(F.verdict_status, new),
        )
        resolved_at: ColumnElement[Any] = cast(null(), DateTime(timezone=True))
        # The lifecycle is never seen pinned to a scan (module docstring).
        person: ColumnElement[Any] = on_finding
        reopened: ColumnElement[Any] = no_count
        sla_due: ColumnElement[Any] = cast(null(), Date)
    else:
        on_finding = func.coalesce(F.status, F.verdict_status, new)
        resolved_at = F.__table__.c.resolved_at
        person = func.coalesce(F.verdict_status, new)
        reopened = F.__table__.c.reopened_count
        sla_due = F.__table__.c.due_on
    status = on_finding

    statement = (
        select(
            VF.id.label("vulnerability_finding_id"),
            VF.scan_id.label("scan_id"),
            # Every pair reads the finding layer since the contract (2b-17);
            # kept for the API's ``verdict_cut_over`` field.
            true().label("cut_over"),
            F.id.label("security_finding_id"),
            status.label("status"),
            resolved_at.label("resolved_at"),
            # Unit 2b-14. A person's verdict beside the lifecycle ``status``:
            # they differ on a row the default branch resolved while a
            # person's verdict says otherwise. Equal to ``status`` pinned to
            # a scan.
            person.label("verdict_status"),
            # How often the finding came back (``current`` on a cut-over
            # pair only, else NULL).
            reopened.label("reopened_count"),
            # The identity row's SLA deadline, the last day the finding
            # sweep alerts on (D2b-19; ``current`` on a cut-over pair only,
            # else NULL: the reader computes the snapshot deadline).
            sla_due.label("sla_due_on"),
            # The SCA API's ``If-Match`` token (its ``updated_at`` field):
            # when the identity row's person-owned columns last changed
            # (2b-10e). The identity row's ``updated_at`` also moves on a scan
            # save and a ticket check, which must not fail an open drawer's
            # save. A row the link has not reached yet (its link task still
            # retrying) has no identity row: its own ``updated_at`` keeps the
            # field a time, and a write to it is refused as unlinked.
            func.coalesce(F.verdict_changed_at, VF.updated_at).label("verdict_token"),
            *(pick(name).label(name) for name in MOVED_SNAPSHOT_COLUMNS if name != "status"),
        )
        .select_from(VF)
        .join(Scan, Scan.id == VF.scan_id)
        # The project and gate conditions repeat what the link triggers hold,
        # so a link that broke them could still not read another project.
        .outerjoin(
            F,
            and_(
                F.id == VF.security_finding_id,
                F.project_id == Scan.project_id,
                F.check_type == gate,
            ),
        )
    )
    if mode == VERDICT_READ_SCAN_PINNED:
        # The project's default branch, for the baseline scan rule above.
        statement = statement.join(Project, Project.id == Scan.project_id)
    return statement


def verdict_view(mode: ReadMode, *, name: str | None = None) -> Subquery:
    """One row per snapshot row: ``vulnerability_finding_id``, ``scan_id``,
    ``cut_over``, ``security_finding_id`` (the identity row, cut-over pairs
    only), ``status`` (never NULL), ``resolved_at`` (NULL in ``scan_pinned``
    mode and on pairs not cut over), ``verdict_status`` (a person's verdict,
    never NULL), ``reopened_count`` and ``sla_due_on`` (the identity row's
    recurrence count and SLA deadline, ``current`` mode on cut-over pairs
    only), ``verdict_token`` (the ``If-Match`` token, module docstring) and
    every other
    column of
    :data:`MOVED_SNAPSHOT_COLUMNS` under its snapshot name.

    Join it on ``view.c.vulnerability_finding_id == VulnerabilityFinding.id``.
    """
    return verdict_select(mode).subquery(name or f"sca_verdict_{mode}")


def open_statuses(check_type: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The gate's open set split in two: statuses open as such, and statuses
    open only while the finding has no resolution time."""
    _check_gate(check_type)
    statuses = SLA_OPEN_STATUSES_BY_GATE[check_type]
    always = tuple(s for s in statuses if s not in OPEN_WHILE_UNRESOLVED_STATUSES)
    while_unresolved = tuple(s for s in statuses if s in OPEN_WHILE_UNRESOLVED_STATUSES)
    return always, while_unresolved


def open_condition(view: Subquery, check_type: str) -> ColumnElement[bool]:
    """The row of ``view`` is open for ``check_type``. Never NULL: the view's
    ``status`` never is, and ``resolved_at`` is only tested with ``IS NULL``."""
    always, while_unresolved = open_statuses(check_type)
    condition: ColumnElement[bool] = view.c.status.in_(always)
    if while_unresolved:
        condition = or_(
            condition,
            and_(view.c.status.in_(while_unresolved), view.c.resolved_at.is_(None)),
        )
    return condition


def package_open_condition(view: Subquery) -> ColumnElement[bool]:
    """:func:`open_condition` for a snapshot row of any package gate.

    A reader that spans scan kinds (a portfolio count, a list over several
    scans) has a source or SBOM scan's rows (``sca``) next to a container
    scan's (``container``) in one statement. The two gates share one open
    set, so one condition answers for both; if they ever differ this raises
    rather than counting one gate by the other's rule, and the reader has to
    branch on :func:`scan_gate`.
    """
    sets = {SLA_OPEN_STATUSES_BY_GATE[gate] for gate in PACKAGE_CHECK_TYPES}
    if len(sets) != 1:
        raise ValueError(
            f"the package gates {PACKAGE_CHECK_TYPES} no longer share one open set; "
            "branch on scan_gate() instead"
        )
    return open_condition(view, PACKAGE_CHECK_TYPES[0])


def closed_condition(view: Subquery, check_type: str) -> ColumnElement[bool]:
    """The negation of :func:`open_condition`. Safe as a plain ``NOT``
    because the open condition is never NULL."""
    return not_(open_condition(view, check_type))


def status_not_in(status: ColumnElement[Any], statuses: Sequence[str]) -> ColumnElement[bool]:
    """``status NOT IN (statuses)`` that keeps a NULL status, read as ``new``.

    For a caller that compares a status column it did not get from
    :func:`verdict_view` (whose status is never NULL): a plain ``NOT IN``
    drops a NULL row, which is how an unlinked row would silently leave a
    gate count.

    For a ``vuln_finding_status`` enum column only (the snapshot's ``status``,
    the identity row's ``status`` and ``verdict_status``): the NULL is
    replaced by ``'new'`` cast to that enum.
    """
    return func.coalesce(status, _new_status()).not_in(list(statuses))


def is_open(check_type: str, status: str | None, resolved_at: object) -> bool:
    """:func:`open_condition` for one loaded row. A NULL status reads ``new``."""
    always, while_unresolved = open_statuses(check_type)
    effective = INITIAL_STATUS if status is None else status
    return effective in always or (effective in while_unresolved and resolved_at is None)


# ---------------------------------------------------------------------------
# Write side
# ---------------------------------------------------------------------------

#: The layer a write changes: the identity row, always since the contract
#: (2b-17). Kept in the audit rows' ``layer`` field, which older rows carry
#: as ``snapshot``.
Layer = Literal["finding"]
LAYER_FINDING: Layer = "finding"

#: ``diff.reason`` of the audit rows this module writes.
AUDIT_REASON = "sca_verdict"

#: ``lock_not_available`` and ``deadlock_detected``: both answer 503.
_BUSY_SQLSTATES = frozenset({"55P03", "40P01"})


class VerdictWriteRefused(Exception):
    """Base class of the refusals. Nothing was written; the caller ends the
    transaction (the judgment lock is held until then)."""


class VerdictSubjectNotFound(VerdictWriteRefused):
    """A snapshot row is not in the pair (another project, another gate, or
    gone). Callers answer 404, as for a row that does not exist."""


class VerdictUnlinked(VerdictWriteRefused):
    """A snapshot row has no identity row of its pair. The scan save links
    every row it writes, so this is a broken invariant (or a save whose link
    has not committed yet), refused: there is no other place to write."""


class VerdictChanged(VerdictWriteRefused):
    """The verdict is not the one the caller read (``expected``)."""

    def __init__(self, snapshot_id: uuid.UUID, current: str, expected: str) -> None:
        super().__init__(f"the verdict is {current!r}, not {expected!r}")
        self.snapshot_id = snapshot_id
        self.current = current
        self.expected = expected


class VerdictTransitionInvalid(VerdictWriteRefused):
    """The SCA transition matrix does not allow the move."""

    def __init__(self, current: str, target: str, allowed_to: Iterable[str]) -> None:
        super().__init__(f"cannot transition {current!r} to {target!r}")
        self.current = current
        self.target = target
        self.allowed_to = sorted(allowed_to)


#: ``check(current, target)`` raises to refuse a move. Called under the lock
#: with the current value of the layer being written, once per distinct row,
#: only when ``current != target``.
TransitionCheck = Callable[[str, str], None]


def assert_matrix(current: str, target: str) -> None:
    """The SCA status workflow (``services.vulnerability_service.
    STATUS_TRANSITIONS``), imported here so that module can import this one."""
    from services.vulnerability_service import STATUS_TRANSITIONS

    allowed = STATUS_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise VerdictTransitionInvalid(current, target, allowed)


@dataclass(frozen=True)
class VexProvenance:
    """Where a VEX-imported verdict came from. Written with the verdict when
    given; a person's own transition leaves both columns as they are."""

    analysis_source: str | None
    vex_origin: dict[str, Any] | None


@dataclass(frozen=True)
class VerdictChange:
    """One verdict, applied to every snapshot row of a write."""

    target: str
    analyst_id: uuid.UUID
    justification: str | None = None
    vex: VexProvenance | None = None
    #: The verdict the caller read; a row whose verdict is another is refused
    #: (:class:`VerdictChanged`). Compared with the current value of the layer
    #: being written (``coalesce(verdict_status, 'new')`` on a cut-over pair).
    expected: str | None = None
    #: Who made the request, when it is not the analyst: the decider of a
    #: two-person approval applies the asker's verdict (unit 2b-08c). The
    #: audit row's ``actor_user_id``; defaults to ``analyst_id``.
    actor_id: uuid.UUID | None = None
    #: The approval the change carries out, recorded in the audit row.
    approval_id: uuid.UUID | None = None
    #: Who confirmed the change on the approval path, recorded in the audit row.
    confirmed_by: uuid.UUID | None = None

    @property
    def actor(self) -> uuid.UUID:
        return self.actor_id if self.actor_id is not None else self.analyst_id

    def audit_context(self) -> dict[str, Any]:
        """The approval fields of the audit row, when there are any."""
        context: dict[str, Any] = {}
        if self.approval_id is not None:
            context["approval_id"] = self.approval_id
        if self.confirmed_by is not None:
            context["confirmed_by"] = self.confirmed_by
        return context


@dataclass(frozen=True)
class VerdictWritten:
    """What happened to one subject of a write."""

    #: The snapshot row asked for; None for an identity row asked for by id.
    snapshot_id: uuid.UUID | None
    layer: Layer
    #: The row written: the snapshot row, or its identity row.
    row_id: uuid.UUID
    previous: str
    current: str
    #: False when the row already had the target (no write, no audit row).
    changed: bool
    #: The lifecycle ``status`` moved too (identity rows only).
    lifecycle_written: bool


def _is_busy(exc: DBAPIError) -> bool:
    return getattr(getattr(exc, "orig", None), "sqlstate", None) in _BUSY_SQLSTATES


def _json(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _json(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_json(v) for v in value]
    return value


def _audit_row(
    *,
    table: str,
    row_id: uuid.UUID,
    actor_id: uuid.UUID,
    group_id: uuid.UUID,
    changed: dict[str, Any],
    previous: dict[str, Any],
    context: dict[str, Any],
) -> dict[str, Any]:
    ctx = get_audit_context()
    diff = {
        **mask_sensitive_columns(changed),
        "reason": AUDIT_REASON,
        **context,
        "previous": mask_sensitive_columns(previous),
    }
    return {
        "id": uuid.uuid4(),
        "actor_user_id": actor_id,
        "group_id": group_id,
        "action": "update",
        "target_table": table,
        "target_id": str(row_id),
        "request_id": ctx.get("request_id"),
        "ip": ctx.get("ip"),
        "user_agent": ctx.get("user_agent"),
        "diff": _json(diff),
    }


def _verdict_values(change: VerdictChange, now: datetime) -> dict[str, Any]:
    """The verdict columns a change writes, by snapshot name. ``status`` and
    ``analysis_state`` move together, as the SCA API has always written them
    (the CycloneDX ``analysis.state`` mirrors the status)."""
    values: dict[str, Any] = {
        "status": change.target,
        "analysis_state": change.target,
        "analyst_user_id": change.analyst_id,
        "analyzed_at": now,
    }
    if change.justification is not None:
        values["analysis_justification"] = change.justification
    if change.vex is not None:
        values["analysis_source"] = change.vex.analysis_source
        values["vex_origin"] = change.vex.vex_origin
    return values


def lifecycle_resolution(target: str, now: datetime) -> dict[str, Any]:
    """The resolution columns a person's move of a tracked identity row
    writes with its lifecycle status: resolved now for ``fixed``, cleared for
    an open status, untouched for a status a person closed. The non-secret
    case of :func:`services.security_finding_transition.resolution_after`,
    which a test holds this to; written per batch, not per row."""
    if target == RESOLVED_STATUS:
        return {"resolved_at": now, "resolution_context": None}
    if target in AUTO_RESOLVABLE_STATUSES:
        return {"resolved_at": None, "resolution_context": None}
    return {}


def is_auto_resolved(status: str | None, verdict_status: str | None) -> bool:
    """The lifecycle resolved the row and no person chose ``fixed``."""
    return status == RESOLVED_STATUS and verdict_status != RESOLVED_STATUS


#: Identity row columns that hold a judgment (unit 2b-03): the moved verdict,
#: assignment and ticket columns under their identity names, and the
#: lifecycle a stage 2a judgment or a person writes. An identity row with all
#: of them empty, ``reopened_count`` 0 and no decision record naming it holds
#: nothing but observations, and the fingerprint recompute may fold it into
#: another row. The applied exception is the recompute's own check
#: (:mod:`services.sca_identity_backfill`): only listed modules read it.
IDENTITY_JUDGMENT_COLUMNS: tuple[str, ...] = (
    *dict.fromkeys(FINDING_COLUMN_OF[name] for name in MOVED_SNAPSHOT_COLUMNS),
    "status",
    "due_on",
    "sla_started_at",
    "resolved_at",
    "resolution_context",
    "revocation_confirmed_at",
    "revocation_confirmed_by_user_id",
    "revocation_note",
    "sla_paused_on",
    "sla_paused_until",
    "source_switched_at",
)


def carries_judgment(finding: Any = F) -> ColumnElement[bool]:
    """True for an identity row with a verdict, an assignment or a lifecycle
    (:data:`IDENTITY_JUDGMENT_COLUMNS`). ``finding`` may be an alias."""
    held = [getattr(finding, name).is_not(None) for name in IDENTITY_JUDGMENT_COLUMNS]
    return or_(*held, finding.reopened_count > 0, finding.sla_paused_days > 0)


#: The moved columns besides the verdict: who fixes it and by when, the
#: ticket, and the last ticket check. Written by :meth:`LockedPair.write_ownership`.
OWNERSHIP_COLUMNS: tuple[str, ...] = (*ASSIGNMENT_COLUMNS, *TICKET_CHECK_COLUMNS)


@dataclass(frozen=True)
class LockedRow:
    """One subject of a write, as read under the pair's judgment lock.

    On a pair not cut over it is the snapshot row; on a cut-over pair it is
    the identity row the snapshot row links to (one per snapshot row asked
    for, so two snapshot rows of one identity give two of these with the same
    ``row_id``), or an identity row asked for by its own id.
    """

    #: The snapshot row asked for; None for an identity row asked for by id.
    snapshot_id: uuid.UUID | None
    layer: Layer
    #: The row a write changes: the snapshot row or the identity row.
    row_id: uuid.UUID
    #: The verdict a transition is checked from: the snapshot's ``status``,
    #: or ``coalesce(verdict_status, 'new')`` of the identity row (D2b-23).
    current: str
    #: The identity row's lifecycle ``status`` (NULL outside the workflow);
    #: the snapshot's ``status`` on the snapshot layer.
    status: str | None
    #: The identity row's ``verdict_status``; None on the snapshot layer.
    verdict_status: str | None
    #: The ``If-Match`` token of the row a write changes, as the view's
    #: ``verdict_token``: the snapshot row's ``updated_at``, or the identity
    #: row's ``verdict_changed_at``.
    token: datetime | None
    #: :data:`OWNERSHIP_COLUMNS` by their snapshot names. ``due_on`` is the
    #: date a person committed to on both layers (``committed_due_on`` on the
    #: identity row).
    ownership: dict[str, Any]
    #: The identity row's ``resolved_at``: with ``status``, whether it was
    #: open before a write (the finding episode record, unit 5-01a).
    resolved_at: datetime | None = None


class LockedPair:
    """A pair ``(project, gate)`` held under its judgment lock, with its state
    as read under the lock. Made by :func:`locked_pair`; valid until the
    caller's transaction ends.

    The caller loads its subjects (:meth:`load`, :meth:`load_findings`),
    checks whatever its route answers (the matrix, a grade, an
    ``If-Match``, an approval), and writes (:meth:`write`,
    :meth:`write_ownership`). Every row it writes was read ``FOR UPDATE``
    here, after the lock, so a check made between the two holds for the write.
    """

    def __init__(
        self,
        session: AsyncSession,
        *,
        project_id: uuid.UUID,
        check_type: str,
        group_id: uuid.UUID,
        archived_at: datetime | None,
        now: datetime,
    ) -> None:
        self.session = session
        self.project_id = project_id
        self.check_type = check_type
        #: The project's group and archive time as they are under the lock
        #: (the project row is read ``FOR SHARE``, so a move or an archive
        #: waits for this transaction).
        self.group_id = group_id
        self.archived_at = archived_at
        self.now = now
        self.layer: Layer = LAYER_FINDING

    async def load(self, snapshot_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, LockedRow]:
        """The subjects of ``snapshot_ids``, locked, keyed by snapshot id.

        A snapshot row that is not in the pair (another project, another gate,
        gone) is left out: the caller answers 404 for it, as for a row that
        does not exist. On a cut-over pair a snapshot row without an identity
        row of the pair raises :class:`VerdictUnlinked`.
        """
        ids = sorted(set(snapshot_ids))
        if not ids:
            return {}
        snapshots = (
            await self.session.execute(_snapshot_rows(self.project_id, self.check_type, ids))
        ).all()
        for snap in snapshots:
            if snap.security_finding_id is None:
                raise VerdictUnlinked(f"scan finding {snap.id} has no finding of its pair")
        finding_ids = sorted({snap.security_finding_id for snap in snapshots})
        findings = await self._lock_findings(finding_ids)
        if set(findings) != set(finding_ids):
            raise VerdictUnlinked("a scan finding links to a finding outside its pair")
        return {
            snap.id: replace(findings[snap.security_finding_id], snapshot_id=snap.id)
            for snap in snapshots
        }

    async def load_findings(self, finding_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, LockedRow]:
        """Identity rows of the pair by their own ids, locked. A row not in
        the pair is left out."""
        return await self._lock_findings(sorted(set(finding_ids)))

    async def _lock_findings(self, finding_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, LockedRow]:
        if not finding_ids:
            return {}
        found = (
            await self.session.execute(
                select(
                    F.id,
                    F.status,
                    F.resolved_at,
                    F.verdict_status,
                    F.verdict_changed_at,
                    *(
                        getattr(F, FINDING_COLUMN_OF[name]).label(name)
                        for name in OWNERSHIP_COLUMNS
                    ),
                )
                .where(
                    F.id.in_(list(finding_ids)),
                    F.project_id == self.project_id,
                    F.check_type == self.check_type,
                )
                .order_by(F.id)
                .with_for_update()
            )
        ).all()
        return {
            row.id: LockedRow(
                snapshot_id=None,
                layer=LAYER_FINDING,
                row_id=row.id,
                current=current_verdict(row.verdict_status),
                status=row.status,
                verdict_status=row.verdict_status,
                token=row.verdict_changed_at,
                ownership={name: getattr(row, name) for name in OWNERSHIP_COLUMNS},
                resolved_at=row.resolved_at,
            )
            for row in found
        }

    async def write(
        self, rows: Sequence[LockedRow], change: VerdictChange
    ) -> list[VerdictWritten]:
        """Write ``change`` to ``rows`` (from :meth:`load` or
        :meth:`load_findings`, checked by the caller), one result per row in
        the order given. A row already at the target is not written and has
        no audit row. The rows' layer must be the pair's."""
        if change.target not in FINDING_STATUS_VALUES:
            raise ValueError(f"unknown status {change.target!r}")
        if any(row.layer != self.layer for row in rows):
            raise ValueError("a row of the other layer")
        if not rows:
            return []
        return await self._write_findings(rows, change)

    async def _write_findings(
        self, rows: Sequence[LockedRow], change: VerdictChange
    ) -> list[VerdictWritten]:
        findings: dict[uuid.UUID, LockedRow] = {}
        snapshot_ids_of: dict[uuid.UUID, list[uuid.UUID]] = {}
        for row in rows:
            findings.setdefault(row.row_id, row)
            ids = snapshot_ids_of.setdefault(row.row_id, [])
            if row.snapshot_id is not None and row.snapshot_id not in ids:
                ids.append(row.snapshot_id)
        moving = [row for row in findings.values() if row.current != change.target]
        with_lifecycle = {
            row.row_id
            for row in moving
            if row.status is not None and not is_auto_resolved(row.status, row.verdict_status)
        }
        values = {FINDING_COLUMN_OF[k]: v for k, v in _verdict_values(change, self.now).items()}
        lifecycle = {"status": change.target, **lifecycle_resolution(change.target, self.now)}

        for group, extra in (
            ([r.row_id for r in moving if r.row_id in with_lifecycle], lifecycle),
            ([r.row_id for r in moving if r.row_id not in with_lifecycle], {}),
        ):
            if not group:
                continue
            result = await self.session.execute(
                update(F)
                .where(
                    F.id.in_(group),
                    F.project_id == self.project_id,
                    F.check_type == self.check_type,
                )
                .values(
                    **values,
                    **extra,
                    updated_at=self.now,
                    verdict_changed_at=verdict_token_bump(self.now),
                )
                .execution_options(synchronize_session=False)
            )
            if result.rowcount != len(group):
                raise RuntimeError("a locked finding changed under the judgment lock")
        # Stage 5-01a: the episode record of the rows whose lifecycle moved,
        # in this transaction.
        from services.finding_episodes import SOURCE_PERSON, EpisodeEvent, record_episodes
        from services.security_finding_sla import is_open as sla_is_open

        check_type, now = self.check_type, self.now
        await self.session.run_sync(
            record_episodes,
            [
                EpisodeEvent(
                    finding_id=row.row_id,
                    was_open=sla_is_open(check_type, row.status, row.resolved_at),
                    source=SOURCE_PERSON,
                    at=now,
                )
                for row in moving
                if row.row_id in with_lifecycle
            ],
        )

        audit = [
            _audit_row(
                table=F.__tablename__,
                row_id=row.row_id,
                actor_id=change.actor,
                group_id=self.group_id,
                changed={**values, **(lifecycle if row.row_id in with_lifecycle else {})},
                previous={"verdict_status": row.verdict_status, "status": row.status},
                context={
                    "layer": LAYER_FINDING,
                    "snapshot_ids": [str(i) for i in snapshot_ids_of[row.row_id]],
                    "lifecycle_written": row.row_id in with_lifecycle,
                    **change.audit_context(),
                },
            )
            for row in moving
        ]
        if audit:
            await self.session.execute(insert(AuditLog), audit)
        if moving:
            # Stage 3-06: a verdict is no priority input, but the rows it
            # reopens or closes get their stored value now if they had none.
            from services.finding_priority_store import recompute_in_transaction

            project_id, check_type = self.project_id, self.check_type
            moved = sorted(row.row_id for row in moving)
            await self.session.run_sync(
                lambda sync: recompute_in_transaction(
                    sync, project_id, check_type, finding_ids=moved, cause="verdict_write"
                )
            )
            # Stage 4 (4-13): a verdict moves what the SCA gate counts.
            from services.gate_verdict_triggers import request_reevaluation_after_commit

            request_reevaluation_after_commit(self.session, [project_id], cause="verdict_write")
        return [
            VerdictWritten(
                snapshot_id=row.snapshot_id,
                layer=LAYER_FINDING,
                row_id=row.row_id,
                previous=row.current,
                current=change.target,
                changed=row.current != change.target,
                lifecycle_written=row.row_id in with_lifecycle,
            )
            for row in rows
        ]

    async def write_ownership(
        self,
        rows: Sequence[LockedRow],
        values: dict[str, Any],
        *,
        actor_id: uuid.UUID,
        reason: str,
        touch: bool = True,
    ) -> list[uuid.UUID]:
        """Write ``values`` (:data:`OWNERSHIP_COLUMNS` by snapshot name: the
        assignee, the person's date, the ticket, the last ticket check) to
        ``rows``, and one audit row for each row whose values change. Returns
        the ids of the rows that changed.

        On a cut-over pair a new ``ticket_url`` or ``ticket_key`` also clears
        the last ticket check, which was about the old ticket (the stage 2a
        rule). ``touch`` marks a person's change, which moves the ``If-Match``
        token: it stamps the snapshot row's ``updated_at`` as the SCA
        assignment always has, and the ``verdict_changed_at`` of each
        identity row whose values change (:func:`verdict_token_bump`). The
        ticket check passes ``touch=False``: it is the tracker's answer, not a
        person's change, and must not fail an open drawer's save.
        """
        unknown = set(values) - set(OWNERSHIP_COLUMNS)
        if unknown:
            raise ValueError(f"not an ownership column: {sorted(unknown)}")
        if any(row.layer != self.layer for row in rows):
            raise ValueError("a row of the other layer")
        distinct = list({row.row_id: row for row in rows}.values())
        if not distinct or not values:
            return []
        written = dict(values)
        if {"ticket_url", "ticket_key"} & {
            k for k in values if any(row.ownership[k] != values[k] for row in distinct)
        }:
            written.update({name: None for name in TICKET_CHECK_COLUMNS if name not in values})
        ids = [row.row_id for row in distinct]
        audit, changed_ids = _ownership_audit(
            distinct,
            written,
            actor_id=actor_id,
            group_id=self.group_id,
            reason=reason,
        )
        stmt = (
            update(F)
            .where(
                F.id.in_(ids),
                F.project_id == self.project_id,
                F.check_type == self.check_type,
            )
            .values(_identity_names(written))
        )
        if touch and changed_ids:
            stmt = stmt.values(
                verdict_changed_at=case(
                    (F.id.in_(changed_ids), verdict_token_bump(self.now)),
                    else_=F.verdict_changed_at,
                )
            )
        result = await self.session.execute(stmt.execution_options(synchronize_session=False))
        if result.rowcount != len(ids):
            raise RuntimeError("a locked row changed under the judgment lock")
        if audit:
            await self.session.execute(insert(AuditLog), audit)
        # "due_on" here is the snapshot name of committed_due_on (the
        # person's day); the refresh then derives the due_on column itself.
        if "due_on" in written:
            await self._refresh_deadlines(
                [row.row_id for row in distinct if row.ownership["due_on"] != written["due_on"]]
            )
        return changed_ids

    async def _refresh_deadlines(self, finding_ids: Sequence[uuid.UUID]) -> None:
        """Derive the SLA deadline of the rows whose committed day changed,
        in this transaction and under the lock already held (stage 3, unit
        3-01), so the PATCH response and the next read show the deadline the
        person's day brings forward instead of waiting for the hourly beat.

        The rules are :func:`services.security_finding_sla.refresh_pair`'s,
        narrowed to these rows; an untracked, secondary or paused row gets no
        deadline from it, as before. The refresh writes derived columns only,
        so it moves no token and writes no audit row. A pause it finds ended
        is logged as the other refresh callers log it.
        """
        if not finding_ids:
            return
        from services.security_finding_sla import log_pause_ends, refresh_pair

        today = self.now.astimezone(UTC).date()
        project_id, check_type = self.project_id, self.check_type
        ids = sorted(set(finding_ids))
        changes = await self.session.run_sync(
            lambda sync: refresh_pair(
                sync, project_id, check_type, today=today, finding_ids=ids
            )
        )
        log_pause_ends(changes, cause="committed_due_change")


def _ownership_audit(
    rows: Sequence[LockedRow],
    written: dict[str, Any],
    *,
    actor_id: uuid.UUID,
    group_id: uuid.UUID,
    reason: str,
) -> tuple[list[dict[str, Any]], list[uuid.UUID]]:
    """The audit rows of an ownership write (one per row whose values
    change) and the ids of those rows. Column names are the written layer's."""
    table = F.__tablename__
    audit: list[dict[str, Any]] = []
    changed_ids: list[uuid.UUID] = []
    for row in rows:
        changed = {k: v for k, v in written.items() if row.ownership[k] != v}
        if not changed:
            continue
        changed_ids.append(row.row_id)
        previous = {k: row.ownership[k] for k in changed}
        audit.append(
            _audit_row(
                table=table,
                row_id=row.row_id,
                actor_id=actor_id,
                group_id=group_id,
                changed=_identity_names(changed),
                previous=_identity_names(previous),
                context={
                    "layer": LAYER_FINDING,
                    "ownership": reason,
                },
            )
        )
    return audit, changed_ids


def _identity_names(values: dict[str, Any]) -> dict[str, Any]:
    """Ownership values under the identity row's column names. Kept out of
    the method that writes them, so the write guard's scan of that method
    sees no comprehension it cannot resolve (an ownership column is never
    ``status`` or ``verdict_status``)."""
    renamed = {}
    for name, value in values.items():
        if name not in OWNERSHIP_COLUMNS:
            raise ValueError(f"not an ownership column: {name!r}")
        renamed[FINDING_COLUMN_OF[name]] = value
    return renamed


@asynccontextmanager
async def locked_pair(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    check_type: str,
    now: datetime | None = None,
) -> AsyncIterator[LockedPair]:
    """Hold the pair's judgment lock and read its state under it.

    The wait is bounded by ``lock_timeout``
    (:func:`core.config.security_finding_api_lock_timeout_seconds`); a wait
    that runs out, or a deadlock, inside the block rolls the session back and
    raises :class:`FindingBusy` (routes answer 503 with ``Retry-After``).
    :class:`VerdictSubjectNotFound` when the project is gone. The caller
    commits; the lock is held until its transaction ends.

    Transaction effects the caller owns:

    * ``lock_timeout`` is set with ``set_config(..., is_local => true)``: it
      lasts until the transaction ends and bounds every lock taken after.
    * :class:`FindingBusy` has already rolled the session back: anything done
      before in the same transaction is gone.
    * A :class:`RuntimeError` (a locked row changed under the lock) may follow
      a partial write: the caller must roll back and must not commit.
    * Exception messages name internal state (statuses, row ids). Routes map
      the refusals to fixed problem details and do not pass ``str(exc)`` on.
    """
    _check_gate(check_type)
    from services.security_check_ingest_service import acquire_judgment_lock_async

    try:
        await acquire_judgment_lock_async(
            session,
            project_id,
            check_type,
            timeout_seconds=security_finding_api_lock_timeout_seconds(),
        )
        state = (
            await session.execute(
                select(Project.group_id, Project.archived_at)
                .where(Project.id == project_id)
                .with_for_update(read=True, of=Project)
            )
        ).one_or_none()
        if state is None:
            raise VerdictSubjectNotFound("project not found")
        group_id, archived_at = state
        yield LockedPair(
            session,
            project_id=project_id,
            check_type=check_type,
            group_id=group_id,
            archived_at=archived_at,
            now=now or datetime.now(tz=UTC),
        )
    except DBAPIError as exc:
        if _is_busy(exc):
            await session.rollback()
            raise FindingBusy() from exc
        raise


async def write_verdicts(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    check_type: str,
    snapshot_ids: Sequence[uuid.UUID],
    change: VerdictChange,
    check: TransitionCheck = assert_matrix,
    now: datetime | None = None,
) -> list[VerdictWritten]:
    """Write ``change`` to the verdict of each snapshot row, on the layer the
    pair's cutover state names, under the pair's judgment lock
    (:func:`locked_pair`, whose transaction notes apply).

    All or nothing: a refusal for one row (:class:`VerdictSubjectNotFound`,
    :class:`VerdictUnlinked`, :class:`VerdictChanged`, whatever ``check``
    raises) writes nothing. The caller commits.

    Statement count does not grow with the rows: the lock (two statements),
    the pair state, the snapshot rows, the identity rows (cut-over pairs), at
    most two updates and one audit insert.
    """
    _check_gate(check_type)
    if change.target not in FINDING_STATUS_VALUES:
        raise ValueError(f"unknown status {change.target!r}")
    ids = sorted(set(snapshot_ids))
    if not ids:
        return []
    async with locked_pair(
        session, project_id=project_id, check_type=check_type, now=now
    ) as pair:
        loaded = await pair.load(ids)
        if set(loaded) != set(ids):
            raise VerdictSubjectNotFound("scan finding not found in this project and gate")
        rows = [loaded[i] for i in ids]
        for row in rows:
            assert_may_move(row, change, check)
        written = await pair.write(rows, change)
    log.info(
        "sca_verdict.written",
        project_id=str(project_id),
        check_type=check_type,
        layer=pair.layer,
        rows=len(written),
        changed=sum(1 for w in written if w.changed),
        target=change.target,
    )
    return written


async def write_held_verdicts(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    check_type: str,
    group_id: uuid.UUID,
    findings: Sequence[Any],
    change: VerdictChange,
    now: datetime,
) -> list[VerdictWritten]:
    """Write ``change`` to identity rows of a cut-over pair for a writer that
    already holds the pair's judgment lock, has read ``findings``
    (``SecurityFinding`` rows of the pair) ``FOR UPDATE`` after it, has read
    ``cutover_at`` under it, and has checked the move from
    :func:`current_verdict` of each row (the stage 2a write service, D2b-23).

    The same columns and audit rows as :meth:`LockedPair.write`: the person's
    verdict always, the lifecycle only on a tracked row that is not
    automatically resolved. The caller commits, and rolls back on a
    :class:`RuntimeError` (a row changed under the lock).
    """
    _check_gate(check_type)
    pair = LockedPair(
        session,
        project_id=project_id,
        check_type=check_type,
        group_id=group_id,
        archived_at=None,
        now=now,
    )
    rows = [
        LockedRow(
            snapshot_id=None,
            layer=LAYER_FINDING,
            row_id=finding.id,
            current=current_verdict(finding.verdict_status),
            status=finding.status,
            verdict_status=finding.verdict_status,
            token=finding.verdict_changed_at,
            ownership={},
            resolved_at=finding.resolved_at,
        )
        for finding in findings
    ]
    for finding in findings:
        if finding.project_id != project_id or finding.check_type != check_type:
            raise ValueError("a finding outside the pair")
    return await pair.write(rows, change)


def current_verdict(verdict_status: str | None) -> str:
    """The value a person's transition of an identity row is checked from:
    ``coalesce(verdict_status, 'new')`` (D2b-23)."""
    return verdict_status or INITIAL_STATUS


def _snapshot_rows(project_id: uuid.UUID, check_type: str, ids: Sequence[uuid.UUID]) -> Any:
    return (
        select(VF.id, VF.security_finding_id)
        .join(Scan, Scan.id == VF.scan_id)
        .where(
            VF.id.in_(list(ids)),
            Scan.project_id == project_id,
            scan_gate(Scan.kind) == check_type,
        )
        .order_by(VF.id)
    )


def assert_may_move(row: LockedRow, change: VerdictChange, check: TransitionCheck) -> None:
    """The two refusals every verdict write shares, from the value read under
    the lock: not the verdict the caller read (``change.expected``), and a
    move ``check`` refuses (not called for a row already at the target)."""
    if change.expected is not None and row.current != change.expected:
        raise VerdictChanged(row.snapshot_id or row.row_id, row.current, change.expected)
    if row.current != change.target:
        check(row.current, change.target)


__all__ = [
    "ASSIGNMENT_COLUMNS",
    "IDENTITY_JUDGMENT_COLUMNS",
    "carries_judgment",
    "AUDIT_REASON",
    "FINDING_COLUMN_OF",
    "LAYER_FINDING",
    "LockedPair",
    "LockedRow",
    "MOVED_SNAPSHOT_COLUMNS",
    "OWNERSHIP_COLUMNS",
    "SITE_READ_MODES",
    "TICKET_CHECK_COLUMNS",
    "VERDICT_COLUMNS",
    "Layer",
    "ReadMode",
    "TransitionCheck",
    "VerdictChange",
    "VerdictChanged",
    "VerdictSubjectNotFound",
    "VerdictTransitionInvalid",
    "VerdictUnlinked",
    "VerdictWriteRefused",
    "VerdictWritten",
    "VexProvenance",
    "assert_matrix",
    "assert_may_move",
    "locked_pair",
    "closed_condition",
    "current_verdict",
    "is_auto_resolved",
    "is_open",
    "lifecycle_resolution",
    "open_condition",
    "open_statuses",
    "package_open_condition",
    "scan_gate",
    "status_not_in",
    "verdict_select",
    "verdict_token_bump",
    "verdict_view",
    "write_held_verdicts",
    "write_verdicts",
]
