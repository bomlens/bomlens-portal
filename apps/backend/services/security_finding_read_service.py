# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Reads of the security findings API (stage 2a, unit 2a-08).

Callers have already authorized the project
(:func:`services.security_check_project_access.authorize_project`); every query
here still filters on ``project_id``, so a finding or run id of another project
finds nothing.

Each read runs a fixed number of statements whatever the page size or the
number of findings, targets, occurrences and observations: the list is one
statement plus one for the baseline key signal and one for the baseline source
of the SCA and container checks, the detail five, the run changes at most four.
``tests/integration/test_security_findings_read_api.py`` and
``tests/integration/test_sca_findings_list.py`` count them.

The SCA and container checks have two sources (contract 10, D1-3): only the
baseline source is listed unless the caller asks for the secondary one
(``include_secondary``), and every finding says which of the two it is. The
rule is by the row (unit 2b-11): once a pair is cut over to the finding layer
with the portal's own scan as its source, the portal's identity rows are this
list's SCA findings and only the rows an upload alone reported are secondary.
A package finding's detail lists the portal scans that saw it
(``observations``: the snapshot rows linked to it).

Nothing here returns a stored value a secret could hide in: ``raw_inputs`` and
``tool_fingerprints`` are never selected, and an occurrence's message is
dropped for a secret finding.
"""

from __future__ import annotations

import base64
import binascii
import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import (
    DateTime,
    Integer,
    Select,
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
    tuple_,
    union_all,
    values,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnElement

from core.config import group_cascade_enabled, priority_storage_enabled, services_enabled
from core.security import CurrentUser
from models import (
    ComponentVersion,
    FindingException,
    Project,
    ProjectSecurityCheckBaselineKey,
    Scan,
    SecurityCheckResult,
    SecurityCheckRule,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingTarget,
    User,
    VulnerabilityFinding,
)
from models.auth import Group
from models.scan import VULN_SEVERITY_VALUES
from models.security_check_vocab import BASELINE_SOURCE_CHECK_TYPES, CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    EXCEPTION_ACTIVE_STATUS,
    OBSERVED_BY_PORTAL,
    PACKAGE_CHECK_TYPES,
)
from schemas.security_finding_read import (
    BaselineSourceSummary,
    FindingChangeItem,
    FindingOccurrence,
    FindingScanObservation,
    FindingUnitState,
    RunFindingChanges,
    SecurityFindingDetail,
    SecurityFindingItem,
    SecurityFindingPage,
)
from services import finding_priority_read as priority_read
from services import security_finding_sla as sla_service
from services.due_date import DUE_SOURCE_MANUAL, DUE_SOURCE_SLA, security_finding_overdue
from services.finding_exception_rules import effective_status, sql_regex
from services.group_inheritance import inherited_path
from services.sca_verdict import current_verdict
from services.scan_service import normalize_ref
from services.security_check_baseline_source import (
    GateSource,
    gate_sources,
    portal_observation_condition,
    row_secondary_condition,
)
from services.security_check_project_errors import (
    FindingNotInProject,
    InvalidCursor,
    InvalidRef,
    RunNotInProject,
)
from services.service_catalog import visible_services_of_project

SECRET_CHECK_TYPE = "secret_detection"  # noqa: S105 - a gate name
#: Occurrences shown in a finding's detail; the total is always given.
OCCURRENCE_LIMIT = 50
#: Portal scans shown in a package finding's detail; the total is always given.
OBSERVATION_LIMIT = 50
LIST_LIMIT_DEFAULT = 50
LIST_LIMIT_MAX = 100
CHANGES_LIMIT_DEFAULT = 50
CHANGES_LIMIT_MAX = 100

#: Worst first: ``critical`` ranks highest so every sort key runs descending
#: and one row comparison serves as the keyset predicate.
_SEVERITY_RANK: dict[str, int] = {
    s: len(VULN_SEVERITY_VALUES) - i for i, s in enumerate(VULN_SEVERITY_VALUES)
}

F = SecurityFinding
T = SecurityFindingTarget


def _severity_rank(severity: Any) -> ColumnElement[int]:
    # The enum has no equality with a bound VARCHAR; compare its text.
    return case(_SEVERITY_RANK, value=cast(severity, String), else_=0)


# ---------------------------------------------------------------------------
# Cursor
# ---------------------------------------------------------------------------


def _sort_keys(sort: str) -> list[Any]:
    if sort == "severity":
        return [_severity_rank(F.severity), F.last_seen_at, F.id]
    if sort == "last_seen":
        return [F.last_seen_at, F.id]
    return [F.first_seen_at, F.id]


def _cursor_values(sort: str, row: SecurityFinding) -> list[Any]:
    if sort == "severity":
        return [_SEVERITY_RANK[row.severity], row.last_seen_at.isoformat(), str(row.id)]
    moment = row.last_seen_at if sort == "last_seen" else row.first_seen_at
    return [moment.isoformat(), str(row.id)]


def encode_cursor(sort: str, row: SecurityFinding) -> str:
    raw = json.dumps([sort, *_cursor_values(sort, row)]).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _moment(value: object) -> datetime:
    if not isinstance(value, str):
        raise InvalidCursor()
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise InvalidCursor()
    # The driver converts to UTC; a time at the edge of the range overflows there.
    return moment.astimezone(UTC)


def decode_cursor(sort: str, cursor: str) -> list[Any]:
    """The bound values of ``cursor``, typed for the keys of ``sort``.

    A cursor of another sort is refused: its values are positions in a
    different order.
    """
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        parts = json.loads(raw)
        if not isinstance(parts, list) or not parts or parts[0] != sort:
            raise InvalidCursor()
        body = parts[1:]
        if sort == "severity":
            if len(body) != 3:
                raise InvalidCursor()
            rank, moment, finding_id = body
            if (
                not isinstance(rank, int)
                or isinstance(rank, bool)
                or rank not in _SEVERITY_RANK.values()
            ):
                raise InvalidCursor()
            return [
                literal(rank, Integer),
                literal(_moment(moment), DateTime(timezone=True)),
                literal(uuid.UUID(str(finding_id))),
            ]
        if len(body) != 2 or not isinstance(body[1], str):
            raise InvalidCursor()
        return [
            literal(_moment(body[0]), DateTime(timezone=True)),
            literal(uuid.UUID(body[1])),
        ]
    except (binascii.Error, ValueError, OverflowError, RecursionError, TypeError):
        raise InvalidCursor() from None


# ---------------------------------------------------------------------------
# Shared row building
# ---------------------------------------------------------------------------


def is_secret(row: SecurityFinding) -> bool:
    return row.check_type == SECRET_CHECK_TYPE or bool(row.secret_category)


def is_pr_only(row: SecurityFinding) -> bool:
    """No baseline run has seen it. An upload's baseline run records
    ``first_seen_baseline_at``; the portal's own baseline scan, which judges a
    cut-over pair (stage 2b-09a), starts the SLA clock instead and leaves that
    column to the uploads (D2b-22). So a portal row with an SLA start is not
    pull request only (unit 2b-11). Only the portal's rows: a secret's SLA
    starts at its first sighting, baseline or not."""
    if row.first_seen_baseline_at is not None:
        return False
    portal_seen = OBSERVED_BY_PORTAL in (row.observed_by or [])
    return not (portal_seen and row.sla_started_at is not None)


def _pr_only() -> ColumnElement[bool]:
    """:func:`is_pr_only` in SQL."""
    return and_(
        F.first_seen_baseline_at.is_(None),
        ~and_(F.observed_by.contains([OBSERVED_BY_PORTAL]), F.sla_started_at.is_not(None)),
    )


def _target_summary() -> Any:
    """Per finding: whether any target is held, the hold reasons, and whether
    every target is absent. Correlated, so a page reads only its own rows."""
    return (
        select(
            func.count().label("target_count"),
            func.count().filter(T.state == "absent").label("absent_count"),
            func.count().filter(T.state == "held").label("held_count"),
            func.array_agg(T.hold_reason.distinct())
            .filter(T.hold_reason.is_not(None))
            .label("hold_reasons"),
        )
        .where(T.finding_id == F.id, T.project_id == F.project_id)
        .correlate(F)
        .lateral("target_summary")
    )


@dataclass(frozen=True)
class _Extras:
    assignee_name: str | None
    target_count: int
    absent_count: int
    held_count: int
    hold_reasons: Sequence[str] | None
    #: The recorded exception's SLA pause and last day (unit 2a-11).
    exception_pauses_sla: bool | None = None
    exception_expires_on: date | None = None
    #: The project is archived: nothing in it is overdue (unit 2a-12).
    project_archived: bool = False
    #: The row belongs to the secondary source (unit 2b-11, by the row).
    secondary: bool = False
    #: The row's package gate is cut over (unit 2b-16): ``status`` is its
    #: lifecycle and ``verdict_status`` the person's verdict.
    verdict_cut_over: bool = False


def _in_force(row: SecurityFinding, extras: _Extras) -> bool:
    """The recorded exception still applies: through its last day (UTC). A
    sweep that runs late does not keep a finding hidden (2a-11, S3)."""
    return (
        row.active_exception_id is not None
        and extras.exception_expires_on is not None
        and extras.exception_expires_on >= datetime.now(tz=UTC).date()
    )


def due_source(row: SecurityFinding) -> str | None:
    """Which deadline ``due_on`` is (unit 2b-16): the day a person committed
    to when it is not later than the window, so it won the earlier-of rule
    (D2b-19); the policy's otherwise. The cut-over branch of the
    Vulnerabilities tab says the same (``vulnerability_service.identity_deadline``)."""
    if row.due_on is None:
        return None
    if row.committed_due_on is not None and row.committed_due_on <= row.due_on:
        return DUE_SOURCE_MANUAL
    return DUE_SOURCE_SLA


def manual_due_on(row: SecurityFinding) -> date | None:
    """The day a person committed a package finding to, when the SLA gives
    the row no ``due_on`` (D3-13, unit 3-01): status NULL, the secondary
    source, or a pause. A date a person set, not an SLA; nothing that counts
    deadlines reads it. ``vulnerability_service.manual_due_without_sla`` says
    the same on the Vulnerabilities tab."""
    if row.check_type not in PACKAGE_CHECK_TYPES or row.due_on is not None:
        return None
    return row.committed_due_on


def _item_fields(
    row: SecurityFinding, extras: _Extras, services: Sequence[Any] = ()
) -> dict[str, Any]:
    secret = is_secret(row)
    excepted = _in_force(row, extras)
    return {
        "id": row.id,
        "check_type": row.check_type,
        "tool_family": row.tool_family,
        "rule_id": row.rule_id,
        "severity": row.severity,
        "fingerprint_basis": row.fingerprint_basis,
        "secret": secret,
        "location_uri": row.location_uri,
        "start_line": row.start_line,
        "resource_key": row.resource_key,
        "package_purl": row.package_purl,
        "package_ref": row.package_ref,
        "vulnerability_ref": row.vulnerability_ref,
        "status": row.status,
        "effective_status": effective_status(row.status, excepted=excepted),
        "pr_only": is_pr_only(row),
        "assignee_user_id": row.assignee_user_id,
        "assignee_display_name": extras.assignee_name if row.assignee_user_id else None,
        "due_on": row.due_on,
        "ticket_key": row.ticket_key,
        "ticket_url": row.ticket_url,
        "ticket_status": row.ticket_status,
        "ticket_resolved": row.ticket_resolved,
        "first_seen_at": row.first_seen_at,
        "last_seen_at": row.last_seen_at,
        "first_detected_at": row.first_detected_at,
        "sla_started_at": row.sla_started_at,
        "resolved_at": row.resolved_at,
        "resolution_context": row.resolution_context,
        "reopened_count": row.reopened_count,
        "seen_run_count": row.seen_run_count,
        "held": extras.held_count > 0,
        "hold_reasons": sorted(extras.hold_reasons or []),
        "no_longer_detected": (
            extras.target_count > 0 and extras.absent_count == extras.target_count
            if secret
            else None
        ),
        "active_exception_id": row.active_exception_id if excepted else None,
        "exception_expires_on": extras.exception_expires_on if excepted else None,
        "sla_paused": excepted and bool(extras.exception_pauses_sla),
        "overdue": security_finding_overdue(
            due_on=row.due_on,
            open_status=(
                sla_service.is_open(row.check_type, row.status, row.resolved_at)
                and not extras.project_archived
            ),
            paused=excepted and bool(extras.exception_pauses_sla),
            today=datetime.now(tz=UTC).date(),
        ),
        "sla_paused_days": row.sla_paused_days,
        "revocation_confirmed_at": row.revocation_confirmed_at,
        "secondary_source": extras.secondary and not secret,
        "observed_by": sorted(row.observed_by or []),
        "verdict_cut_over": extras.verdict_cut_over,
        # What a person's transition is checked from (D2b-23). Elsewhere
        # ``status`` is the verdict, and a second copy would only invite a
        # reader to compare two values that cannot differ.
        "verdict_status": current_verdict(row.verdict_status) if extras.verdict_cut_over else None,
        "due_source": due_source(row),
        "manual_due_on": manual_due_on(row),
        "source_switched_at": row.source_switched_at,
        # Left out of the answer while PRIORITY_STORAGE_ENABLED is off
        # (``SecurityFindingItem``); *services* is then empty.
        **priority_read.item_fields(row, services),
    }


def _secondary_row(project_id: uuid.UUID) -> ColumnElement[bool]:
    """The row belongs to the secondary source (2a-13, R14), by the row (unit
    2b-11, :func:`services.security_check_baseline_source.row_secondary_condition`).

    One branch per gate with two sources, each with the gate as a literal, so
    the pair's source and cutover are read once per statement rather than once
    per row."""
    return or_(
        *(
            and_(F.check_type == gate, row_secondary_condition(project_id, gate))
            for gate in BASELINE_SOURCE_CHECK_TYPES
        )
    )


def _verdict_cut_over() -> ColumnElement[bool]:
    """The row is a package finding (unit 2b-16): its person's verdict is
    ``verdict_status``, whichever source judges the lifecycle. Every package
    pair reads its verdict from the finding layer since migration 0117."""
    return F.check_type.in_(PACKAGE_CHECK_TYPES)


def _finding_select(project_id: uuid.UUID) -> tuple[Any, Any]:
    assignee = aliased(User)
    targets = _target_summary()
    query = (
        select(
            F,
            assignee.full_name,
            targets.c.target_count,
            targets.c.absent_count,
            targets.c.held_count,
            targets.c.hold_reasons,
            FindingException.pauses_sla,
            FindingException.expires_on,
            select(Project.archived_at.is_not(None))
            .where(Project.id == F.project_id)
            .correlate(F)
            .scalar_subquery(),
            _secondary_row(project_id),
            _verdict_cut_over(),
        )
        .outerjoin(assignee, assignee.id == F.assignee_user_id)
        .outerjoin(FindingException, FindingException.id == F.active_exception_id)
        .join(targets, true())
    )
    return query, targets


def _extras(row: Any) -> _Extras:
    return _Extras(
        assignee_name=row[1],
        target_count=int(row[2] or 0),
        absent_count=int(row[3] or 0),
        held_count=int(row[4] or 0),
        hold_reasons=row[5],
        exception_pauses_sla=row[6],
        exception_expires_on=row[7],
        project_archived=bool(row[8]),
        secondary=bool(row[9]),
        verdict_cut_over=bool(row[10]),
    )


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FindingFilters:
    check_types: Sequence[str] = ()
    statuses: Sequence[str] = ()
    severities: Sequence[str] = ()
    #: ``me``, ``none`` or a user id.
    assignee: str | None = None
    fingerprint_bases: Sequence[str] = ()
    pr_only: bool | None = None
    ref: str | None = None
    held: bool | None = None
    hold_reasons: Sequence[str] = ()
    #: List the findings of a check whose uploads are the secondary source.
    include_secondary: bool = False
    #: ``true``: an approved exception covers it (unit 2a-11).
    excepted: bool | None = None
    #: ``overdue``, ``due_soon``, ``paused`` or ``none`` (unit 2a-12).
    sla: str | None = None
    #: The ``due_soon`` window in days.
    due_within_days: int = sla_service.DUE_SOON_DAYS_DEFAULT
    #: Reported by any of these sources (``sarif``, ``portal``; unit 2b-16).
    sources: Sequence[str] = ()
    #: Stored priority tier is one of these (unit 3-07). Applied only while
    #: ``PRIORITY_STORAGE_ENABLED`` is on; the route passes nothing otherwise.
    priority_tiers: Sequence[str] = ()
    #: Stored reason codes hold any of these (unit 3-07), same switch.
    priority_reasons: Sequence[str] = ()


def _excepted_now(today: date | None = None) -> ColumnElement[bool]:
    """The recorded exception applies ``today`` (default the UTC date); see
    :func:`_in_force`."""
    day = today if today is not None else datetime.now(tz=UTC).date()
    return exists(
        select(literal(1))
        .where(
            FindingException.id == F.active_exception_id,
            FindingException.expires_on >= day,
        )
        .correlate(F)
    )


def gate_exception_in_force(
    finding: Any = F, *, today: date | None = None, path_patterns: bool = True
) -> ColumnElement[bool]:
    """The finding's recorded exception releases it from a gate check today
    (unit 4-08, ``services.gate_checks``). The one way the gate path reads an
    exception.

    Stricter than :func:`_excepted_now` in three ways, all of which only keep
    a finding counted:

    * the exception must still be ``approved``: one revoked in a transaction
      whose recompute has not run yet does not release;
    * a pull request only row (no baseline run has seen it,
      :func:`is_pr_only`) is not released by a ``path_pattern`` exception.
      Its ``location_uri`` comes from an upload under a key that is not the
      baseline key, so whoever sends it could place a finding under a
      covered path (the 2a-15 note on the gate path). A finding or rule
      exception still releases it (D4-14);
    * a group's exception releases only while the project is in that group or,
      with the cascade on, below it (:func:`_group_reaches`).

    Past its last day an exception releases nothing, whether or not the
    expiry sweep has cleared the column yet. With ``path_patterns`` false a
    ``path_pattern`` exception releases nothing: the caller judges rows
    whose path is not the one the exception was matched on (an SCA scan
    other than the current one; its rows keep no path of their own).
    ``finding`` is
    :class:`SecurityFinding` or an alias of it in the caller's statement;
    ``today`` defaults to the UTC date, as for :func:`_excepted_now`.
    """
    return exists(
        select(literal(1))
        .where(*_gate_in_force_where(finding, today, path_patterns))
        .correlate(finding)
    )


def gate_exception_in_force_id(
    finding: Any = F, *, today: date | None = None, path_patterns: bool = True
) -> ColumnElement[Any]:
    """The id of the exception that :func:`gate_exception_in_force` finds
    releasing the finding, NULL when none does (unit 4-13: the exceptions a
    gate verdict records). The same rule, read the same way."""
    return (
        select(FindingException.id)
        .where(*_gate_in_force_where(finding, today, path_patterns))
        .correlate(finding)
        .scalar_subquery()
    )


def projects_recording_an_exception(check_type: str) -> Select[tuple[uuid.UUID]]:
    """The projects with a finding of ``check_type`` that records an exception,
    in force or not: the only ones a gate that reads exceptions can judge
    differently."""
    return (
        select(F.project_id)
        .where(F.active_exception_id.is_not(None), F.check_type == check_type)
        .distinct()
    )


def _gate_in_force_where(
    finding: Any, today: date | None, path_patterns: bool
) -> tuple[ColumnElement[bool], ...]:
    day = today if today is not None else datetime.now(tz=UTC).date()
    pr_only = _gate_pr_only(finding)
    return (
        FindingException.id == finding.active_exception_id,
        FindingException.status == EXCEPTION_ACTIVE_STATUS,
        FindingException.expires_on >= day,
        or_(~pr_only, FindingException.scope_kind != "path_pattern"),
        or_(FindingException.scope_kind != "group_rule", _group_reaches(finding)),
        *(() if path_patterns else (FindingException.scope_kind != "path_pattern",)),
    )


def _group_reaches(finding: Any) -> ColumnElement[bool]:
    """The group of :class:`FindingException` is the group of the finding's
    project or, with the cascade on, one above it: the same groups
    :func:`gate_exception_candidates` reads. The finding records an exception
    until the next recompute, and a move of its group is not one."""
    own: ColumnElement[bool] = Group.id == FindingException.group_id
    if group_cascade_enabled():
        own = or_(own, FindingException.group_id == func.any(Group.path))
    return exists(
        select(literal(1))
        .select_from(Project)
        .join(Group, Group.id == Project.group_id)
        .where(Project.id == finding.project_id, own)
        .correlate(finding, FindingException)
    )


def _gate_pr_only(finding: Any) -> ColumnElement[bool]:
    """:func:`is_pr_only` in SQL, on ``finding`` (an alias allowed)."""
    return and_(
        finding.first_seen_baseline_at.is_(None),
        ~and_(
            finding.observed_by.contains([OBSERVED_BY_PORTAL]),
            finding.sla_started_at.is_not(None),
        ),
    )


@dataclass(frozen=True)
class GateExceptionCandidate:
    """An approved exception in force that may release occurrences of one gate."""

    id: uuid.UUID
    #: None for a project path pattern written for every gate.
    check_type: str | None
    scope_kind: str
    security_finding_id: uuid.UUID | None
    rule_id: str | None
    path_pattern: str | None


async def gate_exception_candidates(
    session: AsyncSession,
    project_id: uuid.UUID,
    check_types: Sequence[str],
    *,
    today: date | None = None,
) -> tuple[GateExceptionCandidate, ...]:
    """The exceptions that may release occurrences of ``check_types`` in
    ``project_id`` today (unit 4-08): approved, through their last day, of the
    project or of a group whose rules reach it. The same set the apply step
    chooses from (``finding_exception_apply.candidates``); an archived
    project has none, as it records none. Two statements."""
    day = today if today is not None else datetime.now(tz=UTC).date()
    scope = (
        await session.execute(
            select(Project.group_id, Group.path, Project.archived_at)
            .join(Group, Group.id == Project.group_id)
            .where(Project.id == project_id)
        )
    ).first()
    if scope is None or scope[2] is not None or not check_types:
        return ()
    chain = [scope[0], *inherited_path(scope[1])]
    X = FindingException
    rows = (
        await session.execute(
            select(
                X.id, X.check_type, X.scope_kind, X.security_finding_id, X.rule_id, X.path_pattern
            ).where(
                X.status == EXCEPTION_ACTIVE_STATUS,
                X.expires_on >= day,
                or_(
                    and_(
                        X.project_id == project_id,
                        or_(
                            X.check_type.in_(list(check_types)),
                            and_(X.check_type.is_(None), X.scope_kind == "path_pattern"),
                        ),
                    ),
                    and_(
                        X.scope_kind == "group_rule",
                        X.check_type.in_(list(check_types)),
                        X.group_id.in_(chain),
                    ),
                ),
            )
        )
    ).all()
    return tuple(GateExceptionCandidate(*row) for row in sorted(rows, key=lambda r: str(r[0])))


def gate_occurrence_released(
    candidates: Sequence[GateExceptionCandidate],
    *,
    rule_id: Any,
    location_uri: Any,
) -> ColumnElement[bool]:
    """Whether an exception releases one occurrence from a gate check (unit
    4-08), judged on the occurrence's own rule and path, never on the
    finding's latest ones: a package finding's fingerprint has no path, so
    its latest location says nothing about where an older run saw it.

    Correlates to :class:`SecurityFinding` (unaliased) for the finding id,
    its gate and the row rules the apply step keeps: a row only the portal's
    scan has seen and a row of the secondary source take no exception, and a
    pull request only row is not released by a ``path_pattern`` exception
    (its path comes from an upload under a key that is not the baseline key,
    the 2a-15 note; D4-14 keeps finding and rule exceptions)."""
    if not candidates:
        return false()
    covered = _candidates_covering(candidates, rule_id=rule_id, location_uri=location_uri)
    return and_(_takes_exceptions(), or_(*(cover for _id, cover in covered)))


def gate_occurrence_releasing_ids(
    candidates: Sequence[GateExceptionCandidate],
    *,
    rule_id: Any,
    location_uri: Any,
) -> ColumnElement[Any]:
    """The ids of the candidates that release one occurrence, as a UUID
    array (empty when none does; unit 4-13: the exceptions a gate verdict
    records). The same rule as :func:`gate_occurrence_released`, which is
    true exactly when this is not empty."""
    uuid_type = PG_UUID(as_uuid=True)
    none: ColumnElement[Any] = literal([], ARRAY(uuid_type))
    if not candidates:
        return none
    covered = _candidates_covering(candidates, rule_id=rule_id, location_uri=location_uri)
    each = [case((cover, literal(c_id, uuid_type)), else_=None) for c_id, cover in covered]
    listed: ColumnElement[Any] = pg_array(each, type_=uuid_type)  # type: ignore[no-untyped-call]
    ids = func.array_remove(listed, None, type_=ARRAY(uuid_type))
    return case((_takes_exceptions(), ids), else_=none)


def _takes_exceptions() -> ColumnElement[bool]:
    return and_(~portal_observation_condition(), ~row_secondary_condition())


def _candidates_covering(
    candidates: Sequence[GateExceptionCandidate], *, rule_id: Any, location_uri: Any
) -> list[tuple[uuid.UUID, ColumnElement[bool]]]:
    pr_only = _gate_pr_only(F)
    covered: list[tuple[uuid.UUID, ColumnElement[bool]]] = []
    for c in candidates:
        gate = true() if c.check_type is None else F.check_type == c.check_type
        if c.scope_kind == "finding":
            cover: ColumnElement[bool] = F.id == c.security_finding_id
        elif c.scope_kind in ("project_rule", "group_rule"):
            cover = rule_id == c.rule_id
        else:
            assert c.path_pattern is not None
            cover = and_(
                ~pr_only,
                location_uri.is_not(None),
                location_uri.op("~")(cast(literal(sql_regex(c.path_pattern)), Text)),
            )
            if c.rule_id is not None:
                cover = and_(rule_id == c.rule_id, cover)
        covered.append((c.id, and_(gate, cover)))
    return covered


def _held_in(project_id: uuid.UUID, reasons: Sequence[str] = ()) -> ColumnElement[bool]:
    condition = [T.finding_id == F.id, T.project_id == project_id, T.state == "held"]
    if reasons:
        condition.append(T.hold_reason.in_(list(reasons)))
    return exists(select(literal(1)).where(*condition).correlate(F))


def _conditions(
    project_id: uuid.UUID,
    actor: CurrentUser | None,
    filters: FindingFilters,
) -> list[ColumnElement[bool]]:
    where: list[ColumnElement[bool]] = [
        F.project_id == project_id,
        # Stage 2b-02: a row only the portal's own scan has seen is not a
        # finding of this list until the portal judges the pair. Once it does
        # (cut over, source ``self_scan``), the portal's rows are listed.
        ~portal_observation_condition(project_id),
    ]
    if not filters.include_secondary:
        # Folded away (contract 10), by the row (unit 2b-11): on a pair the
        # portal's own scan judges only the rows an upload alone reported. A
        # secret is never secondary; the SCA and container checks classify
        # none as one today, but the rule says so.
        where.append(or_(~_secondary_row(project_id), F.secret_category.is_(True)))
    if filters.check_types:
        where.append(F.check_type.in_(list(filters.check_types)))
    if filters.statuses:
        named = [s for s in filters.statuses if s != "none"]
        either: list[ColumnElement[bool]] = []
        if named:
            either.append(F.status.in_(named))
        if "none" in filters.statuses:
            either.append(F.status.is_(None))
        where.append(or_(*either))
    if filters.severities:
        where.append(F.severity.in_(list(filters.severities)))
    if filters.sources:
        where.append(F.observed_by.overlap(cast(list(filters.sources), F.observed_by.type)))
    if filters.assignee == "me":
        if actor is None:
            raise ValueError("assignee=me needs a caller")
        where.append(F.assignee_user_id == actor.id)
    elif filters.assignee == "none":
        where.append(F.assignee_user_id.is_(None))
    elif filters.assignee is not None:
        where.append(F.assignee_user_id == uuid.UUID(filters.assignee))
    if filters.fingerprint_bases:
        where.append(F.fingerprint_basis.in_(list(filters.fingerprint_bases)))
    if filters.pr_only is not None:
        where.append(_pr_only() if filters.pr_only else ~_pr_only())
    if filters.ref is not None:
        ref = normalize_ref(filters.ref)
        if ref is None:
            raise InvalidRef()
        result, run = SecurityCheckResult, SecurityCheckRun
        where.append(
            exists(
                select(literal(1))
                .select_from(result)
                .join(run, and_(run.id == result.run_id, run.project_id == result.project_id))
                .where(
                    result.finding_id == F.id,
                    result.project_id == project_id,
                    run.ref == ref,
                )
                .correlate(F)
            )
        )
    if filters.held is not None:
        held = _held_in(project_id)
        where.append(held if filters.held else ~held)
    if filters.hold_reasons:
        where.append(_held_in(project_id, filters.hold_reasons))
    if filters.excepted is not None:
        where.append(_excepted_now() if filters.excepted else ~_excepted_now())
    if filters.sla is not None:
        where.append(
            sla_service.sla_filter(
                filters.sla, datetime.now(tz=UTC).date(), filters.due_within_days
            )
        )
    if priority_storage_enabled():
        where += priority_read.filter_conditions(filters.priority_tiers, filters.priority_reasons)
    return where


async def _baseline_key_missing(session: AsyncSession, project_id: uuid.UUID) -> list[str]:
    """Checks with an upload but no active baseline upload key (plan: "근거
    업로드 키 없음, 해결 판단 불가"). One statement over the six checks."""
    checks = values(column("check_type", String), name="checks").data(
        [(c,) for c in CHECK_TYPE_VALUES]
    )
    run, key = SecurityCheckRun, ProjectSecurityCheckBaselineKey
    uploaded = exists(
        select(literal(1)).where(
            run.project_id == project_id,
            run.check_type == checks.c.check_type,
            run.source == "sarif_upload",
        )
    )
    designated = exists(
        select(literal(1)).where(
            key.project_id == project_id,
            key.check_type == checks.c.check_type,
            key.revoked_at.is_(None),
        )
    )
    rows = await session.execute(select(checks.c.check_type).where(uploaded, ~designated))
    found = {str(c) for c in rows.scalars()}
    return [c for c in CHECK_TYPE_VALUES if c in found]


async def _services_for_priority(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID
) -> list[Any]:
    """The services a finding's tier is shown for (unit 3-07): those of the
    project the caller can see. None while either switch is off, and then no
    statement runs, so the reads keep the statement count they had."""
    if not (priority_storage_enabled() and services_enabled()):
        return []
    return await visible_services_of_project(session, actor, project_id)


async def _priority_rows(
    session: AsyncSession,
    project_id: uuid.UUID,
    query: Any,
    where: list[ColumnElement[bool]],
    limit: int,
    cursor: str | None,
) -> list[Any]:
    """One page plus one row in priority order (:mod:`services.finding_priority_read`).

    One statement. The inner union has a branch for the findings with a
    stored key, ordered by ``(priority_key, first_seen_at, id)`` so it can
    walk ``ix_security_findings_open_priority``, and one for those without a
    key, ordered by ``(first_seen_at, id)``; each stops at ``limit + 1``.
    The outer select puts the keyed ones first and cuts the page.
    """
    bound = priority_read.decode_cursor(project_id, cursor) if cursor is not None else None
    keyed, unkeyed = priority_read.keyset_conditions(bound)
    first = (
        select(F.id, F.priority_key, F.first_seen_at)
        .where(*where, keyed)
        .order_by(F.priority_key, F.first_seen_at, F.id)
        .limit(limit + 1)
    )
    rest = (
        select(F.id, F.priority_key, F.first_seen_at)
        .where(*where, unkeyed)
        .order_by(F.first_seen_at, F.id)
        .limit(limit + 1)
    )
    page_ids = union_all(first, rest).subquery("priority_page")
    statement = (
        query.join(page_ids, page_ids.c.id == F.id)
        .order_by(
            page_ids.c.priority_key.asc().nulls_last(),
            page_ids.c.first_seen_at,
            page_ids.c.id,
        )
        .limit(limit + 1)
    )
    return list((await session.execute(statement)).all())


async def list_findings(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    filters: FindingFilters,
    sort: str = "severity",
    limit: int = LIST_LIMIT_DEFAULT,
    cursor: str | None = None,
) -> SecurityFindingPage:
    sources = await gate_sources(session, project_id)
    where = _conditions(project_id, actor, filters)
    query, _ = _finding_select(project_id)
    if sort == priority_read.SORT_PRIORITY:
        rows = await _priority_rows(session, project_id, query, where, limit, cursor)
        page = rows[:limit]
        next_cursor = (
            priority_read.encode_cursor(project_id, page[-1][0]) if len(rows) > limit else None
        )
    else:
        keys = _sort_keys(sort)
        if cursor is not None:
            bound = decode_cursor(sort, cursor)
            where.append(tuple_(*keys) < tuple_(*bound))
        rows = list(
            (
                await session.execute(
                    query.where(*where).order_by(*(k.desc() for k in keys)).limit(limit + 1)
                )
            ).all()
        )
        page = rows[:limit]
        next_cursor = encode_cursor(sort, page[-1][0]) if len(rows) > limit else None
    services = await _services_for_priority(session, actor, project_id)
    return SecurityFindingPage(
        items=[SecurityFindingItem(**_item_fields(r[0], _extras(r), services)) for r in page],
        next_cursor=next_cursor,
        baseline_key_missing_check_types=await _baseline_key_missing(session, project_id),
        baseline_sources=[
            BaselineSourceSummary(
                check_type=g.check_type,
                baseline_source=g.baseline_source,
                configured_source=g.configured_source,
                secondary_total=g.secondary_total,
            )
            for g in sources
        ],
    )


#: ``{check_type: {severity: count}}``; a pair with no finding is left out.
CountsByGate = dict[str, dict[str, int]]


@dataclass(frozen=True)
class PostureCounts:
    """What the findings list of one project counts today, by gate and
    severity (unit 5-02, :mod:`services.posture_snapshot_service`)."""

    open: CountsByGate
    overdue: CountsByGate
    held: CountsByGate
    excepted: CountsByGate


async def posture_counts(
    session: AsyncSession, project_id: uuid.UUID, *, today: date
) -> PostureCounts:
    """The findings the default list shows (no filter: the portal's own
    unjudged rows and the secondary source folded away), counted four ways in
    one statement, each by the predicate the list filter applies:

    * open: the SLA open set of the row's gate
      (:func:`services.security_finding_sla.open_condition`);
    * overdue: ``sla=overdue``;
    * held: ``held=true``;
    * excepted: ``excepted=true``.

    ``tests/integration/test_posture_snapshots.py`` holds each number equal
    to what ``GET /v1/projects/{id}/findings`` answers.

    ``today`` is the day the overdue and exception conditions compare
    against: the caller's measurement day, not the clock when this runs.
    """
    where = _conditions(project_id, None, FindingFilters())
    open_now = sla_service.open_condition(None)
    overdue = sla_service.sla_filter("overdue", today, sla_service.DUE_SOON_DAYS_DEFAULT)
    held = _held_in(project_id)
    excepted = _excepted_now(today)
    rows = await session.execute(
        select(
            F.check_type,
            cast(F.severity, String),
            func.count().filter(open_now),
            func.count().filter(overdue),
            func.count().filter(held),
            func.count().filter(excepted),
        )
        .where(*where)
        .group_by(F.check_type, F.severity)
    )
    out: tuple[CountsByGate, ...] = ({}, {}, {}, {})
    for check_type, severity, *counts in rows.all():
        for target, count in zip(out, counts, strict=True):
            if count:
                target.setdefault(str(check_type), {})[str(severity)] = int(count)
    return PostureCounts(open=out[0], overdue=out[1], held=out[2], excepted=out[3])


# ---------------------------------------------------------------------------
# Detail
# ---------------------------------------------------------------------------


async def _units_of(
    session: AsyncSession, project_id: uuid.UUID, finding_id: uuid.UUID
) -> list[FindingUnitState]:
    unit = SecurityCheckUnit
    rows = await session.execute(
        select(T, unit.tool_family, unit.scan_target, unit.current_run_id, unit.retired_at)
        .join(unit, and_(unit.id == T.unit_id, unit.project_id == T.project_id))
        .where(T.finding_id == finding_id, T.project_id == project_id)
        .order_by(unit.tool_family.nulls_first(), unit.scan_target, unit.id)
    )
    return [
        FindingUnitState(
            unit_id=target.unit_id,
            tool_family=tool_family,
            scan_target=scan_target,
            state=target.state,
            hold_reason=target.hold_reason,
            hold_id=target.hold_id,
            evidence_run_id=target.evidence_run_id,
            changed_at=target.changed_at,
            unit_current_run_id=current_run_id,
            unit_retired_at=retired_at,
        )
        for target, tool_family, scan_target, current_run_id, retired_at in rows.all()
    ]


async def _occurrences_of(
    session: AsyncSession, project_id: uuid.UUID, finding_id: uuid.UUID, *, secret: bool
) -> tuple[list[FindingOccurrence], int]:
    result, run, rule = SecurityCheckResult, SecurityCheckRun, SecurityCheckRule
    rows = await session.execute(
        select(
            result.run_id,
            run.received_at,
            run.executed_at,
            run.trigger,
            run.ref,
            run.commit_sha,
            run.scan_target,
            run.tool_name,
            run.tool_version,
            run.baseline_eligible,
            result.severity,
            result.location_uri,
            result.start_line,
            result.end_line,
            result.occurrence_count,
            result.tool_suppressed,
            func.coalesce(result.message, rule.description).label("message"),
            func.count().over().label("total"),
        )
        .join(run, and_(run.id == result.run_id, run.project_id == result.project_id))
        .outerjoin(
            rule, and_(rule.id == result.message_rule_id, rule.project_id == result.project_id)
        )
        .where(result.finding_id == finding_id, result.project_id == project_id)
        .order_by(run.received_at.desc(), run.id.desc())
        .limit(OCCURRENCE_LIMIT)
    )
    items: list[FindingOccurrence] = []
    total = 0
    for row in rows.mappings():
        total = int(row["total"])
        items.append(
            FindingOccurrence(
                run_id=row["run_id"],
                received_at=row["received_at"],
                executed_at=row["executed_at"],
                trigger=row["trigger"],
                ref=row["ref"],
                commit_sha=row["commit_sha"],
                scan_target=row["scan_target"],
                tool_name=row["tool_name"],
                tool_version=row["tool_version"],
                baseline_eligible=row["baseline_eligible"],
                severity=row["severity"],
                location_uri=row["location_uri"],
                start_line=row["start_line"],
                end_line=row["end_line"],
                occurrence_count=row["occurrence_count"],
                tool_suppressed=row["tool_suppressed"],
                message=None if secret else row["message"],
            )
        )
    return items, total


async def _observations_of(
    session: AsyncSession, project_id: uuid.UUID, finding_id: uuid.UUID
) -> tuple[list[FindingScanObservation], int]:
    """The portal's own scans that saw a package finding (stage 2b): the
    snapshot rows linked to it (``vulnerability_findings.security_finding_id``),
    newest scan first, at most :data:`OBSERVATION_LIMIT`, with the total.

    One statement. Scoped by the scan's project as well as the finding's, so
    a link can never show another project's scan."""
    vf, scan, version = VulnerabilityFinding, Scan, ComponentVersion
    rows = await session.execute(
        select(
            vf.id,
            vf.scan_id,
            scan.kind,
            scan.status,
            scan.ref,
            scan.created_at,
            scan.completed_at,
            version.purl_with_version,
            vf.fixed_version,
            version.version,
            func.count().over().label("total"),
        )
        .join(scan, scan.id == vf.scan_id)
        .join(version, version.id == vf.component_version_id)
        .where(vf.security_finding_id == finding_id, scan.project_id == project_id)
        .order_by(scan.created_at.desc(), scan.id.desc(), vf.id)
        .limit(OBSERVATION_LIMIT)
    )
    items: list[FindingScanObservation] = []
    total = 0
    for row in rows.all():
        total = int(row.total)
        items.append(
            FindingScanObservation(
                vulnerability_finding_id=row[0],
                scan_id=row[1],
                scan_kind=row[2],
                scan_status=row[3],
                ref=row[4],
                scanned_at=row[5],
                completed_at=row[6],
                package=row[7],
                installed_version=row[9],
                fixed_version=row[8],
            )
        )
    return items, total


async def finding_detail(
    session: AsyncSession,
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    actor: CurrentUser | None = None,
) -> SecurityFindingDetail:
    """One finding. With *actor* (the read route and the writes that answer
    with the detail) its tier for each service the caller can see comes with
    it; without one the list of service tiers is empty."""
    query, _ = _finding_select(project_id)
    found = (
        await session.execute(
            query.where(
                F.id == finding_id,
                F.project_id == project_id,
                ~portal_observation_condition(project_id),
            )
        )
    ).first()
    if found is None:
        raise FindingNotInProject()
    row: SecurityFinding = found[0]
    sources: dict[str, GateSource] = {
        g.check_type: g for g in await gate_sources(session, project_id)
    }
    units = await _units_of(session, project_id, finding_id)
    occurrences, total = await _occurrences_of(
        session, project_id, finding_id, secret=is_secret(row)
    )
    observations, observation_total = (
        await _observations_of(session, project_id, finding_id)
        if row.check_type in BASELINE_SOURCE_CHECK_TYPES
        else ([], 0)
    )
    gate = sources.get(row.check_type)
    services = await _services_for_priority(session, actor, project_id) if actor is not None else []
    return SecurityFindingDetail(
        **_item_fields(row, _extras(found), services),
        gate_baseline_source=gate.baseline_source if gate is not None else None,
        first_seen_run_id=row.first_seen_run_id,
        last_seen_run_id=row.last_seen_run_id,
        first_seen_baseline_at=row.first_seen_baseline_at,
        last_seen_baseline_at=row.last_seen_baseline_at,
        last_seen_baseline_run_id=row.last_seen_baseline_run_id,
        analysis_justification=row.analysis_justification,
        analyst_user_id=row.analyst_user_id,
        analyzed_at=row.analyzed_at,
        ticket_checked_at=row.ticket_checked_at,
        ticket_check_error=row.ticket_check_error,
        revocation_confirmed_by_user_id=row.revocation_confirmed_by_user_id,
        revocation_note=row.revocation_note,
        units=units,
        occurrences=occurrences,
        occurrence_total=total,
        observations=observations,
        observation_total=observation_total,
    )


# ---------------------------------------------------------------------------
# Run changes
# ---------------------------------------------------------------------------


def _stored_count(run_id: Any) -> Any:
    result = SecurityCheckResult
    return (
        select(func.count())
        .where(result.run_id == run_id)
        .correlate_except(result)
        .scalar_subquery()
    )


async def _changes(
    session: AsyncSession,
    project_id: uuid.UUID,
    run_id: uuid.UUID,
    other_run_id: uuid.UUID | None,
    *,
    limit: int,
    new_in: uuid.UUID | None,
) -> tuple[list[FindingChangeItem], int, int]:
    """Findings ``run_id`` reported that ``other_run_id`` did not: up to
    ``limit`` of them, worst first, with the total and how many no run had
    reported before ``run_id``. ``new_in`` is the run ``first_seen_in_run``
    is about: the run under comparison, also when listing what it dropped."""
    result = SecurityCheckResult
    other = aliased(SecurityCheckResult)
    condition: list[ColumnElement[bool]] = [
        result.run_id == run_id,
        result.project_id == project_id,
    ]
    if other_run_id is not None:
        condition.append(
            ~exists(
                select(literal(1)).where(
                    other.run_id == other_run_id,
                    other.project_id == project_id,
                    other.finding_id == result.finding_id,
                )
            )
        )
    first_here = F.first_seen_run_id == run_id
    rows = await session.execute(
        select(
            F,
            func.count().over().label("total"),
            func.count().filter(first_here).over().label("new_total"),
        )
        .select_from(result)
        .join(F, and_(F.id == result.finding_id, F.project_id == result.project_id))
        .where(*condition)
        .order_by(_severity_rank(F.severity).desc(), F.rule_id, F.id)
        .limit(limit)
    )
    items: list[FindingChangeItem] = []
    total = new_total = 0
    for finding, row_total, row_new in rows.all():
        total, new_total = int(row_total), int(row_new)
        items.append(
            FindingChangeItem(
                id=finding.id,
                check_type=finding.check_type,
                rule_id=finding.rule_id,
                severity=finding.severity,
                secret=is_secret(finding),
                location_uri=finding.location_uri,
                start_line=finding.start_line,
                status=finding.status,
                first_seen_in_run=new_in is not None and finding.first_seen_run_id == new_in,
            )
        )
    return items, total, new_total


def _not_comparable(
    run_id: uuid.UUID, previous_run_id: uuid.UUID | None, reason: str
) -> RunFindingChanges:
    return RunFindingChanges(
        run_id=run_id,
        previous_run_id=previous_run_id,
        comparable=False,
        not_comparable_reason=reason,  # type: ignore[arg-type]
        appeared_total=0,
        new_total=0,
        disappeared_total=0,
        unchanged_total=0,
        appeared=[],
        disappeared=[],
    )


async def run_finding_changes(
    session: AsyncSession, project_id: uuid.UUID, run_id: uuid.UUID, *, limit: int
) -> RunFindingChanges:
    run = SecurityCheckRun
    found = (
        await session.execute(
            select(run, _stored_count(run.id)).where(run.id == run_id, run.project_id == project_id)
        )
    ).first()
    if found is None:
        raise RunNotInProject()
    this, kept = found
    if this.processing_status != "completed":
        return _not_comparable(this.id, None, "run_not_completed")
    earlier = aliased(SecurityCheckRun)
    previous = (
        await session.execute(
            select(earlier, _stored_count(earlier.id))
            .where(
                earlier.project_id == project_id,
                earlier.check_type == this.check_type,
                earlier.tool_family.is_not_distinct_from(this.tool_family),
                earlier.scan_target == this.scan_target,
                earlier.ref.is_not_distinct_from(this.ref),
                earlier.processing_status == "completed",
                tuple_(earlier.received_at, earlier.id)
                < tuple_(literal(this.received_at, DateTime(timezone=True)), literal(this.id)),
            )
            .order_by(earlier.received_at.desc(), earlier.id.desc())
            .limit(1)
        )
    ).first()
    previous_run = previous[0] if previous is not None else None
    previous_id = previous_run.id if previous_run is not None else None
    # Retention removes a run's occurrences together, before the run row.
    if int(kept) != this.results_stored or (
        previous is not None and int(previous[1]) != previous[0].results_stored
    ):
        return _not_comparable(this.id, previous_id, "occurrences_pruned")
    appeared, appeared_total, new_total = await _changes(
        session, project_id, this.id, previous_id, limit=limit, new_in=this.id
    )
    disappeared: list[FindingChangeItem] = []
    disappeared_total = 0
    if previous_id is not None:
        disappeared, disappeared_total, _ = await _changes(
            session, project_id, previous_id, this.id, limit=limit, new_in=this.id
        )
    return RunFindingChanges(
        run_id=this.id,
        previous_run_id=previous_id,
        comparable=True,
        not_comparable_reason=None,
        appeared_total=appeared_total,
        new_total=new_total,
        disappeared_total=disappeared_total,
        unchanged_total=this.results_stored - appeared_total,
        appeared=appeared,
        disappeared=disappeared,
    )


__all__ = [
    "CHANGES_LIMIT_DEFAULT",
    "CHANGES_LIMIT_MAX",
    "LIST_LIMIT_DEFAULT",
    "LIST_LIMIT_MAX",
    "OCCURRENCE_LIMIT",
    "CountsByGate",
    "FindingFilters",
    "PostureCounts",
    "decode_cursor",
    "encode_cursor",
    "finding_detail",
    "GateExceptionCandidate",
    "gate_exception_candidates",
    "gate_exception_in_force",
    "gate_exception_in_force_id",
    "gate_occurrence_released",
    "gate_occurrence_releasing_ids",
    "list_findings",
    "posture_counts",
    "run_finding_changes",
]
