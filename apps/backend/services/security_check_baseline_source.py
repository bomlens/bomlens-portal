# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Baseline source of the SCA and container checks (contract 10, D1-3, unit 2a-13).

The portal's own scan and a SARIF upload can report the same package findings.
One of the two is the gate's baseline source; the other is the secondary
source. Only SARIF uploads write the finding layer (``security_findings``), so
"the uploads are secondary" is the one case that matters there: their
findings get no state (R14) and the findings list folds them away.

The rule, in one place and in SQL so every reader applies the same one:

* ``project_security_check_settings.baseline_source`` when it is recorded:
  pinned by a Team Admin (``baseline_source_origin = 'pinned'``), or the
  automatic rule's answer recorded when the gate's judging started (R1 flag,
  :func:`freeze_automatic`) or when a Team Admin went back to the rule after
  that (``'automatic'``);
* otherwise, before the gate is judged, the automatic rule: ``self_scan`` once
  the project has a record of the portal's own scan of that gate or a
  succeeded scan of its kind, however old (D1-3, revision 2), and
  ``sarif_upload`` before that.

Once recorded, only a Team Admin changes it: a later scan, SBOM ingest,
deletion or retention leaves the source in effect alone, so someone who can
only run scans cannot make the gate's uploads secondary.

Changing the setting (:func:`set_source`) holds the gate's judgment lock, so
no ingest judges the gate in between. When the source in effect becomes
``sarif_upload`` and the gate's findings are judged live, the findings that
were secondary are brought into the workflow in the same transaction
(:func:`services.security_finding_judgment.judge_source_switch`): their SLA
starts at the switch. When it becomes ``self_scan`` nothing is rewritten: the
SARIF findings keep whatever state they had, and from then on no run, sweep
or alert touches them. The portal's own findings
(``vulnerability_findings``) have their own workflow until stage 2b and are
not touched either way. The team admins get an in-app notification of every
change of the source in effect.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal
from typing import cast as cast_type

import structlog
from sqlalchemy import String, and_, case, cast, column, exists, func, literal, or_, select, update
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from core.config import security_finding_api_lock_timeout_seconds, security_finding_states_enabled
from core.security import CurrentUser
from models import (
    Project,
    ProjectSecurityCheckSetting,
    Scan,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingTarget,
    User,
)
from models.security_check_vocab import (
    BASELINE_SOURCE_CHECK_TYPES,
    BASELINE_SOURCE_ORIGIN_AUTOMATIC,
    BASELINE_SOURCE_ORIGIN_PINNED,
)
from models.security_finding_vocab import OBSERVED_BY_PORTAL, OBSERVED_BY_SARIF
from schemas.security_check_read import (
    BaselineSource,
    BaselineSourceChange,
    BaselineSourceOrigin,
    BaselineSourceRead,
    BaselineSourceUpdate,
)
from services.security_check_project_errors import (
    BaselineSourceBusy,
    BaselineSourceNoSelfScan,
    BaselineSourceNotApplicable,
    BaselineSourceProjectArchived,
)
from services.security_check_self_scan import CHECK_TYPE_BY_SCAN_KIND, SELF_SCAN

log = structlog.get_logger("security_check.baseline_source")

SARIF_UPLOAD = "sarif_upload"

#: The ``tool_family`` of the portal's own verdict units (stage 2b-09a,
#: ``services.sca_portal_judgment.TOOL_FAMILY``). Upper case on purpose:
#: :func:`integrations.sarif.targets.normalize_tool_family` lower-cases every
#: upload's family, so no upload can land in these units.
PORTAL_TOOL_FAMILY = "BomLens Portal"

#: ``BASELINE_SOURCE_CHECK_TYPES`` as a type.
PackageCheckType = Literal["sca", "container"]

#: ``reason`` of the audit rows a switch writes.
AUDIT_REASON_SWITCHED = "security_check_baseline_source_switched"
AUDIT_REASON_FINDING = "security_finding_source_switched"

#: In-app notification of the team admins when the source in effect changes,
#: one message per new source so the reader's language names it.
MESSAGE_KEY_TO_UPLOAD = "security_check_baseline_source_upload"
MESSAGE_KEY_TO_SELF_SCAN = "security_check_baseline_source_self_scan"
#: The first judgment recorded the portal's own scan (``freeze_automatic``):
#: the uploads are secondary from then on, without anyone having chosen it.
MESSAGE_KEY_RECORDED_SELF_SCAN = "security_check_baseline_source_recorded_self_scan"
MESSAGE_KEYS = (MESSAGE_KEY_TO_UPLOAD, MESSAGE_KEY_TO_SELF_SCAN, MESSAGE_KEY_RECORDED_SELF_SCAN)

#: Postgres SQLSTATE for ``lock_timeout`` expiring.
_LOCK_NOT_AVAILABLE = "55P03"

S = ProjectSecurityCheckSetting


# ---------------------------------------------------------------------------
# The rule, in SQL
# ---------------------------------------------------------------------------


def _scan_kinds_by_gate() -> dict[str, tuple[str, ...]]:
    kinds: dict[str, list[str]] = defaultdict(list)
    for kind, gate in CHECK_TYPE_BY_SCAN_KIND.items():
        kinds[gate].append(kind)
    return {gate: tuple(sorted(found)) for gate, found in kinds.items()}


#: A project id or gate: a value, or a column of the enclosing statement.
ProjectArg = uuid.UUID | Any
GateArg = str | Any


def _project(value: ProjectArg) -> Any:
    if isinstance(value, uuid.UUID):
        return literal(value, PG_UUID(as_uuid=True))
    return value


def _gate(value: GateArg) -> Any:
    if isinstance(value, str):
        return literal(value, String)
    return value


def self_scan_history(project_id: ProjectArg, check_type: GateArg) -> ColumnElement[bool]:
    """The project has a record of the portal's own scan of the gate, or a
    succeeded scan of its kind. Either counts, however old."""
    pid, gate = _project(project_id), _gate(check_type)
    run = SecurityCheckRun
    kind = cast(Scan.kind, String)
    of_gate = or_(*(and_(gate == g, kind.in_(kinds)) for g, kinds in _scan_kinds_by_gate().items()))
    # Correlated explicitly: the gate may be a column several levels out
    # (a VALUES list around a count), and auto-correlation reaches only the
    # immediately enclosing statement; the rest would be pulled in as a FROM.
    return or_(
        exists()
        .where(run.project_id == pid, run.check_type == gate, run.source == SELF_SCAN)
        .correlate_except(run),
        exists()
        .where(Scan.project_id == pid, of_gate, cast(Scan.status, String) == "succeeded")
        .correlate_except(Scan),
    )


def _setting(
    attribute: Any,
    project_id: ProjectArg,
    check_type: GateArg,
) -> Any:
    return (
        select(attribute)
        .where(S.project_id == _project(project_id), S.check_type == _gate(check_type))
        # See :func:`self_scan_history`: the gate may be a column further out.
        .correlate_except(S)
        .scalar_subquery()
    )


def automatic_source(project_id: ProjectArg, check_type: GateArg) -> ColumnElement[str]:
    return case(
        (self_scan_history(project_id, check_type), literal(SELF_SCAN, String)),
        else_=literal(SARIF_UPLOAD, String),
    )


def effective_source(project_id: ProjectArg, check_type: GateArg) -> ColumnElement[str]:
    """The source in effect for an SCA or container gate: the recorded one,
    else the automatic rule. Meaningless for the other gates, which have one
    source; pair it with a gate condition."""
    return func.coalesce(
        _setting(S.baseline_source, project_id, check_type),
        automatic_source(project_id, check_type),
    )


def secondary_condition(project_id: ProjectArg, check_type: GateArg) -> ColumnElement[bool]:
    """The gate's uploads are the secondary source: an SCA or container gate
    whose baseline is the portal's own scan."""
    gate = _gate(check_type)
    return and_(
        gate.in_(BASELINE_SOURCE_CHECK_TYPES),
        effective_source(project_id, check_type) == SELF_SCAN,
    )


def cut_over_condition(project_id: ProjectArg, check_type: GateArg) -> ColumnElement[bool]:
    """The pair's SCA verdict lives in the finding layer (stage 2b,
    ``security_check_judgment_states.sca_verdict_cutover_at``)."""
    state = SecurityCheckJudgmentState
    # See :func:`self_scan_history`: the gate may be a column further out.
    return (
        exists()
        .where(
            state.project_id == _project(project_id),
            state.check_type == _gate(check_type),
            state.sca_verdict_cutover_at.is_not(None),
        )
        .correlate_except(state)
    )


def portal_judged_condition(project_id: ProjectArg, check_type: GateArg) -> ColumnElement[bool]:
    """The portal's own scan judges the pair's findings (stage 2b, D2b-10).

    A package gate whose verdict is cut over and whose source in effect is the
    portal's own scan. Everywhere else a SARIF upload judges a shared finding
    and the portal only records that it saw it (D2b-22).
    """
    gate = _gate(check_type)
    return and_(
        gate.in_(BASELINE_SOURCE_CHECK_TYPES),
        cut_over_condition(project_id, check_type),
        effective_source(project_id, check_type) == SELF_SCAN,
    )


def _finding_gate_args(
    project_id: ProjectArg | None, check_type: GateArg | None
) -> tuple[ProjectArg, GateArg]:
    return (
        SecurityFinding.project_id if project_id is None else project_id,
        SecurityFinding.check_type if check_type is None else check_type,
    )


def portal_observation_condition(
    project_id: ProjectArg | None = None, check_type: GateArg | None = None
) -> ColumnElement[bool]:
    """A finding row only the portal's own scan has seen, in a pair the portal
    does not judge (stage 2b-02, D2b-10): an observation, not a finding yet.

    Such a row has no place in any stage 2a path (lists, counts, transitions,
    approvals, exceptions, deadlines, alerts, the first calculation): every
    one of them reads ``security_findings`` with ``~portal_observation_condition()``.
    It becomes a finding when the pair is cut over with the portal's scan as
    its source, or when a SARIF upload reports it too.

    ``project_id`` and ``check_type`` default to the row's own columns; a
    caller that reads one pair passes them, so the source is computed once.
    """
    pid, gate = _finding_gate_args(project_id, check_type)
    finding = SecurityFinding
    return and_(
        finding.check_type.in_(BASELINE_SOURCE_CHECK_TYPES),
        ~finding.observed_by.contains([OBSERVED_BY_SARIF]),
        ~portal_judged_condition(pid, gate),
    )


def portal_judged_row_condition(
    project_id: ProjectArg | None = None, check_type: GateArg | None = None
) -> ColumnElement[bool]:
    """The row is one the portal's own scan judges: the pair is judged by the
    portal (:func:`portal_judged_condition`) and the portal has seen the row."""
    pid, gate = _finding_gate_args(project_id, check_type)
    return and_(
        portal_judged_condition(pid, gate),
        SecurityFinding.observed_by.contains([OBSERVED_BY_PORTAL]),
    )


def row_secondary_condition(
    project_id: ProjectArg | None = None, check_type: GateArg | None = None
) -> ColumnElement[bool]:
    """The row belongs to the secondary source (stage 2b, L2; unit 2b-11).

    Row level twin of :func:`secondary_condition`. Before the portal judges
    the pair this is the pair level rule: every row of a gate whose uploads
    are the secondary source. Once the portal judges the pair (cut over,
    source ``self_scan``) the rows the portal has seen are its findings, with
    a lifecycle, an SLA, exceptions and alerts, and only the rows an upload
    alone reported stay secondary.

    Every path that asks about a row uses this one: the findings list and its
    fold (2a-13), the SLA refresh and sweep, exception recording, the hold
    alert, transitions and approvals. The pair level
    :func:`secondary_condition` stays for the questions asked of a pair: the
    source setting and whether a SARIF upload's run judges anything.
    """
    pid, gate = _finding_gate_args(project_id, check_type)
    return and_(secondary_condition(pid, gate), ~portal_judged_row_condition(pid, gate))


def unit_judges_condition(
    project_id: ProjectArg, check_type: GateArg, tool_family: Any
) -> ColumnElement[bool]:
    """A verdict unit of ``tool_family`` belongs to the path that judges the
    pair (D2b-22, unit 2b-11): a portal unit when the portal judges the pair,
    an upload's unit otherwise. A unit of the other path only observes: its
    holds are the secondary source's, and it neither keeps a finding shown
    when a judging unit lets it go, nor is it counted by the other path."""
    portal_unit = func.coalesce(tool_family == PORTAL_TOOL_FAMILY, literal(False))
    return case(
        (portal_unit, portal_judged_condition(project_id, check_type)),
        else_=~portal_judged_condition(project_id, check_type),
    )


def hold_secondary_condition(
    project_id: ProjectArg, check_type: GateArg, tool_family: Any
) -> ColumnElement[bool]:
    """The hold of a unit of ``tool_family`` is the secondary source's
    (unit 2b-11): an upload's hold on a gate whose uploads are secondary, or a
    portal unit's hold on a pair the portal no longer judges."""
    portal_unit = func.coalesce(tool_family == PORTAL_TOOL_FAMILY, literal(False))
    return case(
        (portal_unit, ~portal_judged_condition(project_id, check_type)),
        else_=secondary_condition(project_id, check_type),
    )


def portal_judges(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    """:func:`portal_judged_condition` for one pair, on a sync session."""
    if check_type not in BASELINE_SOURCE_CHECK_TYPES:
        return False
    return bool(session.execute(select(portal_judged_condition(project_id, check_type))).scalar())


def is_secondary_source(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    """:func:`secondary_condition` for one pair, on a sync session."""
    if check_type not in BASELINE_SOURCE_CHECK_TYPES:
        return False
    return bool(session.execute(select(secondary_condition(project_id, check_type))).scalar())


def is_hold_secondary(
    session: Session, project_id: uuid.UUID, check_type: str, unit_id: uuid.UUID
) -> bool:
    """:func:`hold_secondary_condition` for the hold of one unit."""
    if check_type not in BASELINE_SOURCE_CHECK_TYPES:
        return False
    unit = SecurityCheckUnit
    return bool(
        session.execute(
            select(hold_secondary_condition(project_id, check_type, unit.tool_family)).where(
                unit.id == unit_id
            )
        ).scalar()
    )


def freeze_automatic(
    session: Session, project_id: uuid.UUID, check_type: str, at: datetime | None = None
) -> str | None:
    """Record what the automatic rule gives now, as the gate's judging starts.

    Called with the R1 flag (:func:`services.security_finding_ingest.set_flag`)
    under the judgment lock. A source already recorded stays. Returns the
    source recorded by this call, else ``None`` (also for a gate with one
    source). ``at`` defaults to the transaction's ``now()``.
    """
    if check_type not in BASELINE_SOURCE_CHECK_TYPES:
        return None
    # FOR KEY SHARE first, the lock the foreign key check of the insert takes
    # anyway. A first not-applicable declaration holds the project row FOR
    # UPDATE and then inserts the same key: taken here, the wait comes before
    # this insert's tuple exists, not after, where the two would deadlock.
    session.execute(
        select(literal(1))
        .select_from(Project)
        .where(Project.id == project_id)
        .with_for_update(read=True, key_share=True)
    )
    table = S.__table__
    statement = pg_insert(S).values(
        project_id=project_id,
        check_type=check_type,
        not_applicable=False,
        baseline_source=automatic_source(project_id, check_type),
        baseline_source_origin=BASELINE_SOURCE_ORIGIN_AUTOMATIC,
        baseline_source_changed_at=at if at is not None else func.now(),
    )
    recorded = session.execute(
        statement.on_conflict_do_update(
            constraint="pk_project_security_check_settings",
            set_={
                "baseline_source": statement.excluded.baseline_source,
                "baseline_source_origin": statement.excluded.baseline_source_origin,
                "baseline_source_changed_at": statement.excluded.baseline_source_changed_at,
                # A reason or a person would describe the earlier change.
                "baseline_source_reason": None,
                "baseline_source_changed_by_user_id": None,
                "updated_at": func.now(),
            },
            where=table.c.baseline_source.is_(None),
        ).returning(table.c.baseline_source)
    ).scalar_one_or_none()
    return str(recorded) if recorded is not None else None


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GateSource:
    """The baseline source of one SCA or container gate of a project."""

    check_type: PackageCheckType
    baseline_source: BaselineSource
    configured_source: BaselineSource | None
    #: Findings of the gate the list folds away as the secondary source's
    #: (by the row, unit 2b-11), else 0.
    secondary_total: int

    @property
    def secondary(self) -> bool:
        return self.baseline_source == SELF_SCAN


def _state_statement(project_id: uuid.UUID, check_type: str) -> Any:
    changed_by = (
        select(User.full_name)
        .join(S, S.baseline_source_changed_by_user_id == User.id)
        .where(S.project_id == project_id, S.check_type == check_type)
        .scalar_subquery()
    )
    return select(
        self_scan_history(project_id, check_type).label("history"),
        automatic_source(project_id, check_type).label("automatic"),
        effective_source(project_id, check_type).label("effective"),
        _setting(S.baseline_source, project_id, check_type).label("recorded"),
        _setting(S.baseline_source_origin, project_id, check_type).label("origin"),
        _setting(S.baseline_source_reason, project_id, check_type).label("reason"),
        _setting(S.baseline_source_changed_at, project_id, check_type).label("changed_at"),
        changed_by.label("changed_by"),
    )


async def read_source(
    session: AsyncSession, project_id: uuid.UUID, check_type: str
) -> BaselineSourceRead:
    """The setting and the source in effect. One statement."""
    if check_type not in BASELINE_SOURCE_CHECK_TYPES:
        raise BaselineSourceNotApplicable(check_type)
    row = (await session.execute(_state_statement(project_id, check_type))).one()
    return _read(check_type, row)


def _pinned(recorded: Any, origin: Any) -> BaselineSource | None:
    if origin != BASELINE_SOURCE_ORIGIN_PINNED:
        return None
    return cast_type(BaselineSource, recorded)


def _read(check_type: str, row: Any) -> BaselineSourceRead:
    return BaselineSourceRead(
        check_type=check_type,
        baseline_source=row.effective,
        configured_source=_pinned(row.recorded, row.origin),
        origin=cast_type(BaselineSourceOrigin | None, row.origin),
        automatic_source=row.automatic,
        self_scan_history=bool(row.history),
        reason=row.reason,
        changed_at=row.changed_at,
        changed_by_display_name=row.changed_by,
    )


async def gate_sources(session: AsyncSession, project_id: uuid.UUID) -> list[GateSource]:
    """Both gates with two sources, in one statement, for the findings list."""
    gates = sql_values(column("check_type", String), name="gates").data(
        [(g,) for g in BASELINE_SOURCE_CHECK_TYPES]
    )
    gate = gates.c.check_type
    finding_total = (
        select(func.count())
        .where(
            SecurityFinding.project_id == project_id,
            SecurityFinding.check_type == gate,
            ~portal_observation_condition(project_id, gate),
            # Unit 2b-11: what the list folds away, by the row.
            row_secondary_condition(project_id, gate),
        )
        .scalar_subquery()
    )
    rows = await session.execute(
        select(
            gate,
            effective_source(project_id, gate),
            _setting(S.baseline_source, project_id, gate),
            _setting(S.baseline_source_origin, project_id, gate),
            finding_total,
        )
    )
    found = {
        str(name): GateSource(
            check_type=cast_type(PackageCheckType, str(name)),
            baseline_source=cast_type(BaselineSource, str(effective)),
            configured_source=_pinned(recorded, origin),
            secondary_total=int(total) if effective == SELF_SCAN else 0,
        )
        for name, effective, recorded, origin, total in rows.all()
    }
    return [found[g] for g in BASELINE_SOURCE_CHECK_TYPES]


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


@dataclass
class SwitchCounts:
    rederived: bool = False
    opened: int = 0
    changed: int = 0
    #: The findings the switch moved (stage 3-06 recomputes their priority).
    finding_ids: list[uuid.UUID] = field(default_factory=list)


def rederive_findings(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    new_source: str,
    switched_at: datetime,
    audit: Any,
) -> SwitchCounts:
    """Bring the gate's findings in line with the source now in effect.

    The caller holds the judgment lock and has checked that the gate is judged
    live. Becoming the secondary source rewrites nothing (module docstring).
    """
    # Imported here: the ingest module imports this one for the rule.
    from services import security_finding_judgment as judgment
    from services.security_finding_ingest import finding_row, write_finding_transitions

    counts = SwitchCounts(rederived=True)
    if new_source != SARIF_UPLOAD:
        return counts
    finding = SecurityFinding
    rows = {
        row.id: finding_row(row, secondary=False)
        for row in session.execute(
            select(finding)
            .where(
                finding.project_id == project_id,
                finding.check_type == check_type,
                ~portal_observation_condition(project_id, check_type),
            )
            .order_by(finding.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalars()
    }
    target, run = SecurityFindingTarget, SecurityCheckRun
    targets = [
        judgment.TargetState(
            finding_id=finding_id,
            unit_id=unit_id,
            state=state,
            hold_reason=hold_reason,
            evidence_received_at=received_at,
        )
        for finding_id, unit_id, state, hold_reason, received_at in session.execute(
            select(
                target.finding_id,
                target.unit_id,
                target.state,
                target.hold_reason,
                run.received_at,
            )
            .join(SecurityCheckUnit, SecurityCheckUnit.id == target.unit_id)
            .outerjoin(
                run, and_(run.id == target.evidence_run_id, run.project_id == target.project_id)
            )
            .where(
                target.project_id == project_id,
                target.check_type == check_type,
                # Unit 2b-11: the uploads judge from here on, on their own
                # units' evidence. What a portal unit (stage 2b-09a) showed
                # keeps no upload's finding open.
                SecurityCheckUnit.tool_family.is_distinct_from(PORTAL_TOOL_FAMILY),
            )
        ).all()
    ]
    transitions = judgment.judge_source_switch(
        findings=rows, targets=targets, switched_at=switched_at
    )
    context = {"baseline_source": new_source, "switched_at": switched_at}
    write_finding_transitions(
        session,
        project_id,
        check_type,
        transitions,
        rows,
        audit,
        reason=AUDIT_REASON_FINDING,
        context=lambda _item: context,
        by_config=True,
    )
    opened = [t.finding_id for t in transitions if t.kind == judgment.TRANSITION_SOURCE_SWITCH]
    if opened:
        session.execute(
            update(finding)
            .where(
                finding.id.in_(opened),
                finding.project_id == project_id,
                finding.check_type == check_type,
            )
            .values(source_switched_at=switched_at),
            execution_options={"synchronize_session": False},
        )
    counts.opened = len(opened)
    counts.changed = len(transitions) - len(opened)
    counts.finding_ids = [t.finding_id for t in transitions]
    return counts


def _is_lock_timeout(exc: DBAPIError) -> bool:
    return getattr(getattr(exc, "orig", None), "sqlstate", None) == _LOCK_NOT_AVAILABLE


async def set_source(
    session: AsyncSession,
    actor: CurrentUser,
    project: Project,
    check_type: str,
    payload: BaselineSourceUpdate,
) -> BaselineSourceChange:
    """Pin the gate's baseline source, or go back to the automatic rule.

    The caller authorized the project (team admin). Takes the gate's judgment
    lock first, as the ingest does, then the project and setting rows.
    Going back to the rule on a judged gate records the rule's answer now
    (``origin`` ``automatic``), so the source stays put until the next change.
    The same setting with another reason replaces the reason.
    """
    # Imported here: the ingest service imports the ingest module, which
    # imports this one.
    from services.security_check_ingest_service import acquire_judgment_lock_async
    from services.security_finding_ingest import AuditBatch, flag_set

    if check_type not in BASELINE_SOURCE_CHECK_TYPES:
        raise BaselineSourceNotApplicable(check_type)
    try:
        await acquire_judgment_lock_async(
            session,
            project.id,
            check_type,
            timeout_seconds=security_finding_api_lock_timeout_seconds(),
        )
        # FOR NO KEY UPDATE: holds off archiving, which updates the row, and
        # leaves the FOR KEY SHARE that inserts referencing the project take
        # (an upload's run row, a scan) free, which FOR UPDATE would block.
        archived_at = (
            await session.execute(
                select(Project.archived_at)
                .where(Project.id == project.id)
                .with_for_update(key_share=True)
            )
        ).scalar_one()
        if archived_at is not None:
            raise BaselineSourceProjectArchived()
        row = await session.get(
            S, (project.id, check_type), populate_existing=True, with_for_update=True
        )
        before = (await session.execute(_state_statement(project.id, check_type))).one()
        if payload.baseline_source == SELF_SCAN and not before.history:
            raise BaselineSourceNoSelfScan(check_type)
        judged = await session.run_sync(lambda sync: flag_set(sync, project.id, check_type))
        target: tuple[str | None, str | None]
        if payload.baseline_source is not None:
            target = (payload.baseline_source, BASELINE_SOURCE_ORIGIN_PINNED)
        elif judged:
            # The automatic rule's answer now, kept until the next change.
            target = (str(before.automatic), BASELINE_SOURCE_ORIGIN_AUTOMATIC)
        else:
            target = (None, None)
        current = (
            (row.baseline_source, row.baseline_source_origin, row.baseline_source_reason)
            if row is not None
            else (None, None, None)
        )
        counts = SwitchCounts()
        switched_at: datetime | None = None
        if current != (*target, payload.reason):
            now: datetime = (await session.execute(select(func.now()))).scalar_one()
            if row is None:
                row = S(project_id=project.id, check_type=check_type, not_applicable=False)
                session.add(row)
            row.baseline_source, row.baseline_source_origin = target
            row.baseline_source_reason = payload.reason
            row.baseline_source_changed_at = now
            row.baseline_source_changed_by_user_id = actor.id
            # The audit listener records the row here, with the actor.
            await session.flush()
            after = (await session.execute(_state_statement(project.id, check_type))).one()
            if after.effective != before.effective:
                switched_at = now
                audit = AuditBatch.for_request(project.team_id, actor.id)

                def _switch(sync: Session) -> SwitchCounts:
                    result = SwitchCounts()
                    if security_finding_states_enabled() and judged:
                        result = rederive_findings(
                            sync,
                            project.id,
                            check_type,
                            new_source=after.effective,
                            switched_at=now,
                            audit=audit,
                        )
                    if security_finding_states_enabled():
                        # Exceptions follow the source (unit 2a-11): cleared
                        # on the secondary source, recorded on the baseline.
                        from services.security_finding_ingest import apply_exceptions

                        apply_exceptions(
                            sync,
                            project.id,
                            check_type,
                            audit,
                            cause="baseline_source_switched",
                        )
                    audit.add(
                        "update",
                        "project_security_check_settings",
                        f"{project.id}:{check_type}",
                        {
                            "reason": AUDIT_REASON_SWITCHED,
                            "project_id": project.id,
                            "check_type": check_type,
                            "previous_baseline_source": before.effective,
                            "baseline_source": after.effective,
                            "previous_configured_source": _pinned(before.recorded, before.origin),
                            "configured_source": _pinned(after.recorded, after.origin),
                            "origin": after.origin,
                            "switched_at": now,
                            "findings_rederived": result.rederived,
                            "findings_opened": result.opened,
                            "findings_changed": result.changed,
                        },
                    )
                    audit.flush(sync)
                    # Stage 3-06: a switch moves statuses, which are no
                    # priority input; the rows it moved get a stored value
                    # now if they had none, the rest of the pair is the
                    # task's (no-op while PRIORITY_STORAGE_ENABLED is off).
                    from services.finding_priority_store import recompute_touched

                    recompute_touched(
                        sync, project.id, check_type, result.finding_ids, cause="baseline_source"
                    )
                    # Stage 4 (4-13): the switch moved statuses the gates count.
                    from services.gate_verdict_triggers import (
                        request_reevaluation_after_commit,
                    )

                    request_reevaluation_after_commit(sync, [project.id], cause="baseline_source")
                    return result

                counts = await session.run_sync(_switch)
        else:
            after = before
        answer = BaselineSourceChange(
            **_read(check_type, after).model_dump(),
            switched_at=switched_at,
            findings_rederived=counts.rederived,
            findings_opened=counts.opened,
            findings_changed=counts.changed,
        )
    except DBAPIError as exc:
        await session.rollback()
        if _is_lock_timeout(exc):
            raise BaselineSourceBusy() from exc
        raise
    except BaseException:
        # Release the locks now rather than when the request's session closes.
        await session.rollback()
        raise
    await session.commit()
    if switched_at is not None:
        log.info(
            "security_check.baseline_source.switched",
            actor_id=str(actor.id),
            project_id=str(project.id),
            check_type=check_type,
            baseline_source=answer.baseline_source,
            findings_rederived=counts.rederived,
            findings_opened=counts.opened,
            findings_changed=counts.changed,
        )
        await notify_admins(session, project, check_type, answer.baseline_source)
    return answer


def _notification_text(project_name: str, check_type: str, source: str) -> tuple[str, str, str]:
    """``(message_key, title, body)``: the English fallback of the catalog text."""
    if source == SARIF_UPLOAD:
        return (
            MESSAGE_KEY_TO_UPLOAD,
            f"SARIF uploads are now the baseline: {project_name}",
            f"{check_type} of {project_name} is now judged on SARIF uploads. "
            "The portal's own scan of it is the secondary source.",
        )
    return (
        MESSAGE_KEY_TO_SELF_SCAN,
        f"The portal's own scan is now the baseline: {project_name}",
        f"{check_type} of {project_name} is now judged on the portal's own scan. "
        "SARIF uploads of it are the secondary source: their findings get no state "
        "and no alerts.",
    )


def _recorded_text(project_name: str, check_type: str) -> tuple[str, str]:
    """``(title, body)``: the English fallback of the catalog text of
    :data:`MESSAGE_KEY_RECORDED_SELF_SCAN`."""
    return (
        f"SARIF uploads are the secondary source: {project_name}",
        f"SARIF uploads of {check_type} in {project_name} are now the secondary "
        "source because the portal scans this project. Their findings get no "
        "state and no alerts. A Team Admin can make the uploads the baseline.",
    )


def _queue(
    project_id: uuid.UUID,
    user_ids: Sequence[uuid.UUID],
    message_key: str,
    title: str,
    body: str,
    params: dict[str, Any],
) -> int:
    """Queue one in-app notification per person. A broker failure is logged
    per person and skipped."""
    from services.security_check_alerts import KIND
    from tasks.notify import send_notification_task

    queued = 0
    for user_id in user_ids:
        try:
            send_notification_task.delay(
                KIND,
                {"project_id": str(project_id)},
                [],  # channels: in-app only
                [],
                user_id=str(user_id),
                in_app_title=title,
                in_app_body=body,
                in_app_link=f"/projects/{project_id}?tab=devsecops",
                in_app_target_table="projects",
                in_app_target_id=str(project_id),
                in_app_message_key=message_key,
                in_app_params=params,
            )
            queued += 1
        except Exception as exc:  # noqa: BLE001 - the change is committed already
            log.warning(
                "security_check.baseline_source.notify_failed",
                project_id=str(project_id),
                message_key=message_key,
                error_type=type(exc).__name__,
            )
    return queued


async def notify_admins(
    session: AsyncSession, project: Project, check_type: str, source: str
) -> int:
    """Queue an in-app notification of the new source for each team admin
    of the project. Best effort, after the commit: any failure, of the
    admins query or of the broker, is logged and leaves the change in place.
    Returns how many were queued."""
    try:
        # Imported here: the alerts module imports this one for the rule.
        from services.security_check_alerts import _admins

        message_key, title, body = _notification_text(project.name, check_type, source)
        params = {"project_name": project.name, "check_type": check_type}
        admins = await _admins(session, project.team_id)
        return _queue(project.id, admins, message_key, title, body, params)
    except Exception as exc:  # noqa: BLE001 - the change is committed already
        log.warning(
            "security_check.baseline_source.notify_failed",
            project_id=str(project.id),
            message_key=None,
            error_type=type(exc).__name__,
        )
        try:
            await session.rollback()
        except Exception:  # noqa: BLE001, S110 - the session is closed after the request
            pass
        return 0


def notify_recorded_self_scan(project_id: uuid.UUID, check_type: str) -> int:
    """The first judgment of the gate recorded the portal's own scan as its
    baseline (:func:`freeze_automatic`): tell the team admins, who did not
    choose it. Called by the workers after their transaction commits, on a
    session of its own. Best effort: any failure is logged. Returns how many
    were queued."""
    from core.db import sync_session_scope
    from services.security_check_alerts import admins_sync

    try:
        with sync_session_scope() as session:
            project = session.execute(
                select(Project.name, Project.team_id).where(Project.id == project_id)
            ).one()
            admins = admins_sync(session, project.team_id)
            session.rollback()
        title, body = _recorded_text(project.name, check_type)
        params = {"project_name": project.name, "check_type": check_type}
        return _queue(project_id, admins, MESSAGE_KEY_RECORDED_SELF_SCAN, title, body, params)
    except Exception as exc:  # noqa: BLE001 - the judgment is committed already
        log.warning(
            "security_check.baseline_source.notify_failed",
            project_id=str(project_id),
            message_key=MESSAGE_KEY_RECORDED_SELF_SCAN,
            error_type=type(exc).__name__,
        )
        return 0


__all__ = [
    "AUDIT_REASON_FINDING",
    "AUDIT_REASON_SWITCHED",
    "MESSAGE_KEYS",
    "MESSAGE_KEY_RECORDED_SELF_SCAN",
    "MESSAGE_KEY_TO_SELF_SCAN",
    "MESSAGE_KEY_TO_UPLOAD",
    "SARIF_UPLOAD",
    "GateSource",
    "SwitchCounts",
    "automatic_source",
    "cut_over_condition",
    "effective_source",
    "freeze_automatic",
    "gate_sources",
    "PORTAL_TOOL_FAMILY",
    "hold_secondary_condition",
    "is_hold_secondary",
    "is_secondary_source",
    "notify_admins",
    "portal_judged_condition",
    "portal_judges",
    "portal_observation_condition",
    "notify_recorded_self_scan",
    "read_source",
    "rederive_findings",
    "row_secondary_condition",
    "unit_judges_condition",
    "secondary_condition",
    "self_scan_history",
    "set_source",
]
