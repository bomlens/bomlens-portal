# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``/v1/dashboard/action-queue`` — what needs a person, right now.

How the blocked builds are decided
----------------------------------
By the build gate itself, asked about every accessible project at once
(``services.stated_gate.stated_current_verdicts``): the same scan, settings,
policies and exceptions as ``GET /v1/projects/{id}/gate-result``, in a number
of statements that does not grow with the portfolio. This module used to
aggregate the gate's inputs a second time, and the two drifted apart on every
setting only one of them read. ``tests/integration/test_action_queue_gate_parity.py``
still runs both over the same rows.

Nothing is stored. Stamping the verdict onto the scan row and caching the
aggregate share the same defect: the gate's inputs are mutable after the scan
finishes. Triage moves a finding to ``not_affected``, and an admin edits a
team's policy. A stored verdict would keep reporting "blocked" after the
blocking CVE was dismissed, and the invalidation surface needed to prevent
that is larger than the problem. Query *cost* still grows with the portfolio,
since the gate reads every open finding in scope, which is why the route
stays rate limited per actor.

Team isolation rides ``services.dashboard_service._accessible_project_ids``,
the same helper the summary endpoint uses, so there is one definition of
"projects this caller may see" rather than a second one here.

The project list's ``gate=blocked``, ``kev_due`` and ``stale`` filters
(``filter_queue_projects``) decide membership with the same functions the
buckets are counted with, so the rule does not gain a third copy. Each bucket
reports its exact count beside a preview capped at ``BUCKET_LIMIT``; the
count is what the dashboard links to the filtered list with, and
``tests/integration/test_project_list_queue_filters.py`` holds the two equal
past both the preview cap and the list's page size.
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, date, datetime, timedelta
from typing import Any, NamedTuple
from typing import cast as cast_type

import structlog
from sqlalchemy import Select, String, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.sql.selectable import Subquery

from core.security import CurrentUser
from models import (
    ComponentApproval,
    Project,
    Scan,
    Vulnerability,
    VulnerabilityFinding,
)
from models.security_finding_vocab import VERDICT_READ_CURRENT
from schemas.action_queue import (
    ActionQueue,
    GateBlockedBy,
    GateBlockedProject,
    GateBlocker,
    KevSlaBucket,
    StaleProject,
)
from services.dashboard_service import (
    _accessible_project_ids,
    _among,
)
from services.gate_checks import sca_blockers
from services.policy_gate import GateResult
from services.sca_verdict import package_open_condition, verdict_select
from services.scan_resolution import current_scans
from services.stated_gate import stated_current_verdicts, verdict_snapshot

logger = structlog.get_logger("action_queue.service")

# A project with no successful scan in this long is not being watched, whatever
# its last verdict said. Two weeks is long enough that a normal fortnightly
# cadence does not trip it and short enough that a forgotten project surfaces
# inside a sprint.
STALE_SCAN_DAYS = 14

# How far ahead a KEV remediation deadline counts as "imminent". CISA due dates
# are absolute, so the useful question is "is this close enough that starting
# now still leaves time", not "how long has it been open".
KEV_DUE_SOON_DAYS = 7

# Rows returned per bucket. The queue is a prompt to act, not a work list —
# past a handful of entries the user should be on the dedicated page, and an
# unbounded list would let one noisy project crowd out every other signal.
BUCKET_LIMIT = 10


def _scan_verdicts(verdicts: Select[Any], scan_ids: list[uuid.UUID]) -> Subquery:
    """Every finding of ``scan_ids`` with its verdict, and the columns the
    queue groups and joins by.

    ``verdicts`` is the accessor's statement (``sca_verdict.verdict_select``)
    in the read mode the caller names. The queue builds on it instead of
    joining the accessor's view to ``vulnerability_findings``, so a portfolio
    read passes over the findings once: over 200 scans of 1,000 findings each
    the view join took about twice as long (unit 2b-05a measurement).
    """
    return (
        verdicts.add_columns(
            VulnerabilityFinding.vulnerability_id.label("vulnerability_id"),
            Scan.project_id.label("project_id"),
        )
        .where(VulnerabilityFinding.scan_id.in_(scan_ids))
        .subquery("queue_verdicts")
    )


def _blockers(result: GateResult) -> list[GateBlocker]:
    """What fails the gate, by name, in the order ``reason`` tells it."""
    critical: tuple[str, ...] = ("critical",) if result.critical_cve_count > 0 else ()
    return [cast_type(GateBlocker, code) for code in (*critical, *sca_blockers(result))]


class BlockedBuilds(NamedTuple):
    #: Every project the build gate blocks on its current scan, worst first.
    #: Uncapped: the caller decides how many rows to show, and the length of
    #: this list is the exact count the dashboard reports.
    projects: list[GateBlockedProject]
    #: How many pass only because exceptions released their critical findings.
    #: None where the gate counts excepted findings in every one of them.
    released: int | None
    #: The scans the verdicts are on: one per project that has one.
    scan_ids: list[uuid.UUID]


async def _blocked_builds(
    session: AsyncSession, *, project_ids: list[uuid.UUID]
) -> BlockedBuilds:
    """The gate's verdict on every one of ``project_ids``, read in one
    snapshot. It may end the session's transaction (``verdict_snapshot``)."""
    async with verdict_snapshot(session):
        stated = await stated_current_verdicts(session, project_ids)
        verdicts = {p: v.result for p, v in stated.items() if v.result.gate == "fail"}
        projects = await _blocked_projects(session, verdicts, project_ids=project_ids)
    # A critical finding fails the gate, so a pass with one released is a pass
    # because of the exception.
    released = (
        sum(1 for v in stated.values() if v.result.gate == "pass" and v.released_by_exception)
        if any(v.released_by_exception is not None for v in stated.values())
        else None
    )
    scan_ids = [v.result.scan_id for v in stated.values() if v.result.scan_id is not None]
    return BlockedBuilds(projects, released, scan_ids)


async def _blocked_for_projects(
    session: AsyncSession, *, project_ids: list[uuid.UUID]
) -> list[GateBlockedProject]:
    return (await _blocked_builds(session, project_ids=project_ids)).projects


async def _blocked_projects(
    session: AsyncSession,
    verdicts: dict[uuid.UUID, GateResult],
    *,
    project_ids: list[uuid.UUID],
) -> list[GateBlockedProject]:
    if not verdicts:
        return []

    name_rows = (
        await session.execute(
            select(Project.id, Project.name)
            .where(_among(Project.id, list(verdicts)))
            # Redundant today (the verdicts are asked for with scoped ids), but
            # it keeps the isolation inside the statement that reads the rows,
            # rather than two calls away where a later edit could widen the id
            # list without noticing.
            .where(_among(Project.id, project_ids))
        )
    ).all()

    blocked: list[GateBlockedProject] = []
    for project_id, name in name_rows:
        result = verdicts[project_id]
        assert result.scan_id is not None  # noqa: S101 - only judged scans fail
        blocked.append(
            GateBlockedProject(
                project_id=project_id,
                project_name=name,
                scan_id=result.scan_id,
                critical_cve_count=result.critical_cve_count,
                forbidden_license_count=result.forbidden_license_count,
                epss_gate_count=result.epss_gate_count,
                malicious_component_count=result.malicious_component_count,
                kev_gate_count=result.kev_gate_count,
                eol_gate_count=result.eol_gate_count,
                source_match_blocking_count=(
                    0 if result.source_match is None else result.source_match.blocking_count
                ),
                blocked_by=_blockers(result),
                reason=result.reason,
            )
        )
    # Worst first, then by name. The name is not cosmetic: without a
    # tie-break, two projects with equal totals swap places between calls and
    # the one dropped at the BUCKET_LIMIT boundary changes at random.
    blocked.sort(
        key=lambda b: (
            -(
                b.critical_cve_count
                + b.forbidden_license_count
                + b.epss_gate_count
                + b.malicious_component_count
                + b.kev_gate_count
                + b.eol_gate_count
                + b.source_match_blocking_count
            ),
            b.project_name,
            str(b.project_id),
        )
    )
    return blocked


class KevFindingCounts(NamedTuple):
    """Open KEV findings by deadline, for one scan set (the project band)."""

    overdue: int
    due_soon: int


def _open_kev_findings(
    scan_ids: list[uuid.UUID], *, today: date
) -> tuple[Select[Any], Subquery]:
    """The open KEV findings that count as due: past, or within the window.

    One definition for both readers below, so "a KEV finding the queue counts"
    and "a KEV finding that puts a project on the ``kev_due`` list" cannot
    drift apart. The caller adds its own columns, from the statement or from
    the findings subquery returned beside it.

    A deadline is work owed now, so "open" is the verdict accessor's
    ``current`` reading: a finding the default branch resolved is not due.
    """
    # `kev` / `kev_due_date` live on the vulnerability, alongside `severity` —
    # the finding row carries triage state, not the CVE's own attributes.
    verdict = _scan_verdicts(verdict_select(VERDICT_READ_CURRENT), scan_ids)
    stmt = (
        select()
        .select_from(verdict)
        .join(Vulnerability, Vulnerability.id == verdict.c.vulnerability_id)
        .where(*open_kev_due_predicates(today=today, open_finding=package_open_condition(verdict)))
    )
    return stmt, verdict


def open_kev_due_predicates(
    *, today: date, open_finding: ColumnElement[bool]
) -> tuple[Any, ...]:
    """What makes a finding an open KEV finding that counts as due.

    Over ``vulnerability_findings`` joined to ``vulnerabilities``. Shared with
    the project findings list's ``kev_due`` filter, so the count on a
    project's Overview tab opens exactly the rows it counts. ``open_finding``
    is the caller's "this finding is open": the accessor's open condition
    here; the findings list passes its own until it reads through the
    accessor (unit 2b-08a), and the two agree on every pair not cut over.
    """
    return (
        Vulnerability.kev.is_(True),
        Vulnerability.kev_due_date.is_not(None),
        Vulnerability.kev_due_date <= today + timedelta(days=KEV_DUE_SOON_DAYS),
        open_finding,
    )


async def _kev_sla(
    session: AsyncSession,
    *,
    scan_ids: list[uuid.UUID],
    today: date,
) -> KevFindingCounts:
    """Open KEV findings past, or close to, their CISA remediation date.

    Finding counts, for one project's band (``project_governance_service``).
    The portfolio queue counts projects instead (:func:`_kev_due_projects`),
    because its number links to a project list.

    Counted over the current scan of each project so a superseded scan's
    findings do not double-count, and restricted to open statuses because a
    dismissed finding is not work.
    """
    if not scan_ids:
        return KevFindingCounts(overdue=0, due_soon=0)

    overdue_case = func.count().filter(Vulnerability.kev_due_date < today)
    stmt, _ = _open_kev_findings(scan_ids, today=today)
    row = (await session.execute(stmt.add_columns(overdue_case, func.count()))).one()
    overdue = int(row[0])
    return KevFindingCounts(overdue=overdue, due_soon=int(row[1]) - overdue)


async def _kev_due_projects(
    session: AsyncSession,
    *,
    scan_ids: list[uuid.UUID],
    today: date,
) -> dict[uuid.UUID, date]:
    """Projects with an open KEV finding due by the end of the window.

    Maps each such project to its earliest due date, so the caller can tell
    an overdue project (earliest date before ``today``) from one only due
    soon. One grouped query over the given scans.
    """
    if not scan_ids:
        return {}
    open_kev, verdict = _open_kev_findings(scan_ids, today=today)
    stmt = open_kev.add_columns(
        verdict.c.project_id, func.min(Vulnerability.kev_due_date)
    ).group_by(verdict.c.project_id)
    return {
        project_id: earliest
        for project_id, earliest in (await session.execute(stmt)).all()
    }


def _kev_bucket(due: dict[uuid.UUID, date], *, today: date) -> KevSlaBucket:
    overdue = sum(1 for earliest in due.values() if earliest < today)
    return KevSlaBucket(
        project_count=len(due),
        overdue=overdue,
        due_soon=len(due) - overdue,
    )


def _stale_where(project_ids: list[uuid.UUID], *, now: datetime) -> tuple[Any, Any]:
    """``(last success subquery, predicate)`` for "no successful scan lately".

    Shared by the queue's stale bucket and the project list's ``stale``
    filter. A project that has never succeeded counts as stale from its
    creation, not from never: otherwise a project registered and then
    forgotten stays invisible precisely because nothing ever ran on it.
    """
    cutoff = now - timedelta(days=STALE_SCAN_DAYS)
    last_success = (
        select(
            Scan.project_id.label("project_id"),
            func.max(Scan.created_at).label("last_at"),
        )
        .where(_among(Scan.project_id, project_ids))
        .where(cast(Scan.status, String) == "succeeded")
        .group_by(Scan.project_id)
        .subquery()
    )
    predicate = (
        (last_success.c.last_at.is_(None) & (Project.created_at < cutoff))
        | (last_success.c.last_at < cutoff)
    )
    return last_success, predicate


async def _stale_projects(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
    now: datetime,
    limit: int | None = BUCKET_LIMIT,
) -> tuple[list[StaleProject], int]:
    """Projects with no successful scan inside ``STALE_SCAN_DAYS``.

    Returns the first ``limit`` rows, oldest first, and the exact number of
    stale projects. The count rides the same statement as a window over the
    whole match (evaluated before ``LIMIT``), so it costs no extra query.
    """
    if not project_ids:
        return [], 0

    last_success, predicate = _stale_where(project_ids, now=now)
    stmt = (
        select(
            Project.id,
            Project.name,
            last_success.c.last_at,
            func.count().over().label("total"),
        )
        .outerjoin(last_success, last_success.c.project_id == Project.id)
        .where(_among(Project.id, project_ids))
        .where(predicate)
        .order_by(last_success.c.last_at.asc().nullsfirst(), Project.name, Project.id)
    )
    if limit is not None:
        stmt = stmt.limit(limit)
    rows = (await session.execute(stmt)).all()

    stale = [
        StaleProject(
            project_id=project_id,
            project_name=name,
            last_succeeded_at=last_at,
        )
        for project_id, name, last_at, _total in rows
    ]
    return stale, int(rows[0][3]) if rows else 0


async def _pending_approvals(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
) -> int:
    if not project_ids:
        return 0
    stmt = (
        select(func.count())
        .select_from(ComponentApproval)
        .where(ComponentApproval.project_id.in_(project_ids))
        .where(cast(ComponentApproval.status, String).in_(("pending", "under_review")))
    )
    return int((await session.execute(stmt)).scalar_one())


async def filter_queue_projects(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
    gate_blocked: bool = False,
    kev_due: bool = False,
    stale: bool = False,
    now: datetime | None = None,
) -> list[uuid.UUID]:
    """The subset of ``project_ids`` in every requested queue bucket.

    What ``GET /v1/projects?gate=blocked|kev_due=1|stale=1`` filters with.
    Each bucket is decided by the same function the action queue counts it
    with, over the ids the list has already scoped, so a dashboard number
    and the rows its link opens are the same set by construction (and
    ``tests/integration/test_project_list_queue_filters.py`` holds them to
    it). The caller owns scoping: this only ever narrows what it is given.
    """
    moment = now or datetime.now(tz=UTC)
    kept = list(project_ids)
    if not kept or not (gate_blocked or kev_due or stale):
        return kept

    if gate_blocked:
        blocked = {b.project_id for b in await _blocked_for_projects(session, project_ids=kept)}
        kept = [pid for pid in kept if pid in blocked]
    if kev_due and kept:
        scan_ids = list((await current_scans(session, kept)).values())
        due = await _kev_due_projects(session, scan_ids=scan_ids, today=moment.date())
        kept = [pid for pid in kept if pid in due]

    if stale and kept:
        last_success, predicate = _stale_where(kept, now=moment)
        matched = set(
            (
                await session.execute(
                    select(Project.id)
                    .outerjoin(last_success, last_success.c.project_id == Project.id)
                    .where(_among(Project.id, kept))
                    .where(predicate)
                )
            ).scalars()
        )
        kept = [pid for pid in kept if pid in matched]
    return kept


async def get_action_queue(
    session: AsyncSession,
    *,
    actor: CurrentUser,
    now: datetime | None = None,
) -> ActionQueue:
    """Everything waiting on a person, scoped to the caller's projects.

    ``now`` is injectable so tests can pin the clock rather than seed data
    relative to wall time — a date-boundary bug that only appears near
    midnight is not something to discover in production.

    Every bucket carries its exact count next to a preview capped at
    ``BUCKET_LIMIT``: the count is what the dashboard shows and what its link
    opens, the preview is only the first rows.
    """
    moment = now or datetime.now(tz=UTC)
    project_ids = await _accessible_project_ids(session, actor=actor)
    # The KEV bucket reads the scans the gate was just asked about.
    blocked, released, scan_ids = await _blocked_builds(session, project_ids=project_ids)
    stale, stale_count = await _stale_projects(
        session, project_ids=project_ids, now=moment
    )
    kev_due = await _kev_due_projects(session, scan_ids=scan_ids, today=moment.date())

    queue = ActionQueue(
        pending_approvals=await _pending_approvals(session, project_ids=project_ids),
        kev_sla=_kev_bucket(kev_due, today=moment.date()),
        gate_blocked=blocked[:BUCKET_LIMIT],
        gate_blocked_count=len(blocked),
        gate_blocked_by=GateBlockedBy.model_validate(
            Counter(code for b in blocked for code in b.blocked_by)
        ),
        gate_released_count=released,
        stale_projects=stale,
        stale_project_count=stale_count,
    )
    logger.info(
        "action_queue.built",
        project_count=len(project_ids),
        pending_approvals=queue.pending_approvals,
        gate_blocked=queue.gate_blocked_count,
        kev_due=queue.kev_sla.project_count,
        stale=queue.stale_project_count,
    )
    return queue


__all__ = [
    "BUCKET_LIMIT",
    "KEV_DUE_SOON_DAYS",
    "STALE_SCAN_DAYS",
    "filter_queue_projects",
    "get_action_queue",
    "open_kev_due_predicates",
]
