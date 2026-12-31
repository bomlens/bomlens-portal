# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The one build gate verdict every surface states (units Q1-13a, Q1-13c).

``services.policy_gate.evaluate_gate`` counts an open critical finding
whether or not an approved exception released it. Where the project's
organization has ``gate_reflects_exceptions`` on, the gate result, its SARIF
document, the PR comment, the project header, the release list, the release
comparison and the list of blocked builds all leave those findings out, and
where it is off none of them does. ``GATE_FIELD_REFLECTS_EXCEPTIONS``, when
set, decides for every organization instead (:func:`projects_reading_exceptions`).
They read the verdict here so that no two of them can answer differently;
``tests/unit/test_stated_gate_callers.py`` holds that nothing else calls
``evaluate_gate``.

No verdict is stored. A release's verdict is computed when it is read, with
today's policies, triage and exceptions, so it goes back to ``fail`` once the
exception that released it ends.

The dashboard's blocked list and the project list's ``gate=blocked`` filter
ask for a whole portfolio at once (:func:`stated_current_verdicts`), which the
same code decides.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Collection
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime

import structlog
from sqlalchemy import func, literal, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import gate_reflects_exceptions_for_all
from models import Organization, Project, Team
from services.gate_checks import (
    CurrentScan,
    checks_snapshot,
    reflect_exceptions,
    reflect_exceptions_on_current_scans,
    released_finding_ids,
)
from services.policy_gate import GateResult, evaluate_gate, evaluate_gates
from services.scan_resolution import current_scans
from services.security_finding_read_service import projects_recording_an_exception

log = structlog.get_logger("stated_gate")


@dataclass(frozen=True)
class StatedVerdict:
    result: GateResult
    #: Critical findings ``result`` does not count because of an exception.
    #: None where the gate does not read exceptions.
    released_by_exception: int | None = None
    #: Those findings, for the surfaces that list findings beside the
    #: verdict. None where the gate does not read exceptions, or when not
    #: asked for.
    left_out: frozenset[uuid.UUID] | None = None
    #: What ``evaluate_gate`` answered, before any exception: the input of
    #: ``evaluate_checks_in_snapshot(evaluated=...)``.
    evaluated: GateResult | None = field(default=None, compare=False, repr=False)


async def projects_reading_exceptions(
    session: AsyncSession, project_ids: Collection[uuid.UUID]
) -> frozenset[uuid.UUID]:
    """Those of ``project_ids`` whose gate leaves out what an approved
    exception released: all or none when the deployment decides, else the ones
    whose organization does. In one statement, the ids as one array."""
    for_all = gate_reflects_exceptions_for_all()
    if for_all is not None:
        return frozenset(project_ids) if for_all else frozenset()
    if not project_ids:
        return frozenset()
    wanted = literal(list(project_ids), ARRAY(PG_UUID(as_uuid=True)))
    rows = await session.execute(
        select(Project.id)
        .join(Team, Team.id == Project.group_id)
        .join(Organization, Organization.id == Team.organization_id)
        .where(Project.id == func.any(wanted), Organization.gate_reflects_exceptions.is_(True))
    )
    return frozenset(rows.scalars())


async def reads_exceptions(session: AsyncSession, project_id: uuid.UUID) -> bool:
    """:func:`projects_reading_exceptions` for one project."""
    return bool(await projects_reading_exceptions(session, [project_id]))


@asynccontextmanager
async def verdict_snapshot(session: AsyncSession) -> AsyncIterator[None]:
    """One snapshot for the reads of :func:`stated_verdict`: a scan finishing
    between two of them could renew a path exception for a finding of an older
    scan, and the organization's setting could change. Ends the session's
    transaction, so enter it after the access checks and before anything is
    written. Nothing happens where the deployment turned exceptions off for
    every organization."""
    if gate_reflects_exceptions_for_all() is False:
        yield
        return
    await session.commit()
    async with checks_snapshot(session):
        yield


async def stated_verdict(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    scan_id: uuid.UUID | None = None,
    ref: str | None = None,
    origin: str | None = None,
    listed: bool = False,
    current: CurrentScan | None = None,
    reflects: bool | None = None,
) -> StatedVerdict:
    """The gate's verdict as every surface states it. Where the project's gate
    reads exceptions it leaves out what an approved one released (and with
    ``listed`` names those findings); elsewhere it is ``evaluate_gate``'s.
    ``reflects`` is what :func:`reads_exceptions` answered, for a caller that
    asked already.

    Call it inside one snapshot (:func:`verdict_snapshot`). The date
    exceptions are judged on is read once, so midnight between two reads
    cannot release a finding in the one and not in the other. ``current``
    saves looking up the project's current scan again for a caller that
    judges several scans of one project in that snapshot."""
    result = await evaluate_gate(
        session, project_id, scan_id=scan_id, ref=ref, origin=origin
    )
    if reflects is None:
        reflects = await reads_exceptions(session, project_id)
    if not reflects:
        return StatedVerdict(result, evaluated=result)
    today = datetime.now(tz=UTC).date()
    reflected = await reflect_exceptions(session, project_id, result, today=today, current=current)
    released = result.critical_cve_count - reflected.critical_cve_count
    if not listed:
        return StatedVerdict(reflected, released, evaluated=result)
    left_out = await released_finding_ids(session, project_id, result, reflected, today=today)
    return StatedVerdict(reflected, released, left_out, evaluated=result)


async def stated_current_verdicts(
    session: AsyncSession, project_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, StatedVerdict]:
    """:func:`stated_verdict` of each project on its current scan, in a number
    of statements that does not grow with the projects. One without a
    succeeded scan is not in the answer.

    The caller answers for access to every one of ``project_ids``, and calls
    it inside :func:`verdict_snapshot`, for the reason given there."""
    results = await evaluate_gates(session, await current_scans(session, project_ids))
    reading = await projects_reading_exceptions(session, results.keys())
    reflected = await reflect_exceptions_on_current_scans(
        session,
        {project_id: result for project_id, result in results.items() if project_id in reading},
        today=datetime.now(tz=UTC).date(),
    )
    return {
        project_id: StatedVerdict(
            reflected[project_id],
            result.critical_cve_count - reflected[project_id].critical_cve_count,
        )
        if project_id in reflected
        else StatedVerdict(result)
        for project_id, result in results.items()
    }


#: Longest :func:`projects_exceptions_would_pass` may take, and the most
#: projects it judges; past either the number is not worked out.
PREVIEW_DEADLINE_SECONDS = 2.0
PREVIEW_PROJECT_LIMIT = 5_000
_QUERY_CANCELED = "57014"


async def projects_exceptions_would_pass(
    session: AsyncSession, organization_id: uuid.UUID
) -> int | None:
    """How many of the organization's projects have a gate that fails on their
    current scan now and would pass once it reads exceptions. None when that
    takes too long to work out. Reads one snapshot of its own, so it ends the
    session's transaction: call it before anything is locked or written.

    Only a project with a finding that records an exception can be one."""
    recorded = projects_recording_an_exception("sca").subquery()
    stmt = (
        select(Project.id)
        .join(Team, Team.id == Project.group_id)
        .join(recorded, recorded.c.project_id == Project.id)
        .where(Team.organization_id == organization_id, Project.archived_at.is_(None))
        .limit(PREVIEW_PROJECT_LIMIT + 1)
    )
    await session.rollback()
    try:
        async with asyncio.timeout(PREVIEW_DEADLINE_SECONDS), checks_snapshot(session):
            # The server stops a statement by itself too.
            limit = f"{int(PREVIEW_DEADLINE_SECONDS * 1000)}ms"
            await session.execute(select(func.set_config("statement_timeout", limit, True)))
            project_ids = list((await session.execute(stmt)).scalars())
            if len(project_ids) > PREVIEW_PROJECT_LIMIT:
                return None
            results = await evaluate_gates(session, await current_scans(session, project_ids))
            failing = {p: result for p, result in results.items() if result.gate == "fail"}
            reflected = await reflect_exceptions_on_current_scans(
                session, failing, today=datetime.now(tz=UTC).date()
            )
            return sum(result.gate == "pass" for result in reflected.values())
    except TimeoutError:
        # Stopped at the snapshot's first statement, nothing else ended it.
        await session.rollback()
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) != _QUERY_CANCELED:
            raise
    log.warning("gate.exceptions_preview_not_worked_out", organization_id=str(organization_id))
    return None


__all__ = [
    "StatedVerdict",
    "projects_exceptions_would_pass",
    "projects_reading_exceptions",
    "reads_exceptions",
    "stated_current_verdicts",
    "stated_verdict",
    "verdict_snapshot",
]
