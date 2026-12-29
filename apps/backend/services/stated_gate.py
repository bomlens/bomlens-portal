# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The one build gate verdict every surface states (units Q1-13a, Q1-13c).

``services.policy_gate.evaluate_gate`` counts an open critical finding
whether or not an approved exception released it. With
``GATE_FIELD_REFLECTS_EXCEPTIONS`` on, the gate result, its SARIF document,
the PR comment, the project header, the release list, the release comparison
and the list of blocked builds all leave those findings out, and with it off
none of them does.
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

import uuid
from collections.abc import AsyncIterator, Collection
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from core.config import gate_field_reflects_exceptions_enabled
from services.gate_checks import (
    CurrentScan,
    checks_snapshot,
    reflect_exceptions,
    reflect_exceptions_on_current_scans,
    released_finding_ids,
)
from services.policy_gate import GateResult, evaluate_gate, evaluate_gates
from services.scan_resolution import current_scans


@dataclass(frozen=True)
class StatedVerdict:
    result: GateResult
    #: Critical findings ``result`` does not count because of an exception.
    #: None while ``GATE_FIELD_REFLECTS_EXCEPTIONS`` is off.
    released_by_exception: int | None = None
    #: Those findings, for the surfaces that list findings beside the
    #: verdict. None while the switch is off, or when not asked for.
    left_out: frozenset[uuid.UUID] | None = None
    #: What ``evaluate_gate`` answered, before any exception: the input of
    #: ``evaluate_checks_in_snapshot(evaluated=...)``.
    evaluated: GateResult | None = field(default=None, compare=False, repr=False)


@asynccontextmanager
async def verdict_snapshot(session: AsyncSession) -> AsyncIterator[None]:
    """One snapshot for the reads of :func:`stated_verdict` while the switch
    is on: a scan finishing between two of them could renew a path exception
    for a finding of an older scan. Ends the session's transaction, so enter
    it after the access checks and before anything is written. While the
    switch is off nothing happens."""
    if not gate_field_reflects_exceptions_enabled():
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
    listed: bool = False,
    current: CurrentScan | None = None,
) -> StatedVerdict:
    """The gate's verdict as every surface states it. With the switch on it
    leaves out what an approved exception released (and with ``listed`` names
    those findings); off, it is ``evaluate_gate``'s.

    On, call it inside one snapshot (:func:`verdict_snapshot`). The date
    exceptions are judged on is read once, so midnight between two reads
    cannot release a finding in the one and not in the other. ``current``
    saves looking up the project's current scan again for a caller that
    judges several scans of one project in that snapshot."""
    result = await evaluate_gate(session, project_id, scan_id=scan_id, ref=ref)
    if not gate_field_reflects_exceptions_enabled():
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
    if not gate_field_reflects_exceptions_enabled():
        return {project_id: StatedVerdict(result) for project_id, result in results.items()}
    reflected = await reflect_exceptions_on_current_scans(
        session, results, today=datetime.now(tz=UTC).date()
    )
    return {
        project_id: StatedVerdict(
            reflected[project_id],
            result.critical_cve_count - reflected[project_id].critical_cve_count,
        )
        for project_id, result in results.items()
    }


__all__ = ["StatedVerdict", "stated_current_verdicts", "stated_verdict", "verdict_snapshot"]
