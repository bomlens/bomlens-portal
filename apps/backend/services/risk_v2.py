# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The per-axis risk of a project as it is now (stage 3, unit 3-08).

Each security gate is one axis, scored from the open findings of the finding
layer (D3-7), so a person's ``not_affected`` or ``false_positive`` leaves the
score, and the licence axis comes from the latest succeeded scan's licence
distribution. ``risk_score.gate_axis_score`` holds the bands.

An axis is unknown (null), not zero, when the check has not run or last
failed (``services.coverage_service``), and also when its findings have not
been judged: a row has no status until the findings workflow takes it, so
counting rows of an unjudged pair would report a clean axis (:func:`_judged`).

Callers authorize the project first; this module takes only its id.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from typing import cast as type_cast

from sqlalchemy import String, and_, cast, exists, false, func, not_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from core.config import (
    devsecops_applied_window_days,
    devsecops_maturity_max_age_days,
    security_finding_states_enabled,
)
from models import Scan, SecurityCheckJudgmentState, SecurityCheckRun, SecurityFinding
from models.security_check_vocab import BASELINE_SOURCE_CHECK_TYPES
from schemas.risk import RiskAxis, RiskAxisName, RiskAxisReason, RiskAxisState, RiskV2
from services import risk_score
from services.coverage_service import (
    GateSignals,
    classify_gate,
    coverage_for_projects,
    schedule_window,
)
from services.sca_verdict_cutover import judged_run_condition
from services.scan_schedule_service import ResolvedScanSchedule
from services.security_check_baseline_source import (
    effective_source,
    portal_observation_condition,
    row_secondary_condition,
)
from services.security_check_self_scan import SELF_SCAN
from services.security_finding_sla import open_condition

F = SecurityFinding


async def _open_counts(
    session: AsyncSession, project_id: uuid.UUID
) -> dict[str, dict[str, int]]:
    """Open findings per gate and severity, as the findings list shows them:
    portal observations and the secondary source left out (secrets never
    are secondary).

    Both conditions are built per gate with the gate as a literal, so the
    pair's source and cutover are read once per statement. Left to the row's
    own ``check_type`` they become subqueries run for every row, and the cost
    estimate then makes PostgreSQL compile the statement (JIT), which took far
    longer than running it.
    """

    def either_gate(condition: Callable[[uuid.UUID, str], ColumnElement[bool]]) -> Any:
        return or_(
            false(),
            *(
                and_(F.check_type == gate, condition(project_id, gate))
                for gate in BASELINE_SOURCE_CHECK_TYPES
            ),
        )

    secondary = either_gate(row_secondary_condition)
    observation = either_gate(portal_observation_condition)
    rows = await session.execute(
        select(F.check_type, cast(F.severity, String), func.count())
        .where(
            F.project_id == project_id,
            open_condition(None),
            not_(observation),
            or_(not_(secondary), F.secret_category.is_(True)),
        )
        .group_by(F.check_type, F.severity)
    )
    counts: dict[str, dict[str, int]] = {}
    for check_type, severity, count in rows.all():
        counts.setdefault(check_type, {})[severity] = int(count)
    return counts


async def _judged(
    session: AsyncSession,
    project_id: uuid.UUID,
    counts: Mapping[str, Mapping[str, int]],
) -> set[str]:
    """The gates whose finding rows carry a status, so an empty open set means
    none is open. Nothing is judged while the workflow is off.

    A gate the portal judges needs a portal run marked with a verdict unit; a
    package gate whose baseline source is the portal's scan counts nothing
    else. Every other gate needs the first state calculation of the pair and
    something a baseline run saw: the calculation flag is also set by a pull
    request upload, whose rows get no status. Secrets are judged on every
    completed run (R4), so they need neither. A secret stored while the
    workflow was off (or before it existed) has no status until a later run
    shows it or the first calculation reaches it, so with no open secret
    counted the secret gate is not judged while such a row exists. A counted
    open secret keeps its score: unjudged rows could only raise it.
    """
    if not security_finding_states_enabled():
        return set()
    state = SecurityCheckJudgmentState
    flagged = set(
        (
            await session.execute(
                select(state.check_type).where(
                    state.project_id == project_id,
                    state.initial_calc_completed_at.is_not(None),
                    or_(
                        exists().where(
                            SecurityCheckRun.project_id == state.project_id,
                            SecurityCheckRun.check_type == state.check_type,
                            SecurityCheckRun.baseline_eligible.is_(True),
                        ),
                        # Retention may have removed the runs.
                        exists().where(
                            F.project_id == state.project_id,
                            F.check_type == state.check_type,
                            F.first_seen_baseline_at.is_not(None),
                        ),
                    ),
                )
            )
        ).scalars()
    )
    gates = set(flagged)
    if counts.get("secret_detection") or not await session.scalar(
        select(
            exists().where(
                F.project_id == project_id,
                F.check_type == "secret_detection",
                F.status.is_(None),
            )
        )
    ):
        gates.add("secret_detection")
    for gate in BASELINE_SOURCE_CHECK_TYPES:
        source, judged_run = (
            await session.execute(
                select(effective_source(project_id, gate), judged_run_condition(project_id, gate))
            )
        ).one()
        if source == SELF_SCAN:
            gates.discard(gate)
            if judged_run:
                gates.add(gate)
    return gates


def _axis(axis: str, state: str, score: float | None) -> RiskAxis:
    # The vocabularies are held together by a test; the model still validates.
    return RiskAxis(
        axis=type_cast(RiskAxisName, axis),
        state=type_cast(RiskAxisState, state),
        score=score,
        reason=type_cast(RiskAxisReason | None, risk_score.axis_reason(state, score)),
    )


async def _license_axis(
    session: AsyncSession,
    project_id: uuid.UUID,
    license_distribution: Mapping[str, int] | None,
    schedule: ResolvedScanSchedule,
    *,
    now: datetime,
) -> RiskAxis:
    """Licences come from the portal's scans only, so their state is judged on
    those scans by the gates' own rule."""
    finished = func.coalesce(Scan.completed_at, Scan.created_at)
    status = cast(Scan.status, String)
    success, failure = (
        await session.execute(
            select(
                func.max(finished).filter(status == "succeeded"),
                func.max(finished).filter(status.in_(("failed", "cancelled"))),
            ).where(
                Scan.project_id == project_id,
                cast(Scan.kind, String).in_(("source", "sbom", "container")),
            )
        )
    ).one()
    coverage = classify_gate(
        "sca",
        GateSignals(
            last_success_at=success,
            last_success_source=SELF_SCAN,
            last_failure_at=failure,
        ),
        now=now,
        applied_window=timedelta(days=devsecops_applied_window_days()),
        schedule=schedule_window(schedule),
        maturity_max_age=timedelta(days=devsecops_maturity_max_age_days()),
    )
    if coverage.state in risk_score.UNKNOWN_STATES:
        return _axis(risk_score.LICENSE_AXIS, coverage.state, None)
    if license_distribution is None:
        # A scan succeeded, but the caller has no licences to show for it:
        # there was never a result to score, which is not "not judged".
        return _axis(risk_score.LICENSE_AXIS, risk_score.RISK_REASON_NEVER, None)
    return _axis(
        risk_score.LICENSE_AXIS,
        coverage.state,
        risk_score.license_score(license_distribution),
    )


async def project_risk_v2(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    license_distribution: Mapping[str, int] | None,
    now: datetime | None = None,
) -> RiskV2:
    """``license_distribution`` is that of the latest succeeded scan, or None
    when there is none. A fixed number of queries."""
    moment = now or datetime.now(tz=UTC)
    coverage = (await coverage_for_projects(session, [project_id], now=moment))[project_id]
    counts = await _open_counts(session, project_id)
    judged = await _judged(session, project_id, counts)

    axes: list[RiskAxis] = []
    for check_type, axis in risk_score.AXIS_BY_CHECK_TYPE.items():
        state = coverage.gates[check_type].state
        if state == risk_score.NOT_APPLICABLE_STATE:
            continue
        score = (
            risk_score.gate_axis_score(check_type, counts.get(check_type, {}))
            if state not in risk_score.UNKNOWN_STATES and check_type in judged
            else None
        )
        axes.append(_axis(axis, state, score))
    axes.append(
        await _license_axis(
            session, project_id, license_distribution, coverage.schedule, now=moment
        )
    )
    known = [a.score for a in axes if a.score is not None]
    return RiskV2(
        overall=max(known) if known else None,
        axes=axes,
        unknown_axes=len(axes) - len(known),
    )


__all__ = ["project_risk_v2"]
