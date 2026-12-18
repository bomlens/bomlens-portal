# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Admin status of the SCA verdict cutover (stage 2b, unit 2b-10a).

Endpoint: ``GET /v1/admin/sca-verdict-cutover``: how many projects and
package gates have their verdict on the finding layer, how many are left and
why, and the ones left because no scan of their default branch exists (the
project needs its default branch set, plan D2b-6). Auth gated by the parent
admin router (super-admin only, existence-hide for everyone else).

Pure read: the same statement as the ``bomlens_portal_sca_verdict_pairs``
metric and ``python -m scripts.sca_verdict_cutover --check``, and the last
result of the daily consistency check (unit 2b-10d, kept in Redis by its
task, the same counts as ``bomlens_portal_sca_verdict_consistency_defects``),
and the pairs the cutover beat keeps rolling back for time (unit 2b-12, the
same counts as ``bomlens_portal_sca_verdict_time_budget_pairs``), and
whether the cutover beat is armed (unit 2b-12b: an operator's full
``--dry-run`` of the cutover script), and, stage 2b-16b, how many cut-over
pairs were finalized and why. Since migration 0117 (stage 2b-17) no
two-person request can name a scan's finding row (``old_kind_approvals`` is
0) and the cutover beat is gone, so its time budget list stays empty; both
fields stay while the admin screen reads them.
The screen that shows it is unit 2b-14's.
"""

from __future__ import annotations

import asyncio
import uuid

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import security_finding_states_enabled
from core.db import get_db
from core.security import CurrentUser, require_super_admin_or_404
from models.security_finding_vocab import SCA_VERDICT_FINALIZE_REASONS
from schemas.admin_ops import (
    ScaVerdictConsistencyOut,
    ScaVerdictConsistencyPair,
    ScaVerdictCutoverArmingOut,
    ScaVerdictCutoverStatusOut,
    ScaVerdictDefaultBranchNeeded,
    ScaVerdictTimeBudgetPair,
)
from services.sca_verdict_consistency import StoredReport, load_report
from services.sca_verdict_cutover import cutover_status, finalized_counts_async
from services.sca_verdict_cutover_arming import load_arming_async
from services.sca_verdict_cutover_budget import STREAK_LIMIT, load_streaks

router = APIRouter(prefix="/sca-verdict-cutover", tags=["admin"])


@router.get(
    "",
    response_model=ScaVerdictCutoverStatusOut,
    summary="SCA verdict cutover status (admin): pairs by state, default branch needed",
)
async def get_sca_verdict_cutover_status(
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    counts, needed, total = await cutover_status(session)
    finalized = await finalized_counts_async(session)
    by_reason = {reason: finalized.get(reason, 0) for reason in SCA_VERDICT_FINALIZE_REASONS}
    armed = await load_arming_async(session)
    stored = await asyncio.to_thread(load_report)
    streaks = await asyncio.to_thread(load_streaks)
    out = ScaVerdictCutoverStatusOut(
        states_enabled=security_finding_states_enabled(),
        pairs=counts,  # type: ignore[arg-type]
        finalized=by_reason,  # type: ignore[arg-type]
        # No request can name a scan finding row since migration 0117.
        old_kind_approvals=0,
        default_branch_needed=[
            ScaVerdictDefaultBranchNeeded(
                project_id=item.project_id,
                project_name=item.project_name,
                team_id=item.team_id,
                check_type=item.check_type,  # type: ignore[arg-type]
                default_branch=item.default_branch,
                state=item.state,  # type: ignore[arg-type]
            )
            for item in needed
        ],
        default_branch_needed_total=total,
        armed=armed is not None,
        arming=None
        if armed is None
        else ScaVerdictCutoverArmingOut(
            armed_at=armed.armed_at, operator=armed.operator, pair_counts=armed.pair_counts
        ),
        consistency=_consistency(stored),
        time_budget_pairs=_time_budget(streaks),
        time_budget_streak_limit=STREAK_LIMIT,
    )
    return Response(
        content=out.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


#: Pairs listed under ``time_budget_pairs``.
TIME_BUDGET_LISTED = 200


def _time_budget(
    streaks: dict[tuple[uuid.UUID, str], int] | None,
) -> list[ScaVerdictTimeBudgetPair] | None:
    if streaks is None:
        return None
    ordered = sorted(streaks.items(), key=lambda kv: (-kv[1], str(kv[0][0]), kv[0][1]))
    return [
        ScaVerdictTimeBudgetPair(
            project_id=project_id,
            check_type=check_type,  # type: ignore[arg-type]
            passes=passes,
        )
        for (project_id, check_type), passes in ordered[:TIME_BUDGET_LISTED]
        if check_type in ("sca", "container")
    ]


def _consistency(stored: StoredReport | None) -> ScaVerdictConsistencyOut | None:
    if stored is None:
        return None
    return ScaVerdictConsistencyOut(
        checked_at=stored.checked_at,
        defects=stored.kind_totals(),  # type: ignore[arg-type]
        pairs=[
            ScaVerdictConsistencyPair(
                project_id=pair["project_id"],
                check_type=pair["check_type"],
                counts=pair["counts"],
            )
            for pair in stored.pairs
        ],
        pairs_total=stored.pairs_total,
    )


__all__ = ["router"]
