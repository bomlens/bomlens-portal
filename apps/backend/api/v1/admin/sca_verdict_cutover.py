# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Admin status of the SCA verdict cutover (stage 2b, unit 2b-10a).

Endpoint: ``GET /v1/admin/sca-verdict-cutover``: how many projects and
package gates have their verdict on the finding layer, how many are left and
why, and the ones left because no scan of their default branch exists (the
project needs its default branch set, plan D2b-6). Auth gated by the parent
admin router (super-admin only, existence-hide for everyone else).

Pure read: the same statement as the ``bomlens_portal_sca_verdict_pairs``
metric and ``python -m scripts.sca_verdict_cutover --check``. The screen that
shows it is unit 2b-14's.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import security_finding_states_enabled
from core.db import get_db
from core.security import CurrentUser, require_super_admin_or_404
from schemas.admin_ops import ScaVerdictCutoverStatusOut, ScaVerdictDefaultBranchNeeded
from services.sca_verdict_cutover import cutover_status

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
    out = ScaVerdictCutoverStatusOut(
        states_enabled=security_finding_states_enabled(),
        pairs=counts,  # type: ignore[arg-type]
        default_branch_needed=[
            ScaVerdictDefaultBranchNeeded(
                project_id=item.project_id,
                project_name=item.project_name,
                team_id=item.team_id,
                check_type=item.check_type,  # type: ignore[arg-type]
                default_branch=item.default_branch,
            )
            for item in needed
        ],
        default_branch_needed_total=total,
    )
    return Response(
        content=out.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


__all__ = ["router"]
