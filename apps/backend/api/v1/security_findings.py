# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Security findings read API (stage 2a, unit 2a-08).

``GET /v1/projects/{project_id}/findings``                                      viewer
``GET /v1/projects/{project_id}/findings/{finding_id}``                         viewer
``GET /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes`` viewer

The finding layer of the six security checks, with the state stage 2a gives
it. Signed-in users only, as the rest of the project-side security check API.

Answer order: with ``SECURITY_FINDING_STATES_ENABLED`` off, 404
(``security-findings-disabled``) for every caller and project, before the
project is read. Then the project: not visible (404, the same body for a
project that does not exist); every member is at least a viewer, so the role
refusal of :func:`authorize_project` cannot answer here. Only after that the
finding or run (404) and the cursor or ref (422). There is no
state-derived refusal: an archived project's findings are readable.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.security_check_projects import _described, _problem
from core.config import security_finding_states_enabled
from core.db import get_db
from core.security import CurrentUser, require_role
from schemas.security_check_read import CheckType
from schemas.security_finding_read import (
    FindingSort,
    FindingStatusFilter,
    FingerprintBasis,
    HoldReason,
    RunFindingChanges,
    SecurityFindingDetail,
    SecurityFindingPage,
    Severity,
)
from services import security_finding_read_service as reads
from services.security_check_project_access import VIEW_MIN_ROLE, authorize_project
from services.security_check_project_errors import (
    SecurityCheckProblem,
    SecurityFindingsDisabled,
)

router = APIRouter(prefix="/v1/projects/{project_id}", tags=["security-findings"])

#: ``me``, ``none`` or a user id.
_HEX = "[0-9a-fA-F]"
_ASSIGNEE_PATTERN = rf"^(me|none|{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}})$"

_COMMON_RESPONSES: dict[int | str, dict[str, Any]] = {
    404: _described(
        "The project is not visible to you or does not exist, or findings are not "
        "enabled on this server (`security-findings-disabled`)."
    ),
}


async def _authorize(session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID) -> None:
    if not security_finding_states_enabled():
        raise SecurityFindingsDisabled()
    await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)


@router.get(
    "/findings",
    response_model=SecurityFindingPage,
    summary="Findings of a project's security checks",
    responses={
        **_COMMON_RESPONSES,
        422: _described("A filter value, the ref or the cursor is not valid."),
    },
)
async def list_security_findings(
    project_id: uuid.UUID,
    request: Request,
    check_type: list[CheckType] = Query(default=[], description="Repeatable."),
    finding_status: list[FindingStatusFilter] = Query(
        default=[],
        alias="status",
        description="Repeatable. `none` matches findings outside the workflow (status null).",
    ),
    severity: list[Severity] = Query(default=[], description="Repeatable."),
    assignee: str | None = Query(
        default=None,
        pattern=_ASSIGNEE_PATTERN,
        description="`me`, `none` (unassigned) or a user id.",
    ),
    fingerprint_basis: list[FingerprintBasis] = Query(default=[], description="Repeatable."),
    pr_only: bool | None = Query(
        default=None,
        description="`true`: only findings no baseline run has seen. `false`: the others.",
    ),
    ref: str | None = Query(
        default=None,
        max_length=255,
        description="Findings a kept run on this ref reported (`main`, `refs/heads/main`).",
    ),
    held: bool | None = Query(
        default=None, description="`true`: a resolution waits for a Group Admin."
    ),
    hold_reason: list[HoldReason] = Query(
        default=[], description="Repeatable. Held for one of these reasons."
    ),
    sort: FindingSort = Query(
        default="severity",
        description=(
            "`severity` (worst first, then most recently seen), `last_seen` or "
            "`first_seen`, newest first."
        ),
    ),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=reads.LIST_LIMIT_DEFAULT, ge=1, le=reads.LIST_LIMIT_MAX),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> SecurityFindingPage | JSONResponse:
    try:
        await _authorize(session, actor, project_id)
        return await reads.list_findings(
            session,
            actor,
            project_id,
            filters=reads.FindingFilters(
                check_types=check_type,
                statuses=finding_status,
                severities=severity,
                assignee=assignee.lower() if assignee else None,
                fingerprint_bases=fingerprint_basis,
                pr_only=pr_only,
                ref=ref,
                held=held,
                hold_reasons=hold_reason,
            ),
            sort=sort,
            limit=limit,
            cursor=cursor,
        )
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@router.get(
    "/findings/{finding_id}",
    response_model=SecurityFindingDetail,
    summary="One finding with its history and its state per scan target",
    responses={
        **_COMMON_RESPONSES,
        404: _described(
            "The project is not visible to you, findings are not enabled on this server, "
            "or the project has no such finding."
        ),
    },
)
async def get_security_finding(
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> SecurityFindingDetail | JSONResponse:
    try:
        await _authorize(session, actor, project_id)
        return await reads.finding_detail(session, project_id, finding_id)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@router.get(
    "/security-checks/runs/{run_id}/finding-changes",
    response_model=RunFindingChanges,
    summary="Findings a run added and dropped against the previous run of its scan target",
    responses={
        **_COMMON_RESPONSES,
        404: _described(
            "The project is not visible to you, findings are not enabled on this server, "
            "or the project has no such run."
        ),
    },
)
async def get_run_finding_changes(
    project_id: uuid.UUID,
    run_id: uuid.UUID,
    request: Request,
    limit: int = Query(default=reads.CHANGES_LIMIT_DEFAULT, ge=1, le=reads.CHANGES_LIMIT_MAX),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> RunFindingChanges | JSONResponse:
    try:
        await _authorize(session, actor, project_id)
        return await reads.run_finding_changes(session, project_id, run_id, limit=limit)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


__all__ = ["router"]
