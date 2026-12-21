# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Finding exceptions API (stage 2a, unit 2a-11).

``POST /v1/projects/{project_id}/finding-exceptions``                              developer
``GET  /v1/projects/{project_id}/finding-exceptions``                              viewer
``GET  /v1/projects/{project_id}/finding-exceptions/{exception_id}``               viewer
``POST /v1/projects/{project_id}/finding-exceptions/{exception_id}/revoke``        developer
``POST /v1/groups/{group_id}/finding-exceptions``                                  group_admin
``GET  /v1/groups/{group_id}/finding-exceptions``                                  viewer
``GET  /v1/groups/{group_id}/finding-exceptions/{exception_id}``                   viewer
``POST /v1/groups/{group_id}/finding-exceptions/{exception_id}/revoke``            developer

An exception is decided in the approval queue (``/v1/transition-approvals``);
asking for one opens its request. The answer order and the rules are in
:mod:`services.finding_exception_service`. Signed-in users only. The writes
share the per-person budget of the other findings writes
(``SECURITY_FINDING_MUTATION_RATE_LIMIT``): a revocation can wait for the
judgment lock while holding a database connection.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.security_check_projects import _described, _problem
from core.db import get_db
from core.ratelimit import security_finding_mutation_limit
from core.security import CurrentUser, require_role
from schemas.finding_exception import (
    ExceptionRevoke,
    ExceptionStatus,
    FindingExceptionOut,
    FindingExceptionPage,
    GroupExceptionCreate,
    ProjectExceptionCreate,
)
from services import finding_exception_service as svc
from services.security_check_project_access import (
    EVIDENCE_MIN_ROLE,
    MANAGE_MIN_ROLE,
    VIEW_MIN_ROLE,
)
from services.security_check_project_errors import FindingBusy, SecurityCheckProblem

project_router = APIRouter(
    prefix="/v1/projects/{project_id}/finding-exceptions", tags=["finding-exceptions"]
)
group_router = APIRouter(
    prefix="/v1/groups/{group_id}/finding-exceptions", tags=["finding-exceptions"]
)

#: Seconds a client waits before retrying a revocation refused for the lock.
_BUSY_RETRY_AFTER_SECONDS = 5

_DISABLED = "findings are not enabled on this server (`security-findings-disabled`)"

_PROJECT_READ: dict[int | str, dict[str, Any]] = {
    404: _described(
        f"The project is not visible to you, {_DISABLED}, or the project has no such exception."
    ),
    422: _described("A filter value or the cursor is not valid."),
}
_GROUP_READ: dict[int | str, dict[str, Any]] = {
    404: _described(
        f"The group is not visible to you, {_DISABLED}, or the group has no such exception."
    ),
    422: _described("A filter value or the cursor is not valid."),
}
_CREATE: dict[int | str, dict[str, Any]] = {
    403: _described(
        "Your role is below developer, or a scope wider than one finding needs a Team Admin."
    ),
    409: _described(
        "The project is archived, or an exception with the same scope is requested "
        "or approved already (`exception_exists`)."
    ),
    422: _described(
        "Fields the scope does not take, a path pattern no scope accepts, an expiry "
        "date not after today or beyond `SECURITY_FINDING_EXCEPTION_MAX_DAYS` "
        "(`latest_allowed`), or an approver who cannot decide."
    ),
    429: _described("Too many changes; retry after `Retry-After`."),
    503: _described("The duplicate check waited too long; retry after `Retry-After`."),
}
_REVOKE: dict[int | str, dict[str, Any]] = {
    403: _described(
        "Your role is below developer, or you are neither a Team Admin nor the requester."
    ),
    409: _described("The project is archived, or the exception is not approved."),
    429: _described("Too many changes; retry after `Retry-After`."),
    503: _described("An upload is being judged; retry after `Retry-After`."),
}


def _answer(request: Request, exc: SecurityCheckProblem) -> Response:
    response: Response = _problem(request, exc)
    if isinstance(exc, FindingBusy):
        response.headers["Retry-After"] = str(_BUSY_RETRY_AFTER_SECONDS)
    return response


def _created(out: FindingExceptionOut) -> Response:
    return Response(
        content=out.model_dump_json(),
        media_type="application/json",
        status_code=status.HTTP_201_CREATED,
    )


# ---------------------------------------------------------------------------
# Project scope
# ---------------------------------------------------------------------------


@project_router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=FindingExceptionOut,
    summary="Ask for an exception for findings of a project; opens its approval request",
    responses={**_PROJECT_READ, **_CREATE},
)
@security_finding_mutation_limit
async def create_project_exception(
    project_id: uuid.UUID,
    payload: ProjectExceptionCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(EVIDENCE_MIN_ROLE)),
) -> Response:
    try:
        out = await svc.create_project_exception(session, actor, project_id, payload)
    except SecurityCheckProblem as exc:
        return _answer(request, exc)
    return _created(out)


@project_router.get(
    "",
    response_model=FindingExceptionPage,
    summary="Exceptions of a project, and the group rules that reach it",
    responses=_PROJECT_READ,
)
async def list_project_exceptions(
    project_id: uuid.UUID,
    request: Request,
    exception_status: list[ExceptionStatus] = Query(
        default=[], alias="status", description="Repeatable."
    ),
    security_finding_id: uuid.UUID | None = Query(
        default=None,
        description=(
            "Only the exceptions of this one finding (a `finding` scope). Group rules "
            "and other scopes name no finding, so they are left out."
        ),
    ),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=svc.LIST_LIMIT_DEFAULT, ge=1, le=svc.LIST_LIMIT_MAX),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> FindingExceptionPage | JSONResponse:
    try:
        return await svc.list_project_exceptions(
            session,
            actor,
            project_id,
            statuses=exception_status,
            limit=limit,
            cursor=cursor,
            security_finding_id=security_finding_id,
        )
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@project_router.get(
    "/{exception_id}",
    response_model=FindingExceptionOut,
    summary="One exception of a project, or a group rule that reaches it",
    responses=_PROJECT_READ,
)
async def get_project_exception(
    project_id: uuid.UUID,
    exception_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> FindingExceptionOut | JSONResponse:
    try:
        return await svc.get_project_exception(session, actor, project_id, exception_id)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@project_router.post(
    "/{exception_id}/revoke",
    response_model=FindingExceptionOut,
    summary="End an approved exception of a project before its expiry date",
    responses={**_PROJECT_READ, **_REVOKE},
)
@security_finding_mutation_limit
async def revoke_project_exception(
    project_id: uuid.UUID,
    exception_id: uuid.UUID,
    payload: ExceptionRevoke,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(EVIDENCE_MIN_ROLE)),
) -> FindingExceptionOut | Response:
    try:
        return await svc.revoke_project_exception(
            session, actor, project_id, exception_id, reason=payload.reason
        )
    except SecurityCheckProblem as exc:
        return _answer(request, exc)


# ---------------------------------------------------------------------------
# Group scope
# ---------------------------------------------------------------------------


@group_router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=FindingExceptionOut,
    summary="Ask for a rule exception for a group and the groups below it",
    responses={**_GROUP_READ, **_CREATE},
)
@security_finding_mutation_limit
async def create_group_exception(
    group_id: uuid.UUID,
    payload: GroupExceptionCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(MANAGE_MIN_ROLE)),
) -> Response:
    try:
        out = await svc.create_group_exception(session, actor, group_id, payload)
    except SecurityCheckProblem as exc:
        return _answer(request, exc)
    return _created(out)


@group_router.get(
    "",
    response_model=FindingExceptionPage,
    summary="Rule exceptions of a group and of the groups above it",
    responses=_GROUP_READ,
)
async def list_group_exceptions(
    group_id: uuid.UUID,
    request: Request,
    exception_status: list[ExceptionStatus] = Query(
        default=[], alias="status", description="Repeatable."
    ),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=svc.LIST_LIMIT_DEFAULT, ge=1, le=svc.LIST_LIMIT_MAX),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> FindingExceptionPage | JSONResponse:
    try:
        return await svc.list_group_exceptions(
            session, actor, group_id, statuses=exception_status, limit=limit, cursor=cursor
        )
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@group_router.get(
    "/{exception_id}",
    response_model=FindingExceptionOut,
    summary="One rule exception of a group or of a group above it",
    responses=_GROUP_READ,
)
async def get_group_exception(
    group_id: uuid.UUID,
    exception_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> FindingExceptionOut | JSONResponse:
    try:
        return await svc.get_group_exception(session, actor, group_id, exception_id)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@group_router.post(
    "/{exception_id}/revoke",
    response_model=FindingExceptionOut,
    summary="End an approved rule exception of a group before its expiry date",
    responses={**_GROUP_READ, **_REVOKE},
)
@security_finding_mutation_limit
async def revoke_group_exception(
    group_id: uuid.UUID,
    exception_id: uuid.UUID,
    payload: ExceptionRevoke,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(EVIDENCE_MIN_ROLE)),
) -> FindingExceptionOut | Response:
    try:
        return await svc.revoke_group_exception(
            session, actor, group_id, exception_id, reason=payload.reason
        )
    except SecurityCheckProblem as exc:
        return _answer(request, exc)


__all__ = ["group_router", "project_router"]
