# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a source match said about a project's scan, and the project's use of it.

The route gate is a floor: the project is looked up first, and the role that
counts is the caller's in its group (``services.source_match_projects``).
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Header, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1._snapshot_anchor import snapshot_anchor
from api.v1.source_match_response import ETAG_HEADER, STALE_RESPONSE, answer, problem, sent_tag
from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_role
from schemas.source_match import ProjectSourceMatch
from schemas.source_match_settings import (
    ProjectSourceMatchIn,
    ProjectSourceMatchSettings,
    SourceMatchReleaseIn,
    SourceMatchReleaseOut,
)
from services.change_request_service import ChangeRequestError
from services.source_match_access import SourceMatchError
from services.source_match_projects import project_view, release_evidence, set_project
from services.source_match_view import READ_MIN_ROLE, project_source_match

router = APIRouter(prefix="/v1", tags=["source-match"])


@router.get(
    "/projects/{project_id}/source-match",
    summary="Source match of a project's scan (role >= viewer)",
    response_model=ProjectSourceMatch,
    responses={
        404: {"description": "No such project or succeeded scan, or not yours to read"},
    },
)
async def get_project_source_match(
    request: Request,
    project_id: uuid.UUID,
    scan_id: uuid.UUID | None = Depends(snapshot_anchor),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(READ_MIN_ROLE)),
) -> Response:
    try:
        found = await project_source_match(session, actor, project_id, scan_id)
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(found)


_HIDDEN = {"description": "No such project, or not yours to see."}
_BUSY = {"description": "Another change is under way. Try again after `Retry-After`."}


@router.get(
    "/projects/{project_id}/source-match/settings",
    summary="Whether a project's scans are matched (role >= developer in its group)",
    response_model=ProjectSourceMatchSettings,
    responses={
        200: {"headers": ETAG_HEADER},
        403: {"description": "The caller's role in the project's group is below developer."},
        404: _HIDDEN,
    },
)
async def get_project_source_match_settings(
    request: Request,
    project_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(READ_MIN_ROLE)),
) -> Response:
    try:
        view = await project_view(session, actor, project_id)
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(ProjectSourceMatchSettings.model_validate(view), etag=view.etag)


@router.put(
    "/projects/{project_id}/source-match/settings",
    summary="Turn source matching on or off for a project (group administrator)",
    response_model=ProjectSourceMatchSettings,
    responses={
        200: {"headers": ETAG_HEADER},
        403: {
            "description": "The caller does not administer the project's group, or uses an API key."
        },
        404: _HIDDEN,
        409: {
            "description": "It cannot be turned on. `reason`: `project_archived`, "
            "`engine_unsupported` or `not_registered`."
        },
        412: STALE_RESPONSE,
        422: {"description": "`field` is `default_branch` or `agreed`."},
        503: _BUSY,
    },
)
async def put_project_source_match_settings(
    request: Request,
    project_id: uuid.UUID,
    body: ProjectSourceMatchIn,
    if_match: str | None = Header(default=None),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(READ_MIN_ROLE)),
) -> Response:
    try:
        view = await set_project(
            session,
            actor,
            project_id,
            enabled=body.enabled,
            expected=sent_tag(if_match),
            default_branch=body.default_branch,
            agreed=body.agreed,
        )
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(ProjectSourceMatchSettings.model_validate(view), etag=view.etag)


@router.post(
    "/projects/{project_id}/source-match/release",
    summary="Stop judging a project on an earlier match (group administrator)",
    response_model=SourceMatchReleaseOut,
    responses={
        202: {
            "model": SourceMatchReleaseOut,
            "description": "The organization asks for approval of this change. Nothing changed; "
            "a change request waits for a second person.",
        },
        403: {
            "description": "The caller does not administer the project's group, or uses an API key."
        },
        404: _HIDDEN,
        409: {
            "description": "`reason`: `matching_on`, turn matching off first; `no_evidence`; "
            "`already_open`, a request is open; `change_requests_disabled`."
        },
        422: {"description": "`justification` is empty or too long."},
        503: _BUSY,
    },
)
async def release_project_source_match(
    request: Request,
    project_id: uuid.UUID,
    body: SourceMatchReleaseIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(READ_MIN_ROLE)),
) -> Response:
    """It covers every branch of the project, and finished scans too: the gate of
    one that only an earlier match failed passes when it is read again."""
    try:
        result = await release_evidence(
            session, actor, project_id, justification=body.justification
        )
    except SourceMatchError as exc:
        return problem(request, exc)
    except ChangeRequestError as exc:
        return problem_response(
            status_code=exc.status_code,
            title="Conflict" if exc.status_code == status.HTTP_409_CONFLICT else "Not Allowed",
            detail=str(exc),
            instance=request.url.path,
            reason=exc.reason,
        )
    asked = result.change_request
    return answer(
        SourceMatchReleaseOut(
            released=result.released, change_request_id=None if asked is None else asked.id
        ),
        status.HTTP_200_OK if asked is None else status.HTTP_202_ACCEPTED,
    )
