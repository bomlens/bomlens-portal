# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Read what a source match said about a project's scan."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1._snapshot_anchor import snapshot_anchor
from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_role
from schemas.source_match import ProjectSourceMatch
from services.source_match_access import SourceMatchError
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
        return problem_response(
            status_code=exc.status_code,
            title=exc.title,
            detail=str(exc),
            instance=request.url.path,
            type_=exc.type_uri,
        )
    return Response(
        content=found.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )
