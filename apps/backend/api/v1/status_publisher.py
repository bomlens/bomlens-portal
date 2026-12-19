# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which credential would post commit statuses for a project (unit 4-18).

``GET /v1/projects/{project_id}/status-publisher`` answers from configuration
alone (:func:`services.vcs_connection_service.preview_status_publisher`): no
call to the host, no token mint, no decryption, and no secret in the response.
It is readable by whoever can read the project, and is not there while
``VCS_CONNECTIONS_ENABLED`` is off. A viewer of the project's group gets only
``would_post`` and ``reason``: a connection is a credential surface, which the
viewer grade does not see (tests/contracts/viewer-target-matrix.json). The
other fields are left out of the response, and developers and above get them.
"""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.admin.vcs_connections import VcsConnectionsRoute
from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_role
from services import vcs_connection_service as svc
from services.project_service import ProjectError, get_project
from services.security_check_access import effective_project_role

router = APIRouter(prefix="/v1/projects", tags=["projects"], route_class=VcsConnectionsRoute)


# Fail closed: a role that is not listed here gets the viewer's answer.
_DETAIL_ROLES = frozenset({"developer", "group_admin", "super_admin"})


class StatusPublisherOut(BaseModel):
    would_post: bool
    reason: (
        Literal[
            "no_git_url",
            "git_url_unsupported",
            "no_binding",
            "host_mismatch",
            "namespace_not_allowed",
        ]
        | None
    )
    # Developer and above only; absent from a viewer's response.
    source: Literal["app_installation", "connection"] | None = None
    repo_full_name: str | None = None
    host_kind: str | None = None
    base_url: str | None = None
    name: str | None = None
    posting_account: str | None = None


@router.get(
    "/{project_id}/status-publisher",
    response_model=StatusPublisherOut,
    summary="Which connection would post commit statuses for the project",
    responses={
        403: {"description": "Not a member of the project's group."},
        404: {"description": "No such project, or VCS_CONNECTIONS_ENABLED is off."},
    },
)
async def get_status_publisher_endpoint(
    request: Request,
    project_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    try:
        project = await get_project(session, project_id=project_id, actor=actor)
    except ProjectError as exc:
        return problem_response(
            status_code=exc.status_code,
            title=exc.title,
            detail=str(exc) or exc.title,
            instance=request.url.path,
        )
    preview = await svc.preview_status_publisher(session, project)
    body = StatusPublisherOut(
        would_post=preview.source is not None,
        reason=preview.reason,  # type: ignore[arg-type]
    )
    if await effective_project_role(session, actor, project.team_id) in _DETAIL_ROLES:
        body.source = preview.source  # type: ignore[assignment]
        body.repo_full_name = preview.repo_full_name
        body.host_kind = preview.host_kind
        body.base_url = preview.base_url
        body.name = preview.name
        body.posting_account = preview.posting_account
    return Response(
        content=body.model_dump_json(exclude_unset=True),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )
