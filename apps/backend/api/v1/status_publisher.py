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

While ``COMMIT_STATUS_PENDING_ENABLED`` is on and the project posts verdicts
(it has a reserved status name), ``hook_deliveries`` says whether the
pending webhook's deliveries arrive: ``none`` (never), ``recent`` (within 24
hours) or ``stale``. Everyone who can read the view gets it; the time of the
last delivery (``last_hook_delivery_at``) goes to developers and above with
the other details.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.admin.vcs_connections import VcsConnectionsRoute
from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_role
from services import vcs_connection_service as svc
from services.commit_status_hook_health import project_hook_delivery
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
    # Present while pending statuses are on and the project posts verdicts.
    hook_deliveries: Literal["none", "recent", "stale"] | None = None
    # Developer and above only, with hook_deliveries.
    last_hook_delivery_at: datetime | None = None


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
    delivery = await project_hook_delivery(session, project)
    if delivery is not None:
        body.hook_deliveries = delivery.state
    if await effective_project_role(session, actor, project.team_id) in _DETAIL_ROLES:
        if delivery is not None:
            body.last_hook_delivery_at = delivery.last_received_at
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
