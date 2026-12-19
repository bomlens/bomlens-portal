# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Observation period counts over HTTP (unit 4-15).

  GET /v1/gate-verdicts/observation-counts

While ``GATE_CHECKS_ENABLED`` is off the route does not match, so the path
answers exactly as one that does not exist and leaves the OpenAPI document.
The verdicts it reads are the per-gate results that switch produces.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.routing import APIRoute
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.routing import Match
from starlette.types import Scope

from core.config import gate_checks_enabled
from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_role
from schemas.gate_observation import (
    GateObservationCountsOut,
    GateObservationGroupOut,
    GateObservationOut,
)
from services.gate_observation_service import (
    DEFAULT_WINDOW_DAYS,
    MAX_WINDOW_DAYS,
    ObservationScopeNotFound,
    observation_counts,
)


class GateObservationRoute(APIRoute):
    """A route that exists only while ``GATE_CHECKS_ENABLED`` is on (as
    ``api.v1.check_policies.CheckPolicyRoute``)."""

    @property
    def include_in_schema(self) -> bool:
        return gate_checks_enabled()

    @include_in_schema.setter
    def include_in_schema(self, value: bool) -> None:
        del value

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if not gate_checks_enabled():
            return Match.NONE, {}
        return super().matches(scope)


router = APIRouter(
    prefix="/v1/gate-verdicts", tags=["gate-verdicts"], route_class=GateObservationRoute
)


@router.get(
    "/observation-counts",
    response_model=GateObservationOut,
    summary="Commits each observing or warning gate would have blocked",
    responses={404: {"description": "No such group, or it is not the caller's to see."}},
)
async def observation_counts_endpoint(
    request: Request,
    days: int = Query(DEFAULT_WINDOW_DAYS, ge=1, le=MAX_WINDOW_DAYS),
    group_id: uuid.UUID | None = Query(
        None, description="Only the projects this group's policy reaches."
    ),
    organization_id: uuid.UUID | None = Query(None),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    try:
        found = await observation_counts(
            session,
            actor,
            window_days=days,
            group_id=group_id,
            organization_id=organization_id,
        )
    except ObservationScopeNotFound as exc:
        return problem_response(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Not Found",
            detail=str(exc),
            instance=request.url.path,
        )
    body = GateObservationOut(
        window_days=found.window_days,
        since=found.since,
        totals=[GateObservationCountsOut.model_validate(item) for item in found.totals],
        groups=[
            GateObservationGroupOut(
                group_id=gid,
                gates=[GateObservationCountsOut.model_validate(item) for item in gates],
            )
            for gid, gates in found.groups
        ],
    )
    return Response(content=body.model_dump_json(), media_type="application/json")
