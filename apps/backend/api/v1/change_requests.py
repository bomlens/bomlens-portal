# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Policy change requests over HTTP (prefix ``/v1/change-requests``, unit 4-03).

Requests are opened by the policy writers (units 4-05a and later) when a
change weakens enforcement; these routes read them and let a second person
decide, and the requester withdraw:

  GET   /v1/change-requests                    the requests the caller can see
  GET   /v1/change-requests/{id}               one request
  POST  /v1/change-requests/{id}/decision      apply or reject (group admin)
  POST  /v1/change-requests/{id}/cancel        withdraw (the requester)

Answer order (hardening rule 1): 404 when the caller cannot see the request's
group, 403 when they do not administer it or asked for it themselves, then
409 for a request that is closed, expired, made against an older policy
revision or of a kind nothing can apply yet.

While ``CHANGE_REQUESTS_ENABLED`` is off the routes do not match at all, so
every path and method here answers exactly as a path that does not exist.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.routing import APIRoute
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.routing import Match
from starlette.types import Scope

from core.config import change_requests_enabled
from core.db import get_db
from core.errors import problem_response
from core.pagination import PageParams
from core.ratelimit import security_finding_mutation_limit
from core.security import CurrentUser, require_role
from schemas.change_request import (
    ChangeRequestDecisionIn,
    ChangeRequestListOut,
    ChangeRequestOut,
    ChangeRequestState,
)
from services.change_request_names import change_requests_out
from services.change_request_service import (
    ChangeRequestBusy,
    ChangeRequestError,
    cancel_request,
    decide_request,
    get_request,
    list_requests,
)

log = structlog.get_logger("change_requests.api")

#: Seconds a client waits before retrying a request refused for the lock.
_BUSY_RETRY_AFTER_SECONDS = 5

_TITLE_FOR: dict[int, str] = {
    status.HTTP_403_FORBIDDEN: "Forbidden",
    status.HTTP_404_NOT_FOUND: "Not Found",
    status.HTTP_409_CONFLICT: "Conflict",
    status.HTTP_422_UNPROCESSABLE_CONTENT: "Unprocessable Entity",
    status.HTTP_503_SERVICE_UNAVAILABLE: "Service Unavailable",
}


class ChangeRequestRoute(APIRoute):
    """A route that exists only while ``CHANGE_REQUESTS_ENABLED`` is on.

    Not matching (rather than answering 404 from a dependency) keeps every
    answer the same as for an unknown path: a method this router does not
    define gets the router's 404, not a 405 that would say the path exists.
    The switch is read on every request (rule #11). While it is off the routes
    also leave the OpenAPI document (:attr:`include_in_schema`); the document's
    cache in ``core.openapi`` is keyed on the switch.
    """

    @property
    def include_in_schema(self) -> bool:
        return change_requests_enabled()

    @include_in_schema.setter
    def include_in_schema(self, value: bool) -> None:
        # Ignored: ``include_router`` copies each route with the value this
        # property had at import time, which would freeze the switch's state.
        del value

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if not change_requests_enabled():
            return Match.NONE, {}
        return super().matches(scope)


router = APIRouter(
    prefix="/v1/change-requests", tags=["change-requests"], route_class=ChangeRequestRoute
)


def _problem(request: Request, exc: ChangeRequestError) -> Response:
    code = exc.status_code
    response = problem_response(
        status_code=code,
        title=_TITLE_FOR.get(code, "Conflict"),
        detail=str(exc) or _TITLE_FOR.get(code, "Conflict"),
        instance=request.url.path,
        reason=exc.reason,
    )
    if isinstance(exc, ChangeRequestBusy):
        response.headers["Retry-After"] = str(_BUSY_RETRY_AFTER_SECONDS)
    return response


def _json(model: Any, code: int = status.HTTP_200_OK) -> Response:
    return Response(
        content=model.model_dump_json(), media_type="application/json", status_code=code
    )


_NOT_FOUND = {"description": "No such request, or it is not the caller's to see."}


@router.get(
    "",
    response_model=ChangeRequestListOut,
    summary="Policy change requests the caller can see",
)
async def list_change_requests_endpoint(
    request: Request,
    state: list[ChangeRequestState] | None = Query(
        default=None, description="Only requests in these states (repeat the parameter)."
    ),
    page: PageParams = Depends(),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    """Oldest first. ``total`` counts every request that matches, whatever the page."""
    try:
        rows, total = await list_requests(
            session,
            actor,
            states=tuple(state) if state is not None else None,
            limit=page.limit,
            offset=page.offset,
        )
    except ChangeRequestError as exc:
        return _problem(request, exc)
    items = await change_requests_out(session, actor, rows)
    return _json(ChangeRequestListOut.of(items, total=total, params=page))


@router.get(
    "/{change_request_id}",
    response_model=ChangeRequestOut,
    summary="One policy change request",
    responses={404: _NOT_FOUND},
)
async def get_change_request_endpoint(
    request: Request,
    change_request_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    try:
        row = await get_request(session, actor, change_request_id)
    except ChangeRequestError as exc:
        return _problem(request, exc)
    return _json((await change_requests_out(session, actor, [row]))[0])


@router.post(
    "/{change_request_id}/decision",
    response_model=ChangeRequestOut,
    summary="Apply or reject a policy change somebody else asked for",
    responses={
        200: {
            "description": "Decided. On approval the change has been applied and the "
            "organization's policy revision raised by one."
        },
        403: {
            "description": "The caller does not administer the request's group "
            "(``reason``: ``not_group_admin``) or asked for the change "
            "(``self_decision``). A super admin's own request is refused too."
        },
        404: _NOT_FOUND,
        409: {
            "description": "The request is closed (``already_closed``), past its expiry "
            "(``expired``), its requester is gone (``requester_gone``), the policy "
            "changed after it was made (``revision_conflict``), or its kind cannot be "
            "applied yet (``apply_unavailable``). The request stays pending in the last "
            "three cases of an approval."
        },
        503: {"description": "Another decision holds the request; retry after Retry-After."},
    },
)
@security_finding_mutation_limit
async def decide_change_request_endpoint(
    request: Request,
    change_request_id: uuid.UUID,
    payload: ChangeRequestDecisionIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    try:
        row = await decide_request(
            session, actor, change_request_id, approve=payload.approve, note=payload.note
        )
    except ChangeRequestError as exc:
        return _problem(request, exc)
    return _json(ChangeRequestOut.model_validate(row))


@router.post(
    "/{change_request_id}/cancel",
    response_model=ChangeRequestOut,
    summary="Withdraw a pending policy change request (the requester)",
    responses={
        403: {"description": "Only the requester cancels (``reason``: ``not_requester``)."},
        404: _NOT_FOUND,
        409: {"description": "The request is closed or past its expiry."},
        503: {"description": "A decision holds the request; retry after Retry-After."},
    },
)
@security_finding_mutation_limit
async def cancel_change_request_endpoint(
    request: Request,
    change_request_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    try:
        row = await cancel_request(session, actor, change_request_id)
    except ChangeRequestError as exc:
        return _problem(request, exc)
    return _json(ChangeRequestOut.model_validate(row))


__all__ = ["ChangeRequestRoute", "router"]
