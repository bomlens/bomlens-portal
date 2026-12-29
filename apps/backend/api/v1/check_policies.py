# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Per-gate check policies over HTTP (prefix ``/v1/check-policies``, unit 4-05a).

  GET    /v1/check-policies/projects/{project_id}                  effective, with sources
  GET    /v1/check-policies/groups/{group_id}                      rows and effective
  PUT    /v1/check-policies/groups/{group_id}/gates/{check_type}    group admin
  DELETE /v1/check-policies/groups/{group_id}/gates/{check_type}    group admin
  GET    /v1/check-policies/organizations/{organization_id}        rows, floors, settings
  PUT    /v1/check-policies/organizations/{organization_id}/gates/{check_type}  super admin
  DELETE /v1/check-policies/organizations/{organization_id}/gates/{check_type}  super admin
  PUT    /v1/check-policies/organizations/{organization_id}/settings            super admin

A write answers 200 with ``outcome: applied`` when it is in force, or 202 with
``outcome: requested`` and the change request's id when it waits for a second
person (``services.check_policy_service`` says which, from the organization's
``policy_change_approval``).

Answer order (hardening rule 1): 404 when the caller cannot see the scope,
403 when they may not write it, then 404 ``not_set``, 409 or 503.

While ``CHECK_POLICIES_WRITE_ENABLED`` is off the routes do not match at all,
so every path and method here answers exactly as a path that does not exist,
and they leave the OpenAPI document. The per-gate checks read the stored rows
whether the switch is on or off, so turning it on changes no verdict; an
applied write can.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from fastapi import APIRouter, Body, Depends, Request, Response, status
from fastapi.routing import APIRoute
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.routing import Match
from starlette.types import Scope

from api.v1.policy_write_response import policy_problem, write_response
from core.config import check_policies_write_enabled
from core.db import get_db
from core.ratelimit import security_finding_mutation_limit
from core.security import CurrentUser, require_role
from schemas.check_policy import (
    CheckFieldSourceOut,
    CheckPolicyDeleteIn,
    CheckPolicyRowOut,
    CheckPolicyWriteIn,
    EffectiveCheckPolicyOut,
    GroupCheckPoliciesOut,
    OrganizationCheckPoliciesOut,
    PolicyChangeSettingsIn,
    PolicyChangeSettingsOut,
    PolicyWriteOut,
    ProjectCheckPoliciesOut,
)
from schemas.security_check_read import CheckType
from services.change_request_service import ChangeRequestError
from services.check_policy_service import (
    CHECK_POLICY_FIELDS,
    CheckPolicyError,
    ResolvedCheckPolicy,
    group_view,
    organization_view,
    project_view,
    write_group_policy,
    write_organization_policy,
    write_settings,
)
from services.policy_strictness import ORGANIZATION_SETTING_FIELDS

log = structlog.get_logger("check_policies.api")


class CheckPolicyRoute(APIRoute):
    """A route that exists only while ``CHECK_POLICIES_WRITE_ENABLED`` is on.

    As ``api.v1.change_requests.ChangeRequestRoute``: not matching keeps every
    answer the same as for an unknown path (no 405 that would say the path
    exists), the switch is read on every request (rule #11), and the routes
    leave the OpenAPI document while it is off (the cache in
    ``core.openapi`` is keyed on the switch).
    """

    @property
    def include_in_schema(self) -> bool:
        return check_policies_write_enabled()

    @include_in_schema.setter
    def include_in_schema(self, value: bool) -> None:
        # Ignored: ``include_router`` copies each route with the value this
        # property had at import time, which would freeze the switch's state.
        del value

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if not check_policies_write_enabled():
            return Match.NONE, {}
        return super().matches(scope)


router = APIRouter(
    prefix="/v1/check-policies", tags=["check-policies"], route_class=CheckPolicyRoute
)


def _json(model: Any, code: int = status.HTTP_200_OK) -> Response:
    return Response(
        content=model.model_dump_json(), media_type="application/json", status_code=code
    )


def _effective(resolved: ResolvedCheckPolicy) -> EffectiveCheckPolicyOut:
    return EffectiveCheckPolicyOut(
        check_type=resolved.check_type,  # type: ignore[arg-type]
        block_severity=resolved.block_severity,  # type: ignore[arg-type]
        enforcement_mode=resolved.enforcement_mode,  # type: ignore[arg-type]
        missing_run_mode=resolved.missing_run_mode,  # type: ignore[arg-type]
        block_priority=resolved.block_priority,  # type: ignore[arg-type]
        commit_status_enforcement_mode=resolved.commit_status_enforcement_mode,  # type: ignore[arg-type]
        commit_status_observe_reason=resolved.commit_status_observe_reason,
        sources={
            name: CheckFieldSourceOut.model_validate(resolved.sources[name])
            for name in CHECK_POLICY_FIELDS
            if name in resolved.sources
        },
    )


_NOT_FOUND = {"description": "No such scope, or it is not the caller's to see."}
_WRITE_RESPONSES: dict[int | str, dict[str, Any]] = {
    200: {"description": "Applied: in force, and the policy revision raised by one."},
    202: {
        "model": PolicyWriteOut,
        "description": "Requested: nothing changed; a change request waits for a "
        "second person (``change_request_id``).",
    },
    404: {
        "description": "No such scope, or hidden from the caller; or, for a delete, "
        "no row for this gate (``reason``: ``not_set``)."
    },
    409: {
        "description": "A change request on this row is already open "
        "(``already_open``), or the write needs one and change requests are "
        "switched off (``change_requests_disabled``)."
    },
    503: {"description": "Another policy change holds the organization; retry after Retry-After."},
}
_GROUP_WRITE = {
    **_WRITE_RESPONSES,
    403: {"description": "The caller does not administer the group (``not_group_admin``)."},
}
_ORG_WRITE = {
    **_WRITE_RESPONSES,
    403: {"description": "Only a super admin writes here (``not_super_admin``)."},
}


@router.get(
    "/projects/{project_id}",
    response_model=ProjectCheckPoliciesOut,
    summary="What each gate of a project resolves to, and where each value came from",
    responses={404: _NOT_FOUND},
)
async def project_check_policies_endpoint(
    request: Request,
    project_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    try:
        view = await project_view(session, actor, project_id)
    except CheckPolicyError as exc:
        return policy_problem(request, exc)
    return _json(
        ProjectCheckPoliciesOut(
            project_id=view.project_id,
            group_id=view.group_id,
            chain=list(view.chain),
            policies=[_effective(item) for item in view.effective],
        )
    )


@router.get(
    "/groups/{group_id}",
    response_model=GroupCheckPoliciesOut,
    summary="A group's own check policy rows, and what a project in it resolves to",
    responses={404: _NOT_FOUND},
)
async def group_check_policies_endpoint(
    request: Request,
    group_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    try:
        view = await group_view(session, actor, group_id)
    except CheckPolicyError as exc:
        return policy_problem(request, exc)
    return _json(
        GroupCheckPoliciesOut(
            group_id=view.group_id,
            organization_id=view.organization_id,
            chain=list(view.chain),
            rows=[CheckPolicyRowOut.model_validate(row) for row in view.rows],
            effective=[_effective(item) for item in view.effective],
        )
    )


@router.put(
    "/groups/{group_id}/gates/{check_type}",
    response_model=PolicyWriteOut,
    summary="Write a group's policy for one gate (group admin)",
    responses=_GROUP_WRITE,
)
@security_finding_mutation_limit
async def put_group_check_policy_endpoint(
    request: Request,
    group_id: uuid.UUID,
    check_type: CheckType,
    payload: CheckPolicyWriteIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    values = payload.model_dump(include=set(CHECK_POLICY_FIELDS))
    try:
        result = await write_group_policy(
            session,
            actor,
            group_id=group_id,
            check_type=check_type,
            values=values,
            justification=payload.justification,
        )
    except (CheckPolicyError, ChangeRequestError) as exc:
        return policy_problem(request, exc)
    return write_response(result)


@router.delete(
    "/groups/{group_id}/gates/{check_type}",
    response_model=PolicyWriteOut,
    summary="Remove a group's policy for one gate, so it inherits again (group admin)",
    responses=_GROUP_WRITE,
)
@security_finding_mutation_limit
async def delete_group_check_policy_endpoint(
    request: Request,
    group_id: uuid.UUID,
    check_type: CheckType,
    payload: CheckPolicyDeleteIn | None = Body(default=None),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    try:
        result = await write_group_policy(
            session,
            actor,
            group_id=group_id,
            check_type=check_type,
            values=None,
            justification=payload.justification if payload else None,
        )
    except (CheckPolicyError, ChangeRequestError) as exc:
        return policy_problem(request, exc)
    return write_response(result)


@router.get(
    "/organizations/{organization_id}",
    response_model=OrganizationCheckPoliciesOut,
    summary="The organization's check policy rows, floors and change settings",
    responses={404: _NOT_FOUND},
)
async def organization_check_policies_endpoint(
    request: Request,
    organization_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    try:
        view = await organization_view(session, actor, organization_id)
    except CheckPolicyError as exc:
        return policy_problem(request, exc)
    return _json(
        OrganizationCheckPoliciesOut(
            organization_id=view.organization_id,
            rows=[CheckPolicyRowOut.model_validate(row) for row in view.rows],
            floors=[_effective(item) for item in view.floors],
            settings=PolicyChangeSettingsOut(**view.settings),
            policy_revision=view.policy_revision,
        )
    )


@router.put(
    "/organizations/{organization_id}/settings",
    response_model=PolicyWriteOut,
    summary="Change the organization's policy settings (super admin)",
    responses=_ORG_WRITE,
)
@security_finding_mutation_limit
async def put_policy_change_settings_endpoint(
    request: Request,
    organization_id: uuid.UUID,
    payload: PolicyChangeSettingsIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    try:
        result = await write_settings(
            session,
            actor,
            organization_id=organization_id,
            changes=payload.model_dump(include=set(ORGANIZATION_SETTING_FIELDS)),
            justification=payload.justification,
        )
    except (CheckPolicyError, ChangeRequestError) as exc:
        return policy_problem(request, exc)
    return write_response(result)


@router.put(
    "/organizations/{organization_id}/gates/{check_type}",
    response_model=PolicyWriteOut,
    summary="Write the organization's policy (the floor) for one gate (super admin)",
    responses=_ORG_WRITE,
)
@security_finding_mutation_limit
async def put_organization_check_policy_endpoint(
    request: Request,
    organization_id: uuid.UUID,
    check_type: CheckType,
    payload: CheckPolicyWriteIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    values = payload.model_dump(include=set(CHECK_POLICY_FIELDS))
    try:
        result = await write_organization_policy(
            session,
            actor,
            organization_id=organization_id,
            check_type=check_type,
            values=values,
            justification=payload.justification,
        )
    except (CheckPolicyError, ChangeRequestError) as exc:
        return policy_problem(request, exc)
    return write_response(result)


@router.delete(
    "/organizations/{organization_id}/gates/{check_type}",
    response_model=PolicyWriteOut,
    summary="Remove the organization's policy for one gate (super admin)",
    responses=_ORG_WRITE,
)
@security_finding_mutation_limit
async def delete_organization_check_policy_endpoint(
    request: Request,
    organization_id: uuid.UUID,
    check_type: CheckType,
    payload: CheckPolicyDeleteIn | None = Body(default=None),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    try:
        result = await write_organization_policy(
            session,
            actor,
            organization_id=organization_id,
            check_type=check_type,
            values=None,
            justification=payload.justification if payload else None,
        )
    except (CheckPolicyError, ChangeRequestError) as exc:
        return policy_problem(request, exc)
    return write_response(result)


__all__ = ["CheckPolicyRoute", "router"]
