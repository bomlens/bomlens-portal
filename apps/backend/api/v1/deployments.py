# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Deployment records over HTTP (DevSecOps stage 3, unit 3-14).

``POST /v1/projects/{project_id}/deployments``: a person (session) or CI
(read-write API key whose scope covers the project) reports which scan or
release of the project a service runs in an environment.

``GET /v1/services/{service_id}/deployments``: the records of a service for
the linked projects the caller sees.

Behind ``DEPLOYMENT_RECORDS_ENABLED`` and ``SERVICES_ENABLED`` (both off by
default). While either is off both routes answer what a path that does not
exist answers, before authentication or body parsing, and the OpenAPI
document leaves them out (:class:`_DeploymentRoute`).

The report route takes ``Request`` and reads the body only after the
project's 404 and 403 and the rate limit (429), so a caller who may not
write to the project learns nothing from a body it got wrong. The rules and
the rest of the order live in :mod:`services.deployment_records`.
"""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Match
from starlette.types import Receive, Scope, Send

from api.v1.services import _ServicesRoute
from core.api_key_auth import bind_api_key_audit_actor
from core.config import deployment_records_enabled, services_enabled
from core.db import get_db
from core.errors import problem_response
from core.pagination import Page, PageParams
from core.security import CurrentUser, require_role
from core.security_check_auth import reauthenticate_uploader, require_security_check_reader
from schemas.deployment_record import (
    DeploymentEnvironment,
    DeploymentRecordOut,
    DeploymentReportIn,
)
from services import deployment_records as records
from services.security_check_access import Uploader

#: The largest report body read. A report is a few short fields.
MAX_BODY_BYTES = 16 * 1024


class _DeploymentRoute(_ServicesRoute):
    """A route that is not there while ``DEPLOYMENT_RECORDS_ENABLED`` or
    ``SERVICES_ENABLED`` is off: the same three places as the services
    routes, each reading both flags when it is asked.
    ``core.openapi.install_openapi`` keys its cache on both."""

    @property
    def include_in_schema(self) -> bool:
        return services_enabled() and deployment_records_enabled()

    @include_in_schema.setter
    def include_in_schema(self, value: bool) -> None:
        del value

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if not deployment_records_enabled():
            return Match.NONE, {}
        return super().matches(scope)

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not deployment_records_enabled():
            raise StarletteHTTPException(status_code=status.HTTP_404_NOT_FOUND)
        await super().handle(scope, receive, send)


router = APIRouter(prefix="/v1", tags=["deployments"], route_class=_DeploymentRoute)

_NOT_FOUND = {
    "description": (
        "Not found or not visible to the caller, and every route while "
        "DEPLOYMENT_RECORDS_ENABLED or SERVICES_ENABLED is off."
    )
}


def _problem(request: Request, exc: records.DeploymentRecordError) -> Response:
    response = problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc),
        instance=request.url.path,
        type_=exc.type_,
        **exc.extensions,
    )
    for name, value in exc.headers.items():
        response.headers[name] = value
    return response


def _out(view: records.DeploymentView) -> DeploymentRecordOut:
    r = view.record
    return DeploymentRecordOut(
        id=r.id,
        service_id=r.service_id,
        service_name=view.service_name,
        project_id=r.project_id,
        project_name=view.project_name,
        environment=r.environment,  # type: ignore[arg-type]
        scan_id=r.scan_id,
        release_label=r.release_label,
        resolved_scan_ids=view.resolved_scan_ids,
        source=r.source,  # type: ignore[arg-type]
        reported_by_user_id=r.reported_by_user_id,
        reported_by_api_key_prefix=view.api_key_prefix,
        reported_at=r.reported_at,
        current=view.current,
    )


async def _read_report(request: Request) -> records.DeploymentReport:
    """Refusal 3: the body. 413 past :data:`MAX_BODY_BYTES`, 422 otherwise."""
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > MAX_BODY_BYTES:
            raise _BodyTooLarge()
    try:
        payload = DeploymentReportIn.model_validate_json(bytes(raw))
    except ValidationError as exc:
        errors = json.loads(exc.json(include_url=False, include_context=False, include_input=False))
        raise records.DeploymentInvalid(
            "the report is not valid", extensions={"errors": errors}
        ) from None
    return records.DeploymentReport(
        environment=payload.environment,
        service_id=payload.service_id,
        service_name=payload.service,
        scan_id=payload.scan_id,
        release_label=payload.release_label,
    )


class _BodyTooLarge(records.DeploymentRecordError):
    status_code = 413
    title = "Content Too Large"
    type_ = records.PROBLEM_BASE + "deployment-record-too-large"

    def __init__(self) -> None:
        super().__init__(f"the report is larger than {MAX_BODY_BYTES} bytes")


_REQUEST_BODY = {
    "required": True,
    "content": {"application/json": {"schema": DeploymentReportIn.model_json_schema()}},
}


@router.post(
    "/projects/{project_id}/deployments",
    status_code=status.HTTP_201_CREATED,
    response_model=DeploymentRecordOut,
    summary="Report which scan or release of a project a service runs",
    description=(
        "A reported value: the portal keeps what was reported, by whom and when, and "
        "does not check that the scan is what runs. Order of refusals: 404 (project), "
        "403 (role below developer), 429, 413, 422 (body), 404 (service), 409 "
        "(archived project, service not linked, ambiguous name), 422 (scan not of the "
        "project). With ``PRIORITY_STORAGE_ENABLED`` on, a production record moves "
        "the project's findings to priority model p2."
    ),
    openapi_extra={"requestBody": _REQUEST_BODY},
    responses={
        403: {"description": "A read-only API key, or a role below developer on the project."},
        404: _NOT_FOUND,
        409: {
            "description": (
                "The project is archived, the project is not linked to the service, or "
                "two linked services carry the reported name."
            )
        },
        413: {"description": "The body is larger than 16 KiB."},
        422: {"description": "The body is not valid, or the scan is not one of the project's."},
        429: {"description": "Too many reports; see Retry-After."},
    },
)
async def report_deployment_endpoint(
    request: Request,
    project_id: uuid.UUID,
    caller: Uploader = Depends(require_security_check_reader),
    session: AsyncSession = Depends(get_db),
) -> Response | DeploymentRecordOut:
    if caller.key is not None:
        bind_api_key_audit_actor(caller.user)
    try:
        project = await records.authorize_project(session, caller, project_id)
        await records.enforce_rate_limit(caller)
        report = await _read_report(request)
        # A caller controls how long its body takes: a key revoked, narrowed
        # or orphaned meanwhile, or a role lost, must not still get its report
        # stored. Judged again as the SARIF upload does (401 or 403, then the
        # project's 404 and 403 once more).
        caller = await reauthenticate_uploader(request, session, caller)
        project = await records.authorize_project(session, caller, project_id)
        view = await records.report_deployment(session, caller, project, report)
    except records.DeploymentRecordError as exc:
        return _problem(request, exc)
    return _out(view)


@router.get(
    "/services/{service_id}/deployments",
    response_model=Page[DeploymentRecordOut],
    summary="Deployment records of a service, newest first",
    description=(
        "Reported values, for the linked projects the caller sees. By default only the "
        "current record of each project and environment; ``current_only=false`` lists "
        "the history too."
    ),
    responses={404: _NOT_FOUND},
)
async def list_service_deployments_endpoint(
    request: Request,
    service_id: uuid.UUID,
    environment: DeploymentEnvironment | None = Query(
        default=None, description="Only records of this environment."
    ),
    project_id: uuid.UUID | None = Query(default=None, description="Only this linked project."),
    current_only: bool = Query(
        default=True,
        description="Only the newest record of each project and environment.",
    ),
    page: PageParams = Depends(),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response | Page[DeploymentRecordOut]:
    try:
        views, total = await records.list_service_deployments(
            session,
            actor,
            service_id,
            environment=environment,
            project_id=project_id,
            current_only=current_only,
            limit=page.limit,
            offset=page.offset,
        )
    except records.DeploymentRecordError as exc:
        return _problem(request, exc)
    return Page.of([_out(v) for v in views], total=total, params=page)


__all__ = ["router"]
