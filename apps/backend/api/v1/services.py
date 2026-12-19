# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Services over HTTP (prefix ``/v1/services``, DevSecOps stage 3, unit 3-05).

Behind ``SERVICES_ENABLED`` (off by default). While it is off every route here
answers exactly what a path that does not exist answers: 404 ``Not Found``,
before authentication, body parsing or method matching, so the surface cannot
be detected (:class:`_ServicesRoute`).

Sessions only: the routes use :func:`core.security.require_role`, which takes
no API key, so a key gets 401. Services are a surface people manage; nothing
in CI needs to write them.

The rules (who sees what, the order of 404, 403 and 409) live in
:mod:`services.service_catalog`. The route floor is the lowest grade, so a
caller who may not see a service always gets its 404 rather than a grade 403
that says nothing about the service but answers before it.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.routing import APIRoute
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Match
from starlette.types import Receive, Scope, Send

from api.v1.policy_write_response import REQUESTED_RESPONSE, policy_problem, write_response
from core.config import security_check_reported_service_enabled, services_enabled
from core.db import get_db
from core.errors import problem_response
from core.pagination import Page, PageParams
from core.security import CurrentUser, require_role
from schemas.service import (
    ServiceCreateIn,
    ServiceDetailOut,
    ServiceHistoryEntryOut,
    ServiceLinkedProjectOut,
    ServiceLinkSuggestionOut,
    ServiceOut,
    ServiceProjectLinkIn,
    ServiceUpdateIn,
)
from services import service_catalog as catalog
from services import service_link_suggestions as suggestions
from services.change_request_service import ChangeRequestError
from services.check_policy_service import CheckPolicyError, WriteResult


class _ServicesRoute(APIRoute):
    """A route that is not there while ``SERVICES_ENABLED`` is off.

    Three places, each reading the flag when it is asked:

    - :meth:`matches` answers ``Match.NONE``, so routing treats the path as
      unknown: no 405 for a wrong method, and no 307 from the trailing-slash
      redirect, which asks every route whether the other spelling matches.
    - :meth:`handle` raises Starlette's 404 as a second layer, through the
      same exception handler as an unknown path.
    - :attr:`include_in_schema` is false, so the OpenAPI document leaves the
      routes out. FastAPI builds the document once and caches it;
      ``core.openapi.install_openapi`` keys that cache on this flag, so the
      document is rebuilt when the flag reads differently.
    """

    @property
    def include_in_schema(self) -> bool:
        return services_enabled()

    @include_in_schema.setter
    def include_in_schema(self, value: bool) -> None:
        # Ignored: ``include_router`` copies each route with the value this
        # property had at import time, which would freeze the flag's state.
        # Every route here is in the schema exactly when the flag is on.
        del value

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if not services_enabled():
            return Match.NONE, {}
        return super().matches(scope)

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not services_enabled():
            raise StarletteHTTPException(status_code=status.HTTP_404_NOT_FOUND)
        await super().handle(scope, receive, send)


class _ReportedServiceRoute(_ServicesRoute):
    """A services route that is also not there while
    ``SECURITY_CHECK_REPORTED_SERVICE_ENABLED`` is off (unit 3-09): the same
    three places, each reading both flags when it is asked.
    ``core.openapi.install_openapi`` keys its cache on both."""

    @property
    def include_in_schema(self) -> bool:
        return services_enabled() and security_check_reported_service_enabled()

    @include_in_schema.setter
    def include_in_schema(self, value: bool) -> None:
        del value

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if not security_check_reported_service_enabled():
            return Match.NONE, {}
        return super().matches(scope)

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not security_check_reported_service_enabled():
            raise StarletteHTTPException(status_code=status.HTTP_404_NOT_FOUND)
        await super().handle(scope, receive, send)


router = APIRouter(prefix="/v1/services", tags=["services"], route_class=_ServicesRoute)

_NOT_FOUND = {
    "description": (
        "Not found or not visible to the caller, and every route while " "SERVICES_ENABLED is off."
    )
}
_FORBIDDEN = {"description": "The caller is not a Team Admin of the owner group."}


def _problem(request: Request, exc: catalog.ServiceCatalogError) -> Response:
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc),
        instance=request.url.path,
        type_=exc.type_,
        **getattr(exc, "extensions", {}),
    )


def _out(view: catalog.ServiceView) -> ServiceOut:
    s = view.service
    return ServiceOut(
        id=s.id,
        organization_id=s.organization_id,
        owner_group_id=s.owner_group_id,
        owner_group_name=view.owner_group_name,
        name=s.name,
        owner_team=s.owner_team,
        exposure=s.exposure,  # type: ignore[arg-type]
        environment=s.environment,  # type: ignore[arg-type]
        data_classification=s.data_classification,  # type: ignore[arg-type]
        linked_project_count=view.linked_project_count,
        created_at=s.created_at,
        updated_at=s.updated_at,
    )


def _project_out(p: catalog.LinkedProjectView) -> ServiceLinkedProjectOut:
    return ServiceLinkedProjectOut(
        id=p.id, name=p.name, slug=p.slug, group_id=p.group_id, linked_at=p.linked_at
    )


def _history_out(entry: catalog.HistoryEntry) -> ServiceHistoryEntryOut:
    d = entry.diff
    return ServiceHistoryEntryOut(
        at=entry.at,
        action=entry.action,  # type: ignore[arg-type]
        actor_user_id=entry.actor_user_id,
        exposure=d.get("exposure"),
        previous_exposure=d.get("previous_exposure"),
        exposure_lowered=bool(d.get("exposure_lowered", False)),
        environment=d.get("environment"),
        previous_environment=d.get("previous_environment"),
        environment_lowered=bool(d.get("environment_lowered", False)),
        lowered=bool(d.get("lowered", False)),
    )


@router.get(
    "",
    response_model=Page[ServiceOut],
    summary="List the services the caller can see",
    responses={404: _NOT_FOUND},
)
async def list_services_endpoint(
    owner_group_id: uuid.UUID | None = Query(
        default=None, description="Only the services of this owner group."
    ),
    page: PageParams = Depends(),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Page[ServiceOut]:
    views, total = await catalog.list_services(
        session, actor, owner_group_id=owner_group_id, limit=page.limit, offset=page.offset
    )
    return Page.of([_out(v) for v in views], total=total, params=page)


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=ServiceOut,
    summary="Create a service",
    responses={403: _FORBIDDEN, 404: _NOT_FOUND, 409: {"description": "Name taken."}},
)
async def create_service_endpoint(
    request: Request,
    payload: ServiceCreateIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response | ServiceOut:
    try:
        view = await catalog.create_service(
            session,
            actor,
            owner_group_id=payload.owner_group_id,
            name=payload.name,
            owner_team=payload.owner_team,
            exposure=payload.exposure,
            environment=payload.environment,
            data_classification=payload.data_classification,
        )
    except catalog.ServiceCatalogError as exc:
        return _problem(request, exc)
    return _out(view)


@router.get(
    "/{service_id}",
    response_model=ServiceDetailOut,
    summary="Read a service and its linked projects",
    responses={404: _NOT_FOUND},
)
async def get_service_endpoint(
    request: Request,
    service_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response | ServiceDetailOut:
    try:
        view, projects = await catalog.get_service(session, actor, service_id)
    except catalog.ServiceCatalogError as exc:
        return _problem(request, exc)
    return ServiceDetailOut(**_out(view).model_dump(), projects=[_project_out(p) for p in projects])


@router.patch(
    "/{service_id}",
    response_model=ServiceOut,
    summary="Change a service",
    responses={
        403: _FORBIDDEN,
        404: _NOT_FOUND,
        202: REQUESTED_RESPONSE,
        409: {
            "description": (
                "Name taken, a linked project would fall outside the new owner group, or "
                "a move to another organization while the organization asks for approval "
                "or a change request on the service waits "
                "(``service-organization-move-refused``). "
                "When the organization asks for approval of an exposure or environment "
                "change: a change request on this service is already open (``reason``: "
                "``already_open``), or change requests are switched off "
                "(``change_requests_disabled``)."
            )
        },
        422: {
            "description": (
                "An exposure or environment change that needs approval came with other "
                "fields (``reason``: ``attribute_change_alone``)."
            )
        },
        503: {"description": "Another policy change holds the organization; try again."},
    },
)
async def update_service_endpoint(
    request: Request,
    service_id: uuid.UUID,
    payload: ServiceUpdateIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response | ServiceOut:
    changes = {
        name: getattr(payload, name) for name in payload.model_fields_set if name != "justification"
    }
    try:
        result = await catalog.update_service(
            session, actor, service_id, changes=changes, justification=payload.justification
        )
    except catalog.ServiceCatalogError as exc:
        return _problem(request, exc)
    except (CheckPolicyError, ChangeRequestError) as exc:
        return policy_problem(request, exc)
    if isinstance(result, WriteResult):
        return write_response(result)
    return _out(result)


@router.get(
    "/{service_id}/history",
    response_model=Page[ServiceHistoryEntryOut],
    summary="Exposure and environment changes of a service, newest first",
    responses={404: _NOT_FOUND},
)
async def service_history_endpoint(
    request: Request,
    service_id: uuid.UUID,
    page: PageParams = Depends(),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response | Page[ServiceHistoryEntryOut]:
    try:
        entries, total = await catalog.service_history(
            session, actor, service_id, limit=page.limit, offset=page.offset
        )
    except catalog.ServiceCatalogError as exc:
        return _problem(request, exc)
    return Page.of([_history_out(e) for e in entries], total=total, params=page)


async def link_suggestions_endpoint(
    request: Request,
    service_id: uuid.UUID,
    page: PageParams = Depends(),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response | Page[ServiceLinkSuggestionOut]:
    try:
        rows, total = await suggestions.link_suggestions(
            session, actor, service_id, limit=page.limit, offset=page.offset
        )
    except catalog.ServiceCatalogError as exc:
        return _problem(request, exc)
    items = [
        ServiceLinkSuggestionOut(
            project_id=r.project_id,
            project_name=r.project_name,
            project_slug=r.project_slug,
            group_id=r.group_id,
            reported_service=r.reported_service,
            reported_environment=r.reported_environment,  # type: ignore[arg-type]
            reported_at=r.reported_at,
            run_id=r.run_id,
            api_key_prefix=r.api_key_prefix,
            uploaded_by_user_id=r.uploaded_by_user_id,
        )
        for r in rows
    ]
    return Page.of(items, total=total, params=page)


# Added by hand: the decorators take no route class of their own.
router.add_api_route(
    "/{service_id}/link-suggestions",
    link_suggestions_endpoint,
    methods=["GET"],
    response_model=Page[ServiceLinkSuggestionOut],
    summary="Projects whose CI reported this service, for a Team Admin to link",
    description=(
        "Reported values: an upload key holder chose them. Listing a project "
        "here links nothing and changes no priority, exposure or environment."
    ),
    responses={403: _FORBIDDEN, 404: _NOT_FOUND},
    route_class_override=_ReportedServiceRoute,
)


@router.post(
    "/{service_id}/projects",
    status_code=status.HTTP_201_CREATED,
    response_model=ServiceLinkedProjectOut,
    summary="Link a project of the owner group's tree",
    responses={
        202: REQUESTED_RESPONSE,
        403: _FORBIDDEN,
        404: _NOT_FOUND,
        409: {
            "description": (
                "The project is archived or already linked. When the organization asks "
                "for approval and the link lowers the project's service tier: a change "
                "request on this link is already open (``reason``: ``already_open``), or "
                "change requests are switched off (``change_requests_disabled``)."
            )
        },
        503: {"description": "Another policy change holds the organization; try again."},
    },
)
async def link_project_endpoint(
    request: Request,
    service_id: uuid.UUID,
    payload: ServiceProjectLinkIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response | ServiceLinkedProjectOut:
    try:
        linked = await catalog.link_project(
            session, actor, service_id, payload.project_id, justification=payload.justification
        )
    except catalog.ServiceCatalogError as exc:
        return _problem(request, exc)
    except (CheckPolicyError, ChangeRequestError) as exc:
        return policy_problem(request, exc)
    if isinstance(linked, WriteResult):
        return write_response(linked)
    return _project_out(linked)


@router.delete(
    "/{service_id}/projects/{project_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    summary="Unlink a project",
    responses={
        202: REQUESTED_RESPONSE,
        403: _FORBIDDEN,
        404: _NOT_FOUND,
        409: {
            "description": (
                "When the organization asks for approval and the unlink lowers the "
                "project's service tier: a change request on this link is already open "
                "(``reason``: ``already_open``), or change requests are switched off "
                "(``change_requests_disabled``)."
            )
        },
        503: {"description": "Another policy change holds the organization; try again."},
    },
)
async def unlink_project_endpoint(
    request: Request,
    service_id: uuid.UUID,
    project_id: uuid.UUID,
    justification: str | None = Query(
        default=None,
        max_length=2000,
        description=(
            "Why, recorded on the change request when the organization asks for "
            "approval and the unlink lowers the project's service tier."
        ),
    ),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    try:
        result = await catalog.unlink_project(
            session, actor, service_id, project_id, justification=justification
        )
    except catalog.ServiceCatalogError as exc:
        return _problem(request, exc)
    except (CheckPolicyError, ChangeRequestError) as exc:
        return policy_problem(request, exc)
    if result is not None:
        return write_response(result)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router"]
