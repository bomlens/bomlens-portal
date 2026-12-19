# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Admin routes for code host connections (DevSecOps stage 4, unit 4-07).

Under ``/v1/admin``, so super_admin only and existence-hidden (404) for
everyone else, like ``ticket_credentials``:

  - ``GET    /vcs-connections``                     list (never the tokens)
  - ``POST   /vcs-connections``                     create; the host confirms the token
  - ``GET    /vcs-connections/{connection_id}``     one connection
  - ``PATCH  /vcs-connections/{connection_id}``     rename, replace bindings
  - ``PUT    /vcs-connections/{connection_id}/token``  rotate the token
  - ``DELETE /vcs-connections/{connection_id}``     delete
  - ``GET    /github-app-credentials/commit-statuses``  live credentials and
    their switch (the tables of the admin screen)
  - ``PUT    /github-app-credentials/{credential_id}/commit-statuses``
    allow or stop an app credential posting commit statuses (D4-7), and set
    the namespaces an account-wide installation of it may post to

A binding is a group plus ``allowed_namespaces``. ``group_ids`` stays as the
short form for bindings with empty lists; a request gives one form or the
other.

The token is write-only: it goes in on create and rotate and no route
returns it. While ``VCS_CONNECTIONS_ENABLED`` is off every route here is not
there: 404, no 405, no trailing-slash 307, and absent from the OpenAPI
document (:class:`VcsConnectionsRoute`).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Match
from starlette.types import Receive, Scope, Send

from core.config import vcs_connections_enabled
from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_super_admin_or_404
from services import vcs_connection_service as svc


class VcsConnectionsRoute(APIRoute):
    """A route that is not there while ``VCS_CONNECTIONS_ENABLED`` is off.

    The same three places as ``api.v1.services._ServicesRoute``: routing
    answers ``Match.NONE``, :meth:`handle` raises 404 as a second layer, and
    the OpenAPI document leaves the route out (``core.openapi`` keys its cache
    on the flag).
    """

    @property
    def include_in_schema(self) -> bool:
        return vcs_connections_enabled()

    @include_in_schema.setter
    def include_in_schema(self, value: bool) -> None:
        del value

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if not vcs_connections_enabled():
            return Match.NONE, {}
        return super().matches(scope)

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not vcs_connections_enabled():
            raise StarletteHTTPException(status_code=status.HTTP_404_NOT_FOUND)
        await super().handle(scope, receive, send)


router = APIRouter(tags=["admin"], route_class=VcsConnectionsRoute)

_NOT_FOUND = {
    "description": (
        "Not found, the caller is not a super_admin, or VCS_CONNECTIONS_ENABLED is off."
    )
}


_NAMESPACES_DESCRIPTION = (
    "Repository namespaces this binding serves, such as `platform` or "
    "`platform/api`. A project resolves the connection only when its "
    "repository equals one of them or sits under one, compared "
    "case-insensitively by whole path segments. Empty serves every repository "
    "the token reaches on the host: set it whenever the token reaches "
    "repositories beyond the group's own."
)


class BindingIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group_id: uuid.UUID
    allowed_namespaces: list[str] = Field(
        default_factory=list, max_length=100, description=_NAMESPACES_DESCRIPTION
    )


class BindingOut(BaseModel):
    group_id: uuid.UUID
    allowed_namespaces: list[str]


def _bindings(
    group_ids: list[uuid.UUID] | None, bindings: list[BindingIn] | None
) -> list[svc.Binding] | None:
    if bindings is not None:
        return [
            svc.Binding(group_id=b.group_id, allowed_namespaces=tuple(b.allowed_namespaces))
            for b in bindings
        ]
    if group_ids is not None:
        return [svc.Binding(group_id=g) for g in group_ids]
    return None


class VcsConnectionCreateIn(BaseModel):
    """Write model. ``token`` is accepted and never returned."""

    model_config = ConfigDict(extra="forbid")

    host_kind: Literal["github", "gitlab"]
    name: str = Field(min_length=1, max_length=255)
    base_url: str = Field(
        min_length=1,
        max_length=2048,
        description=(
            "The host's web address, such as `https://gitlab.example.com` or "
            "`https://github.com`, with a path only for an instance under a "
            "prefix. A project uses the connection only when its `git_url` is on "
            "this host. https only in production. The API address is derived "
            "from this and is not an input."
        ),
    )
    token: str = Field(
        min_length=1,
        max_length=4096,
        description=(
            "Access token. The host is asked who it belongs to before it is "
            "stored; it is stored encrypted and never returned."
        ),
    )
    group_ids: list[uuid.UUID] | None = Field(
        default=None,
        max_length=500,
        description=(
            "Groups whose projects may use this connection, each with no "
            "namespace limit. Use `bindings` to set namespaces."
        ),
    )
    bindings: list[BindingIn] | None = Field(
        default=None,
        max_length=500,
        description="Groups with their namespace lists. Not together with `group_ids`.",
    )

    @model_validator(mode="after")
    def _one_form(self) -> VcsConnectionCreateIn:
        if self.group_ids is not None and self.bindings is not None:
            raise ValueError("give group_ids or bindings, not both")
        return self


class VcsConnectionUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=255)
    group_ids: list[uuid.UUID] | None = Field(
        default=None,
        max_length=500,
        description=(
            "Replaces the bindings with these groups, each with no namespace "
            "limit. Omit to keep them."
        ),
    )
    bindings: list[BindingIn] | None = Field(
        default=None,
        max_length=500,
        description="Replaces the bindings. Not together with `group_ids`.",
    )

    @model_validator(mode="after")
    def _one_form(self) -> VcsConnectionUpdateIn:
        if self.group_ids is not None and self.bindings is not None:
            raise ValueError("give group_ids or bindings, not both")
        return self


class VcsConnectionTokenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1, max_length=4096)


class VcsConnectionOut(BaseModel):
    """Read model. Deliberately has no token field at all."""

    id: uuid.UUID
    host_kind: str
    name: str
    base_url: str
    api_base_url: str
    token_user_id: str
    token_username: str | None
    token_rotated_at: datetime
    group_ids: list[uuid.UUID]
    bindings: list[BindingOut]
    created_by_user_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class VcsConnectionListOut(BaseModel):
    items: list[VcsConnectionOut]


class AppCommitStatusesIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    namespaces: list[str] | None = Field(
        default=None,
        max_length=100,
        description=(
            "Namespaces an account-wide installation of this credential may "
            "post to, compared like a binding's `allowed_namespaces`. Empty: an "
            "account-wide installation posts only to repositories linked to it "
            "by name. Omit to keep the stored list."
        ),
    )


class AppCommitStatusesOut(BaseModel):
    credential_id: uuid.UUID
    post_commit_statuses: bool
    commit_status_namespaces: list[str]


class AppCommitStatusListItem(AppCommitStatusesOut):
    app_id: str
    app_slug: str | None
    group_id: uuid.UUID
    group_name: str


class AppCommitStatusListOut(BaseModel):
    items: list[AppCommitStatusListItem]


def _out(view: svc.VcsConnectionView) -> VcsConnectionOut:
    return VcsConnectionOut(
        id=view.id,
        host_kind=view.host_kind,
        name=view.name,
        base_url=view.base_url,
        api_base_url=view.api_base_url,
        token_user_id=view.token_user_id,
        token_username=view.token_username,
        token_rotated_at=view.token_rotated_at,
        group_ids=list(view.group_ids),
        bindings=[
            BindingOut(group_id=b.group_id, allowed_namespaces=list(b.allowed_namespaces))
            for b in view.bindings
        ],
        created_by_user_id=view.created_by_user_id,
        created_at=view.created_at,
        updated_at=view.updated_at,
    )


def _json(model: BaseModel, code: int = status.HTTP_200_OK) -> Response:
    return Response(
        content=model.model_dump_json(), status_code=code, media_type="application/json"
    )


def _problem(request: Request, exc: svc.VcsConnectionError) -> Response:
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc),
        instance=request.url.path,
    )


@router.get(
    "/vcs-connections",
    response_model=VcsConnectionListOut,
    summary="List code host connections (admin), never the tokens",
    responses={404: _NOT_FOUND},
)
async def list_vcs_connections_endpoint(
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    views = await svc.list_connections(session)
    return _json(VcsConnectionListOut(items=[_out(v) for v in views]))


@router.post(
    "/vcs-connections",
    response_model=VcsConnectionOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a code host connection (admin)",
    responses={404: _NOT_FOUND, 409: {"description": "Name taken or group already bound."}},
)
async def create_vcs_connection_endpoint(
    request: Request,
    payload: VcsConnectionCreateIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),
) -> Response:
    try:
        view = await svc.create_connection(
            session,
            host_kind=payload.host_kind,
            name=payload.name,
            base_url=payload.base_url,
            token=payload.token,
            bindings=_bindings(payload.group_ids, payload.bindings) or [],
            created_by_user_id=actor.id,
        )
    except svc.VcsConnectionError as exc:
        return _problem(request, exc)
    return _json(_out(view), status.HTTP_201_CREATED)


@router.get(
    "/vcs-connections/{connection_id}",
    response_model=VcsConnectionOut,
    summary="Read one code host connection (admin), never the token",
    responses={404: _NOT_FOUND},
)
async def get_vcs_connection_endpoint(
    request: Request,
    connection_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    try:
        view = await svc.get_connection(session, connection_id)
    except svc.VcsConnectionError as exc:
        return _problem(request, exc)
    return _json(_out(view))


@router.patch(
    "/vcs-connections/{connection_id}",
    response_model=VcsConnectionOut,
    summary="Rename a code host connection or replace its bindings (admin)",
    responses={404: _NOT_FOUND, 409: {"description": "Name taken or group already bound."}},
)
async def update_vcs_connection_endpoint(
    request: Request,
    connection_id: uuid.UUID,
    payload: VcsConnectionUpdateIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    try:
        view = await svc.update_connection(
            session,
            connection_id,
            name=payload.name,
            bindings=_bindings(payload.group_ids, payload.bindings),
        )
    except svc.VcsConnectionError as exc:
        return _problem(request, exc)
    return _json(_out(view))


@router.put(
    "/vcs-connections/{connection_id}/token",
    response_model=VcsConnectionOut,
    summary="Rotate a code host connection's token (admin)",
    responses={404: _NOT_FOUND},
)
async def rotate_vcs_connection_token_endpoint(
    request: Request,
    connection_id: uuid.UUID,
    payload: VcsConnectionTokenIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    try:
        view = await svc.rotate_token(session, connection_id, token=payload.token)
    except svc.VcsConnectionError as exc:
        return _problem(request, exc)
    return _json(_out(view))


@router.delete(
    "/vcs-connections/{connection_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a code host connection (admin)",
    responses={404: _NOT_FOUND},
)
async def delete_vcs_connection_endpoint(
    request: Request,
    connection_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    try:
        await svc.delete_connection(session, connection_id)
    except svc.VcsConnectionError as exc:
        return _problem(request, exc)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/github-app-credentials/commit-statuses",
    response_model=AppCommitStatusListOut,
    summary="List live app credentials with their posting switch (admin)",
    responses={404: _NOT_FOUND},
)
async def list_app_commit_statuses_endpoint(
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    rows = await svc.list_app_commit_statuses(session)
    return _json(
        AppCommitStatusListOut(
            items=[
                AppCommitStatusListItem(
                    credential_id=row.id,
                    post_commit_statuses=row.post_commit_statuses,
                    commit_status_namespaces=list(row.commit_status_namespaces or ()),
                    app_id=row.app_id,
                    app_slug=row.app_slug,
                    group_id=row.team_id,
                    group_name=group_name,
                )
                for row, group_name in rows
            ]
        )
    )


@router.put(
    "/github-app-credentials/{credential_id}/commit-statuses",
    response_model=AppCommitStatusesOut,
    summary="Allow or stop a GitHub App credential posting commit statuses (admin)",
    responses={404: _NOT_FOUND},
)
async def set_app_commit_statuses_endpoint(
    request: Request,
    credential_id: uuid.UUID,
    payload: AppCommitStatusesIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    try:
        row = await svc.set_app_commit_statuses(
            session, credential_id, enabled=payload.enabled, namespaces=payload.namespaces
        )
    except svc.VcsConnectionError as exc:
        return _problem(request, exc)
    return _json(
        AppCommitStatusesOut(
            credential_id=row.id,
            post_commit_statuses=row.post_commit_statuses,
            commit_status_namespaces=list(row.commit_status_namespaces or ()),
        )
    )
