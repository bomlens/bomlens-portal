# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The change requests of a project's source match, of which there are two kinds: the
release of its evidence, and the decisions of a ref that wait for approval. The kind
of target is the same for both, so what a request asks for is told by its key and
the action in its payload. One this release does not know is refused."""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import Update
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from models.change_request import ChangeRequest
from services import change_request_service as crs
from services.project_check_changes import project_authority, project_group, unappliable
from services.source_match_confirm import (
    SOURCE_MATCH,
    apply_bundle_request,
    bundle_authority,
    close_bundle_request,
    is_bundle_request,
    previewed_by,
)
from services.source_match_projects import apply_release_request


async def apply(session: AsyncSession, actor: CurrentUser, request: ChangeRequest) -> None:
    payload = request.payload if isinstance(request.payload, dict) else {}
    action = payload.get("action")
    if is_bundle_request(request):
        await apply_bundle_request(session, actor, request)
    elif request.target_key == "" and action is None:
        await apply_release_request(session, actor, request)
    else:
        raise unappliable("the request asks for something this release does not know")


async def authority(session: AsyncSession, principal: CurrentUser, request: ChangeRequest) -> bool:
    judge = bundle_authority if is_bundle_request(request) else project_authority
    return await judge(session, principal, request)


def closed(request: ChangeRequest, state: str) -> Sequence[Update]:
    return close_bundle_request(request, state) if is_bundle_request(request) else ()


async def authors(session: AsyncSession, request: ChangeRequest) -> Sequence[uuid.UUID]:
    return await previewed_by(session, request) if is_bundle_request(request) else ()


def told_as(request: ChangeRequest) -> str:
    return "source_match_decisions" if is_bundle_request(request) else request.target_kind


crs.register_target_handler(
    SOURCE_MATCH,
    crs.TargetHandler(
        apply=apply,
        current_group=project_group,
        authority=authority,
        changes_policy=False,
        closed=closed,
        authors=authors,
        told_as=told_as,
    ),
)


__all__ = ["apply", "authority", "authors", "closed", "told_as"]
