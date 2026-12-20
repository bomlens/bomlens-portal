# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Receivers of the events that leave a pending commit status (stage 4, unit
4-14, G5-5). The verification, replay and existence rules are in
``services.commit_status_hooks``.

Endpoints (only while ``COMMIT_STATUS_PENDING_ENABLED`` is effectively on;
otherwise 404 like paths that do not exist, and absent from the OpenAPI
document):

  POST /v1/webhooks/gitlab/projects/{project_id}/pipeline
      X-Gitlab-Token, X-Gitlab-Event: Pipeline Hook, X-Gitlab-Webhook-UUID
  POST /v1/webhooks/github-app
      X-Hub-Signature-256, X-GitHub-Hook-Installation-Target-Type,
      X-GitHub-Hook-Installation-Target-ID, X-GitHub-Event, X-GitHub-Delivery

Public endpoints, no JWT. Answers are ``application/problem+json`` for
errors. The rate limit (``WEBHOOK_RATE_LIMIT``, per source address) runs
before the handler.
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Header, Request, Response, status
from fastapi.routing import APIRoute
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Match
from starlette.types import Receive, Scope, Send

from core.config import (
    commit_status_pending_enabled,
    pipeline_webhook_rate_limit,
    webhook_rate_limit,
)
from core.db import get_db
from core.errors import problem_response
from core.ratelimit import limiter
from services.commit_status_hooks import HookResult, receive_github_app, receive_gitlab_pipeline
from services.webhook_service import WebhookError

from ._body import read_capped_body


class PendingHooksRoute(APIRoute):
    """A route that is not there while ``COMMIT_STATUS_PENDING_ENABLED`` is
    off: routing answers ``Match.NONE``, :meth:`handle` raises 404 as a
    second layer, and the OpenAPI document leaves it out (``core.openapi``
    keys its cache on the switch). As ``api.v1.gate_verdicts``."""

    @property
    def include_in_schema(self) -> bool:
        return commit_status_pending_enabled()

    @include_in_schema.setter
    def include_in_schema(self, value: bool) -> None:
        del value

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if not commit_status_pending_enabled():
            return Match.NONE, {}
        return super().matches(scope)

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not commit_status_pending_enabled():
            raise StarletteHTTPException(status_code=status.HTTP_404_NOT_FOUND)
        await super().handle(scope, receive, send)


router = APIRouter(prefix="/v1/webhooks", tags=["webhooks"], route_class=PendingHooksRoute)

_RESPONSES: dict[int | str, dict[str, str]] = {
    200: {
        "description": (
            'Verified. Body: ``{"status": "queued"|"duplicate"|"ignored", '
            '"reason": str?}``. ``queued``: a pending status will be posted; '
            "``duplicate``: this delivery id was seen before; ``ignored``: nothing "
            "to post (an event of another kind, too old, or a project that does "
            "not post verdicts)."
        )
    },
    400: {
        "description": (
            "A body that is not a JSON object, or a malformed delivery id header "
            "(app: ``X-GitHub-Delivery`` is required)."
        )
    },
    401: {
        "description": (
            "Token or signature mismatch. Also the answer for a project or app "
            "that does not exist or has no webhook secret, so the code does not "
            "tell which exist."
        )
    },
    404: {"description": "COMMIT_STATUS_PENDING_ENABLED is off."},
    413: {"description": "Body over WEBHOOK_MAX_BODY_BYTES."},
    429: {
        "description": (
            "Source address over PIPELINE_WEBHOOK_RATE_LIMIT (Pipeline Hook) or "
            "WEBHOOK_RATE_LIMIT (app)."
        )
    },
}


def _answer(request: Request, result: HookResult | WebhookError) -> Response:
    if isinstance(result, WebhookError):
        return problem_response(
            status_code=result.status_code,
            title=result.title,
            detail=str(result) or result.title,
            instance=request.url.path,
        )
    return Response(
        content=json.dumps({"status": result.status, "reason": result.reason}),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


@router.post(
    "/gitlab/projects/{project_id}/pipeline",
    summary="Receive a GitLab Pipeline Hook (pending commit status)",
    responses=_RESPONSES,
)
@limiter.limit(pipeline_webhook_rate_limit)
async def gitlab_pipeline_webhook(
    request: Request,
    project_id: str,
    x_gitlab_token: str | None = Header(default=None, alias="X-Gitlab-Token"),
    x_gitlab_event: str | None = Header(default=None, alias="X-Gitlab-Event"),
    webhook_id: str | None = Header(default=None, alias="webhook-id"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    x_gitlab_event_uuid: str | None = Header(default=None, alias="X-Gitlab-Event-UUID"),
    session: AsyncSession = Depends(get_db),
) -> Response:
    try:
        result = await receive_gitlab_pipeline(
            session,
            project_ref=project_id,
            token=x_gitlab_token,
            event=x_gitlab_event,
            idempotency_key=webhook_id or idempotency_key,
            event_uuid=x_gitlab_event_uuid,
            read_body=lambda: read_capped_body(request),
        )
    except WebhookError as exc:
        return _answer(request, exc)
    return _answer(request, result)


@router.post(
    "/github-app",
    summary="Receive an app installation's pull_request event (pending commit status)",
    responses=_RESPONSES,
)
@limiter.limit(webhook_rate_limit)
async def github_app_webhook(
    request: Request,
    x_hub_signature_256: str | None = Header(default=None, alias="X-Hub-Signature-256"),
    x_target_type: str | None = Header(
        default=None, alias="X-GitHub-Hook-Installation-Target-Type"
    ),
    x_target_id: str | None = Header(default=None, alias="X-GitHub-Hook-Installation-Target-ID"),
    x_github_event: str | None = Header(default=None, alias="X-GitHub-Event"),
    x_github_delivery: str | None = Header(default=None, alias="X-GitHub-Delivery"),
    session: AsyncSession = Depends(get_db),
) -> Response:
    try:
        result = await receive_github_app(
            session,
            signature=x_hub_signature_256,
            target_type=x_target_type,
            target_id=x_target_id,
            event=x_github_event,
            delivery_header=x_github_delivery,
            read_body=lambda: read_capped_body(request),
        )
    except WebhookError as exc:
        return _answer(request, exc)
    return _answer(request, result)


# See webhooks/github.py: slowapi's functools.wraps hides this module's names
# from FastAPI's annotation resolution. Seed the names the wrappers need.
for _endpoint in (gitlab_pipeline_webhook, github_app_webhook):
    for _name in ("AsyncSession", "Request", "Response", "Depends", "Header"):
        if _name in globals():
            _endpoint.__globals__.setdefault(_name, globals()[_name])
del _endpoint, _name


__all__ = ["router"]
