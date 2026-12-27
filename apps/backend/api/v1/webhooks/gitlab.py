# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
GitLab webhook receiver — Phase 5 PR #16.

Endpoint:
  POST /v1/webhooks/gitlab

Required headers:
  X-Gitlab-Token:        <secret>          # constant-time compared to project secret
  Idempotency-Key:       <uuid>            # same across retries and resends (17.4+)
  X-Gitlab-Webhook-UUID: <uuid>            # new on every request
  X-Gitlab-Event:        "Push Hook" | "Merge Request Hook" | ...

Public endpoint — no JWT. Authentication is the X-Gitlab-Token header
compared, in constant time, against the plaintext decrypted from
``projects.webhook_secret_encrypted``.

Notes:
  - Older GitLab versions did not send X-Gitlab-Webhook-UUID. For those we
    fall back to ``payload.object_attributes.id`` (merge requests) or
    ``payload.checkout_sha`` (pushes) as the delivery id. The lookup still
    runs through the same uniqueness gate.
  - The body is consumed raw and JSON-parsed exactly once — GitLab does not
    HMAC-sign the body, so the byte-exact preservation that GitHub needs
    does not apply, but we still avoid Pydantic body parsing here so a
    malformed JSON results in a clean 400 + Problem Details.
"""

from __future__ import annotations

import json
from typing import Any

import structlog
from fastapi import APIRouter, Depends, Header, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import webhook_rate_limit
from core.db import get_db
from core.errors import problem_response
from core.ratelimit import limiter
from services.webhook_service import (
    WebhookError,
    names_no_commit,
    process_gitlab_webhook,
)

from ._body import read_capped_body

router = APIRouter(prefix="/v1/webhooks", tags=["webhooks"])
log = structlog.get_logger("webhooks.gitlab")


def _problem_for_webhook_error(request: Request, exc: WebhookError) -> Response:
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc) or exc.title,
        instance=request.url.path,
    )


#: Longest retry key taken from ``Idempotency-Key`` / ``webhook-id``; a
#: longer or unprintable value is not a GitLab key and is passed over.
_RETRY_KEY_MAX = 64


def _payload_project(payload: dict[str, Any]) -> str:
    """GitLab's id of the project the hook is about (``project_id`` on a
    push, ``project.id`` on a merge request), or ``-``."""
    raw = payload.get("project_id")
    if raw is None and isinstance(payload.get("project"), dict):
        raw = payload["project"].get("id")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
        return str(raw)
    return "-"


def _retry_key(value: str | None, payload: dict[str, Any]) -> str | None:
    """``key:<gitlab project>:<Idempotency-Key>``: scoped by project so a
    key sent with one project's hook cannot claim another project's."""
    if value and len(value) <= _RETRY_KEY_MAX and value.isprintable():
        return f"key:{_payload_project(payload)}:{value}"
    return None


def _extract_delivery_id(
    explicit: str | None,
    payload: dict[str, Any],
    retry_key: str | None = None,
) -> str | None:
    """Resolve the delivery id from the header, falling back to payload fields.

    Order of preference:
      0. ``Idempotency-Key`` (GitLab 17.4+; ``webhook-id`` from 19.0 is the
         same value). GitLab keeps it across its automatic retries and a
         manual resend, so a resent push is recognised as a duplicate.
      1. X-Gitlab-Webhook-UUID header. GitLab generates it per request
         (``SecureRandom.uuid`` in ``WebHookService#build_headers``), so it
         separates deliveries but changes on a resend.
      2. ``object_attributes.id`` plus the head SHA (merge request hooks).
      3. ``before`` of a push that deleted its branch. It comes ahead of
         ``checkout_sha``, whose id belongs to the push of that commit. A
         deletion is ignored, so two branches deleted at one commit may share
         the id.
      4. ``checkout_sha`` (push hooks: at least unique per push).

    The merge-request fallback must include the head SHA. ``object_attributes.id``
    identifies the merge request itself, not the delivery, so on its own every
    event for one merge request shares an id: the first was recorded and every
    later push to that branch was dismissed as a duplicate and never scanned.
    Pairing it with ``last_commit.sha`` makes the id change as the branch moves,
    which is what the idempotency gate needs. A merge request re-notified for a
    non-commit reason still dedupes, which is the desired behaviour.

    Returns None if none of these are usable.
    """
    key = _retry_key(retry_key, payload)
    if key is not None:
        return key
    if explicit:
        return explicit
    obj = payload.get("object_attributes")
    if isinstance(obj, dict):
        oid = obj.get("id")
        if oid is not None:
            head = obj.get("last_commit")
            head_sha = head.get("id") if isinstance(head, dict) else None
            if isinstance(head_sha, str) and head_sha:
                return f"obj:{oid}:{head_sha}"
            return f"obj:{oid}"
    before = payload.get("before")
    if names_no_commit(payload.get("after")) and isinstance(before, str) and before:
        return f"deleted:{before}"
    sha = payload.get("checkout_sha")
    if isinstance(sha, str) and sha:
        return f"sha:{sha}"
    return None


@router.post(
    "/gitlab",
    summary="Receive a GitLab webhook delivery",
    responses={
        200: {
            "description": (
                "Delivery accepted. Body shape: "
                "``{\"status\": \"enqueued\"|\"duplicate\"|\"ignored\""
                "|\"skipped_active_scan\"|\"skipped_team_at_capacity\""
                "|\"skipped_disk_full\", "
                "\"delivery_id\": str, \"scan_id\": uuid?}``"
            )
        },
        400: {"description": "Required webhook headers are missing or malformed JSON body."},
        401: {"description": "X-Gitlab-Token mismatch."},
        404: {
            "description": (
                "The payload carried no recognisable repository URL. A URL that "
                "simply matches no project answers 401, identical to a bad token, "
                "so the status code cannot be used to enumerate which repositories "
                "this portal watches."
            )
        },
        413: {
            "description": (
                "Body over ``WEBHOOK_MAX_BODY_BYTES`` (default 2 MiB). Refused "
                "before it is buffered and before any token comparison."
            )
        },
        429: {
            "description": (
                "Source IP over ``WEBHOOK_RATE_LIMIT`` (default 120/minute). "
                "The delivery is not recorded; redeliver it from the Git host."
            )
        },
    },
)
@limiter.limit(webhook_rate_limit)
async def gitlab_webhook_endpoint(
    request: Request,
    x_gitlab_token: str | None = Header(default=None, alias="X-Gitlab-Token"),
    x_gitlab_event: str | None = Header(default=None, alias="X-Gitlab-Event"),
    x_gitlab_webhook_uuid: str | None = Header(default=None, alias="X-Gitlab-Webhook-UUID"),
    webhook_id: str | None = Header(default=None, alias="webhook-id"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    session: AsyncSession = Depends(get_db),
) -> Response:
    body = await read_capped_body(request)
    if body is None:
        log.warning("webhook.body_too_large", provider="gitlab")
        return problem_response(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            title="Payload Too Large",
            detail=(
                "GitLab webhook body exceeds the configured maximum "
                "(WEBHOOK_MAX_BODY_BYTES)."
            ),
            instance=request.url.path,
        )
    if not body:
        return problem_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            title="Empty Body",
            detail="GitLab webhook body must be a non-empty JSON document.",
            instance=request.url.path,
        )

    try:
        payload: dict[str, Any] = json.loads(body)
    except json.JSONDecodeError:
        return problem_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            title="Invalid JSON",
            detail="GitLab webhook body did not parse as JSON.",
            instance=request.url.path,
        )
    if not isinstance(payload, dict):
        return problem_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            title="Invalid Payload Shape",
            detail="GitLab webhook payload must be a JSON object.",
            instance=request.url.path,
        )

    delivery_id = _extract_delivery_id(
        x_gitlab_webhook_uuid, payload, webhook_id or idempotency_key
    )

    try:
        result = await process_gitlab_webhook(
            session,
            body=body,
            token_header=x_gitlab_token,
            delivery_id=delivery_id,
            event_header=x_gitlab_event,
            payload=payload,
        )
    except WebhookError as exc:
        return _problem_for_webhook_error(request, exc)

    response_body = {
        "status": result.status,
        "delivery_id": delivery_id,
        "scan_id": str(result.scan_id) if result.scan_id is not None else None,
    }
    return Response(
        content=json.dumps(response_body),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


# See the note in webhooks/github.py, slowapi's functools.wraps hides this
# module's names from FastAPI's annotation resolution, which would 422 every
# request. Seed the names the wrapper needs.
for _name in ("AsyncSession", "Request", "Response", "Depends", "Header"):
    if _name in globals():
        gitlab_webhook_endpoint.__globals__.setdefault(_name, globals()[_name])
del _name


__all__ = ["router"]
