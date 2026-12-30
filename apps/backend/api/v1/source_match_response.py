# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""How the source match routes answer: one body for one kind of refusal."""

from __future__ import annotations

from typing import Any

from fastapi import Request, Response, status
from pydantic import BaseModel

from core.errors import problem_response
from services.source_match_access import (
    SourceMatchBusy,
    SourceMatchConflict,
    SourceMatchError,
    SourceMatchInvalid,
    SourceMatchStale,
)

BUSY_RETRY_AFTER_SECONDS = 5

ETAG_HEADER: dict[str, Any] = {
    "ETag": {
        "description": "Send it back as `If-Match`, so a change made in between is not lost.",
        "schema": {"type": "string"},
    }
}
STALE_RESPONSE = {
    "description": "`If-Match` is missing or somebody changed the settings since they were "
    "read. `current` is the tag they have now."
}


def problem(request: Request, exc: SourceMatchError) -> Response:
    extra: dict[str, Any] = {}
    if isinstance(exc, SourceMatchConflict):
        extra["reason"] = exc.reason
    elif isinstance(exc, SourceMatchStale):
        extra["current"] = exc.current
    elif isinstance(exc, SourceMatchInvalid):
        extra["field"] = exc.field
    response = problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc),
        instance=request.url.path,
        type_=exc.type_uri,
        **extra,
    )
    if isinstance(exc, SourceMatchBusy):
        response.headers["Retry-After"] = str(BUSY_RETRY_AFTER_SECONDS)
    return response


def answer(out: BaseModel, code: int = status.HTTP_200_OK, *, etag: str | None = None) -> Response:
    response = Response(
        content=out.model_dump_json(), status_code=code, media_type="application/json"
    )
    if etag is not None:
        response.headers["ETag"] = f'"{etag}"'
    return response


def sent_tag(if_match: str | None) -> str | None:
    """The tag in ``If-Match``. A proxy that compresses an answer may have made
    it a weak one. Anything that is no tag matches nothing and is stale."""
    if if_match is None:
        return None
    return if_match.strip().removeprefix("W/").strip('"') or "?"


__all__ = ["ETAG_HEADER", "STALE_RESPONSE", "answer", "problem", "sent_tag"]
