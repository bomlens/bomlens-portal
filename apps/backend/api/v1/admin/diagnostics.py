# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The diagnostics file: ``GET /v1/admin/diagnostics``.

One JSON file with the state of the installation, made to be handed to somebody
who helps. ``schemas.diagnostics`` decides what may be in it and
``services.diagnostics_service`` makes it. No answer of this route, refusals
included, may be stored on the way (``Cache-Control: no-store``).
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from math import ceil
from typing import Any

import structlog
from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.routing import APIRoute
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.exceptions import HTTPException

from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_super_admin_or_404
from schemas.diagnostics import Diagnostics
from services import diagnostics_service as service

log = structlog.get_logger("admin.diagnostics.api")

_ERRORS = "https://docs.trustedoss.io/errors/"
_ON_THE_SERVER = "On the server, `python -m scripts.diagnostics` prints the same file."


class NoStoreRoute(APIRoute):
    """Answers every failure here, so that each carries ``no-store``.

    The application's handlers would answer after this route has returned, and
    the one for an unexpected error logs what the exception says.
    """

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handle = super().get_route_handler()

        async def answer(request: Request) -> Response:
            try:
                response = await handle(request)
            except HTTPException as exc:
                refuse: Any = request.app.exception_handlers[HTTPException]
                response = await refuse(request, exc)
            except Exception as exc:  # noqa: BLE001
                log.error("admin.diagnostics.failed", error_type=type(exc).__name__)
                response = _problem(
                    request,
                    status.HTTP_500_INTERNAL_SERVER_ERROR,
                    "diagnostics-failed",
                    "Diagnostics Failed",
                    f"The file could not be made. {_ON_THE_SERVER}",
                )
            response.headers["Cache-Control"] = "no-store"
            return response

        return answer


router = APIRouter(prefix="/diagnostics", tags=["admin"], route_class=NoStoreRoute)


def _problem(request: Request, code: int, slug: str, title: str, detail: str) -> Response:
    return problem_response(
        status_code=code,
        title=title,
        detail=detail,
        instance=request.url.path,
        type_=f"{_ERRORS}{slug}",
    )


@router.get(
    "",
    response_model=Diagnostics,
    summary="Download the diagnostics file (super admin)",
    responses={
        429: {"description": "This server process is already making one. See `Retry-After`."},
        500: {"description": "The file could not be made, or did not pass its own check."},
        503: {"description": "The audit row could not be written, so nothing was sent."},
    },
)
async def download_diagnostics(
    request: Request,
    actor: CurrentUser = Depends(require_super_admin_or_404()),
    session: AsyncSession = Depends(get_db),
) -> Response:
    """The installation's state as one JSON file: versions, health, scheduled
    tasks, queues, disk, scan counts and a list of settings. Addresses, names,
    paths, secrets, error messages and logs are left out. A part that could not
    be read says so, and its section is named in `incomplete_sections`.

    Leaves an audit row (`diagnostics.exported`) before the file is sent.
    """
    # The session the sign-in check read with. Its connection goes back now: the
    # file takes up to 20 seconds and uses connections of its own.
    await session.rollback()
    try:
        payload, filename = await service.export(actor.id)
    except service.DiagnosticsBusy:
        response = _problem(
            request,
            status.HTTP_429_TOO_MANY_REQUESTS,
            "diagnostics-busy",
            "Diagnostics Busy",
            "A diagnostics file is being made. Try again when it is done.",
        )
        response.headers["Retry-After"] = str(ceil(service.TOTAL_SECONDS))
        return response
    except service.NotRecorded:
        return _problem(
            request,
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "diagnostics-not-recorded",
            "Diagnostics Not Recorded",
            "The download could not be put in the audit log, so the file was not sent. "
            + _ON_THE_SERVER,
        )
    return Response(
        content=payload,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


__all__ = ["router"]
