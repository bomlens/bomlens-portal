# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
VEX export + import HTTP surface — v2.1 Track A (A1 export, A2 import).

Endpoints:
  - GET  /v1/projects/{project_id}/vex?format=openvex|cyclonedx   (A1 export;
    ``release`` / ``scan_id`` pin a snapshot)
  - POST /v1/projects/{project_id}/vex/import                     (A2 import)

Auth: every route requires a valid access token.
  - Export (GET) requires ``require_role("developer")`` — a read.
  - Import (POST) additionally requires *team_admin within the project's team*.
    Import is a bulk-triage privileged action: a single upload can transition
    many findings (including into ``suppressed``, which the manual PATCH path
    already gates at team_admin). The role check is enforced in this router
    against the *project's* team (not the actor's highest role) to avoid
    cross-team escalation.

IDOR is enforced inline — outsiders see 404 (existence-hide), exactly as for the
SBOM export and component detail. We use 404-not-403 here because the VEX
endpoint leaks structural details (component purls, CVE ids, triage state) about
a project; matching the SBOM endpoint's behaviour keeps the IDOR-leak surface
uniform. A same-team developer who lacks team_admin sees 403 (the project's
existence is already known to a team member).

All 4xx / 5xx responses are RFC 7807 problem+json; the export success response
is a file download, the import success response is a JSON summary.

The import writes verdicts under the pair's judgment lock (unit 2b-08b), so it
shares the per-person limit of the other finding writes
(``SECURITY_FINDING_MUTATION_RATE_LIMIT``, 429), answers 503 with
``Retry-After`` when the lock is not free in time, and on a pair cut over to
the finding layer refuses an archived project (409). All of these come after
the 404 and 403 above: the project check runs before the body is read and
again before the service.
"""

from __future__ import annotations

import uuid
from typing import Literal

import structlog
from fastapi import APIRouter, Depends, File, Query, Request, Response, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1._snapshot_anchor import snapshot_anchor
from api.v1.security_check_projects import _problem
from core.authz import assert_team_access
from core.db import get_db
from core.errors import problem_response
from core.ratelimit import security_finding_mutation_limit
from core.security import CurrentUser, get_optional_current_user, require_role
from core.upload_route import UploadRoute, authorize_before_body, path_uuid
from models import Project
from schemas.vex_import import VEXImportSummary
from services.project_service import (
    ProjectError,
    ProjectForbidden,
    ProjectNotFound,
    get_project,
)
from services.report_download_service import record_report_download
from services.sca_verdict import VerdictWriteRefused
from services.security_check_errors import PROBLEM_BASE
from services.security_check_project_errors import FindingBusy, SecurityCheckProblem
from services.vex_export import (
    VEXExportError,
    VEXUnsupportedFormat,
    export_vex,
)
from services.vex_import import (
    VEXImportError,
    VEXImportTooLarge,
    _max_document_bytes,
    import_vex,
)
from services.vulnerability_service import _has_team_admin

router = APIRouter(prefix="/v1", tags=["vex"], route_class=UploadRoute)
log = structlog.get_logger("vex.api")


def _declared_content_length(request: Request) -> int | None:
    """Parse the request's ``Content-Length`` header, or ``None`` if absent/bad.

    A multipart upload's Content-Length covers the whole envelope (part headers
    + boundaries), so it is always >= the file body — a safe over-estimate for
    an early-reject ceiling. A malformed value is treated as absent (the
    decoded-bytes guard in the service is the real cap).
    """
    raw = request.headers.get("content-length")
    if raw is None:
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if value >= 0 else None


async def _read_bounded(upload: UploadFile, *, max_bytes: int) -> bytes:
    """Read an uploaded body in chunks, aborting once it exceeds ``max_bytes``.

    The declared Content-Length is only a courtesy fast-fail — a client can omit
    or understate it. This streams the body and raises
    :class:`~services.vex_import.VEXImportTooLarge` the moment the accumulated
    size crosses the cap, so a body with a missing/false Content-Length still
    yields a 413 without buffering the whole (possibly huge) payload.

    We read one chunk past the cap (cap + 1 byte) to detect the overflow, then
    stop — at most ``max_bytes`` + one chunk is ever held in memory.
    """
    from services.vex_import import VEXImportTooLarge

    chunk_size = 64 * 1024
    buf = bytearray()
    while True:
        chunk = await upload.read(chunk_size)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise VEXImportTooLarge(
                f"VEX document exceeds the {max_bytes}-byte limit",
            )
    return bytes(buf)


# `format` is keyed both as a Pydantic Literal (so 422 fires for invalid values
# at the OpenAPI layer) and re-validated inside the service for defense in
# depth. The Literal mirrors ``services.vex_export.SUPPORTED_FORMATS``.
VEXFormat = Literal["openvex", "cyclonedx"]


def _problem_for_project_error(request: Request, exc: ProjectError) -> Response:
    """Translate project-domain errors with existence-hide on forbidden.

    The VEX endpoint hides existence: a non-team-member sees the same 404 they'd
    see for an unknown project id. Inside the project domain a forbidden lookup
    raises :class:`ProjectForbidden`; we rewrite that to a 404 envelope here.
    An unknown id gets the very same body: a different ``detail`` would tell
    the two apart.
    """
    if isinstance(exc, ProjectForbidden | ProjectNotFound):
        return problem_response(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Project Not Found",
            detail="Project not found.",
            instance=request.url.path,
        )
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc) or exc.title,
        instance=request.url.path,
    )


def _problem_for_vex_error(request: Request, exc: VEXExportError) -> Response:
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc) or exc.title,
        instance=request.url.path,
    )


def _problem_for_import_error(request: Request, exc: VEXImportError) -> Response:
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc) or exc.title,
        instance=request.url.path,
    )


#: Seconds a client waits before retrying an import refused for the lock, the
#: same as the other finding writes.
_BUSY_RETRY_AFTER_SECONDS = 5


def _problem_for_write_refusal(request: Request, exc: SecurityCheckProblem) -> Response:
    """The refusals of the write under the judgment lock: the project moved
    away while the import waited (404), an archived project on a cut-over pair
    (409), the lock not free in time (503 with ``Retry-After``). Fixed
    problem details, never the internal state."""
    response: Response = _problem(request, exc)
    if isinstance(exc, FindingBusy):
        response.headers["Retry-After"] = str(_BUSY_RETRY_AFTER_SECONDS)
    return response


# ---------------------------------------------------------------------------
# GET /v1/projects/{project_id}/vex
# ---------------------------------------------------------------------------


@router.get(
    "/projects/{project_id}/vex",
    summary="Export a VEX document from the project's current finding triage",
    response_class=Response,
    responses={
        200: {
            "description": "VEX document download",
            "content": {
                "application/json": {},
            },
        },
        401: {"description": "Authentication required"},
        404: {"description": "Project or release snapshot not found or not accessible"},
        422: {"description": "Unknown VEX format"},
    },
)
async def export_project_vex_endpoint(
    request: Request,
    project_id: uuid.UUID,
    fmt: VEXFormat = Query(
        default="openvex",
        alias="format",
        description="VEX output format.",
    ),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
    # After ``actor``: dependencies resolve in order, so 401 comes first.
    scan_id: uuid.UUID | None = Depends(snapshot_anchor),
) -> Response:
    # IDOR guard — re-use ``get_project`` so the "is the actor allowed to see
    # this project?" decision lives in exactly one place. Existence-hide: any
    # ProjectForbidden here surfaces as 404 to outsiders (see helper above).
    try:
        project = await get_project(session, project_id=project_id, actor=actor)
    except ProjectNotFound as exc:
        return _problem_for_project_error(request, exc)
    except ProjectForbidden as exc:
        return _problem_for_project_error(request, exc)
    except ProjectError as exc:  # pragma: no cover - defensive catch-all
        return _problem_for_project_error(request, exc)

    # Re-assert team membership through the central audit helper so the
    # cross_team_attempt log entry is written for any unexpected gap. This is
    # belt-and-braces with `get_project`; cheap and consistent.
    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="vex_export",
        resource_id=str(project_id),
        deny=lambda: ProjectForbidden(f"actor is not a member of team {project.team_id}"),
    )

    try:
        body, content_type, filename = await export_vex(
            session,
            project_id=project_id,
            fmt=fmt,
            scan_id=scan_id,
        )
    except VEXUnsupportedFormat as exc:
        return _problem_for_vex_error(request, exc)
    except VEXExportError as exc:  # pragma: no cover - defensive
        return _problem_for_vex_error(request, exc)

    # ``Content-Disposition: attachment`` makes browsers offer "save as".
    body_bytes = body.encode("utf-8")

    # Emit the Reports-center history row (W3 #32a). Without an anchor the
    # export is the project's current state and scan_id stays NULL; a pinned
    # export records the snapshot it was built from.
    # Best-effort: ANY DB error inside the helper is logged + swallowed.
    await record_report_download(
        session,
        project=project,
        scan_id=scan_id,
        user=actor,
        report_type="vex_export",
        fmt=fmt,
        size_bytes=len(body_bytes),
        request=request,
    )

    headers = {
        "content-disposition": f'attachment; filename="{filename}"',
    }
    return Response(
        content=body_bytes,
        status_code=status.HTTP_200_OK,
        media_type=content_type,
        headers=headers,
    )


# ---------------------------------------------------------------------------
# POST /v1/projects/{project_id}/vex/import
# ---------------------------------------------------------------------------


async def _authorize_import(
    request: Request, session: AsyncSession, project_id: uuid.UUID, actor: CurrentUser
) -> Project | Response:
    """The project, or the refusal. Needs no body."""
    # IDOR guard — reuse ``get_project`` so the "can the actor see this
    # project?" decision lives in one place. Existence-hide: a non-member sees
    # the same 404 as for an unknown project id (see helper above).
    try:
        project = await get_project(session, project_id=project_id, actor=actor)
    except ProjectNotFound as exc:
        return _problem_for_project_error(request, exc)
    except ProjectForbidden as exc:
        # Cross-team → 404 existence-hide (the helper rewrites Forbidden→404).
        return _problem_for_project_error(request, exc)
    except ProjectError as exc:  # pragma: no cover - defensive catch-all
        return _problem_for_project_error(request, exc)

    # Team-admin gate, evaluated against the PROJECT's team (not the actor's
    # highest role) to block cross-team escalation. A same-team developer who
    # is visible-as-a-member but lacks team_admin gets a 403 here — the 404
    # existence-hide above already protected the cross-team case.
    if not _has_team_admin(actor, project.team_id):
        log.warning(
            "vex_import.forbidden",
            actor_id=str(actor.id),
            project_id=str(project_id),
            team_id=str(project.team_id),
        )
        return problem_response(
            status_code=status.HTTP_403_FORBIDDEN,
            title="Forbidden",
            detail="VEX import requires role >= team_admin within the project's team.",
            instance=request.url.path,
        )

    # Fast-fail on an oversized declared Content-Length before buffering the
    # body. The service re-checks the decoded size (a client can lie about /
    # omit Content-Length), so this is a courtesy ceiling, not the authority.
    max_bytes = _max_document_bytes()
    declared = _declared_content_length(request)
    if declared is not None and declared > max_bytes:
        return problem_response(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            title="VEX Document Too Large",
            detail=(
                f"declared content-length {declared} exceeds the "
                f"{max_bytes}-byte VEX import limit"
            ),
            instance=request.url.path,
        )
    return project


async def _vex_preflight(request: Request, session: AsyncSession) -> Response | None:
    actor = require_role("developer")(await get_optional_current_user(request, session))
    project_id = path_uuid(request, "project_id")
    if project_id is None:
        return None
    found = await _authorize_import(request, session, project_id, actor)
    return found if isinstance(found, Response) else None


@router.post(
    "/projects/{project_id}/vex/import",
    summary="Import a VEX document, auto-transitioning matching findings (team_admin)",
    response_model=VEXImportSummary,
    responses={
        200: {"description": "Import summary (matched/applied/skipped/errors)"},
        401: {"description": "Authentication required"},
        403: {"description": "Requires team_admin within the project's team"},
        404: {"description": "Project not found or not accessible"},
        409: {
            "description": (
                "The project is archived and its findings' verdicts live on the "
                "finding layer (the pair is cut over), or the findings changed "
                "while the document was imported (nothing was kept)."
            )
        },
        413: {"description": "VEX document too large"},
        422: {"description": "Malformed or unsupported VEX document"},
        429: {"description": "Too many finding changes; retry after `Retry-After`."},
        503: {
            "description": "A scan or another change holds the findings; retry after "
            "`Retry-After`."
        },
    },
)
@security_finding_mutation_limit
@authorize_before_body(_vex_preflight, max_bytes=_max_document_bytes)
async def import_project_vex_endpoint(
    request: Request,
    project_id: uuid.UUID,
    upload: UploadFile = File(
        ...,
        description="An OpenVEX or CycloneDX VEX JSON document (format auto-detected).",
    ),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    project = await _authorize_import(request, session, project_id, actor)
    if isinstance(project, Response):
        return project
    max_bytes = _max_document_bytes()

    # Bounded read: accumulate chunks and abort the moment we exceed the cap,
    # rather than buffering the entire (possibly multi-GB) body up-front. A
    # client that omits or lies about Content-Length cannot bypass the limit by
    # streaming — we stop reading as soon as the cap is crossed.
    try:
        raw = await _read_bounded(upload, max_bytes=max_bytes)
    except VEXImportTooLarge as exc:
        return _problem_for_import_error(request, exc)

    try:
        summary = await import_vex(
            session,
            project=project,
            raw=raw,
            actor=actor,
        )
    except VEXImportError as exc:
        return _problem_for_import_error(request, exc)
    except SecurityCheckProblem as exc:
        return _problem_for_write_refusal(request, exc)
    except VerdictWriteRefused as exc:
        # The plan no longer matched the findings when it was written (a
        # change that does not take the judgment lock, or a broken link).
        # Nothing was kept. The detail stays fixed: the exception's own
        # message names statuses and row ids.
        log.warning(
            "vex_import.write_refused",
            project_id=str(project_id),
            refusal=type(exc).__name__,
        )
        return problem_response(
            status_code=status.HTTP_409_CONFLICT,
            title="Findings Changed",
            detail="The findings changed while the document was imported; nothing was "
            "changed. Import the document again.",
            instance=request.url.path,
            type_=PROBLEM_BASE + "vex-import-findings-changed",
        )

    body = VEXImportSummary.model_validate(summary)
    return Response(
        content=body.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )
