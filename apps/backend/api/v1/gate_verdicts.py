# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``POST /v1/projects/{project_id}/gate-verdicts`` (stage 4, unit 4-11, G5-3)
and the two reads of what it stored (unit 4-17).

A CI job calls this when its pipeline is done. The portal judges every gate
for the commit, stores the verdict and posts it as a commit status through
the project's code host connection (``services.gate_verdict_posting``).

Answer order. Authentication (401), a read-only key (403), then the project:
a caller who may not see it, or a project key of another project, gets 404
whatever the project's state; a member below ``developer`` gets 403. Only
then is the body read: malformed (422), a named scan that is not the
project's (404), a scan of another commit (422, D4-1) or not the newest of
it (422), a repository that is not where the status goes (422). Then the
states: an archived project, a busy commit, no free status name, evidence
that changed while writing (409). A post that fails is not an error: the
verdict is stored and the answer is 201 with ``posted: false`` and a reason.

``POST .../gate-verdicts/{verdict_id}/clear-refs`` empties the list of refs a
commit is judged for and judges it again. It takes a JWT and a group admin of the
project: 404 and 403 as above, the same 404 for a verdict of another project, and
then the states (409), one of them a verdict that is not in force any more.

The reads (``GET .../gate-verdicts`` and ``.../gate-verdicts/{verdict_id}``)
take a JWT and follow the other project reads: 404 for a caller who may not see
the project, and the same 404 for a verdict of another project.

Behind ``GATE_VERDICTS_ENABLED`` (off by default): while it is off the route
answers 404 like a path that does not exist and is left out of the OpenAPI
document.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
import uuid
from typing import Any

import structlog
from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from limits import parse as parse_limit
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Match
from starlette.types import Receive, Scope, Send

from api.v1.policy_gate import _gate_check
from core.config import gate_verdict_rate_limit, gate_verdicts_enabled
from core.db import get_db
from core.errors import problem_response
from core.pagination import Page, PageParams
from core.ratelimit import _authenticated_user_key, limiter
from core.security import CurrentUser, require_role
from core.security_check_auth import require_gate_verdict_poster
from models.gate_verdict import GateVerdict
from schemas.gate_verdict import (
    GateVerdictCreate,
    GateVerdictDetailOut,
    GateVerdictOut,
    GateVerdictRefOut,
    GateVerdictSummaryOut,
    StoredGateCheck,
)
from services import gate_verdict_posting as posting
from services import gate_verdict_service
from services.gate_checks import normalize_commit_sha
from services.host_text import job_log_summary, verdict_links
from services.security_check_access import Uploader, authorize_upload
from services.security_check_errors import UploadProjectNotFound, UploadRoleInsufficient
from services.security_check_project_access import (
    MANAGE_MIN_ROLE,
    VIEW_MIN_ROLE,
    authorize_project,
)
from services.security_check_project_errors import SecurityCheckProblem

log = structlog.get_logger("api.gate_verdicts")

#: Problem types of this route, ``<base><slug>``.
PROBLEM_BASE = "https://docs.trustedoss.io/errors/gate-verdict-"
#: Largest request body read (bytes). The body is four short fields.
MAX_BODY_BYTES = 16 * 1024

_REFUSALS: dict[type[posting.VerdictRequestError], tuple[int, str, str]] = {
    posting.VerdictScanNotFound: (
        status.HTTP_404_NOT_FOUND,
        "Scan Not Found",
        "No succeeded scan with that id exists for this project.",
    ),
    posting.VerdictCommitMismatch: (
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        "Commit Mismatch",
        "The named scan did not check out commit_sha.",
    ),
    posting.VerdictScanNotSelectable: (
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        "Scan Not Selectable",
        "Without a ref, the named scan has to be the newest succeeded scan of commit_sha.",
    ),
    posting.VerdictRepositoryMismatch: (
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        "Repository Mismatch",
        "repository is not the repository this project posts commit statuses to.",
    ),
    posting.VerdictProjectArchived: (
        status.HTTP_409_CONFLICT,
        "Project Archived",
        "The project is archived; restore it to record verdicts.",
    ),
    posting.VerdictTooManyWrites: (
        status.HTTP_429_TOO_MANY_REQUESTS,
        "Too Many Verdict Writes",
        "Too many verdicts of this project are being written at once. Try again shortly.",
    ),
    posting.VerdictBusy: (
        status.HTTP_409_CONFLICT,
        "Verdict Busy",
        "Another verdict for this commit is being written. Try again.",
    ),
    posting.VerdictNameUnavailable: (
        status.HTTP_409_CONFLICT,
        "Status Name Unavailable",
        "No commit status name is free for this project on its repository.",
    ),
    posting.VerdictSuperseded: (
        status.HTTP_409_CONFLICT,
        "Verdict Superseded",
        "This is not the verdict in force of its commit. Open the newest one.",
    ),
    posting.VerdictEvidenceChanged: (
        status.HTTP_409_CONFLICT,
        "Evidence Changed",
        "The evidence of the verdict changed while it was written. Try again.",
    ),
}


class GateVerdictsRoute(APIRoute):
    """A route that is not there while ``GATE_VERDICTS_ENABLED`` is off.

    Three places, as ``api.v1.admin.vcs_connections.VcsConnectionsRoute``:
    routing answers ``Match.NONE``, :meth:`handle` raises 404 as a second
    layer, and the OpenAPI document leaves the route out (``core.openapi``
    keys its cache on the flag).
    """

    @property
    def include_in_schema(self) -> bool:
        return gate_verdicts_enabled()

    @include_in_schema.setter
    def include_in_schema(self, value: bool) -> None:
        del value

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if not gate_verdicts_enabled():
            return Match.NONE, {}
        return super().matches(scope)

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not gate_verdicts_enabled():
            raise StarletteHTTPException(status_code=status.HTTP_404_NOT_FOUND)
        await super().handle(scope, receive, send)


router = APIRouter(prefix="/v1", tags=["policy-gate"], route_class=GateVerdictsRoute)


def _problem(
    request: Request, status_code: int, title: str, detail: str, slug: str | None = None
) -> JSONResponse:
    return problem_response(
        status_code=status_code,
        title=title,
        detail=detail,
        instance=request.url.path,
        type_=PROBLEM_BASE + slug if slug else "about:blank",
    )


_RATE_SCOPE = "gate_verdict_write"


def _hit_rate_limit(key: str) -> int | None:
    """None when allowed, else the seconds to wait."""
    item = parse_limit(gate_verdict_rate_limit())
    if limiter.limiter.hit(item, _RATE_SCOPE, key):
        return None
    reset_at = limiter.limiter.get_window_stats(item, _RATE_SCOPE, key).reset_time
    return max(1, math.ceil(reset_at - time.time()))


async def _rate_limited(request: Request) -> int | None:
    """``GATE_VERDICT_RATE_LIMIT`` per actor (``_authenticated_user_key``),
    checked after authorization so its place in the answer order is fixed;
    fails open when Redis is unreachable, like every limit here."""
    if not limiter.enabled:
        return None
    return await asyncio.to_thread(_hit_rate_limit, _authenticated_user_key(request))


def _too_many(request: Request, detail: str, retry_after: int, slug: str) -> JSONResponse:
    response = _problem(
        request, status.HTTP_429_TOO_MANY_REQUESTS, "Too Many Requests", detail, slug
    )
    response.headers["Retry-After"] = str(retry_after)
    return response


def _not_found(request: Request) -> JSONResponse:
    return _problem(request, status.HTTP_404_NOT_FOUND, "Project Not Found", "Project not found.")


class _BodyRefused(Exception):
    def __init__(self, detail: str, slug: str = "invalid-body") -> None:
        super().__init__(detail)
        self.detail = detail
        self.slug = slug


async def _read_body(request: Request) -> GateVerdictCreate:
    """The body, read only after the access checks, at most
    :data:`MAX_BODY_BYTES`. Refusals name the field, never echo a value."""
    received = bytearray()
    async for chunk in request.stream():
        received.extend(chunk)
        if len(received) > MAX_BODY_BYTES:
            raise _BodyRefused(f"the body is at most {MAX_BODY_BYTES} bytes")
    try:
        raw: Any = json.loads(bytes(received) or b"null")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _BodyRefused("the body must be a JSON object") from exc
    if not isinstance(raw, dict):
        raise _BodyRefused("the body must be a JSON object")
    try:
        body = GateVerdictCreate.model_validate(raw)
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in e["loc"]) or "body" for e in exc.errors()})
        raise _BodyRefused("invalid field(s): " + ", ".join(fields)) from exc
    try:
        normalize_commit_sha(body.commit_sha)
    except ValueError as exc:
        raise _BodyRefused(
            "commit_sha must be a full 40 or 64 character hex commit id", "invalid-commit-sha"
        ) from exc
    return body


def _ref_results(verdict: GateVerdict) -> list[GateVerdictRefOut]:
    return [
        GateVerdictRefOut(
            ref=one.ref,
            state=one.state,  # type: ignore[arg-type]
            scan_id=one.scan_id,
            kept=one.kept,
        )
        for one in gate_verdict_service.asked_entries(verdict)
    ]


def _answer(submitted: posting.SubmittedVerdict) -> GateVerdictOut:
    verdict = submitted.verdict
    links = verdict_links(verdict.project_id, verdict.id, submitted.checks, submitted.violations)
    return GateVerdictOut(
        id=verdict.id,
        project_id=verdict.project_id,
        commit_sha=verdict.commit_sha,
        ref=verdict.ref,
        asked_refs=[ref for ref, _scan in gate_verdict_service.asked_of(verdict)],
        ref_results=_ref_results(verdict),
        status_name=verdict.status_name,
        overall=verdict.overall,  # type: ignore[arg-type]
        target_state=verdict.target_state,  # type: ignore[arg-type]
        description=submitted.plan.description,
        verdict_url=links.verdict,
        summary_lines=job_log_summary(
            language=submitted.language,
            overall=verdict.overall,
            target_state=verdict.target_state,
            posted=submitted.delivery.posted,
            checks=submitted.checks,
            violations=submitted.violations,
            remaining=submitted.remaining,
            links=links,
        ),
        sha_source=verdict.sha_source,
        evidence_scan_id=verdict.evidence_scan_id,
        evidence_run_ids=list(verdict.evidence_run_ids or []),
        checks=[_gate_check(c) for c in submitted.checks],
        posted=submitted.delivery.posted,
        delivery_state=submitted.delivery.state,  # type: ignore[arg-type]
        reason=submitted.delivery.reason,  # type: ignore[arg-type]
        created_at=verdict.created_at,
    )


_REQUEST_BODY: dict[str, Any] = {
    "required": True,
    "content": {"application/json": {"schema": GateVerdictCreate.model_json_schema()}},
}


@router.post(
    "/projects/{project_id}/gate-verdicts",
    status_code=status.HTTP_201_CREATED,
    response_model=GateVerdictOut,
    openapi_extra={"requestBody": _REQUEST_BODY},
    responses={
        404: {"description": "Not found, or GATE_VERDICTS_ENABLED is off."},
        409: {"description": "Archived project, busy commit, or no free status name."},
        429: {"description": "Over GATE_VERDICT_RATE_LIMIT, or the project's write slots taken."},
    },
    summary="Record the gate verdict for a commit and post it as a commit status",
)
async def post_gate_verdict(
    project_id: uuid.UUID,
    request: Request,
    poster: Uploader = Depends(require_gate_verdict_poster),
    session: AsyncSession = Depends(get_db),
) -> JSONResponse:
    try:
        await authorize_upload(session, poster, project_id)
    except UploadProjectNotFound:
        return _not_found(request)
    except UploadRoleInsufficient:
        return _problem(
            request,
            status.HTTP_403_FORBIDDEN,
            "Insufficient Role",
            "Recording a gate verdict needs the developer role on the project.",
            "role-insufficient",
        )
    # A project key reaches its own project only (as GET gate-result,
    # policy_gate.py); authorize_upload holds the same through the key's scope.
    key_project = poster.user.api_key_project_id
    if key_project is not None and key_project != project_id:
        return _not_found(request)

    retry_after = await _rate_limited(request)
    if retry_after is not None:
        return _too_many(
            request, "Too many gate verdict writes; try again later.", retry_after, "rate-limited"
        )

    try:
        body = await _read_body(request)
    except _BodyRefused as exc:
        return _problem(
            request, status.HTTP_422_UNPROCESSABLE_CONTENT, "Invalid Request", exc.detail, exc.slug
        )
    # The write runs on one connection of its own: end this session's
    # transaction first, so a request never holds two connections of the pool.
    engine = session.bind
    assert isinstance(engine, AsyncEngine)
    await session.commit()

    try:
        submitted = await posting.submit_verdict(
            engine,
            project_id=project_id,
            commit_sha=body.commit_sha,
            scan_id=body.scan_id,
            pipeline_id=body.pipeline_id,
            repository=body.repository,
            ref=body.ref,
            created_by_user_id=None if poster.key else poster.user.id,
            created_by_api_key_id=poster.key.id if poster.key else None,
        )
    except posting.VerdictRequestError as exc:
        return _refused(request, exc)

    return JSONResponse(
        _answer(submitted).model_dump(mode="json"), status_code=status.HTTP_201_CREATED
    )


def _refused(request: Request, exc: posting.VerdictRequestError) -> JSONResponse:
    status_code, title, detail = _REFUSALS[type(exc)]
    slug = exc.code.replace("_", "-")
    log.info("gate_verdict.refused", code=exc.code, status_code=status_code)
    if status_code == status.HTTP_429_TOO_MANY_REQUESTS:
        return _too_many(request, detail, 1, slug)
    return _problem(request, status_code, title, detail, slug)


@router.post(
    "/projects/{project_id}/gate-verdicts/{verdict_id}/clear-refs",
    status_code=status.HTTP_201_CREATED,
    response_model=GateVerdictOut,
    responses={
        404: {
            "description": "No such project or verdict for the caller, or GATE_VERDICTS_ENABLED "
            "is off."
        },
        409: {
            "description": "Not the verdict in force (`verdict-superseded`), archived project, "
            "busy commit, no free status name, or evidence that changed meanwhile."
        },
        429: {"description": "Over GATE_VERDICT_RATE_LIMIT, or the project's write slots taken."},
    },
    summary="Forget the refs a commit was asked for and judge it again",
    description=(
        "Empties `asked_refs` of the verdict in force of a commit, judges the commit once "
        "as a request without a ref, for which no decision approved for a ref counts, and "
        "posts the result. The next request starts a new list. Needs the group admin role; "
        "the audit log has the refs that were forgotten."
    ),
)
async def clear_gate_verdict_refs(
    project_id: uuid.UUID,
    verdict_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(MANAGE_MIN_ROLE)),
) -> JSONResponse:
    try:
        await authorize_project(session, actor, project_id, minimum_role=MANAGE_MIN_ROLE)
    except SecurityCheckProblem as exc:
        return _read_refused(request, exc)
    retry_after = await _rate_limited(request)
    if retry_after is not None:
        return _too_many(
            request, "Too many gate verdict writes; try again later.", retry_after, "rate-limited"
        )
    verdict = await gate_verdict_service.project_verdict(session, project_id, verdict_id)
    if verdict is None:
        return _verdict_not_found(request)
    commit_sha = verdict.commit_sha
    # As in post_gate_verdict: never two connections of the pool.
    engine = session.bind
    assert isinstance(engine, AsyncEngine)
    await session.commit()
    try:
        submitted = await posting.submit_verdict(
            engine,
            project_id=project_id,
            commit_sha=commit_sha,
            clear_refs_of=verdict_id,
            created_by_user_id=actor.id,
        )
    except posting.VerdictRequestError as exc:
        return _refused(request, exc)
    return JSONResponse(
        _answer(submitted).model_dump(mode="json"), status_code=status.HTTP_201_CREATED
    )


def _verdict_not_found(request: Request) -> JSONResponse:
    return _problem(request, status.HTTP_404_NOT_FOUND, "Verdict Not Found", "Verdict not found.")


def _checks(verdict: GateVerdict) -> list[StoredGateCheck]:
    return [StoredGateCheck.model_validate(record) for record in verdict.checks]


def _failed_the_status(check: StoredGateCheck) -> bool:
    """Whether the gate decided the stored ``overall`` as ``fail``: the same
    cap as ``gate_verdict_posting.enforced_overall``."""
    return check.policy.commit_status_enforcement_mode == "block" and check.verdict == "fail"


def _summary_fields(verdict: GateVerdict, checks: list[StoredGateCheck]) -> dict[str, Any]:
    return {
        "id": verdict.id,
        "project_id": verdict.project_id,
        "commit_sha": verdict.commit_sha,
        "status_name": verdict.status_name,
        "is_head": verdict.is_head,
        "overall": verdict.overall,
        "target_state": verdict.target_state,
        "posted": verdict.delivery_posted,
        "delivery_state": verdict.delivery_state,
        "reason": verdict.delivery_reason,
        "failed_checks": [c.check_type for c in checks if _failed_the_status(c)],
        "excepted_count": sum(c.excepted_count for c in checks),
        "created_at": verdict.created_at,
    }


def _read_refused(request: Request, exc: SecurityCheckProblem) -> JSONResponse:
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=exc.detail,
        instance=request.url.path,
        type_=exc.type_uri,
        **exc.extensions,
    )


_READ_RESPONSES: dict[int | str, dict[str, Any]] = {
    404: {
        "description": "No such project or verdict for the caller, or GATE_VERDICTS_ENABLED "
        "is off."
    },
}


@router.get(
    "/projects/{project_id}/gate-verdicts",
    response_model=Page[GateVerdictSummaryOut],
    responses=_READ_RESPONSES,
    summary="The stored gate verdicts of a project, newest first",
)
async def list_gate_verdicts(
    project_id: uuid.UUID,
    request: Request,
    commit_sha: str | None = Query(None, description="Only the verdicts of this commit."),
    heads_only: bool = Query(False, description="Only the verdict in force per commit."),
    page: PageParams = Depends(),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> Page[GateVerdictSummaryOut] | JSONResponse:
    try:
        await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)
    except SecurityCheckProblem as exc:
        return _read_refused(request, exc)
    if commit_sha is not None:
        try:
            commit_sha = normalize_commit_sha(commit_sha)
        except ValueError:
            return _problem(
                request,
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "Invalid Request",
                "commit_sha must be a full 40 or 64 character hex commit id",
                "invalid-commit-sha",
            )
    rows, total = await gate_verdict_service.verdict_page(
        session,
        project_id,
        commit_sha=commit_sha,
        heads_only=heads_only,
        limit=page.limit,
        offset=page.offset,
    )
    return Page[GateVerdictSummaryOut].of(
        [GateVerdictSummaryOut(**_summary_fields(v, _checks(v))) for v in rows],
        total=total,
        params=page,
    )


@router.get(
    "/projects/{project_id}/gate-verdicts/{verdict_id}",
    response_model=GateVerdictDetailOut,
    responses=_READ_RESPONSES,
    summary="One stored gate verdict with its gates and evidence",
)
async def get_gate_verdict(
    project_id: uuid.UUID,
    verdict_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> GateVerdictDetailOut | JSONResponse:
    try:
        await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)
    except SecurityCheckProblem as exc:
        return _read_refused(request, exc)
    verdict = await gate_verdict_service.project_verdict(session, project_id, verdict_id)
    if verdict is None:
        return _verdict_not_found(request)
    checks = _checks(verdict)
    return GateVerdictDetailOut(
        **_summary_fields(verdict, checks),
        ref=verdict.ref,
        asked_refs=[ref for ref, _scan in gate_verdict_service.asked_of(verdict)],
        ref_results=_ref_results(verdict),
        description=verdict.delivery_description,
        sha_source=verdict.sha_source,
        evidence_scan_id=verdict.evidence_scan_id,
        evidence_run_ids=list(verdict.evidence_run_ids or []),
        checks=checks,
        evaluated_at=verdict.evaluated_at,
        reevaluation_note=verdict.reevaluation_note,  # type: ignore[arg-type]
    )


__all__ = ["GateVerdictsRoute", "router"]
