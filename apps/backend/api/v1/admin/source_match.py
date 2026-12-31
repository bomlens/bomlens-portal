# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Admin routes for the match service of the deployment (``/v1/admin/source-match``).

Super admins only; to anybody else who is signed in there is nothing here (404).
An API key is not a sign-in (401). The key goes in on PUT and no route returns it.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, Header, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.source_match_response import ETAG_HEADER, STALE_RESPONSE, answer, problem, sent_tag
from core.config import scan_engine_backend
from core.db import get_db
from core.ratelimit import _authenticated_user_key, limiter
from core.security import CurrentUser, require_super_admin_or_404
from schemas.source_match_settings import (
    LastSourceMatch,
    NamedProject,
    ProjectsWithoutBranchOut,
    SourceMatchAdminOut,
    SourceMatchDeleted,
    SourceMatchProbeOut,
    SourceMatchRegistrationIn,
    SourceMatchRegistrationOut,
)
from services.source_match_access import SourceMatchError
from services.source_match_pause import read_paused
from services.source_match_probe import try_registration
from services.source_match_registration import (
    KEEP,
    ProjectsWithoutBranch,
    RegistrationInput,
    delete_registration,
    engine_matches,
    get_registration,
    last_match,
    projects_matched_without_branch,
    projects_without_branch,
    registration_etag,
    save_registration,
)

router = APIRouter(prefix="/source-match", tags=["admin"])

#: Each one sends a request to the registered service and can take seconds.
PROBE_RATE_LIMIT = "6/minute"

_NOT_FOUND = {"description": "The caller is not a super admin signed in as themselves."}


def _named(found: ProjectsWithoutBranch) -> ProjectsWithoutBranchOut:
    return ProjectsWithoutBranchOut(
        count=found.count,
        projects=[NamedProject(id=id_, name=name) for id_, name in found.named],
    )


async def _view(session: AsyncSession, actor: CurrentUser) -> SourceMatchAdminOut:
    row = await get_registration(session, actor)
    left_out = await projects_without_branch(session, actor)
    unnamed = await projects_matched_without_branch(session, actor)
    last = await last_match(session, actor)
    paused: bool | None = False
    if row is not None:
        paused = await asyncio.to_thread(read_paused, row.generation)
    return SourceMatchAdminOut(
        etag=registration_etag(row),
        registration=None
        if row is None
        else SourceMatchRegistrationOut(
            generation=row.generation,
            url=row.url,
            host=row.host,
            has_api_key=row.api_key_encrypted is not None,
            secret_name=row.secret_name,
            secret_has_key=row.secret_has_key,
            enabled=row.enabled,
            apply_to=row.apply_to,  # type: ignore[arg-type]
            agreed_by_user_id=row.agreed_by_user_id,
            agreed_at=row.agreed_at,
            updated_at=row.updated_at,
        ),
        engine_supported=engine_matches(),
        uses_kubernetes_secret=scan_engine_backend() == "kubernetes",
        paused=paused,
        projects_without_branch=_named(left_out),
        projects_matched_without_branch=_named(unnamed),
        last_match=None if last is None else LastSourceMatch.model_validate(last),
    )


@router.get(
    "",
    response_model=SourceMatchAdminOut,
    summary="The registered match service (super_admin)",
    responses={200: {"headers": ETAG_HEADER}, 404: _NOT_FOUND},
)
async def get_source_match_registration(
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),
) -> Response:
    try:
        out = await _view(session, actor)
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(out, etag=out.etag)


@router.put(
    "",
    response_model=SourceMatchAdminOut,
    summary="Register the match service or change its registration (super_admin)",
    responses={
        200: {"headers": ETAG_HEADER},
        403: {"description": "A public demo does not send scanned code anywhere."},
        404: _NOT_FOUND,
        409: {
            "description": "`reason`: `engine_unsupported`, source scans do not run on the "
            "BomLens engine; `encryption_key_missing`, a key cannot be stored."
        },
        412: STALE_RESPONSE,
        422: {
            "description": "The value of `field` is refused. A new address needs the key again, "
            "and `agreed`; so does widening `apply_to` to `all`."
        },
        503: {"description": "Another change is under way. Try again after `Retry-After`."},
    },
)
async def put_source_match_registration(
    request: Request,
    body: SourceMatchRegistrationIn,
    if_match: str | None = Header(default=None),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),
) -> Response:
    data = RegistrationInput(
        url=body.url,
        enabled=body.enabled,
        apply_to=body.apply_to,
        api_key=body.api_key if "api_key" in body.model_fields_set else KEEP,
        secret_name=body.secret_name,
        secret_has_key=body.secret_has_key,
        agreed=body.agreed,
    )
    try:
        await save_registration(session, actor, data, expected=sent_tag(if_match))
        out = await _view(session, actor)
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(out, etag=out.etag)


@router.delete(
    "",
    response_model=SourceMatchDeleted,
    summary="Delete the registration and its key; nothing more is sent (super_admin)",
    responses={
        404: _NOT_FOUND,
        412: STALE_RESPONSE,
        503: {"description": "Another change is under way. Try again after `Retry-After`."},
    },
)
async def delete_source_match_registration(
    request: Request,
    if_match: str | None = Header(default=None),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),
) -> Response:
    try:
        left = await delete_registration(session, actor, expected=sent_tag(if_match))
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(SourceMatchDeleted(projects_with_evidence=left))


@router.post(
    "/test",
    response_model=SourceMatchProbeOut,
    summary="Ask the registered service about one made-up file (super_admin)",
    responses={
        403: {"description": "A public demo does not send scanned code anywhere."},
        404: _NOT_FOUND,
        409: {
            "description": "`reason`: `not_registered`, `kubernetes_secret` (the key is in a "
            "Secret BomLens Portal cannot read) or `key_unreadable`."
        },
        429: {"description": "Too many tests. Try again after `Retry-After`."},
    },
)
@limiter.limit(PROBE_RATE_LIMIT, key_func=_authenticated_user_key)
async def ask_source_match_service(
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),
) -> Response:
    """A service that does not answer is a 200 with another `outcome` than `ok`:
    this process may be in another network than the engine, so the settings can
    be right all the same."""
    try:
        result = await try_registration(session, actor)
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(SourceMatchProbeOut(outcome=result.outcome, http_status=result.http_status))


# slowapi wraps the endpoint, and FastAPI resolves its annotations in the
# wrapper's globals, which are slowapi's (as in reports.py).
for _name in ("AsyncSession", "Request", "Response", "CurrentUser"):
    ask_source_match_service.__globals__.setdefault(_name, globals()[_name])
del _name
