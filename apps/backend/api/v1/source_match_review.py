# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Decide about a project's source match, preview the decisions and confirm them.

All of it follows the switch of source matching. A project that was never matched has
nothing here and answers 404. What an earlier match left is kept and answers 409
``matching_off`` while the project is not matched: no service is registered, it is
disabled, or the project is off.

The route gate is a floor: the project is looked up first, and the role that counts
is the caller's in its group. All of it is for people: an API key is no sign-in here
and gets a 401.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.source_match_response import ETAG_HEADER, STALE_RESPONSE, answer, problem, sent_tag
from core.config import api_read_rate_limit
from core.db import get_db
from core.ratelimit import (
    _authenticated_user_key,
    limiter,
    security_finding_mutation_limit,
)
from core.security import CurrentUser, require_role
from schemas.source_match_review import (
    ItemState,
    SourceMatchBundleOut,
    SourceMatchConfirmIn,
    SourceMatchConfirmOut,
    SourceMatchDecisionsIn,
    SourceMatchDecisionsOut,
    SourceMatchFileList,
    SourceMatchItemList,
    SourceMatchPreviewIn,
    SourceMatchPreviewOut,
)
from services.source_match_access import SourceMatchError
from services.source_match_confirm import confirm_bundle
from services.source_match_decisions import DecisionInput, save_decisions
from services.source_match_preview import request_preview
from services.source_match_queue import bundle_view, files_page, items_page

router = APIRouter(prefix="/v1/projects/{project_id}/source-match", tags=["source-match"])

#: Everybody who may do anything here reaches the lookup, which answers 404 first.
_FLOOR = "viewer"
_FORBIDDEN = {"description": "The caller's role in the project's group is below developer."}
_NOT_A_PERSON = {"description": "Not signed in. An API key does not count."}
_HIDDEN = {"description": "No such project, review or preview, or not yours to see."}
_OFF = {"description": "`reason` is `matching_off`: the project is not matched now."}
_BUSY = {"description": "Another change is under way. Try again after `Retry-After`."}
_LIMITED = {"description": "Too many requests by this user. Try again after `Retry-After`."}
_OFF_OR_DELETED = {
    "description": "`reason` is `matching_off`: the project is not matched now. Without a "
    "reason: the items have been deleted. Scan again."
}
_CANNOT_DECIDE = (
    "`review_replaced`, only the latest review of a branch can be decided; `ref_unreadable`; "
    "`ref_deleted`, the branch was deleted after this scan; "
    "`rescan_needed`; `matching_off`; `project_archived`; `too_many_decisions`; "
    "`review_too_large`, `review_unreadable` or `review_ambiguous`. Without a reason: the files "
    "of the review have been deleted."
)


def _responses(**more: Any) -> dict[int | str, dict[str, Any]]:
    return {
        401: _NOT_A_PERSON,
        403: _FORBIDDEN,
        404: _HIDDEN,
        429: _LIMITED,
        **{int(code.removeprefix("on_")): said for code, said in more.items()},
    }


@router.get(
    "/items",
    summary="What there is to decide about a scan's source match (role >= developer)",
    response_model=SourceMatchItemList,
    responses=_responses(
        on_409=_OFF_OR_DELETED,
        on_422={"description": "`field` is `cursor`: it is of no earlier page."},
    ),
)
@limiter.limit(api_read_rate_limit, key_func=_authenticated_user_key)
async def list_source_match_items(
    request: Request,
    project_id: uuid.UUID,
    scan: uuid.UUID | None = Query(
        default=None, description="A scan. Without it, the latest of the default branch."
    ),
    item: uuid.UUID | None = Query(
        default=None, description="Only this item, of the scan it is in. `scan` is ignored."
    ),
    state: ItemState | None = Query(default=None),
    cursor: str | None = Query(default=None, max_length=8_000),
    limit: int = Query(default=50, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(_FLOOR)),
) -> Response:
    try:
        found = await items_page(
            session,
            actor,
            project_id,
            scan_id=scan,
            item_id=item,
            state=state,
            cursor=cursor,
            limit=limit,
        )
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(found, etag=found.etag)


@router.get(
    "/items/{item_id}/files",
    summary="The files of an item (role >= developer)",
    response_model=SourceMatchFileList,
    responses=_responses(on_409=_OFF_OR_DELETED),
)
@limiter.limit(api_read_rate_limit, key_func=_authenticated_user_key)
async def list_source_match_item_files(
    request: Request,
    project_id: uuid.UUID,
    item_id: uuid.UUID,
    offset: int = Query(default=0, ge=0, le=1_000_000),
    limit: int = Query(default=100, ge=1, le=500),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(_FLOOR)),
) -> Response:
    try:
        found = await files_page(session, actor, project_id, item_id, offset=offset, limit=limit)
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(found)


@router.post(
    "/decisions",
    summary="Decide about items of a source match (role >= developer)",
    status_code=status.HTTP_201_CREATED,
    response_model=SourceMatchDecisionsOut,
    responses=_responses(
        on_201={"headers": ETAG_HEADER},
        on_409={
            "description": f"`reason`: {_CANNOT_DECIDE} Of an item: `item_no_key`, "
            "`item_file_too_large`, `item_partial` or `item_candidates_differ`."
        },
        on_412=STALE_RESPONSE,
        on_422={"description": "`field` says which part of a decision is wrong."},
        on_503=_BUSY,
    ),
)
@security_finding_mutation_limit
async def decide_source_match_items(
    request: Request,
    project_id: uuid.UUID,
    body: SourceMatchDecisionsIn,
    if_match: str | None = Header(default=None),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(_FLOOR)),
) -> Response:
    """All of them are saved, or none. They change nothing until they are confirmed."""
    try:
        saved = await save_decisions(
            session,
            actor,
            project_id,
            review_id=body.review_id,
            expected=sent_tag(if_match),
            entries=[
                DecisionInput(
                    item_number=entry.item_number,
                    decision=entry.decision,
                    reason=entry.reason,
                    declared_as=entry.declared_as,
                    version=entry.version,
                    choice=entry.choice,
                )
                for entry in body.decisions
            ],
        )
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(
        SourceMatchDecisionsOut(saved=len(saved.decisions), etag=saved.etag),
        status.HTTP_201_CREATED,
        etag=saved.etag,
    )


@router.post(
    "/preview",
    summary="Work out what the decisions of a branch change (role >= developer)",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=SourceMatchPreviewOut,
    responses=_responses(
        on_409={
            "description": f"`reason`: `no_decisions`; `already_computing`; {_CANNOT_DECIDE} "
            "`input_too_large`, the match and its decisions are too large to preview."
        },
        on_412=STALE_RESPONSE,
        on_503=_BUSY,
    ),
)
@security_finding_mutation_limit
async def preview_source_match_decisions(
    request: Request,
    project_id: uuid.UUID,
    body: SourceMatchPreviewIn,
    if_match: str | None = Header(default=None),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(_FLOOR)),
) -> Response:
    """Nothing but the preview is written. Read it until it is `ready` or `failed`.

    Asked for again with the same review and decisions, the answer is the preview there
    is, as long as it is under way or can be confirmed."""
    try:
        bundle = await request_preview(
            session,
            actor,
            project_id,
            review_id=body.review_id,
            expected=sent_tag(if_match),
        )
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(
        SourceMatchPreviewOut.model_validate({"id": bundle.id, "state": bundle.state}),
        status.HTTP_202_ACCEPTED,
    )


@router.get(
    "/bundles/{bundle_id}",
    summary="A preview and what became of it (role >= developer)",
    response_model=SourceMatchBundleOut,
    responses=_responses(on_409=_OFF),
)
@limiter.limit(api_read_rate_limit, key_func=_authenticated_user_key)
async def get_source_match_bundle(
    request: Request,
    project_id: uuid.UUID,
    bundle_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(_FLOOR)),
) -> Response:
    try:
        found = await bundle_view(session, actor, project_id, bundle_id)
    except SourceMatchError as exc:
        return problem(request, exc)
    return answer(found)


@router.post(
    "/bundles/{bundle_id}/confirm",
    summary="Use the decisions of a preview from the next scan on (role >= developer)",
    response_model=SourceMatchConfirmOut,
    responses=_responses(
        on_202={
            "model": SourceMatchConfirmOut,
            "description": "A second person has to agree. Nothing changed yet; a change request "
            "waits.",
        },
        on_409={
            "description": "`reason`: `preview_running`, `preview_failed`, `preview_superseded`, "
            "`preview_expired` or `preview_closed`; `preview_changed`, a new preview is needed; "
            "`rescan_needed`; `ref_deleted`; `matching_off`; `project_archived`; "
            "`request_open`, the branch has an open request; `change_requests_disabled`."
        },
        on_422={"description": "`justification` is too long."},
        on_503=_BUSY,
    ),
)
@security_finding_mutation_limit
async def confirm_source_match_bundle(
    request: Request,
    project_id: uuid.UUID,
    bundle_id: uuid.UUID,
    body: SourceMatchConfirmIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(_FLOOR)),
) -> Response:
    try:
        confirmed = await confirm_bundle(
            session,
            actor,
            project_id,
            bundle_id,
            replace=body.replace,
            justification=body.justification,
        )
    except SourceMatchError as exc:
        return problem(request, exc)
    asked = confirmed.change_request_id
    return answer(
        SourceMatchConfirmOut.model_validate(
            {"state": confirmed.state, "change_request_id": asked}
        ),
        status.HTTP_200_OK if asked is None else status.HTTP_202_ACCEPTED,
    )


__all__ = ["router"]
