# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Transition approvals over HTTP (prefix ``/v1/transition-approvals``).

One queue for every subject a request can name: an SCA finding, and, once the
findings workflow is switched on, a security finding, a hold or an exception
(``services.finding_approval_service``). Each item says which in
``subject_kind``.

Three routes, deliberately separate from the transition endpoint itself. A
PATCH that silently opened a request instead of doing what it was asked would
report success for a change that had not happened; here the caller asks for a
request explicitly, somebody else answers it explicitly, and the finding moves
on the second call.

The queue is readable at the lowest grade because who is waiting on what is
something an auditor reads, and deciding is held at the team's administrator
because agreeing to accept a risk is an administrator's act.
"""

from __future__ import annotations

import uuid

import structlog
from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import change_requests_enabled
from core.db import get_db
from core.errors import problem_response
from core.pagination import DEFAULT_PAGE_SIZE, PageParams
from core.ratelimit import security_finding_mutation_limit
from core.security import CurrentUser, require_role
from schemas.transition_approval import (
    TransitionApprovalDecisionIn,
    TransitionApprovalListOut,
    TransitionApprovalOut,
    TransitionApprovalRequestIn,
)
from services.change_request_names import change_requests_out
from services.change_request_service import list_requests as list_change_requests
from services.finding_approval_service import (
    ApprovalApplyUnavailable,
    ApprovalExceptionSecondarySource,
    ApprovalKeyHolder,
    ApprovalNoteRequired,
    ApprovalSecondarySource,
    ApprovalSubjectState,
    ApprovalTargetRetirer,
    ApprovalView,
    decide_approval,
    list_pending,
    request_approval,
)
from services.project_service import ProjectError
from services.security_check_errors import PROBLEM_BASE
from services.security_finding_transition import TransitionGradeTooLow, TransitionRefused
from services.transition_approval_service import (
    ApprovalAlreadyDecided,
    ApprovalAlreadyOpen,
    ApprovalForbidden,
    ApprovalNotFound,
    ApprovalNotRequired,
    ApprovalSelfDecision,
    ApprovalSubjectBusy,
    TransitionApprovalError,
)
from services.vulnerability_service import VulnerabilityError

router = APIRouter(prefix="/v1/transition-approvals", tags=["transition-approvals"])
log = structlog.get_logger("transition_approvals.api")

#: Which failure gets which code. Self-decision is 403 rather than 409 because
#: no state has to change for the caller to succeed: they are the wrong person,
#: and they will still be the wrong person after anything they could do.
_STATUS_FOR: dict[type[Exception], int] = {
    ApprovalNotFound: status.HTTP_404_NOT_FOUND,
    ApprovalSelfDecision: status.HTTP_403_FORBIDDEN,
    ApprovalForbidden: status.HTTP_403_FORBIDDEN,
    ApprovalAlreadyOpen: status.HTTP_409_CONFLICT,
    ApprovalAlreadyDecided: status.HTTP_409_CONFLICT,
    ApprovalNotRequired: status.HTTP_409_CONFLICT,
    ApprovalKeyHolder: status.HTTP_403_FORBIDDEN,
    ApprovalSubjectState: status.HTTP_409_CONFLICT,
    ApprovalSecondarySource: status.HTTP_409_CONFLICT,
    ApprovalTargetRetirer: status.HTTP_403_FORBIDDEN,
    ApprovalNoteRequired: status.HTTP_422_UNPROCESSABLE_CONTENT,
    ApprovalSubjectBusy: status.HTTP_503_SERVICE_UNAVAILABLE,
    ApprovalApplyUnavailable: status.HTTP_501_NOT_IMPLEMENTED,
}

#: Seconds a client waits before retrying a request refused for the lock.
_BUSY_RETRY_AFTER_SECONDS = 5

_TITLE_FOR: dict[int, str] = {
    status.HTTP_404_NOT_FOUND: "Not Found",
    status.HTTP_403_FORBIDDEN: "Forbidden",
    status.HTTP_409_CONFLICT: "Conflict",
    status.HTTP_422_UNPROCESSABLE_CONTENT: "Unprocessable Entity",
    status.HTTP_501_NOT_IMPLEMENTED: "Not Implemented",
    status.HTTP_503_SERVICE_UNAVAILABLE: "Service Unavailable",
}

#: A stable token per failure, carried as a Problem extension.
#:
#: ``detail`` is written in English and always will be, so a UI that renders it
#: puts English in front of a Korean reader on the one screen where the reason
#: matters most. Two of these also share a status code: refusing to decide your
#: own request and lacking the grade are both 403, and they ask the reader to do
#: entirely different things. The token lets the client say the right sentence
#: in the right language.
_REASON_FOR: dict[type[Exception], str] = {
    ApprovalSelfDecision: "self_decision",
    ApprovalForbidden: "not_team_admin",
    ApprovalNotRequired: "approval_not_required",
    ApprovalAlreadyOpen: "already_open",
    ApprovalAlreadyDecided: "already_decided",
    ApprovalNotFound: "not_found",
    ApprovalKeyHolder: "baseline_key_holder",
    ApprovalSubjectState: "subject_state",
    ApprovalNoteRequired: "note_required",
    ApprovalSubjectBusy: "subject_busy",
    ApprovalApplyUnavailable: "apply_unavailable",
}


#: Refusals of unit 2a-10 that the client already has a sentence for: the
#: problem type that says which, and the existing token. Keeps one token per
#: exception in ``_REASON_FOR`` and the shared vocabulary unchanged.
_VARIANTS: dict[type[Exception], tuple[str, str]] = {
    # Before its parent: the first match wins (unit 2a-11).
    ApprovalExceptionSecondarySource: ("finding-exception-secondary-source", "subject_state"),
    ApprovalSecondarySource: ("security-finding-secondary-source", "subject_state"),
    ApprovalTargetRetirer: ("security-finding-hold-target-retirer", "self_decision"),
}


def _problem_for(request: Request, exc: Exception) -> Response:
    """Render a domain failure as Problem Details.

    Domain errors raised by the vulnerability service (an illegal transition,
    a justification that is too thin) reach here when a request is opened, and
    they keep the codes that endpoint already uses so a client does not have to
    learn two vocabularies for the same refusal.
    """
    if isinstance(exc, TransitionRefused):
        # The security finding rules (matrix, gate ban list, justification, a
        # secret's revocation). Like the SCA refusals in the branch below they
        # carry no ``reason`` token here: this route's tokens are a shared
        # vocabulary with the client (tests/contracts/approval-failure-reasons.json),
        # and the findings routes give these refusals their own tokens.
        code = (
            status.HTTP_403_FORBIDDEN
            if isinstance(exc, TransitionGradeTooLow)
            else status.HTTP_422_UNPROCESSABLE_CONTENT
        )
        return problem_response(
            status_code=code,
            title=_TITLE_FOR[code],
            detail=str(exc),
            instance=request.url.path,
            allowed_to=exc.allowed_to,
        )
    if isinstance(exc, VulnerabilityError | ProjectError):
        response = problem_response(
            status_code=exc.status_code,
            title=exc.title,
            detail=str(exc) or exc.title,
            instance=request.url.path,
        )
        if exc.status_code == status.HTTP_503_SERVICE_UNAVAILABLE:
            # A lock wait of the SCA verdict (``VulnerabilityBusy``): retry
            # after the same pause as the approval's own busy answer.
            response.headers["Retry-After"] = str(_BUSY_RETRY_AFTER_SECONDS)
        return response
    code = _STATUS_FOR.get(type(exc), status.HTTP_409_CONFLICT)
    title = _TITLE_FOR.get(code, "Conflict")
    # Refusals that reuse a client token and say which with a problem type.
    variant = next((item for kind, item in _VARIANTS.items() if isinstance(exc, kind)), None)
    type_ = PROBLEM_BASE + variant[0] if variant is not None else "about:blank"
    response = problem_response(
        status_code=code,
        title=title,
        detail=str(exc) or title,
        instance=request.url.path,
        type_=type_,
        # Exact type, not isinstance: ApprovalSelfDecision subclasses
        # ApprovalForbidden, and walking the hierarchy would label it with the
        # parent's token and lose the distinction this exists for.
        reason=_REASON_FOR.get(type(exc)) or (variant[1] if variant is not None else "conflict"),
    )
    if isinstance(exc, ApprovalSubjectBusy) and exc.retry:
        response.headers["Retry-After"] = str(_BUSY_RETRY_AFTER_SECONDS)
    return response


def _out(view: ApprovalView) -> TransitionApprovalOut:
    return TransitionApprovalOut.from_view(
        view.row,
        kind=view.kind,
        group_id=view.group_id,
        project_id=view.project_id,
        details=view.details,
    )


def _json(model: TransitionApprovalOut | TransitionApprovalListOut, code: int) -> Response:
    return Response(
        content=model.model_dump_json(),
        media_type="application/json",
        status_code=code,
    )


@router.post(
    "",
    response_model=TransitionApprovalOut,
    status_code=status.HTTP_201_CREATED,
    summary="Ask for a status change that needs a second person",
    responses={
        201: {"description": "Request recorded. The subject has not changed."},
        403: {
            "description": (
                "Caller may not make this change even with approval (a hold "
                "release needs a Team Admin)."
            )
        },
        404: {
            "description": (
                "Subject does not exist, or the caller is not a member of its "
                "group. Returned in lieu of 403 so membership does not leak. A "
                "security finding, hold or exception also answers 404 while the "
                "findings workflow is switched off."
            )
        },
        409: {
            "description": (
                "The policy does not ask for approval on this status (make the "
                "change directly), a request for this subject is already open, "
                "or the subject is not in a state the request can be opened in "
                "(``reason``: ``subject_state``)."
            )
        },
        422: {
            "description": (
                "Transition is not legal from the current status, the gate does "
                "not allow the target, or a secret's ``fixed`` lacks the "
                "revocation confirmation."
            )
        },
        503: {
            "description": (
                "An upload or a scan of the same check is being judged; retry after "
                "``Retry-After``."
            )
        },
    },
)
@security_finding_mutation_limit
async def request_transition_endpoint(
    request: Request,
    payload: TransitionApprovalRequestIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    kind, subject_id = payload.subject
    try:
        view = await request_approval(
            session,
            actor,
            kind=kind,
            subject_id=subject_id,
            target_status=payload.target_status,
            justification=payload.justification,
            revocation_confirmed=payload.revocation_confirmed,
        )
    except (TransitionApprovalError, VulnerabilityError, ProjectError, TransitionRefused) as exc:
        return _problem_for(request, exc)
    return _json(_out(view), status.HTTP_201_CREATED)


@router.post(
    "/{approval_id}/decision",
    response_model=TransitionApprovalOut,
    summary="Approve or reject a request someone else opened",
    responses={
        200: {
            "description": (
                "Decision recorded. On approval of an SCA or security finding "
                "request the finding has been transitioned, audited like any "
                "other status change; on approval of a hold release the held "
                "resolutions are recorded (findings with their own open request "
                "stay in the hold); on approval of an exception the exception "
                "is approved."
            )
        },
        403: {
            "description": (
                "Caller opened this request, does not administer the subject's "
                "group, asked for the exception, or designated or made the "
                "baseline key behind the hold (when the designator is no longer "
                "known, only a super admin who did not make the key decides)."
            )
        },
        404: {"description": "No such request, or it is not the caller's to see."},
        409: {
            "description": (
                "The request has already been decided, or its subject moved to a "
                "state it can no longer be approved in (a hold no longer open, or "
                "one whose every finding has its own open request)."
            )
        },
        422: {
            "description": (
                "Rejecting an exception needs a note (the reason), or the "
                "finding moved and the change is no longer one the workflow "
                "allows (``allowed_to`` lists the legal next states)."
            )
        },
        503: {
            "description": (
                "An upload or a scan of the same check is being judged; retry after "
                "``Retry-After``. Without that header, approving the exception held "
                "its locks for 90 seconds with projects left and was taken back; "
                "ask for a narrower one."
            )
        },
    },
)
@security_finding_mutation_limit
async def decide_endpoint(
    request: Request,
    approval_id: uuid.UUID,
    payload: TransitionApprovalDecisionIn,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("developer")),
) -> Response:
    try:
        view = await decide_approval(
            session,
            actor,
            approval_id=approval_id,
            approve=payload.approve,
            note=payload.note,
        )
    except (TransitionApprovalError, VulnerabilityError, ProjectError, TransitionRefused) as exc:
        return _problem_for(request, exc)
    return _json(_out(view), status.HTTP_200_OK)


@router.get(
    "",
    response_model=TransitionApprovalListOut,
    summary="Requests waiting on a decision, for the caller's teams",
)
async def list_pending_endpoint(
    page: PageParams = Depends(),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    """Scoped to the caller's own groups, so the queue never shows another group's work.

    Each row is scoped by the group of its subject as it is now. ``total`` is
    the whole queue, whatever the page.
    """
    views, total = await list_pending(session, actor, limit=page.limit, offset=page.offset)
    body = TransitionApprovalListOut(
        items=[_out(view) for view in views],
        total=total,
        page=page.page,
        page_size=page.page_size,
    )
    if not change_requests_enabled():
        # Nothing about change requests, not even that there could be some.
        return Response(
            content=body.model_dump_json(exclude={"change_requests", "change_requests_total"}),
            media_type="application/json",
            status_code=status.HTTP_200_OK,
        )
    pending, body.change_requests_total = await list_change_requests(
        session, actor, states=("pending",), limit=DEFAULT_PAGE_SIZE
    )
    body.change_requests = await change_requests_out(session, actor, pending)
    return _json(body, status.HTTP_200_OK)
