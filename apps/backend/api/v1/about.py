# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
About surface — product identity and license notices readable from the portal.

  * ``GET /v1/about``                        — identity + document list (JSON)
  * ``GET /v1/about/notices/{document_id}``  — one document's text (text/plain)

Both are JWT-gated (CLAUDE.md core rule #12). No role check beyond
authentication: a license notice is something every user of the deployment is
entitled to read, so gating it to super-admins would defeat the purpose. It is
not public either — the unauthenticated surface stays limited to the health
probes, and the notices are already published with the source and inside every
image at ``/licenses/``.

Why serve these at all when the files ship in the image: §4(d) is satisfied for
someone with shell access to a container. It does nothing for the person looking
at the portal in a browser, and in an air-gapped deployment "read it on GitHub"
is not an option. See ``services.about_service`` for how the files are located.
"""

from __future__ import annotations

import structlog
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import PlainTextResponse

from core.config import (
    change_requests_enabled,
    check_policies_write_enabled,
    commit_status_forgery_check_enabled,
    commit_status_pending_enabled,
    demo_read_only,
    dependency_scope_excluded_enabled,
    deployment_records_enabled,
    external_package_lookup_enabled,
    gate_checks_enabled,
    gate_reflects_exceptions_for_all,
    gate_verdicts_enabled,
    group_cascade_enabled,
    intake_requests_enabled,
    priority_storage_enabled,
    risk_v2_enabled,
    security_finding_states_enabled,
    services_enabled,
    vcs_connections_enabled,
)
from core.errors import problem_response
from core.security import CurrentUser, get_current_user
from schemas.about import AboutResponse, NoticeDocumentOut
from services.about_service import (
    NoticeNotFoundError,
    NoticeTooLargeError,
    available_documents,
    product_identity,
    read_document,
)
from services.source_match_registration import engine_matches

log = structlog.get_logger("api.about")

router = APIRouter(prefix="/v1/about", tags=["about"])


@router.get(
    "",
    response_model=AboutResponse,
    summary="Product identity and the list of license notices",
)
async def get_about(
    _current_user: CurrentUser = Depends(get_current_user),
) -> AboutResponse:
    """Return what this deployment is, and which notices it can show."""
    identity = product_identity()
    documents = [
        NoticeDocumentOut(
            id=doc.id,
            title=doc.title,
            filename=doc.filename,
            description=doc.description,
            size_bytes=size,
        )
        for doc, size in available_documents()
    ]
    return AboutResponse(
        **identity,
        documents=documents,
        # What this deployment has turned on. Read at request time rather than
        # captured at import, so flipping the setting takes effect on the next
        # page load instead of the next restart.
        features={
            "intake_requests": intake_requests_enabled(),
            "external_package_lookup": external_package_lookup_enabled(),
            # The DevSecOps tab offers its Findings view only when the
            # findings API answers (stage 2a).
            "security_finding_states": security_finding_states_enabled(),
            # The Services screens exist only while the services API answers.
            "services": services_enabled(),
            # The services screen orders findings by priority only while the
            # list takes `sort=priority`.
            "finding_priority": priority_storage_enabled(),
            # Whether a Team Admin of a parent group also manages the groups
            # below it; the services screen offers its write controls by it.
            "group_cascade": group_cascade_enabled(),
            # The overview shows v1 beside `risk_v2`, and the dashboard lists
            # services by it, only while the responses carry it.
            "risk_v2": risk_v2_enabled(),
            # The code host connection screens and the project notice exist
            # only while their routes answer.
            "vcs_connections": vcs_connections_enabled(),
            # The policy screens read the per-gate policies and the change
            # requests only while their routes answer (unit 4-16).
            "check_policies": check_policies_write_enabled(),
            "change_requests": change_requests_enabled(),
            # The policy screen shows what a gate would have blocked only
            # while the observation counts answer (unit 4-15).
            "gate_checks": gate_checks_enabled(),
            # The verdict pages and the history on the DevSecOps tab exist
            # only while the verdict routes answer (unit 4-17).
            "gate_verdicts": gate_verdicts_enabled(),
            # The service page shows reported deployments only while the
            # deployment routes answer (they also need `services`).
            "deployment_records": services_enabled() and deployment_records_enabled(),
            # The audit action filter offers `commit_status.forged` only while
            # the guard beat can write it: either 4-14 switch on.
            "commit_status_guard": (
                commit_status_pending_enabled() or commit_status_forgery_check_enabled()
            ),
            # Unit 4-24: the deployment has `gate` leave out what an exception
            # released in every organization. Absent when it does not, or when
            # each organization decides.
            **(
                {"gate_field_reflects_exceptions": True}
                if gate_reflects_exceptions_for_all()
                else {}
            ),
            # The components screen offers the "Excluded" usage filter. Left
            # out entirely while off.
            **(
                {"dependency_scope_excluded": True}
                if dependency_scope_excluded_enabled()
                else {}
            ),
            # Source scans can be matched here. Whether a service is registered
            # is only said where the caller's role has been looked at.
            **({"source_match": True} if engine_matches() and not demo_read_only() else {}),
        },
    )


@router.get(
    "/notices/{document_id}",
    response_class=PlainTextResponse,
    summary="Read one license-notice document",
    responses={
        200: {
            "content": {"text/plain": {}},
            "description": "The document's text, verbatim.",
        },
        404: {"description": "Unknown document id, or absent from this deployment."},
    },
)
async def get_notice(
    document_id: str,
    request: Request,
    _current_user: CurrentUser = Depends(get_current_user),
) -> PlainTextResponse:
    """Return one notice document as ``text/plain``.

    Verbatim: a license text that has been reflowed, truncated or
    markdown-rendered is no longer the notice it is standing in for.
    """
    try:
        _doc, text = read_document(document_id)
    except NoticeNotFoundError:
        # Same 404 for "no such id" and "file missing from this deployment".
        # The distinction is an operator concern (it is logged below and shows
        # as a null size in GET /v1/about), not something to branch the caller's
        # error handling on.
        log.info("about_notice_not_found", document_id=document_id)
        return problem_response(  # type: ignore[return-value]
            status_code=status.HTTP_404_NOT_FOUND,
            title="Notice not found",
            detail=(
                f"No license notice with id {document_id!r} is available from "
                "this deployment."
            ),
            instance=str(request.url.path),
        )
    except NoticeTooLargeError as exc:
        log.warning("about_notice_too_large", document_id=document_id, error=str(exc))
        return problem_response(  # type: ignore[return-value]
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            title="Notice too large to serve",
            detail=(
                "The notice file on disk exceeds the size this endpoint will "
                "return. Read it from the source distribution instead."
            ),
            instance=str(request.url.path),
        )

    # charset is explicit: the Apache-2.0 text is ASCII but NOTICE and
    # THIRD_PARTY_NOTICES.md carry em dashes and "Co., Ltd." punctuation.
    return PlainTextResponse(text, media_type="text/plain; charset=utf-8")
