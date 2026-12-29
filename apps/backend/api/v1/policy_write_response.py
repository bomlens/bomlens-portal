# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
How a policy write that may become a change request answers over HTTP.

Shared by the per-gate check policy routes (unit 4-05a) and the existing
write paths connected to change requests in unit 4-05b (``gate_policies``,
the not-applicable declaration, baseline keys), so "requested" has one
status code and one shape: 202 with :class:`schemas.check_policy.PolicyWriteOut`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from fastapi import Request, Response, status

from core.config import gate_reflects_exceptions_for_all
from core.errors import problem_response
from schemas.check_policy import (
    CheckPolicyRowOut,
    LoosenedFieldOut,
    PolicyChangeSettingsOut,
    PolicyWriteOut,
)
from services.change_request_service import ChangeRequestBusy, ChangeRequestError
from services.check_policy_service import (
    REQUESTED,
    CheckPolicyBusy,
    CheckPolicyError,
    WriteResult,
)

BUSY_RETRY_AFTER_SECONDS = 5

_TITLE_FOR: dict[int, str] = {
    status.HTTP_403_FORBIDDEN: "Forbidden",
    status.HTTP_404_NOT_FOUND: "Not Found",
    status.HTTP_409_CONFLICT: "Conflict",
    status.HTTP_422_UNPROCESSABLE_CONTENT: "Unprocessable Entity",
    status.HTTP_503_SERVICE_UNAVAILABLE: "Service Unavailable",
}

#: OpenAPI entry for the 202 a write answers when it opened a change request.
REQUESTED_RESPONSE: dict[str, Any] = {
    "model": PolicyWriteOut,
    "description": "Requested: the organization asks for approval of this change "
    "(``policy_change_approval``). Nothing changed; a change request waits for a "
    "second person (``change_request_id``).",
}


def settings_out(settings: Mapping[str, Any]) -> PolicyChangeSettingsOut:
    """The stored settings, with what is in force where the deployment decides."""
    for_all = gate_reflects_exceptions_for_all()
    return PolicyChangeSettingsOut(
        **settings,
        gate_reflects_exceptions_in_force=(
            settings["gate_reflects_exceptions"] if for_all is None else for_all
        ),
        gate_reflects_exceptions_decided_by="organization" if for_all is None else "deployment",
    )


def policy_problem(request: Request, exc: CheckPolicyError | ChangeRequestError) -> Response:
    """RFC 7807 body with the stable ``reason`` token of the refusal."""
    code = exc.status_code
    response = problem_response(
        status_code=code,
        title=_TITLE_FOR.get(code, "Conflict"),
        detail=str(exc) or _TITLE_FOR.get(code, "Conflict"),
        instance=request.url.path,
        reason=exc.reason,
    )
    if isinstance(exc, CheckPolicyBusy | ChangeRequestBusy):
        response.headers["Retry-After"] = str(BUSY_RETRY_AFTER_SECONDS)
    return response


def write_response(result: WriteResult) -> Response:
    """200 ``applied`` or 202 ``requested``."""
    judgment = result.judgment
    body = PolicyWriteOut(
        outcome=result.outcome,  # type: ignore[arg-type]
        classification=judgment.classification,  # type: ignore[arg-type]
        change_request_id=result.change_request.id if result.change_request else None,
        policy=CheckPolicyRowOut.model_validate(result.policy) if result.policy else None,
        settings=settings_out(result.settings)
        if result.settings is not None and result.outcome != REQUESTED
        else None,
        policy_revision=result.policy_revision,
        loosened=[
            LoosenedFieldOut(
                group_id=item.group_id,
                project_id=item.project_id,
                project_archived=item.project_archived,
                field=item.field,
                before=item.before,  # type: ignore[arg-type]
                after=item.after,  # type: ignore[arg-type]
                hidden=item.hidden,
            )
            for item in judgment.loosened
        ],
        loosened_count=judgment.loosened_count,
        affected_project_count=judgment.affected_project_count,
        loosened_project_count=judgment.loosened_project_count,
        gate_passing_project_count=judgment.gate_passing_project_count,
    )
    code = status.HTTP_202_ACCEPTED if result.outcome == REQUESTED else status.HTTP_200_OK
    # ``project_id`` only on an entry that names a project: a check policy
    # write answers exactly as it did before the field existed. Likewise
    # ``project_archived`` only where it is true.
    left_out = {
        index: {"project_archived"} | ({"project_id"} if item.project_id is None else set())
        for index, item in enumerate(judgment.loosened)
        if not item.project_archived
    }
    exclude: dict[str, Any] = {"loosened": left_out} if left_out else {}
    if not judgment.turns_exceptions_on:
        exclude["gate_passing_project_count"] = True
    content = body.model_dump_json(exclude=exclude or None)
    return Response(content=content, media_type="application/json", status_code=code)


__all__ = [
    "BUSY_RETRY_AFTER_SECONDS",
    "REQUESTED_RESPONSE",
    "policy_problem",
    "settings_out",
    "write_response",
]
