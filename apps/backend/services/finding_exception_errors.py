# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Typed refusals of the finding exceptions API (stage 2a, unit 2a-11).

The same shape as the rest of the project-side security check API
(:mod:`services.security_check_project_errors`): a status, a ``type`` URI
under ``https://trustedoss.dev/problems/`` and ``snake_case`` extensions,
``reason`` among them. ``detail`` never echoes a value the caller sent.
"""

from __future__ import annotations

from datetime import date

from services.security_check_errors import PROBLEM_BASE
from services.security_check_project_errors import SecurityCheckProblem


class ExceptionNotFound(SecurityCheckProblem):
    """No such exception where the caller looked. Another project's or group's
    exception looks the same."""

    status_code = 404
    title = "Exception Not Found"

    def __init__(self) -> None:
        super().__init__("finding exception not found")


class GroupNotVisible(SecurityCheckProblem):
    """The group does not exist or the caller is not in it: one body for both."""

    status_code = 404
    title = "Group Not Found"

    def __init__(self) -> None:
        super().__init__("group not found")


class GroupRoleInsufficient(SecurityCheckProblem):
    status_code = 403
    title = "Insufficient Role"
    type_uri = PROBLEM_BASE + "security-check-role-insufficient"

    def __init__(self, required: str) -> None:
        super().__init__(f"this requires the {required} role or higher on the group")


class ExceptionWideScopeForbidden(SecurityCheckProblem):
    """A scope wider than one finding is asked for by a Group Admin (D2-5)."""

    status_code = 403
    title = "Insufficient Role"
    type_uri = PROBLEM_BASE + "security-check-role-insufficient"

    def __init__(self) -> None:
        super().__init__(
            "an exception wider than one finding is asked for by a Group Admin",
            extensions={"reason": "wide_scope_needs_group_admin"},
        )


class ExceptionRevokeForbidden(SecurityCheckProblem):
    """Only a Group Admin of the exception's group, or the person who asked for
    it, revokes it."""

    status_code = 403
    title = "Insufficient Role"
    type_uri = PROBLEM_BASE + "security-check-role-insufficient"

    def __init__(self) -> None:
        super().__init__(
            "revoking an exception requires role >= group_admin, unless you asked for it",
            extensions={"reason": "forbidden"},
        )


class ExceptionInvalid(SecurityCheckProblem):
    """The request names fields its scope does not take, a pattern no scope
    accepts, or an approver who cannot approve."""

    status_code = 422
    title = "Invalid Exception"
    type_uri = PROBLEM_BASE + "finding-exception-invalid"

    def __init__(self, detail: str, *, reason: str) -> None:
        super().__init__(detail, extensions={"reason": reason})


class ExceptionExpiryInvalid(SecurityCheckProblem):
    """``expires_on`` is not after today (UTC) or beyond the cap (D2-5)."""

    status_code = 422
    title = "Invalid Expiry Date"
    type_uri = PROBLEM_BASE + "finding-exception-expiry"

    def __init__(self, detail: str, *, reason: str, latest_allowed: date) -> None:
        super().__init__(
            detail,
            extensions={"reason": reason, "latest_allowed": latest_allowed.isoformat()},
        )


class ExceptionAlreadyOpen(SecurityCheckProblem):
    """An exception with the same scope is requested or approved already."""

    status_code = 409
    title = "Exception Already Open"
    type_uri = PROBLEM_BASE + "finding-exception-exists"

    def __init__(self, exception_id: str | None) -> None:
        # ``exception_id`` is unknown when the one that won a race has closed
        # again before it could be read; the answer is the same 409.
        extensions: dict[str, str] = {"reason": "exception_exists"}
        if exception_id is not None:
            extensions["exception_id"] = exception_id
        super().__init__(
            "an exception with the same scope is already requested or approved",
            extensions=extensions,
        )


#: Problem ``type`` of an exception of one finding whose gate is the
#: secondary source. Shared with the approval route.
SECONDARY_SOURCE_TYPE = PROBLEM_BASE + "finding-exception-secondary-source"


class ExceptionSecondarySource(SecurityCheckProblem):
    """The finding's gate is judged on the portal's own scan, so its upload
    findings have no state and nothing to accept (R14, 2a-13)."""

    status_code = 409
    title = "Secondary Source"
    type_uri = SECONDARY_SOURCE_TYPE

    def __init__(self) -> None:
        super().__init__(
            "this finding comes from uploads the portal's own scan supersedes; "
            "it takes no exception while the gate's baseline is the portal's scan",
            extensions={"reason": "secondary_source"},
        )


class ExceptionNotApproved(SecurityCheckProblem):
    """Only an approved exception can be revoked."""

    status_code = 409
    title = "Exception Not Approved"
    type_uri = PROBLEM_BASE + "finding-exception-state"

    def __init__(self, current: str) -> None:
        super().__init__(
            "only an approved exception can be revoked",
            extensions={"reason": "not_approved", "current_status": current},
        )


__all__ = [
    "ExceptionAlreadyOpen",
    "ExceptionExpiryInvalid",
    "ExceptionInvalid",
    "ExceptionNotApproved",
    "ExceptionNotFound",
    "ExceptionRevokeForbidden",
    "ExceptionSecondarySource",
    "ExceptionWideScopeForbidden",
    "GroupNotVisible",
    "GroupRoleInsufficient",
    "SECONDARY_SOURCE_TYPE",
]
