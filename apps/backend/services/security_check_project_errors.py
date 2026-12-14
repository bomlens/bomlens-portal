# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Typed refusals of the project-side security check API: the summary, the run
history, rule counts, the document download and the baseline key designation.

The upload has its own set (:mod:`services.security_check_errors`) because its
order and codes are a CI contract. These follow the same shape: a status, a
``type`` URI under ``https://trustedoss.dev/problems/`` and extension fields in
``snake_case``. ``detail`` never echoes a value the caller sent.

A caller who cannot see the project gets :class:`ProjectNotVisible`, the same
body for a project that does not exist, one in another team and one the caller's
API scope does not reach. That refusal always precedes every state-derived one.
"""

from __future__ import annotations

from typing import Any

from services.security_check_errors import ABOUT_BLANK, PROBLEM_BASE


class SecurityCheckProblem(Exception):
    """Base class. The router turns it into ``application/problem+json``."""

    status_code: int = 400
    title: str = "Security Check Error"
    type_uri: str = ABOUT_BLANK

    def __init__(self, detail: str, *, extensions: dict[str, Any] | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        self.extensions: dict[str, Any] = dict(extensions or {})


class ProjectNotVisible(SecurityCheckProblem):
    status_code = 404
    title = "Project Not Found"

    def __init__(self) -> None:
        super().__init__("project not found")


class RoleInsufficient(SecurityCheckProblem):
    status_code = 403
    title = "Insufficient Role"
    type_uri = PROBLEM_BASE + "security-check-role-insufficient"

    def __init__(self, required: str) -> None:
        super().__init__(f"this requires the {required} role or higher on the project")


class RunNotInProject(SecurityCheckProblem):
    """No such run in the project. Another project's run id looks the same."""

    status_code = 404
    title = "Run Not Found"

    def __init__(self) -> None:
        super().__init__("security check run not found")


class DocumentUnavailable(SecurityCheckProblem):
    """The run keeps no cleaned copy: a secret detection run, one that has not
    been processed or failed, or a record of the portal's own scan."""

    status_code = 404
    title = "Document Not Available"
    type_uri = PROBLEM_BASE + "security-check-document-unavailable"

    def __init__(self, detail: str = "this run keeps no cleaned document") -> None:
        super().__init__(detail)


class DocumentFailedVerification(SecurityCheckProblem):
    """What is stored is not what was written. Nothing is sent."""

    status_code = 500
    title = "Stored Document Failed Verification"
    type_uri = PROBLEM_BASE + "security-check-document-corrupt"

    def __init__(self) -> None:
        super().__init__("the stored document failed its integrity check and was not sent")


class InvalidCursor(SecurityCheckProblem):
    status_code = 422
    title = "Invalid Cursor"
    type_uri = PROBLEM_BASE + "security-check-invalid-cursor"

    def __init__(self) -> None:
        super().__init__("the cursor is not one this endpoint returned")


class ApiKeyNotFound(SecurityCheckProblem):
    """No such key, or one the caller may not see: one body for both."""

    status_code = 404
    title = "API Key Not Found"

    def __init__(self) -> None:
        super().__init__("api key not found")


class DesignationNotFound(SecurityCheckProblem):
    status_code = 404
    title = "Designation Not Found"

    def __init__(self) -> None:
        super().__init__("baseline key designation not found")


class DeclarationIncomplete(SecurityCheckProblem):
    """Spec 4.1: all three declarations have to be true."""

    status_code = 422
    title = "Declaration Incomplete"
    type_uri = PROBLEM_BASE + "security-check-declaration-incomplete"

    def __init__(self, missing: list[str]) -> None:
        super().__init__(
            "a baseline upload key needs all three declarations to be true",
            extensions={"fields": missing},
        )


class BaselineKeyIneligible(SecurityCheckProblem):
    """Spec 4.1 conditions 1 to 3 do not hold for this key on this project."""

    status_code = 422
    title = "Key Cannot Be A Baseline Key"
    type_uri = PROBLEM_BASE + "security-check-baseline-key-ineligible"

    def __init__(self, reason_code: str) -> None:
        super().__init__(
            "the key does not meet the conditions of a baseline upload key",
            extensions={"reason_code": reason_code},
        )


class BaselineKeyAlreadyDesignated(SecurityCheckProblem):
    status_code = 409
    title = "Key Already Designated"
    type_uri = PROBLEM_BASE + "security-check-baseline-key-already-designated"

    def __init__(self, designation_id: str) -> None:
        super().__init__(
            "the key is already a baseline upload key of this check",
            extensions={"designation_id": designation_id},
        )


class DesignationAlreadyRevoked(SecurityCheckProblem):
    status_code = 409
    title = "Designation Already Revoked"
    type_uri = PROBLEM_BASE + "security-check-designation-already-revoked"

    def __init__(self) -> None:
        super().__init__("the designation was already revoked")


class DesignationProjectArchived(SecurityCheckProblem):
    status_code = 409
    title = "Project Archived"
    type_uri = PROBLEM_BASE + "security-check-project-archived"

    def __init__(self) -> None:
        super().__init__("the project is archived; designate a baseline key after restoring it")


class NotApplicableNotAllowed(SecurityCheckProblem):
    """Secret detection and SCA apply to every project (maturity level 2)."""

    status_code = 422
    title = "Check Always Applies"
    type_uri = PROBLEM_BASE + "security-check-not-applicable-forbidden"

    def __init__(self, check_type: str) -> None:
        super().__init__(
            "this check cannot be declared not applicable",
            extensions={"check_type": check_type},
        )


class DeclarationProjectArchived(SecurityCheckProblem):
    status_code = 409
    title = "Project Archived"
    type_uri = PROBLEM_BASE + "security-check-project-archived"

    def __init__(self) -> None:
        super().__init__("the project is archived; declare after restoring it")


class SecurityFindingsDisabled(SecurityCheckProblem):
    """``SECURITY_FINDING_STATES_ENABLED`` is off: the findings endpoints answer
    as if they did not exist, the same for every caller and project, before
    anything about the project is read."""

    status_code = 404
    title = "Not Found"
    type_uri = PROBLEM_BASE + "security-findings-disabled"

    def __init__(self) -> None:
        super().__init__("security findings are not enabled on this server")


class FindingNotInProject(SecurityCheckProblem):
    """No such finding in the project. Another project's finding id looks the same."""

    status_code = 404
    title = "Finding Not Found"

    def __init__(self) -> None:
        super().__init__("security finding not found")


class InvalidRef(SecurityCheckProblem):
    """The ``ref`` filter does not normalize to a ref any run can carry."""

    status_code = 422
    title = "Invalid Ref"
    type_uri = PROBLEM_BASE + "security-findings-invalid-ref"

    def __init__(self) -> None:
        super().__init__("the ref filter is not a valid git ref")


class FindingsProjectArchived(SecurityCheckProblem):
    """An archived project's findings are read-only until it is restored."""

    status_code = 409
    title = "Project Archived"
    type_uri = PROBLEM_BASE + "security-check-project-archived"

    def __init__(self) -> None:
        super().__init__("the project is archived; change its findings after restoring it")


class FindingTransitionForbidden(SecurityCheckProblem):
    """The move needs a higher grade on the project's group."""

    status_code = 403
    title = "Insufficient Role"
    type_uri = PROBLEM_BASE + "security-check-role-insufficient"

    def __init__(self, detail: str) -> None:
        super().__init__(detail, extensions={"reason": "forbidden"})


class FindingStatusChanged(SecurityCheckProblem):
    """``expected_status`` no longer matches: somebody, or an upload, moved it."""

    status_code = 409
    title = "Status Changed"
    type_uri = PROBLEM_BASE + "security-finding-status-changed"

    def __init__(self, current: str | None) -> None:
        super().__init__(
            "the finding's status changed since you read it",
            extensions={"current_status": current, "reason": "status_changed"},
        )


class FindingOutsideWorkflow(SecurityCheckProblem):
    """No status yet: no baseline run has seen it (a pull-request-only finding)."""

    status_code = 409
    title = "Finding Has No Status"
    type_uri = PROBLEM_BASE + "security-finding-no-status"

    def __init__(self) -> None:
        super().__init__(
            "this finding has no status: no baseline run has seen it",
            extensions={"reason": "no_status"},
        )


class FindingBusy(SecurityCheckProblem):
    """The judgment lock was not free in time; an upload is being judged."""

    status_code = 503
    title = "Service Unavailable"
    type_uri = PROBLEM_BASE + "security-finding-busy"

    def __init__(self) -> None:
        super().__init__(
            "an upload is being judged; try again shortly",
            extensions={"reason": "subject_busy"},
        )


class FindingApprovalRequired(SecurityCheckProblem):
    """A bulk transition to a status the policy gives to two people."""

    status_code = 409
    title = "Approval Required"
    type_uri = PROBLEM_BASE + "security-finding-approval-required"

    def __init__(self, target: str) -> None:
        super().__init__(
            f"moving a finding to {target!r} needs a second person; change the findings "
            "one at a time to open a request for each",
            extensions={"reason": "approval_required"},
        )


class FindingAssignmentInvalid(SecurityCheckProblem):
    """An assignee who cannot pick the work up, a ticket URL that is not a link,
    or a body that changes nothing."""

    status_code = 422
    title = "Invalid Assignment"
    type_uri = PROBLEM_BASE + "security-finding-invalid-assignment"

    def __init__(self, detail: str, *, reason: str) -> None:
        super().__init__(detail, extensions={"reason": reason})


class FindingSelectionInvalid(SecurityCheckProblem):
    """A bulk selection that names nothing, or more than one call may change."""

    status_code = 422
    title = "Invalid Selection"
    type_uri = PROBLEM_BASE + "security-finding-invalid-selection"

    def __init__(self, detail: str, *, reason: str) -> None:
        super().__init__(detail, extensions={"reason": reason})


class FindingNoTicket(SecurityCheckProblem):
    """The finding has no ``ticket_url`` to check."""

    status_code = 422
    title = "No Ticket Configured"
    type_uri = PROBLEM_BASE + "security-finding-no-ticket"

    def __init__(self) -> None:
        super().__init__("this finding has no ticket_url set", extensions={"reason": "no_ticket"})


class FindingTicketChanged(SecurityCheckProblem):
    """The ticket changed while its tracker was asked; the answer is not kept."""

    status_code = 409
    title = "Ticket Changed"
    type_uri = PROBLEM_BASE + "security-finding-ticket-changed"

    def __init__(self) -> None:
        super().__init__(
            "the finding's ticket changed while it was being checked; check again",
            extensions={"reason": "ticket_changed"},
        )


class BaselineSourceNotApplicable(SecurityCheckProblem):
    """Only the SCA and container checks have two sources (contract 10)."""

    status_code = 422
    title = "Check Has One Source"
    type_uri = PROBLEM_BASE + "security-check-baseline-source-not-applicable"

    def __init__(self, check_type: str) -> None:
        super().__init__(
            "only the sca and container checks have a baseline source",
            extensions={"check_type": check_type},
        )


class BaselineSourceNoSelfScan(SecurityCheckProblem):
    """The portal has never scanned this check of the project, so its own
    scan cannot be the baseline: the gate would have no findings at all."""

    status_code = 422
    title = "No Portal Scan"
    type_uri = PROBLEM_BASE + "security-check-baseline-source-no-self-scan"

    def __init__(self, check_type: str) -> None:
        super().__init__(
            "the portal has not scanned this check of the project; run a scan before "
            "making the portal's own scan the baseline",
            extensions={"check_type": check_type},
        )


class BaselineSourceProjectArchived(SecurityCheckProblem):
    status_code = 409
    title = "Project Archived"
    type_uri = PROBLEM_BASE + "security-check-project-archived"

    def __init__(self) -> None:
        super().__init__("the project is archived; change the baseline source after restoring it")


class BaselineSourceBusy(SecurityCheckProblem):
    """The judgment lock of the check was not free in time: an upload of it is
    being judged. Sent with ``Retry-After``."""

    status_code = 503
    title = "Check Busy"
    type_uri = PROBLEM_BASE + "security-check-busy"
    retry_after_seconds = 5

    def __init__(self) -> None:
        super().__init__("an upload of this check is being judged; try again shortly")


class UnitNotInCheck(SecurityCheckProblem):
    """No such verdict unit in the project's check. Another project's unit id
    looks the same."""

    status_code = 404
    title = "Scan Target Not Found"

    def __init__(self) -> None:
        super().__init__("scan target not found in this project's check")


class UnitAlreadyRetired(SecurityCheckProblem):
    """A unit named for retirement is retired already (by the sweep or a person)."""

    status_code = 409
    title = "Scan Target Already Retired"
    type_uri = PROBLEM_BASE + "security-check-target-retired"

    def __init__(self) -> None:
        super().__init__(
            "a scan target you named is already retired; a new baseline run brings it back",
            extensions={"reason": "unit_retired"},
        )


class FindingSecondarySource(SecurityCheckProblem):
    """The finding's gate takes its baseline from the portal's own scan, so its
    uploaded findings are the secondary source (contract 10, R14): their state
    is not managed here (units 2a-13 and 2a-10)."""

    status_code = 409
    title = "Secondary Source"
    type_uri = PROBLEM_BASE + "security-finding-secondary-source"

    def __init__(self, check_type: str) -> None:
        super().__init__(
            "this check takes its baseline from the portal's own scan; its uploaded "
            "findings are the secondary source and are not changed here",
            extensions={"reason": "secondary_source", "check_type": check_type},
        )


__all__ = [
    "ApiKeyNotFound",
    "BaselineSourceBusy",
    "BaselineSourceNoSelfScan",
    "BaselineSourceNotApplicable",
    "BaselineSourceProjectArchived",
    "BaselineKeyAlreadyDesignated",
    "BaselineKeyIneligible",
    "DeclarationIncomplete",
    "DeclarationProjectArchived",
    "DesignationAlreadyRevoked",
    "DesignationNotFound",
    "DesignationProjectArchived",
    "DocumentFailedVerification",
    "DocumentUnavailable",
    "FindingApprovalRequired",
    "FindingAssignmentInvalid",
    "FindingBusy",
    "FindingNoTicket",
    "FindingOutsideWorkflow",
    "FindingSecondarySource",
    "FindingSelectionInvalid",
    "FindingStatusChanged",
    "FindingTicketChanged",
    "FindingTransitionForbidden",
    "FindingsProjectArchived",
    "FindingNotInProject",
    "InvalidCursor",
    "InvalidRef",
    "NotApplicableNotAllowed",
    "ProjectNotVisible",
    "RoleInsufficient",
    "RunNotInProject",
    "SecurityCheckProblem",
    "SecurityFindingsDisabled",
    "UnitAlreadyRetired",
    "UnitNotInCheck",
]
