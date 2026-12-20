# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Security findings API (stage 2a, units 2a-08, 2a-09 and 2a-10).

``GET   /v1/projects/{project_id}/findings``                                       viewer
``GET   /v1/projects/{project_id}/findings/{finding_id}``                          viewer
``GET   /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes``  viewer
``PATCH /v1/projects/{project_id}/findings/{finding_id}/status``                   developer
``POST  /v1/projects/{project_id}/findings:bulk-transition``                       developer
``PATCH /v1/projects/{project_id}/findings/{finding_id}/assignment``               developer
``POST  /v1/projects/{project_id}/findings/{finding_id}/ticket-status/refresh``    developer
``GET   /v1/projects/{project_id}/security-checks/{check_type}/holds``             viewer
``POST  /v1/projects/{project_id}/security-checks/{check_type}/holds:release``     group_admin
``POST  /v1/projects/{project_id}/security-checks/{check_type}/holds:dismiss``     group_admin
``POST  /v1/projects/{project_id}/security-checks/{check_type}/targets/retire``    group_admin

The finding layer of the six security checks, with the state stage 2a gives
it. Signed-in users only, as the rest of the project-side security check API.

Answer order: with ``SECURITY_FINDING_STATES_ENABLED`` off, 404
(``security-findings-disabled``) for every caller and project, before the
project is read. Then the project: not visible (404, the same body for a
project that does not exist); every member is at least a viewer, so the role
refusal of :func:`authorize_project` cannot answer here. Only after that the
finding or run (404) and the cursor or ref (422). There is no
state-derived refusal: an archived project's findings are readable.

The writes keep the same order and add, after the finding: the grade a
target needs (403), then the state (an archived project, a status that
changed, a finding without one: 409) and the transition (422). They are in
:mod:`services.security_finding_write_service`. The three that change a
status or an assignment are limited per person
(``SECURITY_FINDING_MUTATION_RATE_LIMIT``) because each may wait up to ten
seconds for the judgment lock while holding a database connection; the ticket
check keeps the ticket check limit of the SCA route.

The list orders by the stored priority (``sort=priority``), filters by tier
and reason code, and shows each finding's tier per visible service (unit
3-07, :mod:`services.finding_priority_read`). With
``PRIORITY_STORAGE_ENABLED`` off, before 0.31.0, none of it exists:
``sort=priority`` gets the 422 an unknown value gets, byte for byte, the two
filters are ignored as an unknown parameter is, and the item fields are left
out of every answer that carries a finding, the writes included.

Holds and scan target retirement (unit 2a-10) follow the same order with a
Team Admin floor; their per-hold answers are in
:mod:`services.security_finding_hold_service`. They share the per-person
limit, since each waits for the judgment lock too.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, WithJsonSchema
from pydantic_core import PydanticCustomError
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.security_check_projects import _described, _problem
from api.v1.transition_approvals import _out as _approval_out
from api.v1.transition_approvals import _problem_for as _approval_problem
from core.config import (
    priority_storage_enabled,
    security_finding_states_enabled,
)
from core.db import get_db
from core.errors import problem_response
from core.ratelimit import security_finding_mutation_limit, ticket_status_refresh_limit
from core.security import CurrentUser, require_role
from models.security_finding_vocab import (
    PRIORITY_REASON_CODE_MODEL,
    PRIORITY_REASON_CODES,
    PRIORITY_TIER_VALUES,
)
from schemas.security_check_read import CheckType
from schemas.security_finding_hold import (
    HoldStatus,
    ScanTargetRetirement,
    ScanTargetRetirementResult,
    SecurityFindingHoldDecision,
    SecurityFindingHoldDecisionResponse,
    SecurityFindingHoldPage,
)
from schemas.security_finding_read import (
    SORT_DESCRIPTION,
    SORT_DESCRIPTION_PRIORITY,
    FindingSort,
    FindingStatusFilter,
    FingerprintBasis,
    HoldReason,
    ObservedBy,
    RunFindingChanges,
    SecurityFindingDetail,
    SecurityFindingPage,
    Severity,
    SlaFilter,
)
from schemas.security_finding_write import (
    SecurityFindingAssignmentUpdate,
    SecurityFindingBulkResponse,
    SecurityFindingBulkResult,
    SecurityFindingBulkStatusUpdate,
    SecurityFindingStatusUpdate,
)
from schemas.transition_approval import TransitionApprovalOut
from schemas.vulnerability_detail import TicketStatusRefreshOut
from services import security_finding_hold_service as hold_service
from services import security_finding_read_service as reads
from services import security_finding_sla as sla_service
from services import security_finding_write_service as writes
from services.finding_priority_store import current_priority_model
from services.project_service import ProjectError
from services.security_check_errors import PROBLEM_BASE
from services.security_check_project_access import VIEW_MIN_ROLE, authorize_project
from services.security_check_project_errors import (
    FindingBusy,
    SecurityCheckProblem,
    SecurityFindingsDisabled,
)
from services.security_finding_transition import TransitionGradeTooLow, TransitionRefused
from services.transition_approval_service import TransitionApprovalError
from services.vulnerability_service import VulnerabilityError

router = APIRouter(prefix="/v1/projects/{project_id}", tags=["security-findings"])

#: ``me``, ``none`` or a user id.
_HEX = "[0-9a-fA-F]"
_ASSIGNEE_PATTERN = rf"^(me|none|{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}})$"

_COMMON_RESPONSES: dict[int | str, dict[str, Any]] = {
    404: _described(
        "The project is not visible to you or does not exist, or findings are not "
        "enabled on this server (`security-findings-disabled`)."
    ),
}


def _refused_like_an_unknown_value(expected: str) -> PydanticCustomError:
    """The error a value outside a ``Literal`` raises. The validation handler
    replaces its message, input and context with a fixed sentinel, so the
    answer is byte for byte the one an unknown value gets."""
    return PydanticCustomError(
        "literal_error", "Input should be {expected}", {"expected": expected}
    )


def _sort_switch(value: str) -> str:
    """``sort=priority`` while ``PRIORITY_STORAGE_ENABLED`` is off answers as
    ``sort=bogus`` does: 422 with the same problem body (unit 3-07, release
    rule: nothing changes before 0.31.0). Read per request (rule #11)."""
    if value == "priority" and not priority_storage_enabled():
        raise _refused_like_an_unknown_value("'severity', 'last_seen' or 'first_seen'")
    return value


def _closed_value(values: tuple[str, ...] | Callable[[], tuple[str, ...]]) -> Any:
    """A value of *values* while ``PRIORITY_STORAGE_ENABLED`` is on, anything
    while it is off: the parameter does not exist then, and an unknown
    parameter is ignored, whatever its value. A callable is read per request
    (the reason codes of the model in force, unit 3-14)."""

    def check(value: str) -> str:
        allowed = values() if callable(values) else values
        if priority_storage_enabled() and value not in allowed:
            raise _refused_like_an_unknown_value(", ".join(repr(v) for v in allowed))
        return value

    return check


def _reason_codes_in_force() -> tuple[str, ...]:
    """The reason codes the model in force can give: ``deployed_production``
    only while ``DEPLOYMENT_RECORDS_ENABLED`` is on, refused like an unknown
    value while it is off (and left out of the document,
    ``core.openapi.SWITCHED_QUERY_VALUES``)."""
    model = current_priority_model()
    return tuple(
        code
        for code in PRIORITY_REASON_CODES
        if PRIORITY_REASON_CODE_MODEL.get(code) in (None, model)
    )


def _at_most(cap: int | Callable[[], int]) -> Any:
    """At most *cap* repeats while ``PRIORITY_STORAGE_ENABLED`` is on: one per
    value of the closed list, so no useful query is refused. While it is off
    the parameter does not exist and any number of repeats is ignored. The
    error is the one ``Query(max_length=...)`` raises. A callable is read per
    request, like :func:`_closed_value`'s list."""

    def check(values: Sequence[str]) -> Sequence[str]:
        limit = cap() if callable(cap) else cap
        if priority_storage_enabled() and len(values) > limit:
            raise PydanticCustomError(
                "too_long",
                "List should have at most {max_length} items after validation, not {actual_length}",
                {"field_type": "List", "max_length": limit, "actual_length": len(values)},
            )
        return values

    return check


PriorityTierParam = Annotated[
    str,
    AfterValidator(_closed_value(PRIORITY_TIER_VALUES)),
    WithJsonSchema({"type": "string", "enum": list(PRIORITY_TIER_VALUES)}),
]
PriorityReasonParam = Annotated[
    str,
    AfterValidator(_closed_value(_reason_codes_in_force)),
    WithJsonSchema({"type": "string", "enum": list(PRIORITY_REASON_CODES)}),
]


async def _authorize(session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID) -> None:
    if not security_finding_states_enabled():
        raise SecurityFindingsDisabled()
    await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)


@router.get(
    "/findings",
    response_model=SecurityFindingPage,
    summary="Findings of a project's security checks",
    responses={
        **_COMMON_RESPONSES,
        422: _described("A filter value, the ref or the cursor is not valid."),
    },
)
async def list_security_findings(
    project_id: uuid.UUID,
    request: Request,
    check_type: list[CheckType] = Query(default=[], description="Repeatable."),
    finding_status: list[FindingStatusFilter] = Query(
        default=[],
        alias="status",
        description="Repeatable. `none` matches findings outside the workflow (status null).",
    ),
    severity: list[Severity] = Query(default=[], description="Repeatable."),
    source: list[ObservedBy] = Query(
        default=[],
        description=(
            "Repeatable. Reported by this source: `sarif` (uploads) or `portal` (the "
            "portal's own scans, SCA and container only)."
        ),
    ),
    assignee: str | None = Query(
        default=None,
        pattern=_ASSIGNEE_PATTERN,
        description="`me`, `none` (unassigned) or a user id.",
    ),
    fingerprint_basis: list[FingerprintBasis] = Query(default=[], description="Repeatable."),
    pr_only: bool | None = Query(
        default=None,
        description="`true`: only findings no baseline run has seen. `false`: the others.",
    ),
    ref: str | None = Query(
        default=None,
        max_length=255,
        description="Findings a kept run on this ref reported (`main`, `refs/heads/main`).",
    ),
    held: bool | None = Query(
        default=None, description="`true`: a resolution waits for a Team Admin."
    ),
    hold_reason: list[HoldReason] = Query(
        default=[], description="Repeatable. Held for one of these reasons."
    ),
    include_secondary: bool = Query(
        default=False,
        description=(
            "`true`: also list SCA and container findings of SARIF uploads while the "
            "portal's own scan is the check's baseline source (folded away by default)."
        ),
    ),
    excepted: bool | None = Query(
        default=None,
        description="`true`: an approved exception covers it. `false`: none does.",
    ),
    sla: SlaFilter | None = Query(
        default=None,
        description=(
            "`overdue`: open, not paused, past `due_on`. `due_soon`: open, not paused, "
            "`due_on` today or within `due_within_days`. `paused`: an exception stops "
            "the clock. `none`: no deadline and no pause."
        ),
    ),
    due_within_days: int = Query(
        default=sla_service.DUE_SOON_DAYS_DEFAULT,
        ge=1,
        le=sla_service.DUE_SOON_DAYS_MAX,
        description="The `due_soon` window in days.",
    ),
    priority_tier: Annotated[
        Sequence[PriorityTierParam],
        AfterValidator(_at_most(len(PRIORITY_TIER_VALUES))),
        Query(
            description=(
                "Repeatable. The stored priority tier is one of these. Only while "
                "`PRIORITY_STORAGE_ENABLED` is on; a finding with no stored priority matches none."
            ),
            json_schema_extra={"maxItems": len(PRIORITY_TIER_VALUES)},
        ),
    ] = (),
    priority_reason: Annotated[
        Sequence[PriorityReasonParam],
        AfterValidator(_at_most(lambda: len(_reason_codes_in_force()))),
        Query(
            description=(
                "Repeatable. The stored reason codes hold any of these. Only while "
                "`PRIORITY_STORAGE_ENABLED` is on."
            ),
            json_schema_extra={"maxItems": len(PRIORITY_REASON_CODES)},
        ),
    ] = (),
    sort: Annotated[
        FindingSort,
        AfterValidator(_sort_switch),
        Query(description=SORT_DESCRIPTION + SORT_DESCRIPTION_PRIORITY),
    ] = "severity",
    cursor: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=reads.LIST_LIMIT_DEFAULT, ge=1, le=reads.LIST_LIMIT_MAX),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> SecurityFindingPage | JSONResponse:
    try:
        await _authorize(session, actor, project_id)
        return await reads.list_findings(
            session,
            actor,
            project_id,
            filters=reads.FindingFilters(
                check_types=check_type,
                statuses=finding_status,
                severities=severity,
                assignee=assignee.lower() if assignee else None,
                fingerprint_bases=fingerprint_basis,
                pr_only=pr_only,
                ref=ref,
                held=held,
                hold_reasons=hold_reason,
                include_secondary=include_secondary,
                excepted=excepted,
                sla=sla,
                due_within_days=due_within_days,
                sources=source,
                # The read service ignores these while the switch is off.
                priority_tiers=priority_tier,
                priority_reasons=priority_reason,
            ),
            sort=sort,
            limit=limit,
            cursor=cursor,
        )
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@router.get(
    "/findings/{finding_id}",
    response_model=SecurityFindingDetail,
    summary="One finding with its history and its state per scan target",
    responses={
        **_COMMON_RESPONSES,
        404: _described(
            "The project is not visible to you, findings are not enabled on this server, "
            "or the project has no such finding."
        ),
    },
)
async def get_security_finding(
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> SecurityFindingDetail | JSONResponse:
    try:
        await _authorize(session, actor, project_id)
        return await reads.finding_detail(session, project_id, finding_id, actor)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@router.get(
    "/security-checks/runs/{run_id}/finding-changes",
    response_model=RunFindingChanges,
    summary="Findings a run added and dropped against the previous run of its scan target",
    responses={
        **_COMMON_RESPONSES,
        404: _described(
            "The project is not visible to you, findings are not enabled on this server, "
            "or the project has no such run."
        ),
    },
)
async def get_run_finding_changes(
    project_id: uuid.UUID,
    run_id: uuid.UUID,
    request: Request,
    limit: int = Query(default=reads.CHANGES_LIMIT_DEFAULT, ge=1, le=reads.CHANGES_LIMIT_MAX),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> RunFindingChanges | JSONResponse:
    try:
        await _authorize(session, actor, project_id)
        return await reads.run_finding_changes(session, project_id, run_id, limit=limit)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


# ---------------------------------------------------------------------------
# Writes (unit 2a-09)
# ---------------------------------------------------------------------------

#: Seconds a client waits before retrying a write refused for the lock.
_BUSY_RETRY_AFTER_SECONDS = 5

_WRITE_RESPONSES: dict[int | str, dict[str, Any]] = {
    403: _described(
        "Your role on the project is below developer, or the target needs a Team Admin."
    ),
    404: _described(
        "The project is not visible to you, findings are not enabled on this server, "
        "or the project has no such finding."
    ),
    429: _described("Too many changes; retry after `Retry-After`."),
    503: _described("An upload is being judged; retry after `Retry-After`."),
}


def _write_problem(request: Request, exc: Exception) -> Response:
    if isinstance(exc, SecurityCheckProblem):
        response: Response = _problem(request, exc)
        if isinstance(exc, FindingBusy):
            response.headers["Retry-After"] = str(_BUSY_RETRY_AFTER_SECONDS)
        return response
    if isinstance(exc, TransitionRefused):
        code = 403 if isinstance(exc, TransitionGradeTooLow) else 422
        return problem_response(
            status_code=code,
            title="Insufficient Role" if code == 403 else "Invalid Status Transition",
            detail=str(exc),
            instance=request.url.path,
            type_=PROBLEM_BASE + "security-finding-" + exc.code.replace("_", "-"),
            reason=exc.code,
            allowed_to=exc.allowed_to,
        )
    # Opening a request instead (the approval service's own refusals).
    return _approval_problem(request, exc)


_WRITE_ERRORS = (
    SecurityCheckProblem,
    TransitionRefused,
    TransitionApprovalError,
    VulnerabilityError,
    ProjectError,
)


@router.patch(
    "/findings/{finding_id}/status",
    response_model=SecurityFindingDetail,
    summary="Change a finding's status, or ask for a second person when the policy says so",
    responses={
        202: {
            "model": TransitionApprovalOut,
            "description": (
                "The policy gives this status to two people: a request was opened and "
                "the finding did not change."
            ),
        },
        **_WRITE_RESPONSES,
        409: _described(
            "The project is archived, the finding left `expected_status`, it has no "
            "status (no baseline run saw it), its check takes its baseline from the "
            "portal's own scan (`security-finding-secondary-source`), or a request "
            "for it is already open."
        ),
        422: _described(
            "The workflow or the gate does not allow the move (`allowed_to`), a "
            "justification is missing, or a secret's `fixed` lacks the revocation "
            "confirmation."
        ),
    },
)
@security_finding_mutation_limit
async def update_security_finding_status(
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    payload: SecurityFindingStatusUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(writes.WRITE_MIN_ROLE)),
) -> Response:
    try:
        outcome = await writes.transition_finding(
            session,
            actor,
            project_id,
            finding_id,
            target=payload.status,
            justification=payload.justification,
            expected_status=payload.expected_status,
            revocation_confirmed=payload.revocation_confirmed,
        )
    except _WRITE_ERRORS as exc:
        return _write_problem(request, exc)
    if outcome.approval is not None:
        return Response(
            content=_approval_out(outcome.approval).model_dump_json(),
            media_type="application/json",
            status_code=status.HTTP_202_ACCEPTED,
        )
    assert outcome.detail is not None
    return Response(
        content=outcome.detail.model_dump_json(),
        media_type="application/json",
        status_code=status.HTTP_200_OK,
    )


@router.post(
    "/findings:bulk-transition",
    response_model=SecurityFindingBulkResponse,
    summary="Change the status of many findings of a project at once",
    responses={
        **_WRITE_RESPONSES,
        404: _described(
            "The project is not visible to you, or findings are not enabled on this server."
        ),
        409: _described(
            "The project is archived, or the policy gives the target to two people "
            "(change the findings one at a time to open a request for each)."
        ),
        422: _described(
            "No selection, more than 200 findings, a missing justification, or a "
            "ref that is not a valid git ref. Per-finding refusals are in `results`."
        ),
    },
)
@security_finding_mutation_limit
async def bulk_transition_security_findings(
    project_id: uuid.UUID,
    payload: SecurityFindingBulkStatusUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(writes.WRITE_MIN_ROLE)),
) -> SecurityFindingBulkResponse | Response:
    selector = (
        writes.SecretSelector(
            rule_id=payload.secret_location.rule_id,
            location_uri=payload.secret_location.location_uri,
            ref=payload.secret_location.ref,
        )
        if payload.secret_location is not None
        else None
    )
    try:
        rows = await writes.bulk_transition(
            session,
            actor,
            project_id,
            finding_ids=payload.finding_ids,
            secret=selector,
            target=payload.target_status,
            justification=payload.justification,
            revocation_confirmed=payload.revocation_confirmed,
        )
    except _WRITE_ERRORS as exc:
        return _write_problem(request, exc)
    succeeded = sum(1 for row in rows if row.success)
    return SecurityFindingBulkResponse(
        target_status=payload.target_status,
        total=len(rows),
        succeeded=succeeded,
        failed=len(rows) - succeeded,
        results=[
            SecurityFindingBulkResult(
                finding_id=row.finding_id,
                success=row.success,
                status_code=row.status_code,
                error=row.error,
                detail=row.detail,
                allowed_to=row.allowed_to,  # type: ignore[arg-type]
            )
            for row in rows
        ],
    )


@router.patch(
    "/findings/{finding_id}/assignment",
    response_model=SecurityFindingDetail,
    summary="Set who owns a finding and where it is tracked",
    responses={
        **_WRITE_RESPONSES,
        409: _described("The project is archived."),
        422: _described(
            "No field, an assignee who is not an active person in the project's group, "
            "or a ticket URL that is not a plain http(s) link."
        ),
    },
)
@security_finding_mutation_limit
async def update_security_finding_assignment(
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    payload: SecurityFindingAssignmentUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(writes.WRITE_MIN_ROLE)),
) -> SecurityFindingDetail | Response:
    # Only what was sent: ``null`` clears, an absent field stays.
    changes = {field: getattr(payload, field) for field in payload.model_fields_set}
    try:
        return await writes.update_assignment(
            session, actor, project_id, finding_id, changes=changes
        )
    except _WRITE_ERRORS as exc:
        return _write_problem(request, exc)


@router.post(
    "/findings/{finding_id}/ticket-status/refresh",
    response_model=TicketStatusRefreshOut,
    summary="Read the finding's ticket back from its tracker and record the answer",
    responses={
        200: {
            "description": (
                "The check ran; `ticket_check_error` says when it found no answer (no "
                "credential, the URL failed the outbound guard, the tracker refused)."
            )
        },
        **_WRITE_RESPONSES,
        409: _described("The project is archived, or the ticket changed during the check."),
        422: _described("The finding has no ticket URL."),
    },
)
@ticket_status_refresh_limit
async def refresh_security_finding_ticket(
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(writes.WRITE_MIN_ROLE)),
) -> TicketStatusRefreshOut | Response:
    try:
        result = await writes.refresh_ticket(session, actor, project_id, finding_id)
    except _WRITE_ERRORS as exc:
        return _write_problem(request, exc)
    return TicketStatusRefreshOut(
        finding_id=result.finding_id,
        ticket_status=result.ticket_status,
        ticket_resolved=result.ticket_resolved,
        ticket_checked_at=result.ticket_checked_at,
        ticket_check_error=result.ticket_check_error,
    )


# ---------------------------------------------------------------------------
# Holds and scan target retirement (unit 2a-10)
# ---------------------------------------------------------------------------


@router.get(
    "/security-checks/{check_type}/holds",
    response_model=SecurityFindingHoldPage,
    summary="Resolutions of a check held for a Team Admin",
    responses={
        **_COMMON_RESPONSES,
        422: _described("A filter value or the cursor is not valid."),
    },
)
async def list_security_finding_holds(
    project_id: uuid.UUID,
    check_type: CheckType,
    request: Request,
    hold_status: list[HoldStatus] = Query(
        default=[], alias="status", description="Repeatable. Every status when absent."
    ),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int = Query(
        default=hold_service.LIST_LIMIT_DEFAULT, ge=1, le=hold_service.LIST_LIMIT_MAX
    ),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> SecurityFindingHoldPage | JSONResponse:
    try:
        return await hold_service.list_holds(
            session,
            actor,
            project_id,
            check_type,
            statuses=hold_status,
            limit=limit,
            cursor=cursor,
        )
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


_HOLD_RESPONSES: dict[int | str, dict[str, Any]] = {
    **_WRITE_RESPONSES,
    403: _described("Your role on the project is below Team Admin."),
    404: _described(
        "The project is not visible to you, or findings are not enabled on this server."
    ),
    409: _described("The project is archived."),
    422: _described(
        "No hold, more than 50, or a justification shorter than 10 characters. "
        "Per-hold refusals are in `results`."
    ),
}


async def _decide_holds(
    request: Request,
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    check_type: str,
    payload: SecurityFindingHoldDecision,
    action: hold_service.HoldAction,
) -> SecurityFindingHoldDecisionResponse | Response:
    try:
        rows = await hold_service.decide_holds(
            session,
            actor,
            project_id,
            check_type,
            action=action,
            hold_ids=payload.hold_ids,
            justification=payload.justification,
        )
    except _WRITE_ERRORS as exc:
        return _write_problem(request, exc)
    succeeded = sum(1 for row in rows if row.success)
    return SecurityFindingHoldDecisionResponse(
        action=action,
        total=len(rows),
        succeeded=succeeded,
        failed=len(rows) - succeeded,
        results=rows,
    )


@router.post(
    "/security-checks/{check_type}/holds:release",
    response_model=SecurityFindingHoldDecisionResponse,
    summary="Record the resolutions held in these holds",
    responses=_HOLD_RESPONSES,
)
@security_finding_mutation_limit
async def release_security_finding_holds(
    project_id: uuid.UUID,
    check_type: CheckType,
    payload: SecurityFindingHoldDecision,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(hold_service.DECIDE_MIN_ROLE)),
) -> SecurityFindingHoldDecisionResponse | Response:
    """Per hold: 404 ``not_found``; 403 ``baseline_key_holder`` (you designated
    or made the baseline key behind its run) or ``designator_unknown`` (the
    designation no longer names who designated it: only a super admin who did
    not make the key releases); 409 ``hold_closed``, ``approval_required`` (the
    policy gives `fixed` to two people: ask through `/v1/transition-approvals`
    with `hold_id`) or ``findings_have_open_requests``. A finding with an open
    request of its own stays in the hold, which then stays open."""
    return await _decide_holds(request, session, actor, project_id, check_type, payload, "release")


@router.post(
    "/security-checks/{check_type}/holds:dismiss",
    response_model=SecurityFindingHoldDecisionResponse,
    summary="Keep the findings of these holds open",
    responses=_HOLD_RESPONSES,
)
@security_finding_mutation_limit
async def dismiss_security_finding_holds(
    project_id: uuid.UUID,
    check_type: CheckType,
    payload: SecurityFindingHoldDecision,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(hold_service.DECIDE_MIN_ROLE)),
) -> SecurityFindingHoldDecisionResponse | Response:
    """Per hold: 404 ``not_found``, 409 ``hold_closed``. The held findings go
    back to present in their scan target and stay open."""
    return await _decide_holds(request, session, actor, project_id, check_type, payload, "dismiss")


@router.post(
    "/security-checks/{check_type}/targets/retire",
    response_model=ScanTargetRetirementResult,
    summary="Retire scan targets of a check now, without resolving anything",
    responses={
        **_WRITE_RESPONSES,
        403: _described("Your role on the project is below Team Admin."),
        404: _described(
            "The project is not visible to you, findings are not enabled on this server, "
            "or a scan target you named is not in this check."
        ),
        409: _described("The project is archived, or a scan target is already retired."),
        422: _described("No scan target, more than 50, or a reason shorter than 10 characters."),
    },
)
@security_finding_mutation_limit
async def retire_security_check_targets(
    project_id: uuid.UUID,
    check_type: CheckType,
    payload: ScanTargetRetirement,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(hold_service.DECIDE_MIN_ROLE)),
) -> ScanTargetRetirementResult | Response:
    """The findings only these targets still show are held (``unit_retired``)
    for a Team Admin to release or dismiss. A new baseline run of a target
    brings it back."""
    try:
        return await hold_service.retire_targets(
            session,
            actor,
            project_id,
            check_type,
            unit_ids=payload.unit_ids,
            reason=payload.reason,
        )
    except _WRITE_ERRORS as exc:
        return _write_problem(request, exc)


__all__ = ["router"]
