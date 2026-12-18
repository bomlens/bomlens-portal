# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Policy change requests: open, cancel, decide, expire (stage 4, unit 4-03).

A policy write that weakens enforcement does not apply on one person's word
(D4-6). The writer (units 4-05a and later) calls :func:`create_request`
instead of writing, and a group administrator other than the requester
applies or rejects the request here.

What this module guarantees, whatever the request is about:

* Permission before state (hardening rule 1). A caller who cannot see the
  request's group gets 404, as for a request that does not exist; a caller
  who sees it but does not administer it, or who asked for it, gets 403; only
  then does a request that is closed, expired, out of date or not appliable
  get 409.
* The two-person rules come from :mod:`services.approval_core` (unit 4-01):
  the requester never decides, the request row is locked and read fresh, a
  closed request is not decided again, a request whose requester is gone is
  not decided, and the decider is authorized on the group the target is in
  now, again under the lock when it moved.
* D4-6: the deciders are the administrators of the request's group, cascade
  included, and super admins, who are therefore the deciders when the only
  group administrator is the requester. A super admin's own request is
  refused like anybody else's: a deployment with one super admin and no
  other administrator cannot loosen alone, by design.
* ``base_revision``: a request records ``organizations.policy_revision`` when
  it is made. Approving takes the organization row ``FOR UPDATE`` and refuses
  (409) when the counter moved, so a change worked out against an older
  policy is never applied over a newer one. Applying raises the counter.
* Fail closed: approving a kind nobody has registered an applier for is
  refused (409) and the request stays pending. An approval is never recorded
  without the change it approves.
* Every write goes through the ORM so the audit listener records it, with
  the request's group bound first (``bind_audit_team``).

Appliers. :func:`register_target_handler` binds a target kind to the code that
makes the change (and, for a target that can move between groups, to where it
is now). This unit registers none; units 4-05a and later register theirs at
import of their own module.

The routes are behind ``CHANGE_REQUESTS_ENABLED`` (``api/v1/change_requests``);
the writers check the same switch before they open a request, and the expiry
sweep does nothing while it is off.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import insert, select, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.audit import bind_audit_team
from core.authz import group_visibility_filter, super_admin_reaches
from core.security import CurrentUser
from models.auth import AuditLog, Organization
from models.change_request import (
    CHANGE_REQUEST_CLASSIFICATIONS,
    CHANGE_REQUEST_STATES,
    CHANGE_REQUEST_TARGET_KINDS,
    ChangeRequest,
)
from models.notification import NotificationPreferences
from services import approval_core
from services.policy_strictness import (
    GATE_POLICY_FIELDS,
    ORGANIZATION_SETTING_FIELDS,
    SECURITY_CHECK_POLICY_FIELDS,
    loosens,
)

log = structlog.get_logger("change_requests")

#: Days a request waits for a decision before the sweep closes it. A policy
#: change nobody looked at for two weeks is better asked again against the
#: policy as it is then.
EXPIRY_DAYS = 14

#: Longest wait for the request row's lock in an API call.
LOCK_TIMEOUT_SECONDS = 10

#: The policy fields each field-valued target kind changes. A request of one
#: of these kinds is classified by :func:`classify` from the fields' before and
#: after values. The other kinds (a not-applicable declaration, a baseline
#: key, a service attribute) are opened only for the lowering their writer
#: detects, so they are loosening by construction. A contract test holds the
#: union of these sets to the strictness table's keys.
FIELDS_BY_KIND: Mapping[str, frozenset[str]] = {
    "gate_policy": GATE_POLICY_FIELDS,
    "check_policy": SECURITY_CHECK_POLICY_FIELDS,
    "org_setting": ORGANIZATION_SETTING_FIELDS,
}

#: Message keys of the requester's notification, by the state it reports.
MESSAGE_KEYS: Mapping[str, str] = {
    "applied": "change_request_applied",
    "rejected": "change_request_rejected",
    "expired": "change_request_expired",
}
NOTIFICATION_KIND = "change_request_decided"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class ChangeRequestError(Exception):
    """A refusal, with the HTTP status and the stable token the API reports."""

    status_code = 409
    reason = "conflict"


class ChangeRequestNotFound(ChangeRequestError):
    status_code = 404
    reason = "not_found"


class ChangeRequestForbidden(ChangeRequestError):
    status_code = 403
    reason = "not_group_admin"


class ChangeRequestSelfDecision(ChangeRequestError):
    status_code = 403
    reason = "self_decision"


class ChangeRequestNotRequester(ChangeRequestError):
    status_code = 403
    reason = "not_requester"


class ChangeRequestClosed(ChangeRequestError):
    reason = "already_closed"


class ChangeRequestExpired(ChangeRequestError):
    reason = "expired"


class ChangeRequestRequesterGone(ChangeRequestError):
    reason = "requester_gone"


class ChangeRequestRevisionConflict(ChangeRequestError):
    reason = "revision_conflict"


class ChangeRequestApplyUnavailable(ChangeRequestError):
    reason = "apply_unavailable"


class ChangeRequestAlreadyOpen(ChangeRequestError):
    reason = "already_open"


class ChangeRequestInvalid(ChangeRequestError):
    status_code = 422
    reason = "invalid"


class ChangeRequestBusy(ChangeRequestError):
    status_code = 503
    reason = "busy"


# ---------------------------------------------------------------------------
# Appliers
# ---------------------------------------------------------------------------

Applier = Callable[[AsyncSession, CurrentUser, ChangeRequest], Awaitable[None]]
GroupOf = Callable[[AsyncSession, ChangeRequest], Awaitable[uuid.UUID | None]]


@dataclass(frozen=True)
class TargetHandler:
    """How a target kind is applied, and where its target is now.

    ``apply`` makes the change on the session the decision runs in, under the
    request's lock and the organization's; it must not commit. ``current_group``
    answers the group the target is in now, for a target that can move (a
    project); without it the group stored on the request is used.
    """

    apply: Applier
    current_group: GroupOf | None = None


_HANDLERS: dict[str, TargetHandler] = {}


def register_target_handler(kind: str, handler: TargetHandler) -> None:
    """Bind ``kind`` to its applier. A kind is registered once."""
    if kind not in CHANGE_REQUEST_TARGET_KINDS:
        raise ValueError(f"unknown change request target kind {kind!r}")
    if kind in _HANDLERS:
        raise ValueError(f"change request target kind {kind!r} already has a handler")
    _HANDLERS[kind] = handler


def unregister_target_handler(kind: str) -> None:
    """Drop ``kind``'s handler (tests register their own)."""
    _HANDLERS.pop(kind, None)


def registered_target_kinds() -> frozenset[str]:
    return frozenset(_HANDLERS)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


def classify(target_kind: str, changes: Mapping[str, tuple[object, object]]) -> str:
    """``loosening`` when any field change weakens enforcement, else ``other``.

    ``changes`` maps a field to its effective (before, after) values, as
    :func:`services.policy_strictness.loosens` compares them. A kind without
    fields is loosening by construction (see :data:`FIELDS_BY_KIND`).
    """
    fields = FIELDS_BY_KIND.get(target_kind)
    if fields is None:
        if target_kind not in CHANGE_REQUEST_TARGET_KINDS:
            raise ValueError(f"unknown change request target kind {target_kind!r}")
        return "loosening"
    for field, (before, after) in changes.items():
        if field not in fields:
            raise ValueError(f"{field!r} is not a field of {target_kind}")
        if loosens(field, before, after):
            return "loosening"
    return "other"


# ---------------------------------------------------------------------------
# Access
# ---------------------------------------------------------------------------


async def _role(
    session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID | None
) -> str | None:
    """The caller's role where the request is, or None when it is not theirs to see.

    An organization-wide request (no group) is a super admin's.
    """
    if group_id is None:
        return "super_admin" if await super_admin_reaches(session, actor, None) else None
    from services.security_check_access import effective_project_role

    return await effective_project_role(session, actor, group_id)


async def _current_group(session: AsyncSession, row: ChangeRequest) -> uuid.UUID | None:
    handler = _HANDLERS.get(row.target_kind)
    if handler is not None and handler.current_group is not None:
        return await handler.current_group(session, row)
    return row.group_id


async def _visible(
    session: AsyncSession, actor: CurrentUser, request_id: uuid.UUID
) -> tuple[ChangeRequest, uuid.UUID | None]:
    """The request and its group, or 404 when the caller cannot see it."""
    row = (
        await session.execute(select(ChangeRequest).where(ChangeRequest.id == request_id))
    ).scalar_one_or_none()
    if row is None:
        raise ChangeRequestNotFound(f"change request {request_id} not found")
    group_id = await _current_group(session, row)
    if await _role(session, actor, group_id) is None:
        raise ChangeRequestNotFound(f"change request {request_id} not found")
    return row, group_id


async def _authorize_decider(
    session: AsyncSession,
    actor: CurrentUser,
    group_id: uuid.UUID | None,
    request_id: uuid.UUID,
) -> None:
    """404 when the caller cannot see the group, 403 when they do not administer it."""
    missing = f"change request {request_id} not found"
    if group_id is None:
        # Organization-wide: a super admin's decision. ``_visible`` already
        # hides these requests from everybody else; this holds on its own if
        # that visibility ever widens.
        if not await super_admin_reaches(session, actor, None):
            raise ChangeRequestForbidden("only a super admin decides an organization-wide request")
        return
    from services.security_check_access import effective_project_role

    if await effective_project_role(session, actor, group_id) is None:
        raise ChangeRequestNotFound(missing)
    await approval_core.decider_role(
        session,
        actor,
        group_id,
        refuse=lambda: ChangeRequestForbidden(
            "only an administrator of the request's group decides it"
        ),
    )


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------


async def create_request(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    group_id: uuid.UUID | None,
    target_kind: str,
    target_id: uuid.UUID,
    payload: dict[str, Any],
    classification: str,
    target_key: str = "",
    justification: str | None = None,
    now: datetime | None = None,
) -> ChangeRequest:
    """Open a request and commit it.

    The writer has authorized ``actor`` for the change and derived the group
    and organization from the target; this records the request against the
    organization's current ``policy_revision``. A pending request on the same
    target is refused (409) unless it is past its expiry, in which case it is
    closed as expired first.
    """
    if target_kind not in CHANGE_REQUEST_TARGET_KINDS:
        raise ChangeRequestInvalid(f"unknown target kind {target_kind!r}")
    if classification not in CHANGE_REQUEST_CLASSIFICATIONS:
        raise ChangeRequestInvalid(f"unknown classification {classification!r}")
    if not isinstance(payload, dict):
        raise ChangeRequestInvalid("payload must be an object")
    if justification is not None and not justification.strip():
        justification = None
    now = now or datetime.now(tz=UTC)
    if group_id is not None:
        bind_audit_team(group_id)
    try:
        revision = (
            await session.execute(
                select(Organization.policy_revision).where(Organization.id == organization_id)
            )
        ).scalar_one()
        open_rows = (
            (
                await session.execute(
                    select(ChangeRequest)
                    .where(
                        ChangeRequest.target_kind == target_kind,
                        ChangeRequest.target_id == target_id,
                        ChangeRequest.target_key == target_key,
                        ChangeRequest.state == approval_core.PENDING,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            )
            .scalars()
            .all()
        )
        for existing in open_rows:
            if not approval_core.has_expired(existing.expires_at, now):
                raise ChangeRequestAlreadyOpen("a change request on this target is already open")
            existing.state = "expired"
            existing.closed_at = now
        if open_rows:
            # Out of the one-pending index before the new row goes in.
            await session.flush()
        row = ChangeRequest(
            organization_id=organization_id,
            group_id=group_id,
            target_kind=target_kind,
            target_id=target_id,
            target_key=target_key,
            payload=payload,
            base_revision=revision,
            classification=classification,
            state=approval_core.PENDING,
            justification=justification,
            requested_by_user_id=actor.id,
            created_at=now,
            expires_at=now + timedelta(days=EXPIRY_DAYS),
        )
        session.add(row)
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        if "uq_change_requests_one_pending" in str(exc.orig):
            raise ChangeRequestAlreadyOpen(
                "a change request on this target is already open"
            ) from exc
        raise
    except BaseException:
        await session.rollback()
        raise
    await session.commit()
    await session.refresh(row)
    log.info(
        "change_request.created",
        change_request_id=str(row.id),
        target_kind=target_kind,
        classification=classification,
    )
    return row


# ---------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------


async def get_request(
    session: AsyncSession, actor: CurrentUser, request_id: uuid.UUID
) -> ChangeRequest:
    row, _group = await _visible(session, actor, request_id)
    return row


async def list_requests(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    states: tuple[str, ...] | None = None,
) -> list[ChangeRequest]:
    """The requests the caller can see, oldest first.

    Visibility is the stored group's (a membership of it or, with the cascade,
    of a group above it; super admins per their reach). Organization-wide
    requests are a super admin's.
    """
    if states is not None:
        unknown = set(states) - set(CHANGE_REQUEST_STATES)
        if unknown:
            raise ChangeRequestInvalid(f"unknown states {sorted(unknown)}")
    stmt = select(ChangeRequest)
    visible = group_visibility_filter(actor, ChangeRequest.group_id)
    if visible is not None:
        stmt = stmt.where(visible)
    if states is not None:
        stmt = stmt.where(ChangeRequest.state.in_(states))
    stmt = stmt.order_by(ChangeRequest.created_at.asc(), ChangeRequest.id.asc())
    return list((await session.execute(stmt)).scalars().all())


# ---------------------------------------------------------------------------
# Cancel
# ---------------------------------------------------------------------------


async def cancel_request(
    session: AsyncSession, actor: CurrentUser, request_id: uuid.UUID
) -> ChangeRequest:
    """The requester withdraws a pending request."""
    row, group_id = await _visible(session, actor, request_id)
    if row.requested_by_user_id != actor.id:
        raise ChangeRequestNotRequester("only the person who asked can cancel a change request")
    if group_id is not None:
        bind_audit_team(group_id)
    try:
        locked = await approval_core.lock_request(
            session, ChangeRequest, request_id, lock_timeout_seconds=LOCK_TIMEOUT_SECONDS
        )
        approval_core.refuse_unless_pending(
            locked.state,
            refuse=lambda state: ChangeRequestClosed(f"change request is already {state}"),
        )
        now = datetime.now(tz=UTC)
        if approval_core.has_expired(locked.expires_at, now):
            raise ChangeRequestExpired("change request has expired")
        locked.state = "cancelled"
        locked.closed_at = now
        await session.flush()
    except DBAPIError as exc:
        await session.rollback()
        if approval_core.is_lock_busy(exc):
            raise ChangeRequestBusy("the change request is being decided; try again") from exc
        raise
    except BaseException:
        await session.rollback()
        raise
    await session.commit()
    await session.refresh(locked)
    log.info("change_request.cancelled", change_request_id=str(request_id))
    result: ChangeRequest = locked
    return result


# ---------------------------------------------------------------------------
# Decide
# ---------------------------------------------------------------------------


async def decide_request(
    session: AsyncSession,
    actor: CurrentUser,
    request_id: uuid.UUID,
    *,
    approve: bool,
    note: str | None = None,
) -> ChangeRequest:
    """Apply or reject a request somebody else opened."""
    row, group_id = await _visible(session, actor, request_id)
    await _authorize_decider(session, actor, group_id, request_id)
    approval_core.refuse_self_decision(
        actor.id,
        [row.requested_by_user_id],
        refuse=lambda: ChangeRequestSelfDecision(
            "the person who asked for this change cannot be the one who decides it"
        ),
    )
    try:
        locked = await approval_core.lock_request(
            session, ChangeRequest, request_id, lock_timeout_seconds=LOCK_TIMEOUT_SECONDS
        )
        fresh_group = await _current_group(session, locked)
        if group_id is not None and fresh_group is not None:
            await approval_core.reauthorise_if_moved(
                group_id,
                fresh_group,
                lambda: _authorize_decider(session, actor, fresh_group, request_id),
            )
        if fresh_group is not None:
            # The group the target is in now, before anything is written.
            bind_audit_team(fresh_group)
        approval_core.refuse_unless_pending(
            locked.state,
            refuse=lambda state: ChangeRequestClosed(f"change request is already {state}"),
        )
        approval_core.refuse_vanished_requester(
            locked.requested_by_user_id,
            refuse=lambda: ChangeRequestRequesterGone(
                "this request no longer names who asked for it; open a new one"
            ),
        )
        now = datetime.now(tz=UTC)
        if approval_core.has_expired(locked.expires_at, now):
            raise ChangeRequestExpired("change request has expired")
        if approve:
            handler = _HANDLERS.get(locked.target_kind)
            if handler is None:
                raise ChangeRequestApplyUnavailable(
                    f"{locked.target_kind} change requests cannot be applied yet"
                )
            organization = (
                await session.execute(
                    select(Organization)
                    .where(Organization.id == locked.organization_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).scalar_one()
            if organization.policy_revision != locked.base_revision:
                raise ChangeRequestRevisionConflict(
                    "the policy changed after this request was made; ask again"
                )
            await handler.apply(session, actor, locked)
            organization.policy_revision = organization.policy_revision + 1
            locked.state = "applied"
        else:
            locked.state = "rejected"
        locked.decided_by_user_id = actor.id
        locked.decision_note = note
        locked.closed_at = now
        await session.flush()
    except DBAPIError as exc:
        await session.rollback()
        if approval_core.is_lock_busy(exc):
            raise ChangeRequestBusy("the change request is being decided; try again") from exc
        raise
    except BaseException:
        await session.rollback()
        raise
    await session.commit()
    await session.refresh(locked)
    log.info(
        "change_request.decided",
        change_request_id=str(request_id),
        state=locked.state,
    )
    await _notify(session, Outcome.of(locked))
    result: ChangeRequest = locked
    return result


# ---------------------------------------------------------------------------
# Notification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Outcome:
    """What the requester is told: which request, and how it ended."""

    request_id: uuid.UUID
    requester_id: uuid.UUID | None
    target_kind: str
    state: str

    @classmethod
    def of(cls, row: ChangeRequest) -> Outcome:
        return cls(row.id, row.requested_by_user_id, row.target_kind, row.state)


def notification_text(outcome: Outcome) -> tuple[str, str, str]:
    """``(message_key, title, body)`` of the requester's notification."""
    key = MESSAGE_KEYS[outcome.state]
    kind = outcome.target_kind
    if outcome.state == "applied":
        title = "Change request applied"
        body = f"Your {kind} change request was approved and applied."
    elif outcome.state == "rejected":
        title = "Change request rejected"
        body = f"Your {kind} change request was rejected. The policy did not change."
    else:
        title = "Change request expired"
        body = (
            f"Your {kind} change request was not decided in time and expired. "
            "The policy did not change."
        )
    return key, title, body


def _notification_fields(outcome: Outcome) -> dict[str, Any]:
    key, title, body = notification_text(outcome)
    return {
        "kind": NOTIFICATION_KIND,
        "title": title,
        "body": body,
        "link": "/approvals",
        "target_table": "change_requests",
        "target_id": outcome.request_id,
        "message_key": key,
        "params": {"target_kind": outcome.target_kind},
    }


def _in_app_statement(user_id: uuid.UUID) -> Any:
    return select(NotificationPreferences.in_app_enabled).where(
        NotificationPreferences.user_id == user_id
    )


async def _notify(session: AsyncSession, outcome: Outcome) -> None:
    """Tell the requester; after the decision committed, never instead of it."""
    from services.notification_service import create_notification

    if outcome.requester_id is None:
        return
    try:
        in_app = (await session.execute(_in_app_statement(outcome.requester_id))).scalar()
        if in_app is False:
            return
        await create_notification(
            session, user_id=outcome.requester_id, **_notification_fields(outcome)
        )
    except Exception as exc:  # noqa: BLE001 - the decision is already committed
        await session.rollback()
        log.warning("change_request.notify_failed", error_type=type(exc).__name__)


def notify_sync(session: Session, outcome: Outcome) -> None:
    """:func:`_notify` for the expiry sweep's sync session."""
    from services.notification_service import create_notification_sync

    if outcome.requester_id is None:
        return
    try:
        in_app = session.execute(_in_app_statement(outcome.requester_id)).scalar()
        if in_app is False:
            return
        create_notification_sync(
            session, user_id=outcome.requester_id, **_notification_fields(outcome)
        )
    except Exception as exc:  # noqa: BLE001 - the expiry is already committed
        session.rollback()
        log.warning("change_request.notify_failed", error_type=type(exc).__name__)


# ---------------------------------------------------------------------------
# Expiry (Celery beat)
# ---------------------------------------------------------------------------

#: ``request_id`` of the audit rows the sweep writes.
EXPIRY_AUDIT_REQUEST_ID = "change_request_expiry"


def due_request_ids(session: Session, now: datetime) -> list[uuid.UUID]:
    """Pending requests whose expiry has come, oldest first."""
    rows = session.execute(
        select(ChangeRequest.id)
        .where(ChangeRequest.state == approval_core.PENDING, ChangeRequest.expires_at <= now)
        .order_by(ChangeRequest.expires_at, ChangeRequest.id)
    ).scalars()
    return list(rows)


def expire_one(session: Session, request_id: uuid.UUID, now: datetime) -> Outcome | None:
    """Close one request as expired if it is still pending and due. The caller commits.

    The row is locked first, so a decision that got there before wins and the
    sweep leaves the request alone. Audit: the worker has no audit listener
    (as for the exception expiry, 2a-11), so the change is a Core UPDATE with
    one explicit audit row, and a process where the API's listener is
    installed does not record it twice.
    """
    row = session.execute(
        select(ChangeRequest)
        .where(ChangeRequest.id == request_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if row is None or row.state != approval_core.PENDING:
        return None
    if not approval_core.has_expired(row.expires_at, now):
        return None
    session.execute(
        update(ChangeRequest)
        .where(ChangeRequest.id == row.id, ChangeRequest.state == approval_core.PENDING)
        .values(state="expired", closed_at=now, updated_at=now)
        .execution_options(synchronize_session=False)
    )
    session.execute(
        insert(AuditLog),
        [
            {
                "id": uuid.uuid4(),
                "actor_user_id": None,
                "group_id": row.group_id,
                "action": "update",
                "target_table": "change_requests",
                "target_id": str(row.id),
                "request_id": EXPIRY_AUDIT_REQUEST_ID,
                "diff": {
                    "reason": "change_request_expired",
                    "state": "expired",
                    "expires_at": row.expires_at.isoformat(),
                    "closed_at": now.isoformat(),
                    "previous": {"state": approval_core.PENDING},
                },
            }
        ],
    )
    return Outcome(row.id, row.requested_by_user_id, row.target_kind, "expired")


__all__ = [
    "EXPIRY_AUDIT_REQUEST_ID",
    "EXPIRY_DAYS",
    "FIELDS_BY_KIND",
    "MESSAGE_KEYS",
    "NOTIFICATION_KIND",
    "Outcome",
    "ChangeRequestAlreadyOpen",
    "ChangeRequestApplyUnavailable",
    "ChangeRequestBusy",
    "ChangeRequestClosed",
    "ChangeRequestError",
    "ChangeRequestExpired",
    "ChangeRequestForbidden",
    "ChangeRequestInvalid",
    "ChangeRequestNotFound",
    "ChangeRequestNotRequester",
    "ChangeRequestRequesterGone",
    "ChangeRequestRevisionConflict",
    "ChangeRequestSelfDecision",
    "TargetHandler",
    "cancel_request",
    "classify",
    "create_request",
    "decide_request",
    "due_request_ids",
    "expire_one",
    "get_request",
    "list_requests",
    "notification_text",
    "notify_sync",
    "register_target_handler",
    "registered_target_kinds",
    "unregister_target_handler",
]
