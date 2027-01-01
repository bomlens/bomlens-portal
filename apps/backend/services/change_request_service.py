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
  now, again under the lock when it is in another group than the one checked
  (organization-wide, a group of ``None``, included).
* One visibility basis. A request is visible by its stored ``group_id``, in
  the single query that fetches it (a missing and a hidden request take the
  same path) and in every list. When a decision or a cancellation finds under
  the lock that the target moved, the stored group follows it there (an
  audited write that is kept even when the caller is then refused), so the
  lists and the next read see the request where its target is.
* D4-6: the deciders are the administrators of the request's group, cascade
  included, and super admins, who are therefore the deciders when the only
  group administrator is the requester. A super admin's own request is
  refused like anybody else's: a deployment with one super admin and no
  other administrator cannot loosen alone, by design.
* Lock order: the organization row, then the request row, on every path
  that takes both (policy writes, decisions, withdrawals), so a write and a
  decision on the same target wait for each other instead of deadlocking.
* ``base_revision``: a request records the ``organizations.policy_revision``
  its writer computed the change against (an argument, not read at save
  time). Approving takes the organization row ``FOR UPDATE`` and refuses
  (409) when the counter moved, so a change worked out against an older
  policy is never applied over a newer one. Applying raises the counter,
  except for a kind that changes no policy (``TargetHandler.changes_policy``).
* Fail closed: approving a kind nobody has registered an applier for is
  refused (409) and the request stays pending. An approval is never recorded
  without the change it approves.
* Every write goes through the ORM so the audit listener records it, with
  the request's group bound first (``bind_audit_team``).
* The requester is told how a request ended in a session of its own, after
  the change committed: a notification that fails changes neither the
  outcome nor the row returned to the caller.

Appliers. :func:`register_target_handler` binds a target kind to the code that
makes the change (and, for a target that can move between groups, to where it
is now). Units 4-05a and later register theirs at import of their own module,
which :func:`load_appliers` imports: ``check_policy`` and ``org_setting``
(``services.check_policy_service``), ``gate_policy``
(``services.gate_policy_service``), ``not_applicable`` and ``baseline_key``
(``services.project_check_changes``), ``service_attribute``
(``services.service_attribute_changes``), ``source_match``
(``services.source_match_requests``). A policy row request names the
group whose own row it changes (a reparent moves the group with its row and
id), and an organization setting is organization-wide. A project's
declaration or baseline key request follows the project's group
(``current_group``); no write path moves a project between groups today. A
service attribute request follows the service's owner group, which an owner
move changes.

The routes are behind ``CHANGE_REQUESTS_ENABLED`` (``api/v1/change_requests``);
the writers check the same switch before they open a request, and the expiry
sweep does nothing while it is off.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import ColumnElement, Update, and_, func, insert, or_, select, update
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
#: key, a service attribute) have no field order: :func:`classify` calls them
#: loosening, and their writer passes the classification it judged (unit
#: 4-05b: ``other`` for a change it opens only because the organization asks
#: for approval of every change). A contract test holds the union of these
#: sets to the strictness table's keys.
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
#: That of a request somebody else ended by asking for the same again.
REPLACED_MESSAGE_KEY = "change_request_replaced"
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


class ChangeRequestRequesterUnauthorized(ChangeRequestError):
    """The requester no longer administers every group the change reaches.
    The request stays pending: the requester cancels it or it expires."""

    reason = "requester_not_authorized"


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
#: Whether a principal may make the whole change, every group it reaches
#: included, judged on the rows as they are now.
Authority = Callable[[AsyncSession, CurrentUser, ChangeRequest], Awaitable[bool]]
#: What else changes when a request ends in the given state without being applied.
Closed = Callable[[ChangeRequest, str], Sequence[Update]]
#: Who made what the request asks for.
Authors = Callable[[AsyncSession, ChangeRequest], Awaitable[Sequence[uuid.UUID]]]


@dataclass(frozen=True)
class TargetHandler:
    """How a target kind is applied, and where its target is now.

    ``apply`` makes the change on the session the decision runs in, under the
    request's lock and the organization's; it must not commit. ``current_group``
    answers the group the target is in now, for a target that can move (a
    project); without it the group stored on the request is used.
    ``authority`` answers whether a principal may make the whole change: an
    approval needs it from the decider (403) and, still, from the requester
    (409, the request stays pending). ``changes_policy`` is false for a change
    that is not one of the policy: applying it leaves ``policy_revision`` alone,
    so the other pending requests stay valid. A policy change still outdates it.
    ``closed`` gives the statements that belong to a rejection, a withdrawal and an
    expiry. They run in the same transaction, in the API and in the worker.
    ``authors`` are people who made what is asked for, beside the requester. They
    do not approve it either. ``told_as`` names what a request is about in the
    notification to its requester, for a kind that has requests of several sorts.
    """

    apply: Applier
    current_group: GroupOf | None = None
    authority: Authority | None = None
    changes_policy: bool = True
    closed: Closed | None = None
    authors: Authors | None = None
    told_as: Callable[[ChangeRequest], str] | None = None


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


def target_handler(kind: str) -> TargetHandler | None:
    """The handler registered for ``kind``, if any."""
    return _HANDLERS.get(kind)


def registered_target_kinds() -> frozenset[str]:
    load_appliers()
    return frozenset(_HANDLERS)


def load_appliers() -> None:
    """Import the modules that register the real appliers.

    The routes import them too; this makes a decision taken through this
    module alone (a test, a script) see the same registry. Units 4-05a
    (``check_policy``, ``org_setting``), 4-05b (``gate_policy``,
    ``not_applicable``, ``baseline_key``) and D3-9 (``service_attribute``,
    ``service_link``) add their module here.
    """
    import services.check_policy_service  # noqa: F401
    import services.gate_policy_service  # noqa: F401
    import services.project_check_changes  # noqa: F401
    import services.service_attribute_changes  # noqa: F401
    import services.service_link_changes  # noqa: F401
    import services.source_match_requests  # noqa: F401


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


def _closing(row: ChangeRequest, state: str) -> Sequence[Update]:
    load_appliers()
    handler = _HANDLERS.get(row.target_kind)
    return () if handler is None or handler.closed is None else handler.closed(row, state)


async def end_request(session: AsyncSession, row: ChangeRequest, state: str, now: datetime) -> None:
    """End a request the caller holds without applying it. Does not commit."""
    row.state = state
    row.closed_at = now
    await session.flush()
    for statement in _closing(row, state):
        await session.execute(statement)


async def _current_group(session: AsyncSession, row: ChangeRequest) -> uuid.UUID | None:
    load_appliers()
    handler = _HANDLERS.get(row.target_kind)
    if handler is not None and handler.current_group is not None:
        return await handler.current_group(session, row)
    return row.group_id


def _visibility(
    actor: CurrentUser, *, own_organization_wide: bool = False
) -> ColumnElement[bool] | None:
    """``WHERE`` clause of the requests ``actor`` sees, or None for all.

    By the stored group: a membership of it or, with the cascade, of a group
    above it; super admins per their reach, organization-wide requests
    (``group_id`` NULL) included. ``own_organization_wide`` adds the caller's
    own organization-wide requests, for withdrawing one without being a super
    admin; it opens nothing else.
    """
    visible = group_visibility_filter(actor, ChangeRequest.group_id)
    if not own_organization_wide or visible is None:
        return visible
    return or_(
        visible,
        and_(
            ChangeRequest.group_id.is_(None),
            ChangeRequest.requested_by_user_id == actor.id,
        ),
    )


async def _visible(
    session: AsyncSession,
    actor: CurrentUser,
    request_id: uuid.UUID,
    *,
    own_organization_wide: bool = False,
) -> ChangeRequest:
    """The request, or 404 when it does not exist or the caller cannot see it.

    One query with the visibility in it, so both cases take the same path.
    """
    stmt = select(ChangeRequest).where(ChangeRequest.id == request_id)
    visible = _visibility(actor, own_organization_wide=own_organization_wide)
    if visible is not None:
        stmt = stmt.where(visible)
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise ChangeRequestNotFound(f"change request {request_id} not found")
    return row


async def _follow_target(
    session: AsyncSession, locked: ChangeRequest
) -> tuple[uuid.UUID | None, bool]:
    """The group the locked request's target is in now, and whether it moved.

    A moved target takes the stored ``group_id`` with it (flushed, so the
    audit listener records the change under the new group), which keeps the
    lists, filtered by the stored group, where :func:`_visible` and the
    deciders are.
    """
    fresh = await _current_group(session, locked)
    if fresh is not None:
        bind_audit_team(fresh)
    if fresh == locked.group_id:
        return fresh, False
    previous = locked.group_id
    locked.group_id = fresh
    await session.flush()
    log.info(
        "change_request.group_followed",
        change_request_id=str(locked.id),
        previous_group_id=str(previous) if previous else None,
        group_id=str(fresh) if fresh else None,
    )
    return fresh, True


async def _recheck_after_lock(
    session: AsyncSession,
    checked_group: uuid.UUID | None,
    fresh_group: uuid.UUID | None,
    moved: bool,
    recheck: Callable[[], Awaitable[None]],
) -> None:
    """Authorize again under the lock, always: a membership revoked or a group
    moved while the call waited is answered as it is now. A refusal keeps the
    stored group's move: it is committed before the refusal is raised."""
    try:
        if fresh_group == checked_group:
            await recheck()
        else:
            await approval_core.reauthorise_if_moved(checked_group, fresh_group, recheck)
    except ChangeRequestError:
        if moved:
            await session.commit()
        raise


async def _authorize_decider(
    session: AsyncSession,
    actor: CurrentUser,
    group_id: uuid.UUID | None,
    request_id: uuid.UUID,
) -> None:
    """404 when the caller cannot see the group, 403 when they do not administer it."""
    missing = f"change request {request_id} not found"
    if group_id is None:
        # Organization-wide: a super admin's decision. Anybody else does not
        # see an organization-wide request (``_visibility``), so a target that
        # moved there under the lock answers the 404 a move to a group the
        # caller cannot see answers (unit 4-05a, from the 4-03 review). The
        # requester sees their own only to withdraw it.
        if not await super_admin_reaches(session, actor, None):
            raise ChangeRequestNotFound(missing)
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


async def _authorize_canceller(
    session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID | None, request_id: uuid.UUID
) -> None:
    """The requester withdraws from where the request is: 404 when they no
    longer see its group. Their own organization-wide request is theirs."""
    if group_id is None:
        return
    from services.security_check_access import effective_project_role

    if await effective_project_role(session, actor, group_id) is None:
        raise ChangeRequestNotFound(f"change request {request_id} not found")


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
    base_revision: int,
    target_key: str = "",
    justification: str | None = None,
    now: datetime | None = None,
) -> ChangeRequest:
    """Open a request and commit it (:func:`open_request`)."""
    try:
        row, expired = await open_request(
            session,
            actor,
            organization_id=organization_id,
            group_id=group_id,
            target_kind=target_kind,
            target_id=target_id,
            payload=payload,
            classification=classification,
            base_revision=base_revision,
            target_key=target_key,
            justification=justification,
            now=now,
        )
    except ChangeRequestInvalid:
        # Refused before anything was read or written.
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
    await notify(session, expired)
    return row


async def open_request(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    group_id: uuid.UUID | None,
    target_kind: str,
    target_id: uuid.UUID,
    payload: dict[str, Any],
    classification: str,
    base_revision: int,
    target_key: str = "",
    justification: str | None = None,
    now: datetime | None = None,
) -> tuple[ChangeRequest, list[Outcome]]:
    """Open a request in the caller's transaction. The caller commits, or rolls back
    after a refusal, and then tells those whose request expired (:func:`notify`).

    The writer has authorized ``actor`` for the change and derived the group
    and organization from the target. ``base_revision`` is the organization's
    ``policy_revision`` the writer read when it computed the change; it is
    recorded as given, so a policy change that lands between the computation
    and this call makes the approval refuse (409). A pending request on the
    same target is refused (409) unless it is past its expiry, in which case
    it is closed as expired first.
    """
    if target_kind not in CHANGE_REQUEST_TARGET_KINDS:
        raise ChangeRequestInvalid(f"unknown target kind {target_kind!r}")
    if classification not in CHANGE_REQUEST_CLASSIFICATIONS:
        raise ChangeRequestInvalid(f"unknown classification {classification!r}")
    if not isinstance(payload, dict):
        raise ChangeRequestInvalid("payload must be an object")
    if isinstance(base_revision, bool) or not isinstance(base_revision, int) or base_revision < 0:
        raise ChangeRequestInvalid("base_revision must be a non-negative integer")
    if justification is not None and not justification.strip():
        justification = None
    now = now or datetime.now(tz=UTC)
    if group_id is not None:
        bind_audit_team(group_id)
    expired: list[Outcome] = []
    try:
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
            # Out of the one-pending index before the new row goes in.
            await end_request(session, existing, "expired", now)
            expired.append(Outcome.of(existing))
        row = ChangeRequest(
            organization_id=organization_id,
            group_id=group_id,
            target_kind=target_kind,
            target_id=target_id,
            target_key=target_key,
            payload=payload,
            base_revision=base_revision,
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
        if "uq_change_requests_one_pending" in str(exc.orig):
            raise ChangeRequestAlreadyOpen(
                "a change request on this target is already open"
            ) from exc
        raise
    return row, expired


# ---------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------


async def get_request(
    session: AsyncSession, actor: CurrentUser, request_id: uuid.UUID
) -> ChangeRequest:
    return await _visible(session, actor, request_id)


async def list_requests(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    states: tuple[str, ...] | None = None,
    limit: int,
    offset: int = 0,
) -> tuple[list[ChangeRequest], int]:
    """One page of the requests the caller can see, oldest first, on the same
    basis as a single read (:func:`_visibility`), and how many there are."""
    if states is not None:
        unknown = set(states) - set(CHANGE_REQUEST_STATES)
        if unknown:
            raise ChangeRequestInvalid(f"unknown states {sorted(unknown)}")
    where: list[ColumnElement[bool]] = []
    visible = _visibility(actor)
    if visible is not None:
        where.append(visible)
    if states is not None:
        where.append(ChangeRequest.state.in_(states))
    total = await session.scalar(select(func.count()).select_from(ChangeRequest).where(*where))
    rows = await session.execute(
        select(ChangeRequest)
        .where(*where)
        .order_by(ChangeRequest.created_at.asc(), ChangeRequest.id.asc())
        .limit(limit)
        .offset(offset)
    )
    return list(rows.scalars().all()), total or 0


async def principal_of(session: AsyncSession, user_id: uuid.UUID) -> CurrentUser | None:
    """The principal of a stored user as the database has it now, or None for
    a user who is gone or inactive. Authority re-checked under a lock is
    judged on this, not on the principal the request was signed in with,
    whose roles may have changed while it waited."""
    from core.security import highest_role
    from models.auth import Membership, User

    # populate_existing: the session may already hold this User from sign-in,
    # read before the lock wait; the flags must be the ones committed now.
    user = (
        await session.execute(
            select(User).where(User.id == user_id).execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if user is None or not user.is_active:
        return None
    memberships = (
        await session.execute(
            select(Membership.team_id, Membership.role).where(Membership.user_id == user_id)
        )
    ).all()
    return CurrentUser(
        id=user.id,
        email=user.email,
        role=highest_role([m.role for m in memberships], is_superuser=bool(user.is_superuser)),
        team_ids=[m.team_id for m in memberships],
        team_roles={m.team_id: m.role for m in memberships},
        is_active=True,
        is_superuser=bool(user.is_superuser),
    )


async def _fresh_principal(
    session: AsyncSession, actor: CurrentUser, request_id: uuid.UUID
) -> CurrentUser:
    """The caller as the database has them once the organization is held:
    every re-check under the lock uses this, so a membership removed or a
    super admin demoted while the call waited answers 404 like any other
    request the caller cannot see."""
    fresh = await principal_of(session, actor.id)
    if fresh is None:
        raise ChangeRequestNotFound(f"change request {request_id} not found")
    return fresh


async def _principal_after_target(
    session: AsyncSession, actor: CurrentUser, request_id: uuid.UUID, moved: bool
) -> CurrentUser:
    """The caller read once every lock is held, the target's own included
    (a target handler's ``current_group`` may lock it, as a service's does).

    Neither the organization lock nor the request lock holds a membership
    change back, so a principal read before the target's lock could keep a
    role its owner no longer has on the group the target is in now. A
    refusal keeps the stored group's move, as :func:`_recheck_after_lock`
    does.
    """
    try:
        return await _fresh_principal(session, actor, request_id)
    except ChangeRequestError:
        if moved:
            await session.commit()
        raise


async def _authors(session: AsyncSession, row: ChangeRequest) -> Sequence[uuid.UUID]:
    load_appliers()
    handler = _HANDLERS.get(row.target_kind)
    if handler is None or handler.authors is None:
        return ()
    return await handler.authors(session, row)


async def _refuse_decider_without_authority(
    session: AsyncSession, decider: CurrentUser, locked: ChangeRequest
) -> TargetHandler | None:
    """An approval needs the decider to be allowed to make the whole change,
    every group it reaches included (403). Checked before the state, so an
    approval answers 404, then 403, then 409. Returns the handler."""
    load_appliers()
    handler = _HANDLERS.get(locked.target_kind)
    if handler is None or handler.authority is None:
        return handler
    if not await handler.authority(session, decider, locked):
        raise ChangeRequestForbidden(
            "approving this change needs administration of every group it changes"
        )
    return handler


async def _refuse_requester_without_authority(
    session: AsyncSession, locked: ChangeRequest, handler: TargetHandler
) -> None:
    """Before applying, the requester must still be allowed to make the whole
    change; if not, 409 and the request stays pending until they cancel it
    or it expires."""
    if handler.authority is None:
        return
    requester_id = locked.requested_by_user_id
    requester = await principal_of(session, requester_id) if requester_id else None
    if requester is None or not await handler.authority(session, requester, locked):
        raise ChangeRequestRequesterUnauthorized(
            "the person who asked no longer administers every group this change "
            "reaches; the request stays pending until they cancel it or it expires"
        )


async def _lock_organization_first(session: AsyncSession, organization_id: uuid.UUID) -> None:
    """Take the organization row before the request row.

    Every path that locks both takes them in this order: a policy write
    (``services.check_policy_service``) locks the organization, then, opening
    a request, the pending requests on its target. A decision that took the
    request first and the organization second could deadlock against it.
    A request never changes organization, so the id read before the lock is
    the one to lock. The wait is bounded like the request's.
    """
    await session.execute(
        select(func.set_config("lock_timeout", f"{LOCK_TIMEOUT_SECONDS * 1000}ms", True))
    )
    await session.execute(
        select(Organization.id).where(Organization.id == organization_id).with_for_update()
    )


# ---------------------------------------------------------------------------
# Cancel
# ---------------------------------------------------------------------------


async def cancel_request(
    session: AsyncSession, actor: CurrentUser, request_id: uuid.UUID
) -> ChangeRequest:
    """The requester withdraws a pending request.

    Their own organization-wide request too, without being a super admin.
    """
    row = await _visible(session, actor, request_id, own_organization_wide=True)
    if row.requested_by_user_id != actor.id:
        raise ChangeRequestNotRequester("only the person who asked can cancel a change request")
    checked_group = row.group_id
    if checked_group is not None:
        bind_audit_team(checked_group)
    try:
        await _lock_organization_first(session, row.organization_id)
        locked = await approval_core.lock_request(
            session, ChangeRequest, request_id, lock_timeout_seconds=LOCK_TIMEOUT_SECONDS
        )
        fresh_group, moved = await _follow_target(session, locked)
        canceller = await _principal_after_target(session, actor, request_id, moved)
        await _recheck_after_lock(
            session,
            checked_group,
            fresh_group,
            moved,
            lambda: _authorize_canceller(session, canceller, fresh_group, request_id),
        )
        approval_core.refuse_unless_pending(
            locked.state,
            refuse=lambda state: ChangeRequestClosed(f"change request is already {state}"),
        )
        now = datetime.now(tz=UTC)
        if approval_core.has_expired(locked.expires_at, now):
            raise ChangeRequestExpired("change request has expired")
        await end_request(session, locked, "cancelled", now)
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
    row = await _visible(session, actor, request_id)
    checked_group = row.group_id
    await _authorize_decider(session, actor, checked_group, request_id)
    approval_core.refuse_self_decision(
        actor.id,
        [row.requested_by_user_id, *(await _authors(session, row) if approve else ())],
        refuse=lambda: ChangeRequestSelfDecision(
            "the person who asked for this change cannot be the one who decides it"
        ),
    )
    try:
        await _lock_organization_first(session, row.organization_id)
        locked = await approval_core.lock_request(
            session, ChangeRequest, request_id, lock_timeout_seconds=LOCK_TIMEOUT_SECONDS
        )
        # The group the target is in now, bound before anything is written.
        fresh_group, moved = await _follow_target(session, locked)
        decider = await _principal_after_target(session, actor, request_id, moved)
        await _recheck_after_lock(
            session,
            checked_group,
            fresh_group,
            moved,
            lambda: _authorize_decider(session, decider, fresh_group, request_id),
        )
        handler = (
            await _refuse_decider_without_authority(session, decider, locked) if approve else None
        )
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
            await _refuse_requester_without_authority(session, locked, handler)
            await handler.apply(session, decider, locked)
            if handler.changes_policy:
                organization.policy_revision = organization.policy_revision + 1
            locked.state = "applied"
            locked.closed_at = now
        locked.decided_by_user_id = actor.id
        locked.decision_note = note
        if approve:
            await session.flush()
        else:
            await end_request(session, locked, "rejected", now)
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
    #: A newer one took its place. Its state is ``cancelled`` then.
    replaced: bool = False

    @classmethod
    def of(cls, row: ChangeRequest, *, replaced: bool = False) -> Outcome:
        load_appliers()
        handler = _HANDLERS.get(row.target_kind)
        kind = row.target_kind
        if handler is not None and handler.told_as is not None:
            kind = handler.told_as(row)
        return cls(row.id, row.requested_by_user_id, kind, row.state, replaced)


def notification_text(outcome: Outcome) -> tuple[str, str, str]:
    """``(message_key, title, body)`` of the requester's notification."""
    key = REPLACED_MESSAGE_KEY if outcome.replaced else MESSAGE_KEYS[outcome.state]
    kind = outcome.target_kind
    if outcome.replaced:
        title = "Change request replaced"
        body = (
            f"Your {kind} change request was withdrawn because somebody else "
            "made a newer one in its place."
        )
    elif outcome.state == "applied":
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
        # It is in no list any more, and its note says why.
        "link": f"/approvals?change={outcome.request_id}" if outcome.replaced else "/approvals",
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
    """Tell the requester, after the change committed and never instead of it.

    In a session of its own on the caller's engine: a failure is rolled back
    there and logged, and the caller's session and the row it returns are
    not touched (a rollback on them would expire the row the API serializes).
    """
    from services.notification_service import create_notification

    if outcome.requester_id is None:
        return
    try:
        async with AsyncSession(session.bind, expire_on_commit=False) as own:
            in_app = (await own.execute(_in_app_statement(outcome.requester_id))).scalar()
            if in_app is False:
                return
            await create_notification(
                own, user_id=outcome.requester_id, **_notification_fields(outcome)
            )
    except Exception as exc:  # noqa: BLE001 - the change is already committed
        log.warning("change_request.notify_failed", error_type=type(exc).__name__)


async def notify(session: AsyncSession, outcomes: Sequence[Outcome]) -> None:
    """Tell the requesters, after the caller has committed."""
    for outcome in outcomes:
        await _notify(session, outcome)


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
    for statement in _closing(row, "expired"):
        session.execute(statement)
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
    return replace(Outcome.of(row), state="expired")


__all__ = [
    "EXPIRY_AUDIT_REQUEST_ID",
    "EXPIRY_DAYS",
    "FIELDS_BY_KIND",
    "MESSAGE_KEYS",
    "NOTIFICATION_KIND",
    "Outcome",
    "ChangeRequestAlreadyOpen",
    "ChangeRequestApplyUnavailable",
    "ChangeRequestRequesterUnauthorized",
    "principal_of",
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
    "end_request",
    "expire_one",
    "get_request",
    "list_requests",
    "load_appliers",
    "notification_text",
    "notify",
    "notify_sync",
    "open_request",
    "register_target_handler",
    "registered_target_kinds",
    "target_handler",
    "unregister_target_handler",
]
