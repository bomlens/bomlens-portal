# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The rules every two-person approval keeps, whatever the request is about.

A two-person approval is a request one person opens and a different person
decides. Before unit 4-01 (G3-1a) each path wrote these rules out itself:
the approval queue (:mod:`services.finding_approval_service`, every kind a
``transition_approvals`` row names: a finding's status, a hold release, a
finding exception), its SCA entry (:mod:`services.transition_approval_service`)
and the anonymisation of a user (:mod:`services.user_anonymisation_service`).
They live here now, so a request whose subject is not a finding row (a policy
change request, unit 4-03) keeps them by calling the same functions:

* :func:`refuse_self_decision`: the decider is none of the people the request
  excludes, at least the person who asked.
* :func:`refuse_vanished_requester`: a request that no longer names who asked
  for it (the account went and the foreign key set it NULL) is not decided,
  because nobody can show the decider is somebody else.
* :func:`lock_request`: the request row, read ``FOR UPDATE`` and fresh from
  the database, so two deciders do not both see it waiting.
* :func:`refuse_unless_pending`: a decided request is not decided again.
* :func:`has_expired`: a request past its window is not decided.
* :func:`decider_role`: the decider administers the request's group, by the
  role they hold there now (cascade-aware), not by the principal's role map.
* :func:`reauthorise_if_moved`: the group read again under the lock; when the
  subject moved while the call waited, the caller is authorized again where
  it is now.
* :func:`is_lock_busy`: a lock wait that ran out, or a deadlock, which the
  paths answer as "busy, try again" rather than as an error.

Nothing here knows what the request is about. Each function takes the refusal
to raise from its caller, so every path keeps its own exception classes,
messages and problem types, and which rules a path applies, and in what
order, stays the path's. ``tests/unit/test_approval_core_paths.py`` holds
every decide path to the rules it calls here and records where the paths
differ on purpose.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Iterable
from datetime import datetime
from typing import Any, TypeVar

from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from services.group_role import is_group_admin

T = TypeVar("T")

#: The state a request waits in until somebody decides it.
PENDING = "pending"

#: ``lock_not_available`` (a ``lock_timeout`` that ran out) and
#: ``deadlock_detected`` (PostgreSQL broke a deadlock by failing this
#: transaction). Both mean "somebody else holds it; try again".
BUSY_SQLSTATES = frozenset({"55P03", "40P01"})


def refuse_self_decision(
    actor_id: uuid.UUID,
    excluded: Iterable[uuid.UUID | None],
    *,
    refuse: Callable[[], Exception],
) -> None:
    """Raise ``refuse()`` when ``actor_id`` is one of ``excluded``.

    ``excluded`` names the people the request rules out as its decider: the
    requester always, and whoever else the path adds (the subject of an
    anonymisation). A NULL entry excludes nobody; a request whose requester
    is gone is refused by :func:`refuse_vanished_requester` instead.
    """
    if any(person is not None and person == actor_id for person in excluded):
        raise refuse()


def refuse_vanished_requester(
    requested_by_user_id: uuid.UUID | None, *, refuse: Callable[[], Exception]
) -> None:
    """Raise ``refuse()`` when the request no longer names who asked for it."""
    if requested_by_user_id is None:
        raise refuse()


def refuse_unless_pending(
    state: str,
    *,
    refuse: Callable[[str], Exception],
    pending: str = PENDING,
) -> None:
    """Raise ``refuse(state)`` unless the request is still waiting.

    Read the state from :func:`lock_request`'s row: a state read without the
    lock can be decided by somebody else before this call writes.
    """
    if state != pending:
        raise refuse(state)


def has_expired(expires_at: datetime | None, now: datetime) -> bool:
    """Whether a request with this deadline can no longer be decided at ``now``.

    The deadline is the first moment the request is closed (``<=``). A request
    without one does not expire.
    """
    return expires_at is not None and expires_at <= now


async def lock_request(
    session: AsyncSession,
    model: type[Any],
    request_id: uuid.UUID,
    *,
    missing_ok: bool = False,
    lock_timeout_seconds: int | None = None,
) -> Any:
    """The request row, locked ``FOR UPDATE`` and read again from the database.

    ``populate_existing`` replaces whatever the session read before the lock:
    the state and the requester the checks then read are the ones nobody else
    can change until this transaction ends. A missing row raises, or with
    ``missing_ok`` returns None (for a path that reads the request first under
    the lock and answers a missing one itself).

    ``lock_timeout_seconds`` bounds the wait (``lock_timeout`` for the rest of
    the transaction); a wait that runs out raises a ``DBAPIError`` that
    :func:`is_lock_busy` recognises. Without it the caller's own setting
    applies.
    """
    if lock_timeout_seconds is not None:
        await session.execute(
            select(func.set_config("lock_timeout", f"{lock_timeout_seconds * 1000}ms", True))
        )
    result = await session.execute(
        select(model)
        .where(model.id == request_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return result.scalar_one_or_none() if missing_ok else result.scalar_one()


async def decider_role(
    session: AsyncSession,
    actor: CurrentUser,
    group_id: uuid.UUID,
    *,
    refuse: Callable[[], Exception],
) -> str:
    """The caller's role on ``group_id`` when it lets them decide; otherwise
    raise ``refuse()``.

    Deciding is a group administrator's act (``group_admin`` or a super
    admin), on the group the subject is in now. The role is the one held
    there, cascade-aware, and is handed to the admin test so the principal's
    own role map never answers for it.
    """
    from services.security_check_access import effective_project_role

    role = await effective_project_role(session, actor, group_id)
    if role is None or not is_group_admin(actor, group_id, role=role):
        raise refuse()
    return role


async def reauthorise_if_moved(
    checked_group_id: uuid.UUID | None,
    current_group_id: uuid.UUID | None,
    recheck: Callable[[], Awaitable[T]],
) -> T | None:
    """Run ``recheck`` when the subject is in another group than the one the
    call was authorized against; return its result, or None when it stayed.

    ``None`` is a group like any other (an organization-wide subject): a move
    to or from it is a move.

    The checks before the lock read the group without holding anything. Call
    this with the group read under the lock: a subject moved meanwhile is
    answered as the group it is in now (404, then the role, 403).
    """
    if current_group_id == checked_group_id:
        return None
    return await recheck()


def is_lock_busy(exc: DBAPIError) -> bool:
    """Whether the database error is a lock wait that ran out or a deadlock."""
    orig = getattr(exc, "orig", None)
    return getattr(orig, "sqlstate", None) in BUSY_SQLSTATES


__all__ = [
    "BUSY_SQLSTATES",
    "PENDING",
    "decider_role",
    "has_expired",
    "is_lock_busy",
    "lock_request",
    "reauthorise_if_moved",
    "refuse_self_decision",
    "refuse_unless_pending",
    "refuse_vanished_requester",
]
