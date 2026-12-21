# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""In-app notifications of finding exceptions (stage 4, unit 4-22a).

* ``exception_requested``: an exception waits for a decision. It goes to
  the Team Admin the requester named to decide it, or, when none was named,
  to every active person whose role at the group is Team Admin, inherited
  from a group above it included (:func:`deciders`). Never to the requester.
  A request nobody is told of is logged.
* ``exception_decided``: the requester is told the exception was approved
  or rejected, while they are active and can still read the group.

Both are sent only while ``SECURITY_FINDING_STATES_ENABLED`` (exceptions
exist) and ``GATE_VERDICTS_ENABLED`` (a merge waits on the decision) are on
(:func:`exception_notifications_enabled`), and only to people whose in-app
channel is on. They are written after the request or the decision committed,
in a session of their own on the caller's engine: a failure is logged and
never undoes the request or the decision, and the caller's session and the
rows it returns are not changed (its read transaction is ended).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import gate_verdicts_enabled, security_finding_states_enabled
from models import FindingException, NotificationPreferences, Project, User
from models.auth import Group
from models.security_check import SecurityFinding

log = structlog.get_logger("services.finding_exception_notify")

REQUESTED_KIND = "exception_requested"
DECIDED_KIND = "exception_decided"
#: ``message_key`` of each notification; the SPA renders it in the reader's
#: language from ``notifications.messages``.
MESSAGE_KEYS = {
    "requested": "exception_requested",
    "approved": "exception_approved",
    "rejected": "exception_rejected",
}


def exception_notifications_enabled() -> bool:
    """Whether exception notifications are sent: both switches on."""
    return security_finding_states_enabled() and gate_verdicts_enabled()


@dataclass(frozen=True)
class _Subject:
    """What a notification names about the exception."""

    exception_id: uuid.UUID
    group_id: uuid.UUID
    project_id: uuid.UUID | None
    place: str
    target: str
    requester_id: uuid.UUID | None
    named_decider_id: uuid.UUID | None


async def _subject(session: AsyncSession, exception_id: uuid.UUID) -> _Subject | None:
    row = (
        await session.execute(
            select(
                FindingException,
                Project.name,
                Project.group_id,
                Group.name.label("group_name"),
                SecurityFinding.rule_id,
            )
            .outerjoin(Project, Project.id == FindingException.project_id)
            .outerjoin(Group, Group.id == FindingException.group_id)
            .outerjoin(SecurityFinding, SecurityFinding.id == FindingException.security_finding_id)
            .where(FindingException.id == exception_id)
        )
    ).first()
    if row is None:
        return None
    exception, project_name, project_group, group_name, rule_id = row
    group_id = project_group or exception.group_id
    if group_id is None:
        return None
    if rule_id:
        target = str(rule_id)
    elif exception.rule_id:
        target = str(exception.rule_id)
    elif exception.path_pattern:
        target = str(exception.path_pattern)
    else:
        target = str(exception.scope_kind)
    return _Subject(
        exception_id=exception.id,
        group_id=group_id,
        project_id=exception.project_id,
        place=str(project_name or group_name or ""),
        target=target[:255],
        requester_id=exception.requested_by_user_id,
        named_decider_id=exception.approval_target_user_id,
    )


async def deciders(
    session: AsyncSession, group_id: uuid.UUID, named: uuid.UUID | None
) -> list[uuid.UUID]:
    """Who is told a request waits: the named decider when there is one,
    else everybody whose role at the group is Team Admin, inherited roles
    included. The same rule decides who may decide
    (``approval_core.decider_role``) and who the other alerts tell
    (``security_check_alerts``): the nearest membership counts, so a lower
    role in the group itself overrides a parent's. Active people only,
    sorted."""
    from services.security_check_alerts import _admins

    admins = set(await _admins(session, group_id))
    if named is not None:
        admins &= {named}
    return sorted(admins, key=str)


async def _can_read(session: AsyncSession, user_id: uuid.UUID, group_id: uuid.UUID) -> bool:
    """Whether the person is active and still has a role at the group, as
    the routes read it now (inherited, or a super admin's reach)."""
    from core.security import CurrentUser
    from services.security_check_access import effective_project_role

    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        return False
    actor = CurrentUser(
        id=user.id,
        email=user.email,
        role="super_admin" if user.is_superuser else "viewer",
        is_superuser=user.is_superuser,
    )
    return await effective_project_role(session, actor, group_id) is not None


async def _in_app(session: AsyncSession, user_id: uuid.UUID) -> bool:
    enabled = (
        await session.execute(
            select(NotificationPreferences.in_app_enabled).where(
                NotificationPreferences.user_id == user_id
            )
        )
    ).scalar()
    return enabled is not False


def _link(subject: _Subject, *, for_decider: bool) -> str:
    if for_decider or subject.project_id is None:
        return "/approvals"
    return f"/projects/{subject.project_id}/devsecops"


def _fields(subject: _Subject, outcome: str) -> dict[str, Any]:
    params = {"place": subject.place, "target": subject.target}
    if outcome == "requested":
        title = f"Exception waiting for your decision in {subject.place}"
        body = (
            f"An exception for {subject.target} was requested. "
            "Decide it in Approvals; until then nothing changes."
        )
    elif outcome == "approved":
        title = f"Exception approved in {subject.place}"
        body = (
            f"Your exception for {subject.target} was approved. The gate verdicts it "
            "reaches are evaluated again; other blocking reasons still count."
        )
    else:
        title = f"Exception rejected in {subject.place}"
        body = f"Your exception for {subject.target} was rejected. Nothing changed."
    return {
        "kind": REQUESTED_KIND if outcome == "requested" else DECIDED_KIND,
        "title": title,
        "body": body,
        "link": _link(subject, for_decider=outcome == "requested"),
        "target_table": "finding_exceptions",
        "target_id": subject.exception_id,
        "message_key": MESSAGE_KEYS[outcome],
        "params": params,
    }


async def _send(bind: Any, exception_id: uuid.UUID, outcome: str) -> int:
    from services.notification_service import create_notification

    sent = 0
    async with AsyncSession(bind, expire_on_commit=False) as own:
        subject = await _subject(own, exception_id)
        if subject is None:
            return 0
        if outcome == "requested":
            recipients = await deciders(own, subject.group_id, subject.named_decider_id)
            recipients = [r for r in recipients if r != subject.requester_id]
            if not recipients:
                # The request waits and nobody hears of it.
                log.warning(
                    "finding_exception.no_decider_to_notify",
                    exception_id=str(exception_id),
                    group_id=str(subject.group_id),
                    named=subject.named_decider_id is not None,
                )
        elif subject.requester_id is not None and await _can_read(
            own, subject.requester_id, subject.group_id
        ):
            recipients = [subject.requester_id]
        else:
            recipients = []
        fields = _fields(subject, outcome)
        for user_id in recipients:
            if not await _in_app(own, user_id):
                continue
            await create_notification(own, user_id=user_id, **fields)
            sent += 1
    return sent


async def notify(session: AsyncSession, exception_id: uuid.UUID, outcome: str) -> int:
    """Send the notification of ``outcome`` (``requested``, ``approved`` or
    ``rejected``) for the exception, after the caller committed. Returns how
    many were written; 0 while the switches are off or when it failed."""
    if outcome not in MESSAGE_KEYS:
        raise ValueError(f"unknown exception outcome {outcome!r}")
    if not exception_notifications_enabled():
        return 0
    try:
        # The caller re-read its rows after its commit, which holds a pooled
        # connection: give it back before _send takes one, so requests that
        # notify at once cannot wait on each other for the pool. The sessions
        # of the API keep their loaded rows (expire_on_commit=False).
        await session.commit()
        return await _send(session.bind, exception_id, outcome)
    except Exception as exc:  # noqa: BLE001 - the request or decision is committed
        log.warning(
            "finding_exception.notify_failed", outcome=outcome, error_type=type(exc).__name__
        )
        return 0


__all__ = [
    "DECIDED_KIND",
    "MESSAGE_KEYS",
    "REQUESTED_KIND",
    "deciders",
    "exception_notifications_enabled",
    "notify",
]
