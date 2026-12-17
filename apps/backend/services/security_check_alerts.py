# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which security check warnings the team admins of a project are due.

* A baseline upload key that expires within :data:`EXPIRY_WARN_DAYS` days, or
  no longer meets the conditions a baseline key has to meet (revoked, expired,
  issuer gone or demoted). Once per designation.
* A baseline key of a service account nobody is answerable for, so it cannot be
  replaced. Once per designation.
* Too many verdict units, or many new ones, which means ``scan_target`` changes
  from run to run. Again every seven days while it lasts.
* Open holds of the findings workflow (stage 2a, R15): resolutions waiting
  for a person. One alert per project and gate however many holds it has,
  again every seven days while any stays open, counted on the holds
  (``last_alerted_at``, which the task sets once the alerts are queued).
  Only while ``SECURITY_FINDING_STATES_ENABLED`` is on, and only for held
  findings that have a state, of a gate whose uploads are not the secondary
  source: a hold of secondary-source findings alone is not reported (R14),
  also when they kept a state from before a baseline source switch.

Except for holds, whether a person has been told is read from their inbox, so
a person who becomes an admin later is told too. Archived projects are
skipped.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, distinct, exists, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, aliased

from core.config import security_finding_states_enabled
from models import (
    APIKey,
    Membership,
    Notification,
    Project,
    ProjectSecurityCheckBaselineKey,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    User,
)
from services import group_inheritance
from services.group_service import effective_role_at
from services.security_check_access import key_meets_baseline_conditions
from services.security_check_baseline_source import (
    hold_secondary_condition,
    portal_observation_condition,
    row_secondary_condition,
)
from services.security_check_units import (
    NEW_UNITS_WINDOW_DAYS,
    unit_counts_statement,
    unit_warnings,
)
from services.service_account_service import steward_gap

KIND = "security_check"
KEY_EXPIRING = "security_check_baseline_key_expiring"
KEY_INVALID = "security_check_baseline_key_invalid"
ACCOUNT_UNOWNED = "security_check_baseline_account_unowned"
MANY_TARGETS = "security_check_many_targets"
FINDINGS_HELD = "security_check_findings_held"
#: Sent by the exception expiry sweep (unit 2a-11), not by the daily alerts.
EXCEPTION_EXPIRED = "security_finding_exception_expired"
#: Sent by the SLA sweep (unit 2a-12, ``tasks.security_finding_sla``).
SLA_BREACH = "security_finding_sla_breach"
MESSAGE_KEYS = (
    KEY_EXPIRING,
    KEY_INVALID,
    ACCOUNT_UNOWNED,
    MANY_TARGETS,
    FINDINGS_HELD,
    EXCEPTION_EXPIRED,
    SLA_BREACH,
)

EXPIRY_WARN_DAYS = 14
#: An open hold is reported again after this many days (R15).
HOLD_REALERT_DAYS = 7


@dataclass(frozen=True)
class Alert:
    user_id: uuid.UUID
    message_key: str
    project_id: uuid.UUID
    target_table: str
    target_id: uuid.UUID
    title: str
    body: str
    params: dict[str, Any]


def _memberships_statement(team_id: uuid.UUID, path: list[uuid.UUID]) -> Any:
    return (
        select(Membership.user_id, Membership.team_id, Membership.role)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.team_id.in_([team_id, *path]),
            User.is_active.is_(True),
            User.is_service_account.is_(False),
        )
    )


def _group_admins(
    rows: Any, path: list[uuid.UUID], team_id: uuid.UUID
) -> list[uuid.UUID]:
    roles: dict[uuid.UUID, dict[uuid.UUID, str]] = {}
    for user_id, group_id, role in rows:
        roles.setdefault(user_id, {})[group_id] = role
    return [
        user_id
        for user_id, direct in roles.items()
        if effective_role_at(direct, path, team_id) == "group_admin"
    ]


async def _admins(session: AsyncSession, team_id: uuid.UUID) -> list[uuid.UUID]:
    """People whose role at the project's group is team admin. The nearest
    membership decides, so a demotion in the group overrides a parent's role."""
    path = await group_inheritance.ancestors(session, team_id)
    rows = await session.execute(_memberships_statement(team_id, path))
    return _group_admins(rows, path, team_id)


def admins_sync(session: Session, team_id: uuid.UUID) -> list[uuid.UUID]:
    """:func:`_admins` on a sync session, for the workers."""
    path = group_inheritance.ancestors_sync(session, team_id)
    rows = session.execute(_memberships_statement(team_id, path))
    return _group_admins(rows, path, team_id)


async def _told(
    session: AsyncSession,
    user_id: uuid.UUID,
    message_key: str,
    target_id: uuid.UUID,
    *,
    check_type: str,
    since: datetime | None = None,
) -> bool:
    query = select(Notification.id).where(
        Notification.user_id == user_id,
        Notification.target_id == target_id,
        Notification.message_key == message_key,
        Notification.params["check_type"].astext == check_type,
    )
    if since is not None:
        query = query.where(Notification.created_at >= since)
    return (await session.execute(query.limit(1))).first() is not None


async def _problems(
    session: AsyncSession,
    designation: ProjectSecurityCheckBaselineKey,
    key: APIKey,
    project: Project,
    now: datetime,
) -> list[tuple[str, str, str, dict[str, Any]]]:
    """``(message_key, title, body, params)`` for one active designation."""
    where = f"{designation.check_type} baseline key '{key.name}' of {project.name}"
    names: dict[str, Any] = {
        "project_name": project.name,
        "key_name": key.name,
        "check_type": designation.check_type,
    }
    found: list[tuple[str, str, str, dict[str, Any]]] = []
    if not await key_meets_baseline_conditions(session, key, project):
        found.append(
            (
                KEY_INVALID,
                f"Baseline upload key no longer valid: {project.name}",
                f"The {where} no longer counts. Uploads with it are not baseline "
                "evidence until another key is designated.",
                names,
            )
        )
    elif key.expires_at is not None and key.expires_at <= now + timedelta(days=EXPIRY_WARN_DAYS):
        expires_on = key.expires_at.date().isoformat()
        found.append(
            (
                KEY_EXPIRING,
                f"Baseline upload key expires soon: {project.name}",
                f"The {where} expires on {expires_on}. Issue and designate a new key.",
                {**names, "expires_on": expires_on},
            )
        )
    issuer = (
        await session.get(User, key.created_by_user_id)
        if key.created_by_user_id is not None
        else None
    )
    if (
        issuer is not None
        and issuer.is_service_account
        and issuer.is_active
        and await steward_gap(session, issuer) is not None
    ):
        found.append(
            (
                ACCOUNT_UNOWNED,
                f"Baseline key's service account has no steward: {project.name}",
                f"The {where} belongs to a service account nobody is answerable "
                "for, so it cannot be replaced. Assign a steward.",
                names,
            )
        )
    return found


async def _key_alerts(session: AsyncSession, now: datetime) -> list[Alert]:
    designation = ProjectSecurityCheckBaselineKey
    rows = (
        await session.execute(
            select(designation, APIKey, Project)
            .join(APIKey, APIKey.id == designation.api_key_id)
            .join(Project, Project.id == designation.project_id)
            .where(designation.revoked_at.is_(None), Project.archived_at.is_(None))
            .order_by(designation.designated_at, designation.id)
        )
    ).all()
    alerts: list[Alert] = []
    for row, key, project in rows:
        found = await _problems(session, row, key, project, now)
        if not found:
            continue
        for user_id in await _admins(session, project.team_id):
            for message_key, title, body, params in found:
                if await _told(session, user_id, message_key, row.id, check_type=row.check_type):
                    continue
                alerts.append(
                    Alert(
                        user_id=user_id,
                        message_key=message_key,
                        project_id=project.id,
                        target_table="project_security_check_baseline_keys",
                        target_id=row.id,
                        title=title,
                        body=body,
                        params=params,
                    )
                )
    return alerts


async def _target_alerts(session: AsyncSession, now: datetime) -> list[Alert]:
    counts = (await session.execute(unit_counts_statement(now))).all()
    since = now - timedelta(days=NEW_UNITS_WINDOW_DAYS)
    alerts: list[Alert] = []
    for project_id, check_type, active, new in counts:
        if not unit_warnings(active, new):
            continue
        project = await session.get(Project, project_id)
        if project is None or project.archived_at is not None:
            continue
        params = {
            "project_name": project.name,
            "check_type": check_type,
            "active": int(active),
            "new": int(new),
        }
        for user_id in await _admins(session, project.team_id):
            if await _told(
                session, user_id, MANY_TARGETS, project_id, check_type=check_type, since=since
            ):
                continue
            alerts.append(
                Alert(
                    user_id=user_id,
                    message_key=MANY_TARGETS,
                    project_id=project_id,
                    target_table="projects",
                    target_id=project_id,
                    title=f"Check scan_target of {check_type} uploads: {project.name}",
                    body=(
                        f"{check_type} of {project.name} has {active} active targets, {new} "
                        "of them new in the last seven days. A scan_target that changes "
                        "between runs keeps results from being compared."
                    ),
                    params=params,
                )
            )
    return alerts


def _alerted_recently(now: datetime) -> Any:
    """An open hold of the same pair was reported within the re-alert window."""
    other = aliased(SecurityFindingHold)
    hold = SecurityFindingHold
    return exists().where(
        other.project_id == hold.project_id,
        other.check_type == hold.check_type,
        other.status == "open",
        other.last_alerted_at > now - timedelta(days=HOLD_REALERT_DAYS),
    )


async def _hold_alerts(session: AsyncSession, now: datetime) -> list[Alert]:
    """One alert per admin per ``(project_id, check_type)`` with open holds.

    R15, per pair: a pair is reported when none of its open holds was
    reported in the last :data:`HOLD_REALERT_DAYS` days, so a hold opened in
    between joins the next report instead of making its own. Counted over
    the held targets whose finding has a state (R14).
    """
    hold = SecurityFindingHold
    target = SecurityFindingTarget
    finding = SecurityFinding
    rows = (
        await session.execute(
            select(
                hold.project_id,
                hold.check_type,
                func.count(distinct(hold.id)),
                func.count(distinct(target.finding_id)),
            )
            .join(target, and_(target.hold_id == hold.id, target.state == "held"))
            .join(
                finding,
                and_(
                    finding.id == target.finding_id,
                    finding.status.is_not(None),
                    ~portal_observation_condition(hold.project_id, hold.check_type),
                ),
            )
            .join(Project, Project.id == hold.project_id)
            .join(SecurityCheckUnit, SecurityCheckUnit.id == hold.unit_id)
            .where(
                hold.status == "open",
                Project.archived_at.is_(None),
                ~_alerted_recently(now),
                # Unit 2b-11: a hold of the secondary source is not released
                # here, so nobody is asked to look at it.
                ~hold_secondary_condition(
                    hold.project_id, hold.check_type, SecurityCheckUnit.tool_family
                ),
                # R14: a finding of the secondary source keeps the state it
                # had before the switch (2a-13), so the status alone does not
                # leave it out. By the row (unit 2b-11): on a pair the
                # portal's own scan judges, the portal's rows are reported.
                ~row_secondary_condition(hold.project_id, hold.check_type),
            )
            .group_by(hold.project_id, hold.check_type)
            .order_by(hold.project_id, hold.check_type)
        )
    ).all()
    alerts: list[Alert] = []
    for project_id, check_type, hold_count, finding_count in rows:
        project = await session.get(Project, project_id)
        if project is None:  # pragma: no cover - joined above
            continue
        params = {
            "project_name": project.name,
            "check_type": check_type,
            "hold_count": int(hold_count),
            "finding_count": int(finding_count),
        }
        for user_id in await _admins(session, project.team_id):
            alerts.append(
                Alert(
                    user_id=user_id,
                    message_key=FINDINGS_HELD,
                    project_id=project.id,
                    target_table="projects",
                    target_id=project.id,
                    title=f"Findings held for review: {project.name}",
                    body=(
                        f"{check_type} of {project.name}: {hold_count} open holds, "
                        f"{finding_count} findings that runs would have resolved. "
                        "A Team Admin decides whether they are fixed."
                    ),
                    params=params,
                )
            )
    return alerts


def mark_holds_alerted(
    session: Session, pairs: Sequence[tuple[uuid.UUID, str]], now: datetime
) -> int:
    """Record that the pairs' open holds were reported (R15): every open hold
    of each pair, so the next report waits the full window. The caller
    commits.

    The same due condition as the query, so two passes that overlap record
    one alert time.
    """
    hold = SecurityFindingHold
    marked = 0
    for project_id, check_type in sorted(set(pairs)):
        result = session.execute(
            update(hold)
            .where(
                hold.project_id == project_id,
                hold.check_type == check_type,
                hold.status == "open",
                ~_alerted_recently(now),
            )
            .values(last_alerted_at=now),
            execution_options={"synchronize_session": False},
        )
        marked += int(result.rowcount)
    return marked


async def due_alerts(session: AsyncSession, now: datetime) -> list[Alert]:
    alerts = [*await _key_alerts(session, now), *await _target_alerts(session, now)]
    if security_finding_states_enabled():
        alerts.extend(await _hold_alerts(session, now))
    return alerts


__all__ = [
    "ACCOUNT_UNOWNED",
    "EXCEPTION_EXPIRED",
    "EXPIRY_WARN_DAYS",
    "FINDINGS_HELD",
    "HOLD_REALERT_DAYS",
    "KEY_EXPIRING",
    "KEY_INVALID",
    "KIND",
    "MANY_TARGETS",
    "MESSAGE_KEYS",
    "SLA_BREACH",
    "Alert",
    "admins_sync",
    "due_alerts",
    "mark_holds_alerted",
]
