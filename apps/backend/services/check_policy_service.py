# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Writing per-gate policy rows, and the organization's change settings (4-05a).

``security_check_policies`` (unit 4-04) holds one row per gate for an
organization (``group_id`` NULL) and for groups in it. This module reads
them with their effective values and writes them, deciding for each write
whether it applies at once or waits for a second person (D4-6).

Who writes. A group row: an administrator of that group, cascade-aware, so
an administrator of a group above it too, or a super admin
(:func:`services.approval_core.decider_role`, the same test the deciders of
the resulting request pass). The organization row and the organization's
settings: a super admin. Answer order (hardening rule 1): 404 when the caller
cannot see the group or organization (or it does not exist), 403 when they
see it but may not write it, then the state (404 ``not_set`` for deleting a
row that is not there, 409 for a request already open on the same row or
for change requests switched off).

Loosening. A write loosens when, for any group of the organization, any field
of the policy a project in that group resolves to is weaker after the write
than before (``policy_strictness.loosens``), the fold being the resolver's own
(:func:`services.security_check_policy.fold_check_policy`). Every group is
compared, not only the groups that hold projects now: a group with no project
yet would otherwise take an unapproved loosening and hand it to the first
project created there. An archived project counts like any other: it can be
restored, and what was decided here then applies to it. With
``GROUP_CASCADE_ENABLED`` off a group's chain is the group alone, so a group
row then affects that group only; the comparison uses the same chains the
resolver uses. An organization row also loosens when
its floor (the row's value, or the built-in default where it decides nothing)
goes down, whatever the groups resolve to, which is the "below the built-in
default" case of 4-04: an organization with no groups yet must not take an
unapproved loosening either.

What a write does, by ``organizations.policy_change_approval``:

* ``off``: applies it.
* ``loosening_only``: applies a write that does not loosen, and opens a
  change request for one that does (nothing applied).
* ``all``: opens a change request for every write.

A request needs ``CHANGE_REQUESTS_ENABLED``. With the switch off, a write that
would need a request is refused (409 ``change_requests_disabled``) rather
than applied: a setting that asks for approval is not bypassed by a switch.

Settings. ``policy_change_approval`` and ``gate_policy_floor`` are written
by a super admin through the same rule: lowering ``policy_change_approval``
or turning ``gate_policy_floor`` off is a loosening (``org_setting``, decided
by another super admin). The rule reads the setting as it is before the
write, so the setting that would be lowered is the one that decides.

Revision. Every applied write (direct or through an approval) raises
``organizations.policy_revision`` by one in its transaction. A direct write
takes the organization row ``FOR UPDATE`` first, which serializes it with
every other policy write and decision of the organization, reads the revision
under that lock and hands it to :func:`change_request_service.create_request`
as the revision the change was computed against.

Appliers. Importing this module registers ``check_policy`` and
``org_setting`` with the change request registry. Applying makes the same
row write as a direct write, after the decision path has locked the
organization and compared the revision; the applier compares it again and
refuses a malformed payload (409 ``apply_unavailable``) rather than guess.

Every write goes through the ORM so the audit listener records it, with the
row's group bound first (``bind_audit_team``). The per-gate checks
(``services.gate_checks``) read these rows, so an applied write can change a
verdict.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, NamedTuple

import structlog
from sqlalchemy import func, or_, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.audit import bind_audit_team
from core.authz import can_access_group, super_admin_reaches
from core.config import (
    block_priority_enabled,
    change_requests_enabled,
    check_policies_write_enabled,
    gate_reflects_exceptions_for_all,
    group_cascade_enabled,
)
from core.security import CurrentUser
from models import (
    Organization,
    Project,
    ProjectSecurityCheckBaselineKey,
    ProjectSecurityCheckSetting,
    SecurityCheckPolicy,
    Team,
)
from models.auth import POLICY_CHANGE_APPROVAL_VALUES
from models.change_request import ChangeRequest
from models.security_check_vocab import (
    CHECK_POLICY_BLOCK_PRIORITY_VALUES,
    CHECK_POLICY_BLOCK_SEVERITY_VALUES,
    CHECK_POLICY_ENFORCEMENT_MODE_VALUES,
    CHECK_POLICY_MISSING_RUN_MODE_VALUES,
    CHECK_TYPE_VALUES,
)
from services import approval_core
from services import change_request_service as crs
from services.group_inheritance import inherited_path
from services.policy_strictness import ORGANIZATION_SETTING_FIELDS, loosens
from services.security_check_policy import (
    BUILT_IN_DEFAULTS,
    CHECK_POLICY_FIELDS,
    ResolvedCheckPolicy,
    fold_check_policy,
    resolve_check_policies,
)

#: The enforcement mode that blocks (unit 4-05b exemption rule).
BLOCK = "block"

log = structlog.get_logger("check_policies")

#: Longest wait for the organization's lock in an API call.
LOCK_TIMEOUT_SECONDS = 10

#: Loosened (group, field) entries a write reports and stores in a request's
#: payload; the counts are always complete.
LOOSENED_LIST_LIMIT = 100

#: The domain of each policy column, as the 0121 CHECKs hold it.
FIELD_VALUES: Mapping[str, tuple[str, ...]] = {
    "block_severity": CHECK_POLICY_BLOCK_SEVERITY_VALUES,
    "enforcement_mode": CHECK_POLICY_ENFORCEMENT_MODE_VALUES,
    "missing_run_mode": CHECK_POLICY_MISSING_RUN_MODE_VALUES,
    "block_priority": CHECK_POLICY_BLOCK_PRIORITY_VALUES,
}

_BUSY_MESSAGE = "another policy change holds the organization; try again"

APPLIED = "applied"
REQUESTED = "requested"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class CheckPolicyError(Exception):
    """A refusal, with the HTTP status and the stable token the API reports."""

    status_code = 409
    reason = "conflict"


class CheckPolicyNotFound(CheckPolicyError):
    status_code = 404
    reason = "not_found"


class CheckPolicyNotSet(CheckPolicyError):
    """The scope is visible and writable but has no row for this gate."""

    status_code = 404
    reason = "not_set"


class CheckPolicyForbidden(CheckPolicyError):
    status_code = 403
    reason = "not_group_admin"


class CheckPolicyNotSuperAdmin(CheckPolicyError):
    status_code = 403
    reason = "not_super_admin"


class CheckPolicyRequestsDisabled(CheckPolicyError):
    reason = "change_requests_disabled"


class CheckPolicyInvalid(CheckPolicyError):
    status_code = 422
    reason = "invalid"


class CheckPolicyBusy(CheckPolicyError):
    status_code = 503
    reason = "busy"


# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RowValues:
    """The policy columns of one row; None is "inherit"."""

    block_severity: str | None = None
    enforcement_mode: str | None = None
    missing_run_mode: str | None = None
    block_priority: str | None = None

    @classmethod
    def of(cls, row: Any) -> RowValues:
        return cls(**{name: getattr(row, name) for name in CHECK_POLICY_FIELDS})

    def as_dict(self) -> dict[str, str | None]:
        return {name: getattr(self, name) for name in CHECK_POLICY_FIELDS}

    def payload(self) -> dict[str, str | None]:
        """The row as a change request stores it. ``block_priority`` (unit
        4-23) is left out while None, so a request made without a priority
        threshold reads as it did before the column existed; applying reads
        a missing key as None (:func:`validate_values`).

        A value the row holds is in the payload while
        ``BLOCK_PRIORITY_ENABLED`` is off too, on purpose: approval writes
        the payload whole, so a request without it would clear a value that
        neither the requester nor the approver saw."""
        values = self.as_dict()
        if values["block_priority"] is None:
            del values["block_priority"]
        return values


def validate_values(values: Mapping[str, Any]) -> RowValues:
    """``values`` as a row, or :class:`CheckPolicyInvalid` for a key or value
    outside the columns' domains."""
    unknown = set(values) - set(CHECK_POLICY_FIELDS)
    if unknown:
        raise CheckPolicyInvalid(f"unknown policy fields {sorted(unknown)}")
    for name, value in values.items():
        if value is not None and value not in FIELD_VALUES[name]:
            raise CheckPolicyInvalid(f"{value!r} is not a value of {name}")
    return RowValues(**{name: values.get(name) for name in CHECK_POLICY_FIELDS})


def _check_type(check_type: str) -> str:
    if check_type not in CHECK_TYPE_VALUES:
        raise CheckPolicyInvalid(f"unknown check_type {check_type!r}")
    return check_type


# ---------------------------------------------------------------------------
# Loosening
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FieldLoosening:
    """One field that resolves weaker after a write. ``group_id`` None is the
    organization's floor itself."""

    group_id: uuid.UUID | None
    field: str
    before: object
    after: object
    #: True when the effective value does not change today (a floor or the
    #: built-in default hides it) but the group's own value loosens, so a later
    #: change of the floor would bring it into force unapproved.
    hidden: bool = False
    #: The project, for a change that belongs to one project (unit 4-05b: a
    #: not-applicable declaration or a baseline key).
    project_id: uuid.UUID | None = None
    #: That project is archived: the change reaches it when it is restored.
    project_archived: bool = False


class UnapprovedExemption(NamedTuple):
    """A project with a not applicable declaration or an active baseline
    designation no change request approved."""

    project_id: uuid.UUID
    archived: bool = False


@dataclass(frozen=True)
class Judgment:
    """What a write would do to the policies its organization resolves to."""

    classification: str
    loosened: tuple[FieldLoosening, ...] = ()
    loosened_count: int = 0
    affected_project_count: int = 0
    loosened_project_count: int = 0
    #: Groups whose effective value, or whose own (unfloored) group value,
    #: changes in any field. Writing and deciding need authority over each.
    changed_groups: tuple[uuid.UUID, ...] = ()
    #: For a write that turns ``gate_reflects_exceptions`` on: the projects
    #: whose gate goes from fail to pass with it, None when not worked out.
    turns_exceptions_on: bool = False
    gate_passing_project_count: int | None = None

    @property
    def is_loosening(self) -> bool:
        return self.classification == "loosening"

    def payload(self) -> dict[str, Any]:
        passing = {"gate_passing_project_count": self.gate_passing_project_count}
        return {
            **(passing if self.turns_exceptions_on else {}),
            "loosened": [_loosened_entry(item) for item in self.loosened],
            "loosened_count": self.loosened_count,
            "affected_project_count": self.affected_project_count,
            "loosened_project_count": self.loosened_project_count,
        }


def _loosened_entry(item: FieldLoosening) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "group_id": str(item.group_id) if item.group_id else None,
        "field": item.field,
        "before": item.before,
        "after": item.after,
        "hidden": item.hidden,
    }
    if item.project_id is not None:
        entry["project_id"] = str(item.project_id)
    if item.project_archived:
        entry["project_archived"] = True
    return entry


def _chain(group_id: uuid.UUID, stored_path: Sequence[uuid.UUID] | None) -> tuple[uuid.UUID, ...]:
    # As ``security_check_policy._chain``: nearest first, the group alone with
    # the cascade off.
    return (group_id, *reversed(inherited_path(stored_path)))


def judge(
    check_type: str,
    groups: Sequence[tuple[uuid.UUID, Sequence[uuid.UUID] | None]],
    projects_by_group: Mapping[uuid.UUID, int],
    before: Mapping[uuid.UUID | None, RowValues],
    after: Mapping[uuid.UUID | None, RowValues],
    *,
    target_group_id: uuid.UUID | None,
    unapproved_exemptions: Mapping[uuid.UUID, Sequence[UnapprovedExemption]] | None = None,
) -> Judgment:
    """Compare the effective policy of every group before and after. Pure.

    ``groups`` is every group of the organization with its stored ``path``;
    ``before`` and ``after`` map a group id (None for the organization) to its
    row for ``check_type``. A group is affected when its chain contains
    ``target_group_id``, or always for an organization write.

    ``unapproved_exemptions`` (unit 4-05b, PR #842 review M-1): per group, the
    projects with a not applicable declaration or an active baseline
    designation on ``check_type`` that no change request approved. A write
    that makes such a group's gate block counts as loosening for each of
    them, like a hidden loosening: the exemption was made directly because
    the gate did not block then, and would otherwise neutralise the new
    block without anybody approving it.
    """
    loosened: list[FieldLoosening] = []
    changed: list[uuid.UUID] = []
    affected_projects = 0
    loosened_projects = 0
    org_before, org_after = before.get(None), after.get(None)
    groups_before, groups_after = _group_rows(before), _group_rows(after)
    for group_id, path in groups:
        chain = _chain(group_id, path)
        if target_group_id is not None and target_group_id not in chain:
            continue
        projects = projects_by_group.get(group_id, 0)
        affected_projects += projects
        old = fold_check_policy(check_type, chain, groups_before, org_before)
        new = fold_check_policy(check_type, chain, groups_after, org_after)
        group_loosened = False
        group_changed = False
        for name in CHECK_POLICY_FIELDS:
            was, now = getattr(old, name), getattr(new, name)
            own_was = _group_value(chain, groups_before, name)
            own_now = _group_value(chain, groups_after, name)
            if was != now or own_was != own_now:
                group_changed = True
            if loosens(name, was, now):
                group_loosened = True
                loosened.append(FieldLoosening(group_id, name, was, now))
            elif _own_value_loosens(name, own_was, own_now):
                # Hidden today by the floor; still a loosening (see FieldLoosening).
                group_loosened = True
                loosened.append(FieldLoosening(group_id, name, own_was, own_now, hidden=True))
        exempt = (unapproved_exemptions or {}).get(group_id, ())
        made_blocking = old.enforcement_mode != BLOCK and new.enforcement_mode == BLOCK
        if made_blocking:
            for exemption in exempt:
                loosened.append(
                    FieldLoosening(
                        group_id,
                        "enforcement_mode",
                        old.enforcement_mode,
                        new.enforcement_mode,
                        project_id=exemption.project_id,
                        project_archived=exemption.archived,
                    )
                )
        if group_changed:
            changed.append(group_id)
        if group_loosened:
            loosened_projects += projects
        elif made_blocking:
            loosened_projects += len(exempt)
    if target_group_id is None:
        defaults = BUILT_IN_DEFAULTS[check_type]
        for name in CHECK_POLICY_FIELDS:
            was = _floor(org_before, name, defaults)
            now = _floor(org_after, name, defaults)
            if loosens(name, was, now):
                loosened.append(FieldLoosening(None, name, was, now))
    return Judgment(
        classification="loosening" if loosened else "other",
        loosened=tuple(loosened[:LOOSENED_LIST_LIMIT]),
        loosened_count=len(loosened),
        affected_project_count=affected_projects,
        loosened_project_count=loosened_projects,
        changed_groups=tuple(changed),
    )


def _group_value(
    chain: Sequence[uuid.UUID], rows: Mapping[uuid.UUID, RowValues], name: str
) -> object:
    """The nearest group value along ``chain``, without the floor; None when
    no group decides the field."""
    for group_id in chain:
        row = rows.get(group_id)
        value = getattr(row, name) if row is not None else None
        if value is not None:
            return value
    return None


def _own_value_loosens(name: str, before: object, after: object) -> bool:
    """``loosens`` on group values, where None (no group decides it) is the
    loosest: the floor it falls back to can itself be lowered later."""
    if before is None:
        return False
    if after is None:
        return True
    return loosens(name, before, after)


def _group_rows(rows: Mapping[uuid.UUID | None, RowValues]) -> dict[uuid.UUID, RowValues]:
    return {group_id: row for group_id, row in rows.items() if group_id is not None}


def _floor(row: RowValues | None, name: str, defaults: Any) -> object:
    value = getattr(row, name) if row is not None else None
    return value if value is not None else getattr(defaults, name)


def any_priority_threshold(session: Session, check_type: str) -> bool:
    """Whether any row of the gate sets ``block_priority`` (unit 4-23): with
    none, a moved finding priority moves no gate."""
    row = session.execute(
        select(SecurityCheckPolicy.id)
        .where(
            SecurityCheckPolicy.check_type == check_type,
            SecurityCheckPolicy.block_priority.is_not(None),
        )
        .limit(1)
    )
    return row.first() is not None


async def _organization_groups(
    session: AsyncSession, organization_id: uuid.UUID
) -> list[tuple[uuid.UUID, Sequence[uuid.UUID] | None]]:
    # In creation order: the judgment's ``loosened`` list follows this order and
    # is cut at LOOSENED_LIST_LIMIT, so without one what it shows would vary.
    rows = await session.execute(
        select(Team.id, Team.path)
        .where(Team.organization_id == organization_id)
        .order_by(Team.created_at, Team.id)
    )
    return [(row.id, row.path) for row in rows]


async def _projects_by_group(
    session: AsyncSession, organization_id: uuid.UUID
) -> dict[uuid.UUID, int]:
    # Archived projects too, so no count is lower than the projects listed.
    rows = await session.execute(
        select(Project.team_id, func.count())
        .join(Team, Team.id == Project.team_id)
        .where(Team.organization_id == organization_id)
        .group_by(Project.team_id)
    )
    return {group_id: count for group_id, count in rows.tuples()}


async def _rows(
    session: AsyncSession, organization_id: uuid.UUID, check_type: str
) -> dict[uuid.UUID | None, RowValues]:
    # Plain columns, not entities, for the reason the resolver gives: an
    # entity already in the identity map would answer with old values.
    rows = await session.execute(
        select(
            SecurityCheckPolicy.group_id,
            *(getattr(SecurityCheckPolicy, name) for name in CHECK_POLICY_FIELDS),
        ).where(
            SecurityCheckPolicy.organization_id == organization_id,
            SecurityCheckPolicy.check_type == check_type,
        )
    )
    return {row.group_id: RowValues.of(row) for row in rows}


async def judge_write(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    group_id: uuid.UUID | None,
    check_type: str,
    values: RowValues | None,
    with_exemptions: bool = False,
) -> tuple[Judgment, RowValues | None]:
    """The judgment of writing ``values`` (None: deleting) to the row of
    ``group_id`` (None: the organization), and the row before.

    ``with_exemptions``: also count the unapproved exemptions a write that
    makes a gate block would neutralise (see :func:`judge`). Off under
    ``off``, so that setting answers as before unit 4-05b."""
    before = await _rows(session, organization_id, check_type)
    after = dict(before)
    if values is None:
        after.pop(group_id, None)
    else:
        after[group_id] = values
    groups = await _organization_groups(session, organization_id)
    projects = await _projects_by_group(session, organization_id)
    exemptions = (
        await unapproved_exemptions(session, organization_id, check_type)
        if with_exemptions
        else None
    )
    judgment = judge(
        check_type,
        groups,
        projects,
        before,
        after,
        target_group_id=group_id,
        unapproved_exemptions=exemptions,
    )
    return judgment, before.get(group_id)


async def unapproved_exemptions(
    session: AsyncSession, organization_id: uuid.UUID, check_type: str
) -> dict[uuid.UUID, list[UnapprovedExemption]]:
    """Per group, the projects of the organization with a not applicable
    declaration or an active baseline designation on ``check_type`` that no
    change request approved (``change_request_id`` is NULL, migration 0125).

    Archived projects are included and marked: restoring one brings its
    exemption back, on the gate as the write judged here left it."""
    declared = select(ProjectSecurityCheckSetting.project_id).where(
        ProjectSecurityCheckSetting.check_type == check_type,
        ProjectSecurityCheckSetting.not_applicable.is_(True),
        ProjectSecurityCheckSetting.change_request_id.is_(None),
    )
    designated = select(ProjectSecurityCheckBaselineKey.project_id).where(
        ProjectSecurityCheckBaselineKey.check_type == check_type,
        ProjectSecurityCheckBaselineKey.revoked_at.is_(None),
        ProjectSecurityCheckBaselineKey.change_request_id.is_(None),
    )
    rows = await session.execute(
        select(Project.team_id, Project.id, Project.archived_at.is_not(None))
        .join(Team, Team.id == Project.team_id)
        .where(
            Team.organization_id == organization_id,
            or_(Project.id.in_(declared), Project.id.in_(designated)),
        )
        .order_by(Project.id)
    )
    found: dict[uuid.UUID, list[UnapprovedExemption]] = {}
    for group_id, project_id, archived in rows.tuples():
        found.setdefault(group_id, []).append(UnapprovedExemption(project_id, archived))
    return found


# ---------------------------------------------------------------------------
# Access
# ---------------------------------------------------------------------------


async def _group_organization(
    session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID
) -> uuid.UUID:
    """The group's organization; 404 when it does not exist or is hidden."""
    organization_id = (
        await session.execute(select(Team.organization_id).where(Team.id == group_id))
    ).scalar_one_or_none()
    if organization_id is None or not await can_access_group(session, actor, group_id):
        raise CheckPolicyNotFound(f"group {group_id} not found")
    return organization_id


async def _authorize_group_admin(
    session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID
) -> None:
    await approval_core.decider_role(
        session,
        actor,
        group_id,
        refuse=lambda: CheckPolicyForbidden(
            "only an administrator of the group writes its check policy"
        ),
    )


async def _see_organization(
    session: AsyncSession, actor: CurrentUser, organization_id: uuid.UUID
) -> None:
    """404 unless the organization exists and the caller is a super admin who
    reaches it or a member of one of its groups."""
    exists = (
        await session.execute(select(Organization.id).where(Organization.id == organization_id))
    ).scalar_one_or_none()
    missing = CheckPolicyNotFound(f"organization {organization_id} not found")
    if exists is None:
        raise missing
    if await super_admin_reaches(session, actor, None):
        return
    if not actor.team_ids:
        raise missing
    member = (
        await session.execute(
            select(Team.id)
            .where(Team.organization_id == organization_id, Team.id.in_(actor.team_ids))
            .limit(1)
        )
    ).scalar_one_or_none()
    if member is None:
        raise missing


async def _authorize_super_admin(session: AsyncSession, actor: CurrentUser) -> None:
    if not await super_admin_reaches(session, actor, None):
        raise CheckPolicyNotSuperAdmin("only a super admin writes organization policy")


async def _administers(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> bool:
    """Whether ``actor`` administers ``group_id`` now: the nearest membership
    on its path, read from the database, or a super admin's reach."""
    from services.group_role import is_group_admin
    from services.security_check_access import effective_project_role

    role = await effective_project_role(session, actor, group_id)
    return role is not None and is_group_admin(actor, group_id, role=role)


async def _administers_every(
    session: AsyncSession, actor: CurrentUser, group_ids: Sequence[uuid.UUID]
) -> bool:
    """Whether ``actor`` administers every group in ``group_ids``. A parent's
    administrator who is a direct viewer of a child does not administer the
    child (nearest membership first), so a parent write that changes the
    child is not theirs alone to make."""
    for group_id in group_ids:
        if not await _administers(session, actor, group_id):
            return False
    return True


async def _reauthorize_under_lock(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    group_id: uuid.UUID | None,
) -> CurrentUser:
    """Visibility and authority again, read under the organization's lock: a
    group moved, a membership revoked or a super admin demoted while the
    write waited is answered as it is now (404 hidden, 403 not an
    administrator). Returns the principal as the database has it now, for
    the checks that follow under the same lock."""
    missing = CheckPolicyNotFound(
        f"group {group_id} not found"
        if group_id is not None
        else f"organization {organization_id} not found"
    )
    fresh = await crs.principal_of(session, actor.id)
    if fresh is None:
        raise missing
    if group_id is None:
        await _see_organization(session, fresh, organization_id)
        await _authorize_super_admin(session, fresh)
        return fresh
    from services.security_check_access import effective_project_role

    still_here = (
        await session.execute(
            select(Team.organization_id).where(
                Team.id == group_id, Team.organization_id == organization_id
            )
        )
    ).scalar_one_or_none()
    if still_here is None:
        raise missing
    if await effective_project_role(session, fresh, group_id) is None:
        raise missing
    if not await _administers(session, fresh, group_id):
        raise CheckPolicyForbidden("only an administrator of the group writes its check policy")
    return fresh


# ---------------------------------------------------------------------------
# Row write (direct and applied)
# ---------------------------------------------------------------------------


async def _lock_organization(session: AsyncSession, organization_id: uuid.UUID) -> Organization:
    await session.execute(
        select(func.set_config("lock_timeout", f"{LOCK_TIMEOUT_SECONDS * 1000}ms", True))
    )
    organization: Organization = (
        await session.execute(
            select(Organization)
            .where(Organization.id == organization_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    return organization


async def _write_row(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    group_id: uuid.UUID | None,
    check_type: str,
    values: RowValues | None,
    created_by_user_id: uuid.UUID | None,
) -> SecurityCheckPolicy | None:
    """Upsert (or with ``values`` None delete) one row through the ORM.

    The caller holds the organization's lock, which every writer of the
    table takes first, so the read and the write cannot interleave with
    another writer's. Does not commit.
    """
    if group_id is not None:
        bind_audit_team(group_id)
    group_clause = (
        SecurityCheckPolicy.group_id == group_id
        if group_id is not None
        else SecurityCheckPolicy.group_id.is_(None)
    )
    existing = (
        await session.execute(
            select(SecurityCheckPolicy)
            .where(
                SecurityCheckPolicy.organization_id == organization_id,
                SecurityCheckPolicy.check_type == check_type,
                group_clause,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if values is None:
        if existing is not None:
            await session.delete(existing)
            await session.flush()
        return None
    if existing is None:
        existing = SecurityCheckPolicy(
            organization_id=organization_id,
            group_id=group_id,
            check_type=check_type,
            created_by_user_id=created_by_user_id,
        )
        session.add(existing)
    for name, value in values.as_dict().items():
        setattr(existing, name, value)
    await session.flush()
    return existing


async def _keep_block_priority(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    group_id: uuid.UUID | None,
    check_type: str,
    values: RowValues | None,
) -> RowValues | None:
    """``values`` with the row's stored ``block_priority`` (unit 4-23).

    With ``BLOCK_PRIORITY_ENABLED`` off the API refuses the field and every
    answer leaves it out, so a caller can neither send nor see it; a write
    must not clear a value set while the switch was on (that would be a
    loosening nobody asked for). A delete (``values`` None) of a row that
    holds one therefore becomes a write that clears the visible fields and
    keeps the row; with the switch on again a delete removes it, as the
    loosening it is. The caller holds the organization's lock."""
    group_clause = (
        SecurityCheckPolicy.group_id == group_id
        if group_id is not None
        else SecurityCheckPolicy.group_id.is_(None)
    )
    stored = (
        await session.execute(
            select(SecurityCheckPolicy.block_priority).where(
                SecurityCheckPolicy.organization_id == organization_id,
                SecurityCheckPolicy.check_type == check_type,
                group_clause,
            )
        )
    ).scalar_one_or_none()
    if values is None:
        return RowValues(block_priority=stored) if stored is not None else None
    return replace(values, block_priority=stored)


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


@dataclass
class WriteResult:
    """What a write did: applied (with the row, or None for a delete or a
    settings write) or a request opened (with its id)."""

    outcome: str
    judgment: Judgment
    policy_revision: int
    policy: SecurityCheckPolicy | None = None
    change_request: ChangeRequest | None = None
    settings: dict[str, Any] | None = None


def _needs_request(mode: str, loosening: bool) -> bool:
    if mode == "all":
        return True
    if mode == "loosening_only":
        return loosening
    if mode == "off":
        return False
    # A value the CHECK would not admit: ask rather than apply.
    return True


def _refuse_unless_requests_enabled() -> None:
    if not change_requests_enabled():
        raise CheckPolicyRequestsDisabled(
            "this change needs a second person's approval, and change requests are "
            "switched off on this deployment. Nothing changed. Ask the operator to set "
            "CHANGE_REQUESTS_ENABLED=true (Helm env.changeRequests) and restart the "
            "portal, then make the change again. To lower the approval setting itself, "
            "CHECK_POLICIES_WRITE_ENABLED=true (Helm env.checkPoliciesWrite) has to be "
            "on as well"
        )


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


async def write_group_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    group_id: uuid.UUID,
    check_type: str,
    values: Mapping[str, Any] | None,
    justification: str | None = None,
) -> WriteResult:
    """Write (``values``) or delete (None) a group's row for one gate."""
    _check_type(check_type)
    organization_id = await _group_organization(session, actor, group_id)
    await _authorize_group_admin(session, actor, group_id)
    row_values = validate_values(values) if values is not None else None
    return await _write_policy(
        session,
        actor,
        organization_id=organization_id,
        group_id=group_id,
        check_type=check_type,
        values=row_values,
        justification=justification,
    )


async def write_organization_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    check_type: str,
    values: Mapping[str, Any] | None,
    justification: str | None = None,
) -> WriteResult:
    """Write (``values``) or delete (None) the organization's row for one gate."""
    _check_type(check_type)
    await _see_organization(session, actor, organization_id)
    await _authorize_super_admin(session, actor)
    row_values = validate_values(values) if values is not None else None
    return await _write_policy(
        session,
        actor,
        organization_id=organization_id,
        group_id=None,
        check_type=check_type,
        values=row_values,
        justification=justification,
    )


async def _write_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    group_id: uuid.UUID | None,
    check_type: str,
    values: RowValues | None,
    justification: str | None,
) -> WriteResult:
    if group_id is not None:
        bind_audit_team(group_id)
    try:
        organization = await _lock_organization(session, organization_id)
        fresh = await _reauthorize_under_lock(
            session, actor, organization_id=organization_id, group_id=group_id
        )
        revision = organization.policy_revision
        deletes = values is None
        if not block_priority_enabled():
            values = await _keep_block_priority(
                session,
                organization_id=organization_id,
                group_id=group_id,
                check_type=check_type,
                values=values,
            )
        judgment, previous = await judge_write(
            session,
            organization_id=organization_id,
            group_id=group_id,
            check_type=check_type,
            values=values,
            with_exemptions=organization.policy_change_approval != "off",
        )
        if values is None and previous is None:
            raise CheckPolicyNotSet(f"no {check_type} policy is set here")
        if not await _administers_every(session, fresh, judgment.changed_groups):
            raise CheckPolicyForbidden(
                "this change reaches groups you do not administer; an administrator "
                "of every group it changes writes it"
            )
        # A repeated DELETE of a row that holds only the value the setting
        # hides: the row is already what the delete leaves, so there is
        # nothing to ask for and no new revision.
        unchanged = deletes and values is not None and values == previous
        if not unchanged and _needs_request(
            organization.policy_change_approval, judgment.is_loosening
        ):
            _refuse_unless_requests_enabled()
            payload = {
                "scope": "group" if group_id is not None else "organization",
                "check_type": check_type,
                "operation": "delete" if values is None else "upsert",
                "values": values.payload() if values is not None else None,
                "previous": previous.payload() if previous is not None else None,
                # What the judgment depended on besides the rows; an approval
                # under different settings is refused (see _refuse_if_judged_otherwise).
                "judged_with": _judged_with(),
                **judgment.payload(),
            }
            # Commits; the organization's lock is held until then, so the
            # revision recorded is the one the judgment was computed against.
            request = await crs.create_request(
                session,
                actor,
                organization_id=organization_id,
                group_id=group_id,
                target_kind="check_policy",
                target_id=group_id if group_id is not None else organization_id,
                target_key=check_type,
                payload=payload,
                classification=judgment.classification,
                base_revision=revision,
                justification=justification,
            )
            log.info(
                "check_policy.requested",
                change_request_id=str(request.id),
                check_type=check_type,
                classification=judgment.classification,
            )
            return WriteResult(
                outcome=REQUESTED,
                judgment=judgment,
                policy_revision=revision,
                change_request=request,
            )
        row = await _write_row(
            session,
            organization_id=organization_id,
            group_id=group_id,
            check_type=check_type,
            values=values,
            created_by_user_id=actor.id,
        )
        # A write that leaves every value as it was moves no policy, so the
        # approvals waiting on this revision stay valid. A row that only
        # inherits says what no row says.
        if (values or RowValues()) != (previous or RowValues()):
            revision += 1
            organization.policy_revision = revision
        await session.flush()
    except DBAPIError as exc:
        await session.rollback()
        if approval_core.is_lock_busy(exc):
            raise CheckPolicyBusy(_BUSY_MESSAGE) from exc
        raise
    except BaseException:
        await session.rollback()
        raise
    await session.commit()
    if row is not None:
        await session.refresh(row)
    log.info(
        "check_policy.applied",
        check_type=check_type,
        group_id=str(group_id) if group_id else None,
        classification=judgment.classification,
    )
    return WriteResult(outcome=APPLIED, judgment=judgment, policy_revision=revision, policy=row)


def _settings_of(organization: Organization) -> dict[str, Any]:
    return {name: getattr(organization, name) for name in sorted(ORGANIZATION_SETTING_FIELDS)}


async def _project_count(session: AsyncSession, organization_id: uuid.UUID) -> int:
    """The organization's projects, archived ones included."""
    stmt = (
        select(func.count())
        .select_from(Project)
        .join(Team, Team.id == Project.group_id)
        .where(Team.organization_id == organization_id)
    )
    return int((await session.execute(stmt)).scalar_one())


def validate_settings(changes: Mapping[str, Any]) -> dict[str, Any]:
    unknown = set(changes) - ORGANIZATION_SETTING_FIELDS
    if unknown:
        raise CheckPolicyInvalid(f"unknown settings {sorted(unknown)}")
    clean = {name: value for name, value in changes.items() if value is not None}
    if not clean:
        raise CheckPolicyInvalid("name at least one setting to change")
    approval = clean.get("policy_change_approval")
    if approval is not None and approval not in POLICY_CHANGE_APPROVAL_VALUES:
        raise CheckPolicyInvalid(f"{approval!r} is not a value of policy_change_approval")
    floor = clean.get("gate_policy_floor")
    if floor is not None and not isinstance(floor, bool):
        raise CheckPolicyInvalid("gate_policy_floor is a boolean")
    reflects = clean.get("gate_reflects_exceptions")
    if reflects is not None and not isinstance(reflects, bool):
        raise CheckPolicyInvalid("gate_reflects_exceptions is a boolean")
    return clean


async def _projects_that_would_pass(
    session: AsyncSession, organization_id: uuid.UUID, changes: Mapping[str, Any]
) -> int | None:
    """:func:`stated_gate.projects_exceptions_would_pass` for a write that turns
    the setting on, else None. Ends the session's transaction when it counts."""
    if (
        changes.get("gate_reflects_exceptions") is not True
        or gate_reflects_exceptions_for_all() is not None
    ):
        return None
    is_on = await session.scalar(
        select(Organization.gate_reflects_exceptions).where(Organization.id == organization_id)
    )
    if is_on:
        return None
    from services import stated_gate  # it imports this module's importers

    return await stated_gate.projects_exceptions_would_pass(session, organization_id)


async def write_settings(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    changes: Mapping[str, Any],
    justification: str | None = None,
) -> WriteResult:
    """Change the organization settings named in ``changes``."""
    await _see_organization(session, actor, organization_id)
    await _authorize_super_admin(session, actor)
    clean = validate_settings(changes)
    # Counted before the organization's row is locked, so other policy writes do
    # not wait for it.
    passing = await _projects_that_would_pass(session, organization_id, clean)
    try:
        organization = await _lock_organization(session, organization_id)
        await _reauthorize_under_lock(
            session, actor, organization_id=organization_id, group_id=None
        )
        revision = organization.policy_revision
        before = _settings_of(organization)
        diff = {
            name: (before[name], value) for name, value in clean.items() if before[name] != value
        }
        classification = crs.classify("org_setting", diff)
        exceptions_on = diff.get("gate_reflects_exceptions", (None, None))[1] is True
        # A value of the deployment decides for every organization, so the
        # stored one changes no verdict while it is set.
        decided = gate_reflects_exceptions_for_all() is not None
        loosened = tuple(
            FieldLoosening(
                None, name, was, now, hidden=decided and name == "gate_reflects_exceptions"
            )
            for name, (was, now) in sorted(diff.items())
            if loosens(name, was, now)
        )
        judgment = Judgment(
            classification=classification, loosened=loosened, loosened_count=len(loosened)
        )
        if exceptions_on:
            projects = await _project_count(session, organization_id)
            judgment = replace(
                judgment,
                turns_exceptions_on=True,
                affected_project_count=projects,
                loosened_project_count=0 if decided else projects,
                gate_passing_project_count=0 if decided else passing,
            )
        if not diff:
            # Nothing to change: no request, no revision.
            await session.rollback()
            return WriteResult(
                outcome=APPLIED, judgment=judgment, policy_revision=revision, settings=before
            )
        if _needs_request(organization.policy_change_approval, judgment.is_loosening):
            _refuse_unless_requests_enabled()
            payload = {
                "changes": {name: now for name, (_was, now) in diff.items()},
                "previous": {name: was for name, (was, _now) in diff.items()},
                **judgment.payload(),
            }
            if "gate_reflects_exceptions" in diff:
                payload["judged_with"] = _exceptions_judged_with()
            request = await crs.create_request(
                session,
                actor,
                organization_id=organization_id,
                group_id=None,
                target_kind="org_setting",
                target_id=organization_id,
                payload=payload,
                classification=classification,
                base_revision=revision,
                justification=justification,
            )
            log.info(
                "check_policy.settings_requested",
                change_request_id=str(request.id),
                classification=classification,
            )
            return WriteResult(
                outcome=REQUESTED,
                judgment=judgment,
                policy_revision=revision,
                change_request=request,
                settings=before,
            )
        for name, (_was, now) in diff.items():
            setattr(organization, name, now)
        organization.policy_revision = revision + 1
        await session.flush()
        after = _settings_of(organization)
    except DBAPIError as exc:
        await session.rollback()
        if approval_core.is_lock_busy(exc):
            raise CheckPolicyBusy(_BUSY_MESSAGE) from exc
        raise
    except BaseException:
        await session.rollback()
        raise
    await session.commit()
    log.info("check_policy.settings_applied", classification=classification)
    return WriteResult(
        outcome=APPLIED, judgment=judgment, policy_revision=revision + 1, settings=after
    )


# ---------------------------------------------------------------------------
# Appliers (change request registry)
# ---------------------------------------------------------------------------


def _unappliable(message: str) -> crs.ChangeRequestApplyUnavailable:
    return crs.ChangeRequestApplyUnavailable(message)


def _refuse_unless_writes_enabled() -> None:
    """With the API switched off no policy write happens, an approved one
    included: the approval is refused (409) and the request stays pending."""
    if not check_policies_write_enabled():
        raise _unappliable(
            "check policy writes are switched off (CHECK_POLICIES_WRITE_ENABLED); "
            "the request stays pending"
        )


def _judged_with() -> dict[str, Any]:
    """The settings, besides the stored rows, a loosening judgment depends on."""
    return {"group_cascade_enabled": group_cascade_enabled()}


def _refuse_if_judged_otherwise(payload: Mapping[str, Any]) -> None:
    """A request reviewed with the cascade off never reached the children; it
    must not apply to them with the cascade on (nor the other way round)."""
    if payload.get("judged_with") != _judged_with():
        raise crs.ChangeRequestApplyUnavailable(
            "the group cascade setting changed after this request was made; ask again"
        )


def _exceptions_judged_with() -> dict[str, Any]:
    """What decides, besides the stored value, what ``gate_reflects_exceptions``
    changes."""
    return {"gate_reflects_exceptions_for_all": gate_reflects_exceptions_for_all()}


async def _recheck_revision(session: AsyncSession, request: ChangeRequest) -> None:
    """The decision path compared the revision under the organization's lock;
    compare again here, on the same locked row, so this applier never writes
    over a newer policy whoever calls it."""
    revision = (
        await session.execute(
            select(Organization.policy_revision)
            .where(Organization.id == request.organization_id)
            .with_for_update()
        )
    ).scalar_one()
    if revision != request.base_revision:
        raise crs.ChangeRequestRevisionConflict(
            "the policy changed after this request was made; ask again"
        )


@dataclass(frozen=True)
class _RowChange:
    group_id: uuid.UUID | None
    check_type: str
    values: RowValues | None


def _row_change(request: ChangeRequest) -> _RowChange:
    """What a ``check_policy`` request writes, or 409 when it does not say."""
    payload = request.payload if isinstance(request.payload, dict) else {}
    check_type = request.target_key
    if check_type not in CHECK_TYPE_VALUES or payload.get("check_type") != check_type:
        raise _unappliable("the request does not name a gate")
    scope = payload.get("scope")
    if scope == "group":
        if request.group_id is None or request.group_id != request.target_id:
            raise _unappliable("the request does not name the group it changes")
        group_id: uuid.UUID | None = request.group_id
    elif scope == "organization":
        if request.group_id is not None or request.target_id != request.organization_id:
            raise _unappliable("the request does not name the organization it changes")
        group_id = None
    else:
        raise _unappliable("the request does not say what it changes")
    operation = payload.get("operation")
    if operation == "delete":
        values: RowValues | None = None
    elif operation == "upsert" and isinstance(payload.get("values"), dict):
        try:
            values = validate_values(payload["values"])
        except CheckPolicyInvalid as exc:
            raise _unappliable(str(exc)) from exc
    else:
        raise _unappliable("the request does not say what to write")
    return _RowChange(group_id, check_type, values)


async def check_policy_authority(
    session: AsyncSession, principal: CurrentUser, request: ChangeRequest
) -> bool:
    """Whether ``principal`` may make the change a ``check_policy`` request
    asks for: a super admin for the organization's row; for a group's row an
    administrator of that group and of every group whose value it changes,
    judged on the rows as they are now."""
    change = _row_change(request)
    if change.group_id is None:
        return await super_admin_reaches(session, principal, None)
    judgment, _previous = await judge_write(
        session,
        organization_id=request.organization_id,
        group_id=change.group_id,
        check_type=change.check_type,
        values=change.values,
    )
    return await _administers_every(session, principal, (change.group_id, *judgment.changed_groups))


async def org_setting_authority(
    session: AsyncSession, principal: CurrentUser, request: ChangeRequest
) -> bool:
    """Organization settings are a super admin's."""
    return await super_admin_reaches(session, principal, None)


async def apply_check_policy_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Make the row write a ``check_policy`` request asked for."""
    _refuse_unless_writes_enabled()
    await _recheck_revision(session, request)
    payload = request.payload if isinstance(request.payload, dict) else {}
    change = _row_change(request)
    _refuse_if_judged_otherwise(payload)
    await _write_row(
        session,
        organization_id=request.organization_id,
        group_id=change.group_id,
        check_type=change.check_type,
        values=change.values,
        created_by_user_id=request.requested_by_user_id,
    )


async def apply_org_setting_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Set the organization settings an ``org_setting`` request asked for."""
    _refuse_unless_writes_enabled()
    await _recheck_revision(session, request)
    payload = request.payload if isinstance(request.payload, dict) else {}
    changes = payload.get("changes")
    if (
        request.group_id is not None
        or request.target_id != request.organization_id
        or not isinstance(changes, dict)
    ):
        raise _unappliable("the request does not name the organization's settings")
    try:
        clean = validate_settings(changes)
    except CheckPolicyInvalid as exc:
        raise _unappliable(str(exc)) from exc
    if (
        "gate_reflects_exceptions" in clean
        and payload.get("judged_with") != _exceptions_judged_with()
    ):
        raise _unappliable(
            "GATE_FIELD_REFLECTS_EXCEPTIONS changed after this request was made; ask again"
        )
    organization = (
        await session.execute(
            select(Organization)
            .where(Organization.id == request.organization_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    for name, value in clean.items():
        setattr(organization, name, value)
    await session.flush()


crs.register_target_handler(
    "check_policy",
    crs.TargetHandler(apply=apply_check_policy_request, authority=check_policy_authority),
)
crs.register_target_handler(
    "org_setting",
    crs.TargetHandler(apply=apply_org_setting_request, authority=org_setting_authority),
)


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


@dataclass
class GroupView:
    group_id: uuid.UUID
    organization_id: uuid.UUID
    chain: tuple[uuid.UUID, ...]
    rows: list[SecurityCheckPolicy]
    effective: list[ResolvedCheckPolicy]


@dataclass
class OrganizationView:
    organization_id: uuid.UUID
    rows: list[SecurityCheckPolicy]
    settings: dict[str, Any]
    policy_revision: int
    floors: list[ResolvedCheckPolicy] = field(default_factory=list)


@dataclass
class ProjectView:
    project_id: uuid.UUID
    group_id: uuid.UUID
    chain: tuple[uuid.UUID, ...]
    effective: list[ResolvedCheckPolicy]


async def _entities(
    session: AsyncSession, organization_id: uuid.UUID, group_id: uuid.UUID | None
) -> list[SecurityCheckPolicy]:
    group_clause = (
        SecurityCheckPolicy.group_id == group_id
        if group_id is not None
        else SecurityCheckPolicy.group_id.is_(None)
    )
    rows = await session.execute(
        select(SecurityCheckPolicy)
        .where(SecurityCheckPolicy.organization_id == organization_id, group_clause)
        .order_by(SecurityCheckPolicy.check_type)
        .execution_options(populate_existing=True)
    )
    return list(rows.scalars().all())


async def group_view(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> GroupView:
    """A group's own rows, and what a project in the group resolves to."""
    organization_id = await _group_organization(session, actor, group_id)
    stored_path = (
        await session.execute(select(Team.path).where(Team.id == group_id))
    ).scalar_one_or_none()
    chain = _chain(group_id, stored_path)
    effective = []
    for check_type in CHECK_TYPE_VALUES:
        rows = await _rows(session, organization_id, check_type)
        effective.append(fold_check_policy(check_type, chain, _group_rows(rows), rows.get(None)))
    return GroupView(
        group_id=group_id,
        organization_id=organization_id,
        chain=chain,
        rows=await _entities(session, organization_id, group_id),
        effective=effective,
    )


async def organization_view(
    session: AsyncSession, actor: CurrentUser, organization_id: uuid.UUID
) -> OrganizationView:
    """The organization's rows, settings and revision, and what a group with
    no row of its own resolves to."""
    await _see_organization(session, actor, organization_id)
    organization = (
        await session.execute(
            select(Organization)
            .where(Organization.id == organization_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    floors = []
    for check_type in CHECK_TYPE_VALUES:
        rows = await _rows(session, organization_id, check_type)
        floors.append(fold_check_policy(check_type, (), {}, rows.get(None)))
    return OrganizationView(
        organization_id=organization_id,
        rows=await _entities(session, organization_id, None),
        settings=_settings_of(organization),
        policy_revision=organization.policy_revision,
        floors=floors,
    )


async def project_view(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID
) -> ProjectView:
    """What each gate of a project resolves to, with sources; 404 when the
    project does not exist or the caller cannot see it."""
    group_id = (
        await session.execute(select(Project.team_id).where(Project.id == project_id))
    ).scalar_one_or_none()
    if group_id is None or not await can_access_group(session, actor, group_id):
        raise CheckPolicyNotFound(f"project {project_id} not found")
    resolved = await resolve_check_policies(session, project_id)
    effective = [resolved[t] for t in CHECK_TYPE_VALUES]
    chain = effective[0].chain if effective else ()
    return ProjectView(project_id=project_id, group_id=group_id, chain=chain, effective=effective)


__all__ = [
    "APPLIED",
    "CHECK_POLICY_FIELDS",
    "FIELD_VALUES",
    "REQUESTED",
    "CheckPolicyBusy",
    "CheckPolicyError",
    "CheckPolicyForbidden",
    "CheckPolicyInvalid",
    "CheckPolicyNotFound",
    "CheckPolicyNotSet",
    "CheckPolicyNotSuperAdmin",
    "CheckPolicyRequestsDisabled",
    "FieldLoosening",
    "GroupView",
    "Judgment",
    "OrganizationView",
    "ProjectView",
    "ResolvedCheckPolicy",
    "RowValues",
    "WriteResult",
    "any_priority_threshold",
    "apply_check_policy_request",
    "apply_org_setting_request",
    "group_view",
    "judge",
    "judge_write",
    "organization_view",
    "project_view",
    "validate_settings",
    "validate_values",
    "write_group_policy",
    "write_organization_policy",
    "write_settings",
]
