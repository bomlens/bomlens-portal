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
project created there. With ``GROUP_CASCADE_ENABLED`` off a group's chain is
the group alone, so a group row then affects that group only; the comparison
uses the same chains the resolver uses. An organization row also loosens when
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
row's group bound first (``bind_audit_team``). No gate reads these rows yet
(unit 4-08), so nothing here changes a verdict.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import structlog
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team
from core.authz import can_access_group, super_admin_reaches
from core.config import change_requests_enabled
from core.security import CurrentUser
from models import Organization, Project, SecurityCheckPolicy, Team
from models.auth import POLICY_CHANGE_APPROVAL_VALUES
from models.change_request import ChangeRequest
from models.security_check_vocab import (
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
    """The three policy columns of one row; None is "inherit"."""

    block_severity: str | None = None
    enforcement_mode: str | None = None
    missing_run_mode: str | None = None

    @classmethod
    def of(cls, row: Any) -> RowValues:
        return cls(**{name: getattr(row, name) for name in CHECK_POLICY_FIELDS})

    def as_dict(self) -> dict[str, str | None]:
        return {name: getattr(self, name) for name in CHECK_POLICY_FIELDS}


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


@dataclass(frozen=True)
class Judgment:
    """What a write would do to the policies its organization resolves to."""

    classification: str
    loosened: tuple[FieldLoosening, ...] = ()
    loosened_count: int = 0
    affected_project_count: int = 0
    loosened_project_count: int = 0

    @property
    def is_loosening(self) -> bool:
        return self.classification == "loosening"

    def payload(self) -> dict[str, Any]:
        return {
            "loosened": [
                {
                    "group_id": str(item.group_id) if item.group_id else None,
                    "field": item.field,
                    "before": item.before,
                    "after": item.after,
                }
                for item in self.loosened
            ],
            "loosened_count": self.loosened_count,
            "affected_project_count": self.affected_project_count,
            "loosened_project_count": self.loosened_project_count,
        }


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
) -> Judgment:
    """Compare the effective policy of every group before and after. Pure.

    ``groups`` is every group of the organization with its stored ``path``;
    ``before`` and ``after`` map a group id (None for the organization) to its
    row for ``check_type``. A group is affected when its chain contains
    ``target_group_id``, or always for an organization write.
    """
    loosened: list[FieldLoosening] = []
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
        for name in CHECK_POLICY_FIELDS:
            was, now = getattr(old, name), getattr(new, name)
            if loosens(name, was, now):
                group_loosened = True
                loosened.append(FieldLoosening(group_id, name, was, now))
        if group_loosened:
            loosened_projects += projects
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
    )


def _group_rows(rows: Mapping[uuid.UUID | None, RowValues]) -> dict[uuid.UUID, RowValues]:
    return {group_id: row for group_id, row in rows.items() if group_id is not None}


def _floor(row: RowValues | None, name: str, defaults: Any) -> object:
    value = getattr(row, name) if row is not None else None
    return value if value is not None else getattr(defaults, name)


async def _organization_groups(
    session: AsyncSession, organization_id: uuid.UUID
) -> list[tuple[uuid.UUID, Sequence[uuid.UUID] | None]]:
    rows = await session.execute(
        select(Team.id, Team.path).where(Team.organization_id == organization_id)
    )
    return [(row.id, row.path) for row in rows]


async def _projects_by_group(
    session: AsyncSession, organization_id: uuid.UUID
) -> dict[uuid.UUID, int]:
    rows = await session.execute(
        select(Project.team_id, func.count())
        .join(Team, Team.id == Project.team_id)
        .where(Team.organization_id == organization_id, Project.archived_at.is_(None))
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
) -> tuple[Judgment, RowValues | None]:
    """The judgment of writing ``values`` (None: deleting) to the row of
    ``group_id`` (None: the organization), and the row before."""
    before = await _rows(session, organization_id, check_type)
    after = dict(before)
    if values is None:
        after.pop(group_id, None)
    else:
        after[group_id] = values
    groups = await _organization_groups(session, organization_id)
    projects = await _projects_by_group(session, organization_id)
    judgment = judge(check_type, groups, projects, before, after, target_group_id=group_id)
    return judgment, before.get(group_id)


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
            "switched off (CHANGE_REQUESTS_ENABLED)"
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
        revision = organization.policy_revision
        judgment, previous = await judge_write(
            session,
            organization_id=organization_id,
            group_id=group_id,
            check_type=check_type,
            values=values,
        )
        if values is None and previous is None:
            raise CheckPolicyNotSet(f"no {check_type} policy is set here")
        if _needs_request(organization.policy_change_approval, judgment.is_loosening):
            _refuse_unless_requests_enabled()
            payload = {
                "scope": "group" if group_id is not None else "organization",
                "check_type": check_type,
                "operation": "delete" if values is None else "upsert",
                "values": values.as_dict() if values is not None else None,
                "previous": previous.as_dict() if previous is not None else None,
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
        organization.policy_revision = revision + 1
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
    return WriteResult(outcome=APPLIED, judgment=judgment, policy_revision=revision + 1, policy=row)


def _settings_of(organization: Organization) -> dict[str, Any]:
    return {name: getattr(organization, name) for name in sorted(ORGANIZATION_SETTING_FIELDS)}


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
    return clean


async def write_settings(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    changes: Mapping[str, Any],
    justification: str | None = None,
) -> WriteResult:
    """Change ``policy_change_approval`` and/or ``gate_policy_floor``."""
    await _see_organization(session, actor, organization_id)
    await _authorize_super_admin(session, actor)
    clean = validate_settings(changes)
    try:
        organization = await _lock_organization(session, organization_id)
        revision = organization.policy_revision
        before = _settings_of(organization)
        diff = {
            name: (before[name], value) for name, value in clean.items() if before[name] != value
        }
        classification = crs.classify("org_setting", diff)
        loosened = tuple(
            FieldLoosening(None, name, was, now)
            for name, (was, now) in sorted(diff.items())
            if loosens(name, was, now)
        )
        judgment = Judgment(
            classification=classification, loosened=loosened, loosened_count=len(loosened)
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


async def apply_check_policy_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Make the row write a ``check_policy`` request asked for."""
    await _recheck_revision(session, request)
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
    await _write_row(
        session,
        organization_id=request.organization_id,
        group_id=group_id,
        check_type=check_type,
        values=values,
        created_by_user_id=request.requested_by_user_id,
    )


async def apply_org_setting_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Set the organization settings an ``org_setting`` request asked for."""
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


crs.register_target_handler("check_policy", crs.TargetHandler(apply=apply_check_policy_request))
crs.register_target_handler("org_setting", crs.TargetHandler(apply=apply_org_setting_request))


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
