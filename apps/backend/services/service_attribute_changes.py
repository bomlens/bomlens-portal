# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
A service's exposure and environment as policy changes (D3-9, revision 1).

Exposure and environment feed the finding priority of every project linked to
a service (:mod:`services.finding_priority`). Lowering one (``internet`` to
``internal``, ``production`` to ``non_production``) lowers those priorities,
so it is a loosening change and, from stage 4, goes through a change request
of target kind ``service_attribute`` like the other policy writes:

* What a write does follows ``organizations.policy_change_approval``
  (``services.policy_change_gate``): ``off`` applies it (the behaviour before
  this unit), ``loosening_only`` opens a change request for a write that
  lowers either attribute and applies the rest, ``all`` opens one for every
  write that changes either attribute. A raise, and a change between values
  of equal rank (``internet`` and ``unknown``), is not loosening.
* The order of the values is :data:`models.security_finding_vocab.
  SERVICE_ATTRIBUTE_PRIORITY_RANK`, held to the priority model by a parity
  test.
* A write that needs a request changes exposure or environment only: the same
  PATCH also renaming, reclassifying or moving the service is refused (422
  ``attribute_change_alone``), so a request never carries a change nobody
  judged.
* Lock order as everywhere: the organization row, then the request (opening
  one), then the service row. A direct write that changes either attribute
  raises ``policy_revision`` (a Core UPDATE with no audit row, under ``off``
  too), so a request worked out against the earlier values is refused at
  approval (409 ``revision_conflict``).
* Requester and decider need Team Admin of the service's owner group as it is
  now, the rule of a direct write (:func:`services.service_catalog._role_at`),
  judged on principals read after the service row is locked. An owner move
  re-points the service's pending requests to the new group in its own
  transaction (:func:`follow_owner`), and a decision follows the service too
  (``current_group``). A move to another organization is refused while the
  source organization asks for approval or a request on the service waits;
  a request whose service got there anyway is not applied.
* The applier changes nothing unless the service still has the values the
  request recorded as ``previous`` and the same linked projects (409
  ``apply_unavailable``), besides the revision check. The request records
  the linked set as a count and a SHA-256 of the sorted project ids
  (:func:`linked_reach`), never the ids, which the requester may not see; a
  project linked or unlinked since, directly, would otherwise widen or
  narrow what the decider approved.

Priority. A finding row stores the tier computed without a service; a
service's tier is computed when it is read (stage 3, revision 1). Neither a
direct write nor an applied request has a stored value to recompute: the next
read shows the new tier.

Importing this module registers the ``service_attribute`` applier.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team
from core.config import services_enabled
from core.security import CurrentUser
from models.change_request import ChangeRequest
from models.security_finding_vocab import SERVICE_ATTRIBUTE_PRIORITY_RANK
from models.service import Service
from services import approval_core
from services import change_request_service as crs
from services.check_policy_service import CheckPolicyError
from services.policy_change_gate import (
    OFF,
    REQUESTED,
    CheckPolicyBusy,
    FieldLoosening,
    Judgment,
    WriteResult,
    lock_organization,
    needs_request,
    raise_revision,
    recheck_revision,
    refuse_unless_requests_enabled,
)

log = structlog.get_logger("service_attribute_changes")

SERVICE_ATTRIBUTE = "service_attribute"
SERVICE_LINK = "service_link"

#: The target kinds whose ``target_id`` is a service.
SERVICE_REQUEST_KINDS: tuple[str, ...] = (SERVICE_ATTRIBUTE, SERVICE_LINK)

#: The service columns a ``service_attribute`` request changes.
ATTRIBUTES: tuple[str, ...] = tuple(SERVICE_ATTRIBUTE_PRIORITY_RANK)

LOWER = "lower"
RAISE = "raise"
SAME = "same"

_BUSY_MESSAGE = "another policy change holds the organization; try again"


class ServiceAttributeChangeAlone(CheckPolicyError):
    """A write that needs a change request also changes other fields."""

    status_code = 422
    reason = "attribute_change_alone"


def direction(attribute: str, old: str, new: str) -> str:
    """``lower``, ``raise`` or ``same``: how a change moves priority."""
    rank = SERVICE_ATTRIBUTE_PRIORITY_RANK[attribute]
    if old not in rank or new not in rank:
        raise ValueError(f"unknown {attribute} value {old!r} or {new!r}")
    if rank[new] < rank[old]:
        return LOWER
    if rank[new] > rank[old]:
        return RAISE
    return SAME


def attribute_changes(service: Service, changes: Mapping[str, Any]) -> dict[str, tuple[str, str]]:
    """The attributes *changes* sets to a different value: (before, after)."""
    return {
        name: (getattr(service, name), changes[name])
        for name in ATTRIBUTES
        if changes.get(name) is not None and changes[name] != getattr(service, name)
    }


def touches_attributes(changes: Mapping[str, Any]) -> bool:
    return any(changes.get(name) is not None for name in ATTRIBUTES)


def judge(
    service: Service, changed: Mapping[str, tuple[str, str]], linked_project_count: int
) -> Judgment:
    """A loosening when any attribute moves to a lower rank."""
    loosened = tuple(
        FieldLoosening(service.owner_group_id, name, before, after)
        for name, (before, after) in changed.items()
        if direction(name, before, after) == LOWER
    )
    return Judgment(
        classification="loosening" if loosened else "other",
        loosened=loosened,
        loosened_count=len(loosened),
        affected_project_count=linked_project_count,
        loosened_project_count=linked_project_count if loosened else 0,
        changed_groups=(service.owner_group_id,),
    )


# ---------------------------------------------------------------------------
# The gate around a direct write
# ---------------------------------------------------------------------------


@dataclass
class ServiceGate:
    """The organization held for one service write, and what it asks for."""

    organization_id: uuid.UUID
    mode: str
    revision: int
    #: The caller as the database has them under the lock when the
    #: organization asks for approval; the signed-in principal under ``off``.
    principal: CurrentUser | None

    @property
    def gated(self) -> bool:
        return self.mode != OFF


def busy(exc: DBAPIError) -> Exception:
    """The 503 for a lock wait past the limit, or the error itself."""
    if approval_core.is_lock_busy(exc):
        return CheckPolicyBusy(_BUSY_MESSAGE)
    return exc


def moved_while_waiting() -> CheckPolicyBusy:
    """The service moved to another organization between the first read and
    the lock: the organization locked is not its own. Rare; the caller retries."""
    return CheckPolicyBusy("the service moved while the write waited; try again")


async def open_gate(
    session: AsyncSession, actor: CurrentUser, organization_id: uuid.UUID
) -> ServiceGate:
    """Lock the organization first and, when it asks for approval, read the
    caller again under the lock (``principal`` None when they are gone or
    inactive; the caller answers that as a service it cannot see)."""
    organization = await lock_organization(session, organization_id)
    mode = organization.policy_change_approval
    if mode == OFF:
        return ServiceGate(organization.id, mode, organization.policy_revision, actor)
    fresh = await crs.principal_of(session, actor.id)
    return ServiceGate(organization.id, mode, organization.policy_revision, fresh)


async def principal_after_lock(session: AsyncSession, actor: CurrentUser) -> CurrentUser | None:
    """The caller read again once the service row is held.

    The organization lock does not hold an owner move or a membership change
    back, so roles read before the service lock can be stale by the time the
    owner group is read under it. None for a caller gone or inactive.
    """
    return await crs.principal_of(session, actor.id)


@dataclass(frozen=True)
class LinkedReach:
    """Every project linked to a service, seen or not, as a count and a
    SHA-256 of the sorted ids: a request records this, never the projects,
    so the decider sees the whole reach and the applier can tell whether it
    is still the one approved."""

    count: int
    sha256: str

    def payload(self) -> dict[str, Any]:
        return {"count": self.count, "sha256": self.sha256}


async def linked_reach(session: AsyncSession, service_id: uuid.UUID) -> LinkedReach:
    """The service's linked projects now (with the service row held, so a
    link or an unlink cannot land in between)."""
    from models.service import ServiceProject

    ids = sorted(
        str(project_id)
        for project_id in (
            await session.execute(
                select(ServiceProject.project_id).where(ServiceProject.service_id == service_id)
            )
        ).scalars()
    )
    digest = hashlib.sha256("\n".join(ids).encode()).hexdigest()
    return LinkedReach(count=len(ids), sha256=digest)


async def pending_requests(session: AsyncSession, service_id: uuid.UUID) -> list[ChangeRequest]:
    """The service's pending requests, locked. Every path that locks a
    request takes the organization first, and so does an owner move."""
    rows = await session.execute(
        select(ChangeRequest)
        .where(
            ChangeRequest.target_id == service_id,
            ChangeRequest.target_kind.in_(SERVICE_REQUEST_KINDS),
            ChangeRequest.state == "pending",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return list(rows.scalars())


async def follow_owner(
    session: AsyncSession, service_id: uuid.UUID, owner_group_id: uuid.UUID
) -> int:
    """Re-point the service's pending requests to its new owner group, in
    the move's transaction: the new owner's admins see and decide them, and
    members of the old group no longer read them. ORM writes, bound to the
    new group like a decision that follows its target."""
    pending = await pending_requests(session, service_id)
    moved = [row for row in pending if row.group_id != owner_group_id]
    if not moved:
        return 0
    bind_audit_team(owner_group_id)
    for row in moved:
        row.group_id = owner_group_id
    await session.flush()
    log.info("service.requests_followed_owner", service_id=str(service_id), count=len(moved))
    return len(moved)


async def request_if_asked(
    session: AsyncSession,
    actor: CurrentUser,
    gate: ServiceGate,
    service: Service,
    changed: Mapping[str, tuple[str, str]],
    *,
    other_fields_change: bool,
    linked: LinkedReach,
    justification: str | None,
) -> WriteResult | None:
    """Open the change request the organization's setting asks for (it
    commits), or None to apply the write directly."""
    if not gate.gated or not changed:
        return None
    judgment = judge(service, changed, linked.count)
    if not needs_request(gate.mode, judgment.is_loosening):
        return None
    if other_fields_change:
        raise ServiceAttributeChangeAlone(
            "this exposure or environment change needs approval; send it on its own, "
            "without other fields"
        )
    refuse_unless_requests_enabled()
    request = await crs.create_request(
        session,
        actor,
        organization_id=service.organization_id,
        group_id=service.owner_group_id,
        target_kind=SERVICE_ATTRIBUTE,
        target_id=service.id,
        payload={
            "service_id": str(service.id),
            "changes": {name: after for name, (_before, after) in changed.items()},
            "previous": {name: before for name, (before, _after) in changed.items()},
            "linked_projects": linked.payload(),
            **judgment.payload(),
        },
        classification=judgment.classification,
        base_revision=gate.revision,
        justification=justification,
    )
    log.info(
        "service.attribute_change.requested",
        change_request_id=str(request.id),
        service_id=str(service.id),
        classification=judgment.classification,
    )
    return WriteResult(
        outcome=REQUESTED, judgment=judgment, policy_revision=gate.revision, change_request=request
    )


async def applied(session: AsyncSession, gate: ServiceGate) -> None:
    """A direct write changed an attribute: the revision moves with it."""
    await raise_revision(session, gate.organization_id)


# ---------------------------------------------------------------------------
# Applier
# ---------------------------------------------------------------------------


def _unappliable(message: str) -> crs.ChangeRequestApplyUnavailable:
    return crs.ChangeRequestApplyUnavailable(message)


def _requested_changes(request: ChangeRequest) -> dict[str, str]:
    """What the request sets, or 409 when it does not say."""
    payload = request.payload if isinstance(request.payload, dict) else {}
    if payload.get("service_id") != str(request.target_id):
        raise _unappliable("the request does not name the service it changes")
    changes = payload.get("changes")
    if not isinstance(changes, dict) or not changes:
        raise _unappliable("the request does not say what to change")
    for name, value in changes.items():
        if name not in SERVICE_ATTRIBUTE_PRIORITY_RANK:
            raise _unappliable(f"a service_attribute request does not change {name!r}")
        if value not in SERVICE_ATTRIBUTE_PRIORITY_RANK[name]:
            raise _unappliable(f"{value!r} is not a {name} value")
    return dict(changes)


def _refuse_unless_as_recorded(
    request: ChangeRequest, service: Service, changes: Mapping[str, str]
) -> None:
    """The decider judged the change from ``previous``: refuse when the
    service no longer has those values, whatever the revision says."""
    previous = request.payload.get("previous") if isinstance(request.payload, dict) else None
    if not isinstance(previous, dict) or set(previous) != set(changes):
        raise _unappliable("the request does not say what the service had")
    for name, before in previous.items():
        if getattr(service, name) != before:
            raise _unappliable(
                f"the service's {name} is no longer {before!r}; ask again from its current value"
            )


async def _refuse_unless_same_reach(
    session: AsyncSession, request: ChangeRequest, service: Service
) -> None:
    """The decider approved the change for the projects linked when the
    request opened: refuse when a project was linked or unlinked since."""
    recorded = request.payload.get("linked_projects") if isinstance(request.payload, dict) else None
    if not isinstance(recorded, dict):
        raise _unappliable("the request does not say which projects it reaches")
    now = await linked_reach(session, service.id)
    if recorded.get("count") != now.count or recorded.get("sha256") != now.sha256:
        raise _unappliable(
            "the service's linked projects changed since the request opened; ask again"
        )


async def _locked_service(session: AsyncSession, request: ChangeRequest) -> Service | None:
    """The request's service, locked ``FOR UPDATE`` and read fresh.

    A decision reads the owner group here, under the organization's and the
    request's locks, judges authority on it and then applies. An owner move
    takes no organization lock, so without the service's own lock a move
    could land between the judgment and the write. Held to the end of the
    decision's transaction; the lock order is organization, request, service,
    and a direct write takes the organization before the service too.
    """
    service: Service | None = (
        await session.execute(
            select(Service)
            .where(Service.id == request.target_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    return service


async def service_group(session: AsyncSession, request: ChangeRequest) -> uuid.UUID | None:
    """The service's owner group now, with the service row locked; the
    stored group when the service is gone or now belongs to another
    organization (the applier refuses it)."""
    service = await _locked_service(session, request)
    if service is None or service.organization_id != request.organization_id:
        return request.group_id
    return service.owner_group_id


async def service_authority(
    session: AsyncSession, principal: CurrentUser, request: ChangeRequest
) -> bool:
    """Team Admin of the service's owner group now, as a direct write needs."""
    from services.group_role import GROUP_ADMIN_ROLES
    from services.service_catalog import _role_at

    group_id = await service_group(session, request)
    if group_id is None:
        return False
    return await _role_at(session, principal, group_id) in GROUP_ADMIN_ROLES


async def apply_service_attribute_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Set the exposure and environment a ``service_attribute`` request asked for."""
    if not services_enabled():
        raise _unappliable(
            "services are switched off (SERVICES_ENABLED); the request stays pending"
        )
    await recheck_revision(session, request)
    changes = _requested_changes(request)
    service = await _locked_service(session, request)
    if service is None:
        raise _unappliable("the service is gone")
    if service.organization_id != request.organization_id:
        raise _unappliable("the service moved to another organization; ask again there")
    _refuse_unless_as_recorded(request, service, changes)
    await _refuse_unless_same_reach(session, request, service)
    bind_audit_team(service.owner_group_id)
    for name, value in changes.items():
        if getattr(service, name) != value:
            setattr(service, name, value)
    await session.flush()
    log.info(
        "service.attribute_change.applied",
        change_request_id=str(request.id),
        service_id=str(service.id),
    )


crs.register_target_handler(
    SERVICE_ATTRIBUTE,
    crs.TargetHandler(
        apply=apply_service_attribute_request,
        current_group=service_group,
        authority=service_authority,
    ),
)


__all__ = [
    "ATTRIBUTES",
    "LOWER",
    "RAISE",
    "SAME",
    "SERVICE_ATTRIBUTE",
    "SERVICE_LINK",
    "SERVICE_REQUEST_KINDS",
    "ServiceAttributeChangeAlone",
    "ServiceGate",
    "LinkedReach",
    "linked_reach",
    "applied",
    "apply_service_attribute_request",
    "attribute_changes",
    "busy",
    "direction",
    "follow_owner",
    "judge",
    "moved_while_waiting",
    "open_gate",
    "pending_requests",
    "principal_after_lock",
    "request_if_asked",
    "service_authority",
    "service_group",
    "touches_attributes",
]
