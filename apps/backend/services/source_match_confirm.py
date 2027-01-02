# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Confirm a preview: its decisions count from the next scan of the ref on.

Where the organization asks for it, a second person has to agree first: always
under ``all``, and else when something the preview lets go of needs it
(``services.source_match_effect.approval_needed``). The preview then waits behind a
change request, one for each ref (:func:`request_key`), and what was in force stays
so until the approval. A bundle ends together with its request.

Both a confirmation and an approval look again, under the locks, at what the
preview was worked out from (:func:`refuse_changed`). Nothing is applied in part: when
something differs, the answer is 409 and a new preview is needed.

Locks, in this order: the organization, the request, the registration (shared), the
project (exclusive). A confirmation takes its ref's open request last. That request
is only changed under the organization's lock, or by the expiry sweep, which takes
no other of these.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

import structlog
from sqlalchemy import Update, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team, get_audit_context
from core.security import CurrentUser, _has_at_least
from models import Organization, Project, Team
from models.auth import AuditLog
from models.change_request import ChangeRequest
from models.source_match import (
    BUNDLE_CANCELLED,
    BUNDLE_COMPUTING,
    BUNDLE_EFFECTIVE,
    BUNDLE_EXPIRED,
    BUNDLE_FAILED,
    BUNDLE_PENDING_APPROVAL,
    BUNDLE_QUEUED,
    BUNDLE_READY,
    BUNDLE_REJECTED,
    BUNDLE_SUPERSEDED,
    SourceMatchBundle,
    SourceMatchItem,
    SourceMatchReview,
)
from services import approval_core
from services import change_request_service as crs
from services.check_policy_service import CheckPolicyRequestsDisabled
from services.gate_policy_service import statuses_requiring_approval
from services.group_role import GROUP_ADMIN_ROLES, PROJECT_WRITE_MIN_ROLE, assert_may_write_project
from services.policy_change_gate import lock_organization, refuse_unless_requests_enabled
from services.security_check_access import effective_project_role
from services.source_match_access import (
    SourceMatchBundleNotFound,
    SourceMatchConflict,
    SourceMatchForbidden,
    reachable_project,
    writing,
)
from services.source_match_decisions import clean_text, refuse_deleted_ref, scope_of
from services.source_match_effect import approval_needed, compare, hits_in, split_unchecked
from services.source_match_files import PORTAL_BEFORE_ROLE, read_kept, repository_digest
from services.source_match_items import pins
from services.source_match_premises import Item, Now, to_recheck
from services.source_match_preview import (
    MAX_INPUT_BYTES,
    decisions_size,
    effective_bundle,
    pinned_digest,
)
from services.source_match_registration import live_registration
from services.source_match_switch import lock_project, lock_registration, matching_on

log = structlog.get_logger("source_match.confirm")

SOURCE_MATCH: Final = "source_match"
APPLY_BUNDLE: Final = "apply_bundle"
_KEY_PREFIX: Final = "bundle:"
MAX_JUSTIFICATION: Final = 2_000
#: Entries of each list a request names. The bundle has them all.
MAX_NAMED: Final = 200

PREVIEW_CHANGED: Final = "preview_changed"
REQUEST_OPEN: Final = "request_open"
#: Why a bundle in another state than ``ready`` cannot be confirmed.
_NOT_READY: Final = {
    BUNDLE_QUEUED: ("preview_running", "the preview is still being computed"),
    BUNDLE_COMPUTING: ("preview_running", "the preview is still being computed"),
    BUNDLE_FAILED: ("preview_failed", "the preview could not be computed"),
    BUNDLE_SUPERSEDED: ("preview_superseded", "there is a newer preview of this branch"),
    BUNDLE_EXPIRED: ("preview_expired", "the preview was not confirmed in time"),
}
#: Any state else: somebody has confirmed it before.
_CLOSED: Final = ("preview_closed", "the preview was confirmed before")
#: How a bundle ends with its request.
_ENDS_AS: Final = {
    "rejected": BUNDLE_REJECTED,
    "cancelled": BUNDLE_CANCELLED,
    "expired": BUNDLE_EXPIRED,
}


@dataclass(frozen=True)
class Confirmed:
    """``change_request_id`` is set when a second person has to agree first."""

    state: str
    change_request_id: uuid.UUID | None = None


def request_key(ref: str | None, origin: str) -> str:
    """``change_requests.target_key`` of a ref's request."""
    return _KEY_PREFIX + hashlib.sha256(json.dumps([ref, origin]).encode()).hexdigest()


def is_bundle_request(request: ChangeRequest) -> bool:
    return request.target_key.startswith(_KEY_PREFIX)


def effect_digest(bundle: SourceMatchBundle) -> str:
    """Of what the preview found, as an approver was shown it."""
    found = [
        bundle.before_libraries,
        bundle.base_libraries,
        bundle.after_libraries,
        bundle.allowed,
        bundle.newly_blocking,
        bundle.recheck,
    ]
    return hashlib.sha256(
        json.dumps(found, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


# ---------------------------------------------------------------------------
# Whether it is still what was previewed
# ---------------------------------------------------------------------------


def _changed(detail: str) -> SourceMatchConflict:
    return SourceMatchConflict(PREVIEW_CHANGED, detail)


async def refuse_changed(
    session: AsyncSession, project: Project, bundle: SourceMatchBundle
) -> None:
    """409 when the preview would not come out the same now. The caller holds the
    registration and the project."""
    if project.archived_at is not None:
        raise SourceMatchConflict("project_archived", "the project is archived")
    registration = await live_registration(session)
    if registration is None or not await session.scalar(select(matching_on(project.id))):
        raise SourceMatchConflict("matching_off", "source matching is off for this project")
    if registration.generation != bundle.generation:
        raise _changed("the match service changed since the preview")
    pinned = await asyncio.to_thread(pinned_digest, bundle.document, bundle.premises)
    if pinned != bundle.pinned_sha256:
        raise _changed("the decisions of the preview are not as they were pinned")
    in_force = await session.scalar(
        effective_bundle(project.id, bundle.ref, bundle.origin, bundle.generation)
    )
    if in_force != bundle.base_bundle_id:
        raise _changed("other decisions were confirmed for this branch since the preview")
    review = (
        await session.get(SourceMatchReview, bundle.review_id, populate_existing=True)
        if bundle.review_id is not None
        else None
    )
    if review is None or review.scan_id is None:
        raise SourceMatchConflict("rescan_needed", "the scan of the preview is gone; scan again")
    if review.repository_sha256 != repository_digest(project.git_url):
        raise SourceMatchConflict("rescan_needed", "the repository changed since this scan")
    await refuse_deleted_ref(session, review)
    effect = await compare(
        session,
        project_id=project.id,
        scan_id=review.scan_id,
        before=bundle.before_libraries or (),
        base=bundle.base_libraries or (),
        after=bundle.after_libraries or (),
        now=datetime.now(UTC),
    )
    if effect.allowed != bundle.allowed or effect.newly_blocking != bundle.newly_blocking:
        raise _changed("what the decisions let go of, or block, differs since the preview")
    await _refuse_newer_scan(session, bundle, review)


async def _refuse_newer_scan(
    session: AsyncSession, bundle: SourceMatchBundle, reviewed: SourceMatchReview
) -> None:
    """A newer scan alone does not matter. One in which a decision does not hold any
    more does, and so does one that cannot be compared."""
    if reviewed.expires_at is None:
        return
    row = SourceMatchReview
    latest = await session.scalar(
        select(row)
        .where(
            row.project_id == bundle.project_id,
            row.ref.is_not_distinct_from(bundle.ref),
            row.origin == bundle.origin,
            row.expires_at.is_(None),
        )
        .order_by(row.created_at.desc(), row.id)
        .limit(1)
    )
    size = await session.scalar(decisions_size((bundle.id,)))
    if (
        latest is None
        or latest.problem is not None
        or latest.files_deleted_at is not None
        or latest.total_bytes + int(size or 0) > MAX_INPUT_BYTES
    ):
        raise _changed("a newer scan of this branch cannot be compared with the preview")
    item = SourceMatchItem
    rows = (
        await session.execute(
            select(item.item_number, item.kind, item.candidates, item.files, item.blocked).where(
                item.review_id == latest.id
            )
        )
    ).all()

    def differing() -> set[int]:
        data = read_kept(latest.project_id, latest, PORTAL_BEFORE_ROLE)
        if data is None:
            raise _changed("a newer scan of this branch cannot be compared with the preview")
        now = Now(
            items={
                number: Item(number, kind, candidates, pins(files), blocked)
                for number, kind, candidates, files, blocked in rows
            },
            declared=json.loads(data)["declared"],
            scope=scope_of(latest, bundle.generation),
        )
        found = to_recheck(bundle.premises["decisions"], bundle.document, now, {})
        # The preview left these out already.
        return set(found) - {entry["index"] for entry in bundle.recheck or ()}

    different = await asyncio.to_thread(differing)
    if different:
        raise _changed(
            f"{len(different)} of the decisions do not hold for a newer scan of this branch"
        )


# ---------------------------------------------------------------------------
# Confirm
# ---------------------------------------------------------------------------


async def reach_bundle(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, bundle_id: uuid.UUID
) -> tuple[Project, str]:
    """The project of the bundle and the caller's role there, or 404: the same
    answer for a project and for a bundle that is not the caller's to see."""
    project, role = await reachable_project(
        session,
        actor,
        project_id,
        resource="source_match_bundle",
        resource_id=bundle_id,
        deny=SourceMatchBundleNotFound,
    )
    row = SourceMatchBundle
    found = await session.scalar(
        select(row.id).where(row.id == bundle_id, row.project_id == project_id)
    )
    if found is None:
        raise SourceMatchBundleNotFound()
    return project, role


async def _reach_to_confirm(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, bundle_id: uuid.UUID
) -> tuple[Project, str]:
    project, role = await reach_bundle(session, actor, project_id, bundle_id)
    if actor.via_api_key:
        raise SourceMatchForbidden("an API key cannot confirm source match decisions")
    await assert_may_write_project(session, actor, project.team_id, refuse=SourceMatchForbidden)
    return project, role


async def _whole(
    session: AsyncSession, *where: Any
) -> tuple[SourceMatchBundle | None, bool]:
    """The bundle, and whether its time to be confirmed is over by the clock of the
    database, which wrote it. Not ``now()``: that is before the wait for the locks."""
    row = SourceMatchBundle
    found = (
        await session.execute(
            select(row, func.coalesce(row.expires_at <= func.clock_timestamp(), False))
            .where(*where)
            .execution_options(populate_existing=True)
        )
    ).one_or_none()
    return (None, False) if found is None else (found[0], bool(found[1]))


async def _settings(
    session: AsyncSession, organization: Organization, project: Project
) -> dict[str, Any]:
    return {
        "policy_change_approval": organization.policy_change_approval,
        "approval_required_statuses": sorted(
            await statuses_requiring_approval(session, project.id)
        ),
    }


async def confirm_bundle(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    bundle_id: uuid.UUID,
    *,
    replace: bool = False,
    justification: str | None = None,
) -> Confirmed:
    """Put the preview in force, or ask for it when a second person has to agree.
    Commits.

    ``replace`` withdraws the ref's open request first. Only who made that request
    and the administrators of the group may. The request keeps ``justification`` as
    its note, and who made it is told when it was somebody else and they can read it."""
    seen, _ = await _reach_to_confirm(session, actor, project_id, bundle_id)
    organization_id = (
        await session.execute(select(Team.organization_id).where(Team.id == seen.team_id))
    ).scalar_one()
    async with writing(session):
        organization = await lock_organization(session, organization_id)
        await session.execute(lock_registration(exclusive=False))
        await session.execute(lock_project(project_id, exclusive=True))
        # The caller as the database has them after the wait for the locks.
        fresh = await crs.principal_of(session, actor.id)
        if fresh is None:
            raise SourceMatchBundleNotFound()
        project, role = await _reach_to_confirm(session, fresh, project_id, bundle_id)
        bind_audit_team(project.team_id)
        bundle, over = await _whole(
            session, SourceMatchBundle.id == bundle_id, SourceMatchBundle.project_id == project_id
        )
        if bundle is None:
            raise SourceMatchBundleNotFound()
        if bundle.state != BUNDLE_READY:
            raise SourceMatchConflict(*_NOT_READY.get(bundle.state, _CLOSED))
        if over:
            raise SourceMatchConflict(*_NOT_READY[BUNDLE_EXPIRED])
        await refuse_changed(session, project, bundle)
        now = datetime.now(UTC)
        ended, replaced = await _end_open_request(
            session,
            project_id,
            request_key(bundle.ref, bundle.origin),
            may_replace=lambda request: (
                replace
                and (request.requested_by_user_id == fresh.id or role in GROUP_ADMIN_ROLES)
            ),
            now=now,
        )
        asks = approval_needed(hits_in(bundle.allowed or ()), organization.policy_change_approval)
        if asks:
            try:
                refuse_unless_requests_enabled()
            except CheckPolicyRequestsDisabled as exc:
                raise SourceMatchConflict(exc.reason, str(exc)) from None
        reason = clean_text("justification", justification, MAX_JUSTIFICATION)
        told: crs.Outcome | None = None
        if ended is not None and replaced:
            told = await _replaced_by(session, project, bundle, ended, fresh, reason)
        elif ended is not None and ended.state == "expired":
            told = crs.Outcome.of(ended)
        if asks:
            confirmed = await _ask(session, fresh, organization, project, bundle, reason, now)
        else:
            await _put_in_force(
                session, organization, project, bundle, was=BUNDLE_READY, request_id=None
            )
            confirmed = Confirmed(BUNDLE_EFFECTIVE)
        await session.commit()
    log.info(
        "source_match_bundle_confirmed", bundle_id=str(bundle_id), state=confirmed.state
    )
    if told is not None:
        await crs.notify(session, [told])
    return confirmed


async def _end_open_request(
    session: AsyncSession,
    project_id: uuid.UUID,
    key: str,
    *,
    may_replace: Any,
    now: datetime,
) -> tuple[ChangeRequest | None, bool]:
    """Take the ref's open request out of the way, or refuse. It is returned, and
    whether it could still be approved: only that one is replaced."""
    row, bundle = ChangeRequest, SourceMatchBundle
    request = (
        await session.scalars(
            select(row)
            .where(
                row.target_kind == SOURCE_MATCH,
                row.target_id == project_id,
                row.target_key == key,
                row.state == approval_core.PENDING,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).one_or_none()
    if request is None:
        return None, False
    # Who may read it, and what is written on it now, goes with the project's group.
    await crs.follow_target(session, request)
    if approval_core.has_expired(request.expires_at, now):
        await crs.end_request(session, request, "expired", now)
        return request, False
    waiting = (bundle.change_request_id == request.id, bundle.state == BUNDLE_PENDING_APPROVAL)
    # Nobody can approve one whose bundle has ended, with its branch for example.
    alive = await session.scalar(select(bundle.id).where(*waiting)) is not None
    if alive:
        if not may_replace(request):
            raise SourceMatchConflict(
                REQUEST_OPEN, "a request to confirm decisions of this branch is open"
            )
        await session.execute(
            update(bundle)
            .where(*waiting)
            .values(state=BUNDLE_SUPERSEDED)
            .execution_options(synchronize_session=False)
        )
    await crs.end_request(session, request, "cancelled", now)
    return request, alive


async def _replaced_by(
    session: AsyncSession,
    project: Project,
    bundle: SourceMatchBundle,
    request: ChangeRequest,
    actor: CurrentUser,
    reason: str | None,
) -> crs.Outcome | None:
    """Say on the ref's request that ``bundle`` took its place, and why. What its
    requester is told is returned."""
    request.decision_note = reason
    _emit_audit(
        session,
        project,
        action="source_match.request_replaced",
        about=request,
        diff={
            "project_id": str(project.id),
            "ref": bundle.ref,
            "origin": bundle.origin,
            "replaced_by_bundle_id": str(bundle.id),
            "requested_by_user_id": (
                str(request.requested_by_user_id) if request.requested_by_user_id else None
            ),
        },
    )
    asked_by = request.requested_by_user_id
    if asked_by is None or asked_by == actor.id:
        return None
    # The notification leads to the request, which a former member cannot read.
    requester = await crs.principal_of(session, asked_by)
    if (
        requester is None
        or await effective_project_role(session, requester, project.team_id) is None
    ):
        return None
    return crs.Outcome.of(request, replaced=True)


def _emit_audit(
    session: AsyncSession,
    project: Project,
    *,
    action: str,
    about: ChangeRequest | SourceMatchBundle,
    diff: dict[str, Any],
) -> None:
    context = get_audit_context()
    actor_id = context.get("user_id")
    session.add(
        AuditLog(
            actor_user_id=uuid.UUID(str(actor_id)) if actor_id else None,
            group_id=project.team_id,
            action=action,
            target_table=(
                ChangeRequest.__tablename__
                if isinstance(about, ChangeRequest)
                else SourceMatchBundle.__tablename__
            ),
            target_id=str(about.id),
            request_id=context.get("request_id"),
            ip=context.get("ip"),
            user_agent=context.get("user_agent"),
            diff=diff,
        )
    )


def _payload(project: Project, bundle: SourceMatchBundle) -> dict[str, Any]:
    """What the request says of the bundle. Everybody in the group may read a
    request, and only a developer the decisions: those are not quoted."""
    allowed, unchecked = split_unchecked(bundle.allowed or ())
    blocking = bundle.newly_blocking or []
    return {
        "action": APPLY_BUNDLE,
        "project_id": str(project.id),
        "bundle_id": str(bundle.id),
        "ref": bundle.ref,
        "origin": bundle.origin,
        "generation": bundle.generation,
        "last_sequence": bundle.last_sequence,
        "review_id": str(bundle.review_id),
        "pinned_sha256": bundle.pinned_sha256,
        "effect_sha256": effect_digest(bundle),
        "decision_count": len(bundle.document),
        "recheck_count": len(bundle.recheck or ()),
        "allowed_count": len(allowed),
        "allowed": allowed[:MAX_NAMED],
        "unchecked_count": len(unchecked),
        "unchecked": unchecked[:MAX_NAMED],
        "newly_blocking_count": len(blocking),
        "newly_blocking": blocking[:MAX_NAMED],
    }


async def _ask(
    session: AsyncSession,
    actor: CurrentUser,
    organization: Organization,
    project: Project,
    bundle: SourceMatchBundle,
    justification: str | None,
    now: datetime,
) -> Confirmed:
    try:
        request, _ = await crs.open_request(
            session,
            actor,
            organization_id=organization.id,
            group_id=project.team_id,
            target_kind=SOURCE_MATCH,
            target_id=project.id,
            target_key=request_key(bundle.ref, bundle.origin),
            payload=await asyncio.to_thread(_payload, project, bundle),
            classification="loosening" if bundle.allowed else "other",
            base_revision=organization.policy_revision,
            justification=justification,
            now=now,
        )
    except crs.ChangeRequestAlreadyOpen as exc:
        raise SourceMatchConflict(REQUEST_OPEN, str(exc)) from None
    await _move(
        session,
        bundle,
        was=BUNDLE_READY,
        state=BUNDLE_PENDING_APPROVAL,
        change_request_id=request.id,
        expires_at=None,
    )
    return Confirmed(BUNDLE_PENDING_APPROVAL, request.id)


async def _move(session: AsyncSession, bundle: SourceMatchBundle, *, was: str, **to: Any) -> None:
    """From one state into the next, unless its time is over or a cleanup was faster."""
    row = SourceMatchBundle
    moved = await session.scalar(
        update(row)
        .where(
            row.id == bundle.id,
            row.state == was,
            or_(row.expires_at.is_(None), row.expires_at > func.clock_timestamp()),
        )
        .values(**to)
        .returning(row.id)
        .execution_options(synchronize_session=False)
    )
    if moved is None:
        _, over = await _whole(session, row.id == bundle.id)
        if over:
            raise SourceMatchConflict(*_NOT_READY[BUNDLE_EXPIRED])
        raise _changed("the preview ended meanwhile")


async def _put_in_force(
    session: AsyncSession,
    organization: Organization,
    project: Project,
    bundle: SourceMatchBundle,
    *,
    was: str,
    request_id: uuid.UUID | None,
) -> None:
    """``bundle`` takes the place of its base, which :func:`refuse_changed` has made
    sure of."""
    row = SourceMatchBundle
    await session.execute(
        update(row)
        .where(row.id == bundle.base_bundle_id, row.state == BUNDLE_EFFECTIVE)
        .values(state=BUNDLE_SUPERSEDED)
        .execution_options(synchronize_session=False)
    )
    await _move(
        session,
        bundle,
        was=was,
        state=BUNDLE_EFFECTIVE,
        approved=request_id is not None,
        approval_settings=await _settings(session, organization, project),
        confirmed_at=func.now(),
        expires_at=None,
    )
    # The listener has no rows of bundles: they hold thousands of file keys.
    _emit_audit(
        session,
        project,
        action="source_match.confirmed",
        about=bundle,
        diff={
            "project_id": str(project.id),
            "ref": bundle.ref,
            "origin": bundle.origin,
            "generation": bundle.generation,
            "last_sequence": bundle.last_sequence,
            "pinned_sha256": bundle.pinned_sha256,
            "replaces": str(bundle.base_bundle_id) if bundle.base_bundle_id else None,
            "allowed_count": len(bundle.allowed or ()),
            "newly_blocking_count": len(bundle.newly_blocking or ()),
            "change_request_id": str(request_id) if request_id else None,
        },
    )
    await session.flush()


# ---------------------------------------------------------------------------
# The change request
# ---------------------------------------------------------------------------


async def bundle_authority(
    session: AsyncSession, principal: CurrentUser, request: ChangeRequest
) -> bool:
    """Whether they may confirm decisions of the project. Of who decides the request
    more is asked before (``services.approval_core.decider_role``)."""
    group_id = await session.scalar(select(Project.team_id).where(Project.id == request.target_id))
    if group_id is None:
        return False
    role = await effective_project_role(session, principal, group_id)
    return role is not None and _has_at_least(role, PROJECT_WRITE_MIN_ROLE)


async def previewed_by(session: AsyncSession, request: ChangeRequest) -> Sequence[uuid.UUID]:
    """Who asked for the preview. Somebody else can have asked to confirm it."""
    row = SourceMatchBundle
    found = await session.scalars(
        select(row.requested_by_user_id).where(
            row.change_request_id == request.id, row.requested_by_user_id.is_not(None)
        )
    )
    return [person for person in found if person is not None]


async def apply_bundle_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Put the bundle in force that the request was made about."""
    from services.project_check_changes import locked_project, unappliable

    payload = request.payload if isinstance(request.payload, dict) else {}
    await session.execute(lock_registration(exclusive=False))
    await session.execute(lock_project(request.target_id, exclusive=True))
    project = await locked_project(session, request)
    row = SourceMatchBundle
    bundle, _ = await _whole(
        session,
        row.change_request_id == request.id,
        row.project_id == project.id,
        row.state == BUNDLE_PENDING_APPROVAL,
    )
    if bundle is None:
        raise unappliable("the decisions of this request do not wait for approval any more")
    if (
        payload.get("action") != APPLY_BUNDLE
        or payload.get("project_id") != str(project.id)
        or payload.get("bundle_id") != str(bundle.id)
        or request.target_key != request_key(bundle.ref, bundle.origin)
        or payload.get("pinned_sha256") != bundle.pinned_sha256
        or payload.get("effect_sha256") != await asyncio.to_thread(effect_digest, bundle)
    ):
        raise unappliable("the request is not about the decisions that wait for it")
    try:
        await refuse_changed(session, project, bundle)
        organization = (
            await session.execute(
                select(Organization).where(Organization.id == request.organization_id)
            )
        ).scalar_one()
        await _put_in_force(
            session,
            organization,
            project,
            bundle,
            was=BUNDLE_PENDING_APPROVAL,
            request_id=request.id,
        )
    except SourceMatchConflict as exc:
        raise unappliable(str(exc)) from None


def close_bundle_request(request: ChangeRequest, state: str) -> Sequence[Update]:
    row = SourceMatchBundle
    return (
        update(row)
        .where(row.change_request_id == request.id, row.state == BUNDLE_PENDING_APPROVAL)
        .values(state=_ENDS_AS[state])
        .execution_options(synchronize_session=False),
    )


__all__ = [
    "APPLY_BUNDLE",
    "Confirmed",
    "MAX_JUSTIFICATION",
    "MAX_NAMED",
    "PREVIEW_CHANGED",
    "REQUEST_OPEN",
    "apply_bundle_request",
    "bundle_authority",
    "close_bundle_request",
    "confirm_bundle",
    "effect_digest",
    "is_bundle_request",
    "previewed_by",
    "reach_bundle",
    "refuse_changed",
    "request_key",
]
