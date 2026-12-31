# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
License policy service — v2.2 (Track C — c1 "per-team/org dynamic license policy").

Pure async DB I/O for the ``/v1/license-policies`` HTTP surface. Mirrors the
shape of :mod:`services.api_key_service` (domain exceptions carrying
``status_code`` / ``title``, ``bind_audit_team`` before commit, structlog).

What c1 delivers (THIS PR):
  - CRUD on ``license_policies`` rows (upsert team / org, get, list, delete).
  - RBAC: team policies require ``team_admin`` of that team (or super_admin);
    org-default policies require super_admin.
  - ``get_effective_policy`` — the precedence resolver c2 will call:
        team (present + enabled) → org default (present + enabled) → None.
  - ``effective_category`` — a PURE helper that resolves a SINGLE, SIMPLE SPDX
    id (NOT a compound expression) against a policy + a static-catalog default.

What c1 does NOT do:
  - It does NOT touch ``services.policy_gate``. Wiring the gate to consult these
    policies is c2.
  - ``effective_category`` handles ONLY a single SPDX id. Compound expressions
    (``A AND B``, ``A OR B``, ``A WITH exc``) and SPDX adversarial-input
    hardening are c2 (it will consume ``compound_operator_strategy``). Passing a
    compound string here is the caller's bug; this helper does not split it.

Audit:
  The SQLAlchemy ``before_flush`` listener emits an ``audit_logs`` row for each
  INSERT / UPDATE / DELETE on ``license_policies``. Services call
  :func:`core.audit.bind_audit_team` after the access gate and before the
  mutating commit so the resulting ``audit_logs.team_id`` is non-NULL.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import structlog
from sqlalchemy import ARRAY, String, and_, func, literal, or_, select
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from core.audit import bind_audit_team
from core.authz import can_access_group, super_admin_group_filter, super_admin_reaches
from core.security import CurrentUser
from models import GroupLicenseException, License, LicensePolicy, Organization, Team
from schemas.license_policy import (
    _MAX_EXCEPTIONS,
    AppliedLicenseException,
    AppliedLicenseExceptions,
    LicenseException,
    LicensePolicyOut,
    LicensePolicyUpsertIn,
    TeamLicensePolicyOut,
    _default_compound_strategy,
)
from services.approval_core import is_lock_busy
from services.group_service import (
    _LOCK_TIMEOUT_SECONDS,
    group_scoped_subquery_predicate,
    subtree_scope_filter,
)
from services.license_expression import license_ids

log = structlog.get_logger("license_policy.service")


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class LicensePolicyError(Exception):
    """Base class for license-policy domain errors. Each carries an HTTP status."""

    status_code: int = 400
    title: str = "License Policy Error"


class LicensePolicyNotFound(LicensePolicyError):
    status_code = 404
    title = "License Policy Not Found"


class LicensePolicyForbidden(LicensePolicyError):
    status_code = 403
    title = "Forbidden"


class LicensePolicyConflict(LicensePolicyError):
    """409 — uniqueness conflict (e.g. a second org-default for the same org)."""

    status_code = 409
    title = "License Policy Conflict"


class LicensePolicyBusy(LicensePolicyError):
    """503: a move of a group or another change holds a row this one needs for
    longer than the wait limit. Nothing was changed; try again."""

    status_code = 503
    title = "License Policy Busy"


class LicensePolicyValidationError(LicensePolicyError):
    """422 — a waiver violates governance policy (e.g. a forbidden-license waiver
    with no expiry, or one that outlives ``LICENSE_WAIVE_MAX_DAYS``)."""

    status_code = 422
    title = "License Policy Validation Error"


class LicenseExceptionNotOneLicense(LicensePolicyValidationError):
    """422 for a new exception that names an expression. The gate looks for an
    exception by each license of it, so one for the whole would never apply."""

    def __init__(self, spdx_id: str) -> None:
        self.licenses = license_ids(spdx_id)
        super().__init__(
            f"an exception names one license, and '{spdx_id}' is an expression; "
            f"add one for each license that needs it: {', '.join(self.licenses)}"
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(tz=UTC)


# ---------------------------------------------------------------------------
# Forbidden-license waiver TTL governance
# ---------------------------------------------------------------------------
#
# A waiver on a *forbidden* license relaxes the build gate, so it must NOT be
# allowed to live forever: it requires an expiry, capped at
# ``LICENSE_WAIVE_MAX_DAYS`` (default 90). Conditional / allowed licenses may be
# waived indefinitely. To decide "is this SPDX id forbidden?" we resolve the
# license's BASE category (the policy's overrides + the static catalog +
# unknown-posture) WITHOUT the exception itself — i.e. ``effective_category``
# precedence steps 2–4, skipping the step-1 exception match.

_DEFAULT_MAX_WAIVE_DAYS = 90
# Shorter than the licence cap on purpose — a malicious waiver is a stopgap
# while an advisory is challenged upstream, not a settled decision.
_DEFAULT_MALICIOUS_WAIVE_DAYS = 30
# Default unknown-license posture when no policy row exists yet (mirrors
# ``schemas.license_policy.LicensePolicyUpsertIn.unknown_license_category``).
_DEFAULT_UNKNOWN_POSTURE = "conditional"


def _max_waive_days() -> int:
    """The cap on a forbidden-license waiver's lifetime, in days.

    Read at call time from ``LICENSE_WAIVE_MAX_DAYS`` (CLAUDE.md rule #11 — no
    module-level env caching). Unset / unparseable / non-positive → the default
    (90); a bad value is ignored with a warning rather than crashing a waive.
    """
    raw = os.getenv("LICENSE_WAIVE_MAX_DAYS")
    if raw is None or raw.strip() == "":
        return _DEFAULT_MAX_WAIVE_DAYS
    try:
        value = int(raw.strip())
    except (TypeError, ValueError):
        log.warning("license_policy.max_waive_days_unparseable", env_var="LICENSE_WAIVE_MAX_DAYS")
        return _DEFAULT_MAX_WAIVE_DAYS
    if value <= 0:
        log.warning("license_policy.max_waive_days_out_of_range", env_var="LICENSE_WAIVE_MAX_DAYS")
        return _DEFAULT_MAX_WAIVE_DAYS
    return value


def _static_category(spdx_id: str) -> str:
    """Static-catalog category for a single simple SPDX id (``"unknown"`` on miss).

    Lazily imports the heavy ``tasks.scan_source`` catalog so importing this
    service stays cheap, and avoids a circular import with ``services.policy_gate``
    (which imports ``effective_category`` from here).
    """
    from tasks.scan_source import _LICENSE_CATEGORY_DEFAULTS

    return str(_LICENSE_CATEGORY_DEFAULTS.get(spdx_id, "unknown"))


def _base_category(
    spdx_id: str,
    category_overrides: dict[str, Any] | None,
    unknown_posture: str,
) -> str:
    """Resolve the category of *spdx_id* IGNORING any waiver (exception).

    Mirrors ``effective_category`` precedence steps 2–4: explicit override →
    static catalog (if concrete) → unknown posture.
    """
    overrides = category_overrides or {}
    if spdx_id in overrides:
        return str(overrides[spdx_id])
    static = _static_category(spdx_id)
    if static != "unknown":
        return static
    return unknown_posture


def _max_malicious_waive_days() -> int:
    """Cap on a malicious-package waiver's lifetime, in days.

    Deliberately shorter than the licence cap. A licence waiver can be a
    settled decision — counsel cleared the dependency. A malicious waiver only
    buys time to challenge the advisory upstream and wait for the next
    snapshot, so a long one is a decision nobody finished making.

    Read at call time from ``MALICIOUS_WAIVE_MAX_DAYS`` (rule #11).
    """
    raw = os.getenv("MALICIOUS_WAIVE_MAX_DAYS")
    if raw is None or raw.strip() == "":
        return _DEFAULT_MALICIOUS_WAIVE_DAYS
    try:
        value = int(raw.strip())
    except (TypeError, ValueError):
        log.warning("license_policy.bad_malicious_waive_days", env_var="MALICIOUS_WAIVE_MAX_DAYS")
        return _DEFAULT_MALICIOUS_WAIVE_DAYS
    if value <= 0:
        log.warning("license_policy.bad_malicious_waive_days", env_var="MALICIOUS_WAIVE_MAX_DAYS")
        return _DEFAULT_MALICIOUS_WAIVE_DAYS
    return value


def _prune_expired_waivers(exceptions: list[Any]) -> list[Any]:
    """Drop waivers whose expiry has passed.

    The gate already ignores them, so no verdict changes — this keeps the
    persisted array equal to the live set, which is what makes the policy
    response worth reading during an incident.
    """
    now = _now()
    live: list[Any] = []
    for exc in exceptions:
        raw = exc.get("expires_at") if isinstance(exc, dict) else None
        if not isinstance(raw, str):
            continue
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        if parsed > now:
            live.append(exc)
    return live


def _enforce_malicious_ttl(exceptions: list[Any]) -> None:
    """Reject a malicious waiver that outlives the cap.

    The schema makes ``expires_at`` required; this adds the bound a required
    field cannot express — that it is not so far out as to be permanent in
    practice. Without it ``9999-12-31`` is a valid answer, which is exactly
    the open-ended waiver the required field was meant to prevent.

    Already-expired entries are NOT rejected. Rejecting them would lock the
    whole policy: a waiver written 30 days ago lapses, and from then on any
    read-edit-write round trip fails validation, including edits that have
    nothing to do with this axis. They are pruned on write instead (see
    ``_prune_expired_waivers``), which also keeps the stored array equal to
    the set of live waivers.
    """
    max_days = _max_malicious_waive_days()
    now = _now()
    cap = now + timedelta(days=max_days)
    for exc in exceptions:
        expires_at = exc.expires_at
        if expires_at.tzinfo is None:
            # Naive input is read as UTC everywhere downstream; say so rather
            # than letting an operator's local midnight drift by their offset.
            raise LicensePolicyValidationError(
                f"the exception for '{exc.component_purl}' must give expires_at "
                "with a timezone (e.g. 2026-08-20T00:00:00Z)"
            )
        if expires_at > cap:
            raise LicensePolicyValidationError(
                f"the exception for '{exc.component_purl}' exceeds the maximum of "
                f"{max_days} days"
            )


def _enforce_forbidden_ttl(
    exceptions: list[LicenseException],
    category_overrides: dict[str, Any] | None,
    unknown_posture: str,
    policy: LicensePolicy | None = None,
    stored_forbidden: Collection[str] = (),
) -> None:
    """Reject any waiver on a forbidden license that has no expiry, or one that
    outlives the ``LICENSE_WAIVE_MAX_DAYS`` cap. Raises 422.

    *category_overrides* / *unknown_posture* describe the policy the waiver lands
    in (the existing row for the add-shortcut, the incoming payload for a PUT),
    so an override that demotes a forbidden license to conditional correctly
    skips the requirement, and one that promotes a license to forbidden enforces
    it. *policy* is the one the message names, when it is not the caller's own.
    *stored_forbidden* are the licenses forbidden without any policy, see
    :func:`_stored_forbidden`.
    """
    max_days = _max_waive_days()
    cap = _now() + timedelta(days=max_days)
    by = ""
    if policy is not None:
        by = f" (license policy of {_owner_of(policy)})"
    for exc in exceptions:
        category = _base_category(exc.spdx_id, category_overrides, unknown_posture)
        if category != "forbidden" and exc.spdx_id not in stored_forbidden:
            continue
        if exc.expires_at is None:
            raise LicensePolicyValidationError(
                f"an exception for the forbidden license '{exc.spdx_id}'{by} must set an "
                f"expiry of at most {max_days} days"
            )
        expires_at = exc.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at > cap:
            raise LicensePolicyValidationError(
                f"the exception expiry for the forbidden license '{exc.spdx_id}'{by} "
                f"exceeds the maximum of {max_days} days"
            )


def _never_applies(spdx_id: str) -> Literal["expression", "unreadable"] | None:
    """Why the gate finds no exception with this name for any license: it looks for
    one by each license of an expression, and for none where it cannot read one, as
    in ``Apache License 2.0``."""
    names = license_ids(spdx_id)
    if not names:
        return "unreadable"
    return None if names == (spdx_id,) else "expression"


def _reject_new_expressions(
    exceptions: Iterable[LicenseException], stored: Iterable[Any] = ()
) -> None:
    """Reject an exception for an expression, except one that is *stored*: a
    save of the whole policy sends those back, and one must not block a change
    of something else."""
    known = {
        (entry.get("spdx_id"), entry.get("component_purl"))
        for entry in stored
        if isinstance(entry, dict)
    }
    for exc in exceptions:
        if (exc.spdx_id, exc.component_purl) in known:
            continue
        if _never_applies(exc.spdx_id) == "expression":
            raise LicenseExceptionNotOneLicense(exc.spdx_id)


def _owner_of(policy: LicensePolicy) -> str:
    return f"group {policy.team_id}" if policy.team_id is not None else "the organization"


def _aware(moment: datetime | None) -> datetime | None:
    """*moment*, read as UTC when it has no timezone."""
    if moment is not None and moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment


def _is_time_limited(expires_at: datetime | None) -> bool:
    """Whether an exception for a forbidden license may have this expiry."""
    return expires_at is not None and expires_at <= _now() + timedelta(days=_max_waive_days())


async def _can_admin_team(session: AsyncSession, actor: CurrentUser, team_id: uuid.UUID) -> bool:
    """True iff *actor* may write the policy of *team_id* (team_admin or super)."""
    if await super_admin_reaches(session, actor, team_id):
        return True
    return actor.team_roles.get(team_id) == "group_admin"


def _apply_upsert(row: LicensePolicy, payload: LicensePolicyUpsertIn) -> None:
    """Copy validated upsert fields onto an ORM row (create or update path)."""
    # ``mode="json"`` collapses the Literal-typed dicts to plain ``dict[str, str]``
    # / JSON-safe values so the JSONB columns (``dict[str, Any]``) accept them and
    # mypy sees compatible types.
    dumped = payload.model_dump(mode="json")
    row.name = payload.name
    row.category_overrides = dumped["category_overrides"]
    row.license_exceptions = dumped["license_exceptions"]
    # Left out is not the same as empty: a client that does not know the field, or
    # does not show it, must not remove what it holds.
    given = "malicious_exceptions" in payload.model_fields_set
    held = dumped["malicious_exceptions"] if given else row.malicious_exceptions or []
    row.malicious_exceptions = _prune_expired_waivers(held)
    row.unknown_license_category = payload.unknown_license_category
    row.compound_operator_strategy = dumped["compound_operator_strategy"]
    row.enabled = payload.enabled


async def _resolve_team_org(session: AsyncSession, team_id: uuid.UUID) -> uuid.UUID:
    """Return the organization_id for *team_id*, or raise 404 if the team is gone."""
    org_id = (
        await session.execute(select(Team.organization_id).where(Team.id == team_id))
    ).scalar_one_or_none()
    if org_id is None:
        # Existence-hide: don't leak whether the team exists.
        raise LicensePolicyNotFound(f"team {team_id} not found")
    return org_id


async def _lock_group(session: AsyncSession, team_id: uuid.UUID) -> None:
    """Hold the group's row until the change of its policy or exceptions commits.

    Two changes at once then follow each other, also when neither the policy nor the
    exception exists yet. The one that waited reads what the first wrote. A change
    of the projects or members of the group does not wait.
    """
    found = await session.scalar(
        select(Team.id).where(Team.id == team_id).with_for_update(key_share=True)
    )
    if found is None:
        raise LicensePolicyNotFound(f"team {team_id} not found")


async def _stored_forbidden(session: AsyncSession, spdx_ids: Collection[str]) -> frozenset[str]:
    """Those of the licenses that are stored as forbidden. A license is judged by
    that where there is no policy, whatever the catalog says of it now."""
    if not spdx_ids:
        return frozenset()
    rows = await session.scalars(
        select(License.spdx_id).where(
            License.spdx_id == func.any(literal(list(spdx_ids), ARRAY(String))),
            License.category == "forbidden",
        )
    )
    return frozenset(str(spdx_id) for spdx_id in rows)


# ---------------------------------------------------------------------------
# upsert_team_policy
# ---------------------------------------------------------------------------


async def upsert_team_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
    payload: LicensePolicyUpsertIn,
) -> LicensePolicy:
    """
    Create or update the license policy for *team_id*.

    RBAC: ``team_admin`` of *team_id* (or super_admin). A second PUT UPDATES the
    existing row (idempotent on the (org, team) scope — no duplicate created).
    """
    org_id = await _resolve_team_org(session, team_id)

    if not await _can_admin_team(session, actor, team_id):
        raise LicensePolicyForbidden(
            f"actor lacks permission to write the license policy for team {team_id}"
        )

    # Forbidden-license waivers in the incoming policy must carry a capped
    # expiry. Evaluate against the PAYLOAD (a PUT replaces overrides + exceptions
    # wholesale), not any pre-existing row.
    _enforce_forbidden_ttl(
        payload.license_exceptions,
        payload.category_overrides,
        payload.unknown_license_category,
    )
    _enforce_malicious_ttl(payload.malicious_exceptions)

    try:
        return await _upsert_team_policy_locked(session, actor, org_id, team_id, payload)
    except DBAPIError as exc:
        if not is_lock_busy(exc):
            raise
        await session.rollback()
        raise LicensePolicyBusy(
            "another change to this organization's groups or policies is in progress; try again"
        ) from exc


async def _upsert_team_policy_locked(
    session: AsyncSession,
    actor: CurrentUser,
    org_id: uuid.UUID,
    team_id: uuid.UUID,
    payload: LicensePolicyUpsertIn,
) -> LicensePolicy:
    """The part of :func:`upsert_team_policy` that waits for other changes."""
    bind_audit_team(team_id)
    # A new policy refers to the organization, whose row a move of the group locks
    # before the group's. In the same order here, neither waits for the other.
    wait = f"{int(_LOCK_TIMEOUT_SECONDS * 1000)}ms"
    await session.execute(select(func.set_config("lock_timeout", wait, True)))
    await session.execute(
        select(Organization.id)
        .where(Organization.id == org_id)
        .with_for_update(read=True, key_share=True)
    )
    await _lock_group(session, team_id)

    existing = (
        await session.execute(
            select(LicensePolicy).where(
                LicensePolicy.organization_id == org_id,
                LicensePolicy.team_id == team_id,
            )
        )
    ).scalar_one_or_none()

    besides = list(
        await session.scalars(
            select(GroupLicenseException)
            .where(GroupLicenseException.group_id == team_id)
            .with_for_update()
        )
    )
    # The editor starts a first policy of the team from the one it is under.
    above = await get_effective_policy(session, team_id=team_id)
    _reject_new_expressions(
        payload.license_exceptions,
        [
            *(existing.license_exceptions if existing is not None else ()),
            *map(_as_entry, besides),
            *(above.license_exceptions if above is not None else ()),
        ],
    )

    created = existing is None
    if existing is None:
        row = LicensePolicy(
            organization_id=org_id,
            team_id=team_id,
            created_by_user_id=actor.id,
        )
        _apply_upsert(row, payload)
        session.add(row)
    else:
        row = existing
        _apply_upsert(row, payload)
        row.updated_at = _now()

    # A PUT replaces the team's exceptions as a whole, also those added while it
    # had no policy: one left out of the request must not go on applying.
    for beside in besides:
        await session.delete(beside)

    try:
        await session.commit()
    except IntegrityError as exc:  # pragma: no cover - guarded by the SELECT above
        await session.rollback()
        raise LicensePolicyConflict(
            f"license policy for team {team_id} conflicts with an existing row"
        ) from exc

    await session.refresh(row)
    log.info(
        "license_policy.team_upsert",
        actor_id=str(actor.id),
        policy_id=str(row.id),
        team_id=str(team_id),
        created=created,
        enabled=row.enabled,
    )
    return row


# ---------------------------------------------------------------------------
# add / remove a single license exception (the "waive this component" shortcut)
# ---------------------------------------------------------------------------


async def _own_policy_for_update(
    session: AsyncSession, org_id: uuid.UUID, team_id: uuid.UUID
) -> LicensePolicy | None:
    """The team's own policy row, locked: two concurrent changes of its
    exceptions must not both start from the same list."""
    return (
        await session.execute(
            select(LicensePolicy)
            .where(LicensePolicy.organization_id == org_id, LicensePolicy.team_id == team_id)
            .with_for_update()
        )
    ).scalar_one_or_none()


def _is_for(entry: Any, spdx_id: str, component_purl: str | None) -> bool:
    return (
        isinstance(entry, dict)
        and entry.get("spdx_id") == spdx_id
        and entry.get("component_purl") == component_purl
    )


async def _own_exception(
    session: AsyncSession, team_id: uuid.UUID, spdx_id: str, component_purl: str | None
) -> GroupLicenseException | None:
    return (
        await session.execute(
            select(GroupLicenseException)
            .where(
                GroupLicenseException.group_id == team_id,
                GroupLicenseException.spdx_id == spdx_id,
                GroupLicenseException.component_purl.is_not_distinct_from(component_purl),
            )
            .with_for_update()
        )
    ).scalar_one_or_none()


async def _require_exception_write(
    session: AsyncSession, actor: CurrentUser, team_id: uuid.UUID, spdx_id: str, action: str
) -> uuid.UUID:
    """The team's organization, for one who may write its exceptions."""
    org_id = await _resolve_team_org(session, team_id)
    if not await _can_admin_team(session, actor, team_id):
        log.warning(
            "license_policy.exception_denied",
            actor_id=str(actor.id),
            team_id=str(team_id),
            spdx_id=spdx_id,
            action=action,
        )
        raise LicensePolicyForbidden(
            f"actor lacks permission to write the license policy for team {team_id}"
        )
    bind_audit_team(team_id)
    return org_id


async def add_license_exception(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
    exception: LicenseException,
) -> TeamLicensePolicyOut:
    """Add (or update) one license exception of the team.

    The "waive this component" shortcut from the Licenses screen, avoiding a
    read-modify-write of the whole policy. Idempotent on
    ``(spdx_id, component_purl)``: a repeat updates the reason / expiry instead
    of duplicating. A team with a policy of its own has it in there. One without
    keeps the policy it is under, and the exception is stored beside it
    (:class:`GroupLicenseException`). 409 while the team's own policy is
    switched off: nothing reads its exceptions then.

    RBAC: ``team_admin`` of *team_id* (or super_admin).
    """
    spdx_id, purl = exception.spdx_id, exception.component_purl
    org_id = await _require_exception_write(session, actor, team_id, spdx_id, "add")
    _reject_new_expressions([exception])
    await _lock_group(session, team_id)
    row = await _own_policy_for_update(session, org_id, team_id)
    if row is not None and not row.enabled:
        raise LicensePolicyConflict(
            f"the license policy of team {team_id} is disabled; enable or delete it "
            "before adding an exception"
        )
    base = row or await get_effective_policy(session, team_id=team_id)
    _enforce_forbidden_ttl(
        [exception],
        base.category_overrides if base is not None else None,
        base.unknown_license_category if base is not None else _DEFAULT_UNKNOWN_POSTURE,
        policy=base,
        stored_forbidden=await _stored_forbidden(session, [spdx_id]) if base is None else (),
    )

    beside = await _own_exception(session, team_id, spdx_id, purl)
    if row is not None:
        excs = [e for e in (row.license_exceptions or []) if not _is_for(e, spdx_id, purl)]
        excs.append(exception.model_dump(mode="json"))
        if len(excs) > _MAX_EXCEPTIONS:
            raise LicensePolicyError(f"license_exceptions exceeds {_MAX_EXCEPTIONS} entries")
        row.license_exceptions = excs
        row.updated_at = _now()
        if beside is not None:
            # From before the team had a policy. Left there, it would outlast an
            # expiry that this change brings forward.
            await session.delete(beside)
    else:
        if beside is None:
            own = select(func.count()).where(GroupLicenseException.group_id == team_id)
            if int((await session.execute(own)).scalar_one()) >= _MAX_EXCEPTIONS:
                raise LicensePolicyError(f"license_exceptions exceeds {_MAX_EXCEPTIONS} entries")
            beside = GroupLicenseException(
                group_id=team_id,
                spdx_id=spdx_id,
                component_purl=purl,
                created_by_user_id=actor.id,
            )
            session.add(beside)
        beside.reason = exception.reason
        beside.expires_at = _aware(exception.expires_at)
        beside.time_limited = _is_time_limited(beside.expires_at)
        beside.updated_at = _now()

    try:
        await session.commit()
    except IntegrityError as exc:
        # Another request added the same exception first.
        await session.rollback()
        raise LicensePolicyConflict(
            f"the exceptions of team {team_id} were changed at the same time; retry"
        ) from exc
    log.info(
        "license_policy.exception_add",
        actor_id=str(actor.id),
        team_id=str(team_id),
        policy_id=str(row.id) if row is not None else None,
        spdx_id=spdx_id,
        component_scoped=bool(purl),
    )
    return await describe_team_policy(session, org_id, team_id)


async def remove_license_exception(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
    spdx_id: str,
    component_purl: str | None = None,
) -> TeamLicensePolicyOut:
    """Remove the team's own exception matching (spdx_id, component_purl).

    Un-waive. Nothing to remove is no error (idempotent delete). An exception of
    a group above, or of the organization, stays: it is removed there. RBAC:
    ``team_admin`` of *team_id*.
    """
    org_id = await _require_exception_write(session, actor, team_id, spdx_id, "remove")
    await _lock_group(session, team_id)
    row = await _own_policy_for_update(session, org_id, team_id)
    if row is not None:
        entries = row.license_exceptions or []
        kept = [e for e in entries if not _is_for(e, spdx_id, component_purl)]
        if kept != entries:
            row.license_exceptions = kept
            row.updated_at = _now()
    beside = await _own_exception(session, team_id, spdx_id, component_purl)
    if beside is not None:
        await session.delete(beside)
    await session.commit()
    log.info(
        "license_policy.exception_remove",
        actor_id=str(actor.id),
        team_id=str(team_id),
        policy_id=str(row.id) if row is not None else None,
        spdx_id=spdx_id,
    )
    return await describe_team_policy(session, org_id, team_id)


async def list_license_exceptions(
    session: AsyncSession, actor: CurrentUser, *, team_id: uuid.UUID
) -> AppliedLicenseExceptions:
    """The exceptions on the team: its own, and those it has from above. RBAC as
    :func:`get_policy`."""
    await _resolve_team_org(session, team_id)
    if not await can_access_group(session, actor, team_id):
        raise LicensePolicyForbidden(f"actor is not a member of team {team_id}")
    return await _applied_exceptions(session, team_id)


async def _applied_exceptions(
    session: AsyncSession, team_id: uuid.UUID
) -> AppliedLicenseExceptions:
    scope = (await _load_scopes(session, [team_id]))[team_id]
    return AppliedLicenseExceptions(team_id=team_id, license_exceptions=_listed(scope))


def _listed(scope: _Scope) -> list[AppliedLicenseException]:
    now = _now()
    items = [
        AppliedLicenseException(
            spdx_id=e.spdx_id,
            reason=e.reason,
            expires_at=e.expires_at,
            component_purl=e.component_purl,
            group_id=e.group_id,
            source="group",
            in_force=(why := _why_not_under(e, scope, now)) is None,
            not_in_force_reason=why,
        )
        for e in scope.exceptions
    ]
    policy = scope.policy
    for entry in (policy.license_exceptions or []) if policy is not None else []:
        if isinstance(entry, dict) and isinstance(entry.get("spdx_id"), str):
            lapsed: Literal["expression", "unreadable", "expired"] | None
            lapsed = _never_applies(entry["spdx_id"])
            if lapsed is None and _is_expired(entry.get("expires_at"), now):
                lapsed = "expired"
            items.append(
                AppliedLicenseException(
                    spdx_id=entry["spdx_id"],
                    reason=str(entry.get("reason") or ""),
                    expires_at=entry.get("expires_at"),
                    component_purl=entry.get("component_purl"),
                    group_id=policy.team_id if policy is not None else None,
                    source="policy",
                    in_force=lapsed is None,
                    not_in_force_reason=lapsed,
                )
            )
    return items


async def describe_team_policy(
    session: AsyncSession, org_id: uuid.UUID, team_id: uuid.UUID
) -> TeamLicensePolicyOut:
    """The policy the team is under and the exceptions on it.

    What an exception write answers with, also when no policy applies: the
    fields a policy always has are then filled as ``policy_in_effect`` says.
    """
    scope = (await _load_scopes(session, [team_id]))[team_id]
    own = [e for e in scope.exceptions if e.group_id == team_id]
    policy = scope.policy
    if policy is not None:
        stored = LicensePolicyOut.model_validate(policy)
    else:
        now = _now()
        stored = LicensePolicyOut(
            id=team_id,
            organization_id=org_id,
            team_id=team_id,
            name=None,
            category_overrides={},
            license_exceptions=[],
            unknown_license_category=_DEFAULT_UNKNOWN_POSTURE,
            compound_operator_strategy={
                str(k): str(v) for k, v in _default_compound_strategy().items()
            },
            enabled=True,
            created_by_user_id=None,
            created_at=min((e.created_at for e in own), default=now),
            updated_at=max((e.updated_at for e in own), default=now),
        )
    kept = policy.malicious_exceptions if policy is not None else []
    if policy is None or policy.team_id != team_id:
        own_policy = select(LicensePolicy.malicious_exceptions).where(
            LicensePolicy.organization_id == org_id, LicensePolicy.team_id == team_id
        )
        kept = (await session.execute(own_policy)).scalar_one_or_none() or []
    fields = stored.model_dump()
    fields["license_exceptions"] = [*fields["license_exceptions"], *map(_as_entry, own)]
    return TeamLicensePolicyOut(
        **fields,
        applied_exceptions=_listed(scope),
        own_malicious_exceptions=[
            entry
            for entry in kept
            if isinstance(entry, dict) and not _is_expired(entry.get("expires_at"), _now())
        ],
        policy_in_effect=policy is not None,
    )


# ---------------------------------------------------------------------------
# upsert_org_policy
# ---------------------------------------------------------------------------


async def upsert_org_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    payload: LicensePolicyUpsertIn,
) -> LicensePolicy:
    """
    Create or update the ORG-DEFAULT license policy (``team_id IS NULL``).

    RBAC: super_admin ONLY. At most one org-default per org — the partial unique
    index ``uq_license_policies_org_default`` backstops this; the service finds
    the existing row first so the common path is a clean UPDATE.
    """
    if not await super_admin_reaches(session, actor, None):
        raise LicensePolicyForbidden("only super_admin may write the org-default license policy")

    _enforce_forbidden_ttl(
        payload.license_exceptions,
        payload.category_overrides,
        payload.unknown_license_category,
    )
    _enforce_malicious_ttl(payload.malicious_exceptions)

    existing = (
        await session.execute(
            select(LicensePolicy)
            .where(
                LicensePolicy.organization_id == organization_id,
                LicensePolicy.team_id.is_(None),
            )
            # What a request leaves out is kept from this row, so one that waited
            # must read what the first wrote.
            .with_for_update()
        )
    ).scalar_one_or_none()

    _reject_new_expressions(
        payload.license_exceptions,
        existing.license_exceptions if existing is not None else (),
    )

    created = existing is None
    if existing is None:
        row = LicensePolicy(
            organization_id=organization_id,
            team_id=None,
            created_by_user_id=actor.id,
        )
        _apply_upsert(row, payload)
        session.add(row)
    else:
        row = existing
        _apply_upsert(row, payload)
        row.updated_at = _now()

    try:
        await session.commit()
    except IntegrityError as exc:
        # A concurrent creator raced us to the single org-default slot. Surface a
        # clean 409, never a 500.
        await session.rollback()
        raise LicensePolicyConflict(
            f"an org-default license policy already exists for organization " f"{organization_id}"
        ) from exc

    await session.refresh(row)
    log.info(
        "license_policy.org_upsert",
        actor_id=str(actor.id),
        policy_id=str(row.id),
        organization_id=str(organization_id),
        created=created,
        enabled=row.enabled,
    )
    return row


# ---------------------------------------------------------------------------
# get_policy / get_effective_policy
# ---------------------------------------------------------------------------


async def get_team_policy_row(session: AsyncSession, *, team_id: uuid.UUID) -> LicensePolicy | None:
    """Return the team's own policy row (regardless of ``enabled``), or None."""
    return (
        await session.execute(select(LicensePolicy).where(LicensePolicy.team_id == team_id))
    ).scalar_one_or_none()


async def get_org_default_policy_row(
    session: AsyncSession, *, organization_id: uuid.UUID
) -> LicensePolicy | None:
    """Return the org-default policy row (regardless of ``enabled``), or None."""
    return (
        await session.execute(
            select(LicensePolicy).where(
                LicensePolicy.organization_id == organization_id,
                LicensePolicy.team_id.is_(None),
            )
        )
    ).scalar_one_or_none()


async def get_policy(
    session: AsyncSession, actor: CurrentUser, *, team_id: uuid.UUID
) -> TeamLicensePolicyOut:
    """The EFFECTIVE policy for *team_id*, with the exceptions on the team.

    A team with exceptions of its own has an answer also when no policy applies:
    it reads back what adding one answered, and sees those for malicious packages
    that its disabled policy would bring back. With neither: 404, so the UI can
    render "no policy → static fallback". RBAC: any member of *team_id* (or
    super_admin); a non-member gets 403."""
    org_id = await _resolve_team_org(session, team_id)
    if not await can_access_group(session, actor, team_id):
        raise LicensePolicyForbidden(f"actor is not a member of team {team_id}")
    found = await describe_team_policy(session, org_id, team_id)
    if not (
        found.policy_in_effect or found.license_exceptions or found.own_malicious_exceptions
    ):
        raise LicensePolicyNotFound(
            f"no enabled license policy applies to team {team_id} "
            f"(falls back to the static catalog)"
        )
    return found


async def get_org_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
) -> LicensePolicy:
    """
    Return the org-default policy row.

    RBAC is enforced at the router via ``require_super_admin_or_404`` (admin
    existence-hide). This service raises 404 if no org default exists, and
    also when the caller's super-admin reach does not cover an organisation-
    wide row (the public demo, see ``core.authz.super_admin_reaches``).
    """
    if not await super_admin_reaches(session, actor, None):
        raise LicensePolicyNotFound(
            f"no org-default license policy for organization {organization_id}"
        )
    row = await get_org_default_policy_row(session, organization_id=organization_id)
    if row is None:
        raise LicensePolicyNotFound(
            f"no org-default license policy for organization {organization_id}"
        )
    return row


async def get_effective_policy(
    session: AsyncSession,
    *,
    team_id: uuid.UUID,
    organization_id: uuid.UUID | None = None,
) -> LicensePolicy | None:
    """
    Resolve the policy that applies to *team_id* (any group in the tree, a
    project's owning group today, but the algorithm has no notion of
    "project"), in precedence order:

        the group's OWN policy (present AND enabled)
          else its nearest ancestor's policy (present AND enabled)
            else the next ancestor up, ... all the way to the root
              else the org-default policy (present AND enabled)
                else None  → caller falls back to the static catalog.

    Group-hierarchy generalisation (Phase 3): this used to be a fixed two-tier
    fall-through (team, then org-default). Groups now nest without limit
    (migrations 0090/0091), so "the org default" is really just the LAST
    stop on a chain that can be arbitrarily deep. A disabled or absent policy
    at *team_id* itself falls through to its parent group's policy, not
    straight to the org default. The org-default row is not special-cased in
    the walk below; it is exactly the ``group_id IS NULL`` entry appended
    after every real ancestor, so one loop handles both.

    This is unconditional on ``core.config.group_cascade_enabled``; that flag
    gates the RBAC *access* cascade (who may read/write a group's resources),
    a completely different axis from this one. A group's ``path`` already
    reflects its real ancestry the moment it is created (Phase 0/1), so policy
    inheritance follows the actual tree regardless of whether the permission
    cascade is turned on.

    Two round trips, not one per ancestor: *team_id*'s own ``path`` column
    already IS its full ancestor-id chain (materialised by the DB trigger), so
    one query gets the whole chain, and a second fetches every candidate
    policy row (every ancestor's + the org default's) in one ``IN`` list.
    ``organization_id``, when supplied, is IGNORED for the query itself (the
    group's own ``organization_id`` is authoritative and comes back in the
    same first query as the chain); it is accepted only so existing callers
    that already resolved it do not need to change their call sites.
    """
    return (await get_effective_policies(session, [team_id]))[team_id]


async def get_effective_policies(
    session: AsyncSession, team_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, LicensePolicy | None]:
    """:func:`get_effective_policy` for several groups, in the same two round
    trips. The ids go as arrays, so their number is not bounded by the
    parameters a statement may have."""
    scopes = await _walk(session, team_ids)
    return {team_id: policy for team_id, (policy, _) in scopes.items()}


async def _walk(
    session: AsyncSession, team_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, tuple[LicensePolicy | None, tuple[uuid.UUID, ...]]]:
    """The policy each group is under, and the groups from it up to that policy which
    have none of their own, enabled or not."""
    walked: dict[uuid.UUID, tuple[LicensePolicy | None, tuple[uuid.UUID, ...]]] = dict.fromkeys(
        team_ids, (None, ())
    )
    if not walked:
        return walked

    scopes = (
        await session.execute(
            select(Team.id, Team.path, Team.organization_id).where(
                Team.id == func.any(_uuids(walked))
            )
        )
    ).all()
    if not scopes:
        return walked

    # Nearest first: the group itself, then its immediate parent, ... up to
    # (but not including; that is the org-default row, handled separately
    # below) the root. ``path`` is root-first (the DB trigger's convention,
    # see the ``Group`` model docstring), so nearest-first is the reverse.
    chains = {group_id: (group_id, *reversed(list(path))) for group_id, path, _ in scopes}
    rows = (
        await session.execute(
            select(LicensePolicy).where(
                LicensePolicy.organization_id == func.any(_uuids({org for _, _, org in scopes})),
                or_(
                    LicensePolicy.team_id
                    == func.any(_uuids({g for c in chains.values() for g in c})),
                    LicensePolicy.team_id.is_(None),
                ),
            )
        )
    ).scalars().all()
    # Keyed by organization too: a group's row counts only inside its own.
    by_scope = {(row.organization_id, row.team_id): row for row in rows if row.enabled}
    own = {(row.organization_id, row.team_id) for row in rows}
    for group_id, _path, org_id in scopes:
        chain = chains[group_id]
        policy = by_scope.get((org_id, None))
        for place, stop in enumerate(chain):
            if (org_id, stop) in by_scope:
                policy, chain = by_scope[org_id, stop], chain[:place]
                break
        walked[group_id] = (policy, tuple(g for g in chain if (org_id, g) not in own))
    return walked


def _uuids(values: Collection[uuid.UUID]) -> Any:
    return literal(list(values), ARRAY(PG_UUID(as_uuid=True)))


# ---------------------------------------------------------------------------
# The policy as it is applied: with the exceptions stored beside it
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AppliedPolicy:
    """A policy with the exceptions of the groups under it added. It has what the
    gate reads of a :class:`LicensePolicy`, and is not stored.

    ``has_policy`` is False when there is no policy, only exceptions. A license
    is then judged as without one (``licenses.category``) except where an
    exception applies.
    """

    id: uuid.UUID | None
    has_policy: bool
    category_overrides: Mapping[str, Any]
    license_exceptions: Sequence[Any]
    malicious_exceptions: Sequence[Any]
    unknown_license_category: str
    compound_operator_strategy: Mapping[str, Any]
    enabled: bool = True


@dataclass(frozen=True)
class _Scope:
    policy: LicensePolicy | None
    #: Of the groups without a policy of their own, the nearest first. A policy
    #: replaced those of its group; rows beside one are left only by a portal of an
    #: earlier version, during an upgrade.
    exceptions: tuple[GroupLicenseException, ...]
    #: Without a policy, the licenses of ``exceptions`` that are stored as forbidden.
    stored_forbidden: frozenset[str] = frozenset()


async def _load_scopes(
    session: AsyncSession, team_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, _Scope]:
    walked = await _walk(session, team_ids)
    passed = {group_id for _, groups in walked.values() for group_id in groups}
    by_group: dict[uuid.UUID, list[GroupLicenseException]] = {}
    if passed:
        rows = await session.scalars(
            select(GroupLicenseException)
            .where(GroupLicenseException.group_id == func.any(_uuids(passed)))
            .order_by(GroupLicenseException.created_at, GroupLicenseException.id)
        )
        for row in rows:
            by_group.setdefault(row.group_id, []).append(row)
    scopes = {
        team_id: _Scope(policy, tuple(e for g in groups for e in by_group.get(g, ())))
        for team_id, (policy, groups) in walked.items()
    }
    asked = {
        e.spdx_id
        for scope in scopes.values()
        if scope.policy is None
        for e in scope.exceptions
        if not e.time_limited
    }
    if forbidden := await _stored_forbidden(session, asked):
        for team_id, scope in scopes.items():
            if scope.policy is None:
                scopes[team_id] = replace(scope, stored_forbidden=forbidden)
    return scopes


def _why_not_under(
    exception: GroupLicenseException, scope: _Scope, now: datetime
) -> Literal["expression", "unreadable", "expired", "no_expiry", "expiry_too_far"] | None:
    """Why an exception stored beside the policy of *scope* does not apply under it
    now; None when it applies."""
    policy = scope.policy
    if (never := _never_applies(exception.spdx_id)) is not None:
        return never
    if exception.expires_at is not None and exception.expires_at < now:
        return "expired"
    if exception.time_limited:
        return None
    # It was written without the limit a forbidden license asks for, and the
    # policy can have come to forbid this one since.
    category = _base_category(
        exception.spdx_id,
        policy.category_overrides if policy is not None else None,
        policy.unknown_license_category if policy is not None else _DEFAULT_UNKNOWN_POSTURE,
    )
    if category != "forbidden" and exception.spdx_id not in scope.stored_forbidden:
        return None
    return "no_expiry" if exception.expires_at is None else "expiry_too_far"


def _as_entry(exception: GroupLicenseException) -> dict[str, Any]:
    """*exception* as an entry of a policy's ``license_exceptions``."""
    return {
        "spdx_id": exception.spdx_id,
        "reason": exception.reason,
        "expires_at": exception.expires_at.isoformat() if exception.expires_at else None,
        "component_purl": exception.component_purl,
    }


async def get_applied_policies(
    session: AsyncSession, team_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, LicensePolicy | AppliedPolicy | None]:
    """What each group's licenses are judged by: :func:`get_effective_policies`
    with the exceptions beside the policy. The stored row itself, or None, when
    none of those is in force."""
    now = _now()
    applied: dict[uuid.UUID, LicensePolicy | AppliedPolicy | None] = {}
    for team_id, scope in (await _load_scopes(session, team_ids)).items():
        policy = scope.policy
        added = [_as_entry(e) for e in scope.exceptions if _why_not_under(e, scope, now) is None]
        if not added:
            applied[team_id] = policy
        elif policy is None:
            applied[team_id] = AppliedPolicy(
                id=None,
                has_policy=False,
                category_overrides={},
                license_exceptions=added,
                malicious_exceptions=[],
                unknown_license_category="unknown",
                compound_operator_strategy=dict(_default_compound_strategy().items()),
            )
        else:
            applied[team_id] = AppliedPolicy(
                id=policy.id,
                has_policy=True,
                category_overrides=policy.category_overrides or {},
                license_exceptions=[*added, *(policy.license_exceptions or [])],
                malicious_exceptions=policy.malicious_exceptions,
                unknown_license_category=policy.unknown_license_category,
                compound_operator_strategy=policy.compound_operator_strategy or {},
            )
    return applied


async def get_applied_policy(
    session: AsyncSession, team_id: uuid.UUID
) -> LicensePolicy | AppliedPolicy | None:
    return (await get_applied_policies(session, [team_id]))[team_id]


# ---------------------------------------------------------------------------
# list_policies
# ---------------------------------------------------------------------------


async def list_policies(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID | None = None,
    team_id: uuid.UUID | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[LicensePolicy], int]:
    """
    Return a paginated list of policies visible to *actor*.

    Visibility:
      - super_admin: all policies (optionally filtered by org / team).
      - everyone else: only policies for teams they belong to. Org-default rows
        (team_id IS NULL) are visible to a member of any team in that org.
    """
    page = max(page, 1)
    page_size = max(min(page_size, 200), 1)

    base = select(LicensePolicy)
    count_base = select(func.count()).select_from(LicensePolicy)

    if not await super_admin_reaches(session, actor, None):
        # On the public demo a super admin lands here too: org defaults are
        # target-less, so it sees them only through membership, and team
        # policies of demo groups through ``super_reach``.
        super_reach = super_admin_group_filter(actor, LicensePolicy.team_id)
        if not actor.team_ids and super_reach is None:
            # No memberships → nothing visible.
            return [], 0
        # Org ids the actor can see org-defaults for: orgs of the actor's
        # ACCESSIBLE teams. Phase 2 PR 2-C: this used to be
        # `Team.id.in_(team_ids)` (direct membership only); `subtree_scope_filter`
        # is the same query-time expansion `core.authz.team_scope_filter` uses,
        # applied here directly against `Team.id` (== `Group.id`; `Team` is a
        # module-level alias for `Group`) rather than through the
        # `Project`-specific subquery wrapper, since this query already starts
        # from `Team`.
        org_rows = (
            await session.execute(
                select(Team.id, Team.organization_id).where(
                    subtree_scope_filter(actor.team_ids)
                )
            )
        ).all()
        visible_org_ids = {r[1] for r in org_rows}
        team_predicate = group_scoped_subquery_predicate(
            LicensePolicy.team_id, actor.team_ids
        )
        visibility: ColumnElement[bool] = team_predicate
        if visible_org_ids:
            visibility = or_(
                team_predicate,
                and_(
                    LicensePolicy.team_id.is_(None),
                    LicensePolicy.organization_id.in_(visible_org_ids),
                ),
            )
        if super_reach is not None:
            visibility = or_(visibility, super_reach)
        base = base.where(visibility)
        count_base = count_base.where(visibility)

    if organization_id is not None:
        base = base.where(LicensePolicy.organization_id == organization_id)
        count_base = count_base.where(LicensePolicy.organization_id == organization_id)
    if team_id is not None:
        base = base.where(LicensePolicy.team_id == team_id)
        count_base = count_base.where(LicensePolicy.team_id == team_id)

    total = int((await session.execute(count_base)).scalar_one())
    rows_stmt = (
        base.order_by(LicensePolicy.created_at.desc(), LicensePolicy.id.desc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    rows = list((await session.execute(rows_stmt)).scalars().all())

    log.info(
        "license_policy.list",
        actor_id=str(actor.id),
        total=total,
        page=page,
        page_size=page_size,
    )
    return rows, total


# ---------------------------------------------------------------------------
# delete_team_policy
# ---------------------------------------------------------------------------


async def delete_team_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
) -> None:
    """
    Delete (reset) the team's own license policy.

    RBAC: ``team_admin`` of *team_id* (or super_admin). Idempotent — deleting a
    non-existent policy raises 404 so the caller can distinguish "already gone".
    After deletion the team falls back to the org default (or the static
    catalog).
    """
    org_id = await _resolve_team_org(session, team_id)

    if not await _can_admin_team(session, actor, team_id):
        raise LicensePolicyForbidden(
            f"actor lacks permission to reset the license policy for team {team_id}"
        )
    await _lock_group(session, team_id)

    row = (
        await session.execute(
            select(LicensePolicy).where(
                LicensePolicy.organization_id == org_id,
                LicensePolicy.team_id == team_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise LicensePolicyNotFound(f"no license policy for team {team_id}")

    bind_audit_team(team_id)
    await session.delete(row)
    for beside in await session.scalars(
        select(GroupLicenseException).where(GroupLicenseException.group_id == team_id)
    ):
        # Replaced by the policy (see ``_load_scopes``): it must not apply again.
        await session.delete(beside)
    await session.commit()

    log.info(
        "license_policy.team_deleted",
        actor_id=str(actor.id),
        team_id=str(team_id),
        policy_id=str(row.id),
    )


# ---------------------------------------------------------------------------
# effective_category — PURE single-SPDX-id resolver (c1 scope)
# ---------------------------------------------------------------------------


def effective_category(
    spdx_id: str,
    policy: LicensePolicy | AppliedPolicy | None,
    static_default: str,
    component_purl: str | None = None,
) -> str:
    """
    Resolve the effective category for a SINGLE, SIMPLE SPDX id.

    Precedence:
      1. A matching, non-expired entry in ``policy.license_exceptions`` → ``"allowed"``.
         An exception matches when its ``spdx_id`` equals *spdx_id* AND either it
         is **org/team-wide** (no ``component_purl``) OR it is **component-scoped**
         and its ``component_purl`` equals the *component_purl* passed in (c3 —
         "waive this specific component"). A component-scoped exception is skipped
         when no purl is in hand (e.g. the c1 callers that pass none).
      2. ``policy.category_overrides[spdx_id]`` if present → that category.
      3. If *spdx_id* is recognised by the static catalog (``static_default`` is
         a concrete category, i.e. NOT ``"unknown"``) → ``static_default``.
      4. Otherwise (uncatalogued / static_default == "unknown") →
         ``policy.unknown_license_category``.

    When *policy* is None OR ``policy.enabled`` is False, the static behaviour is
    returned unchanged (``static_default``) — the dynamic policy is off.

    SCOPE NOTE: this handles ONE simple SPDX identifier. Compound expressions
    (``A AND B`` / ``A OR B`` / ``A WITH exc``) are split by the c2 evaluator,
    which calls this per operand (passing the component's purl through for c3).
    Do NOT pass a compound string here; this function does not split it.
    """
    if policy is None or not policy.enabled:
        return static_default

    # 1. Exception — org/team-wide, or component-scoped matching *component_purl*.
    if has_exception(spdx_id, policy, component_purl):
        return "allowed"

    # 2. Explicit override.
    overrides = policy.category_overrides or {}
    if spdx_id in overrides:
        return str(overrides[spdx_id])

    # 3. Static catalog verdict, if concrete.
    if static_default and static_default != "unknown":
        return static_default

    # 4. Uncatalogued posture.
    return policy.unknown_license_category


def has_exception(
    spdx_id: str, policy: LicensePolicy | AppliedPolicy, component_purl: str | None
) -> bool:
    """Whether an exception of *policy* that has not expired names the license,
    for every component or for this one."""
    now = _now()
    for exc in policy.license_exceptions or []:
        if not isinstance(exc, dict) or exc.get("spdx_id") != spdx_id:
            continue
        exc_purl = exc.get("component_purl")
        # Component-scoped (c3): applies only to that exact component. Skip
        # when we have no purl, or the purl does not match.
        if exc_purl and exc_purl != component_purl:
            continue
        expires_at = exc.get("expires_at")
        if expires_at is None or not _is_expired(expires_at, now):
            return True
    return False


def _is_expired(expires_at: Any, now: datetime) -> bool:
    """True if the (ISO-8601 string or datetime) *expires_at* is in the past."""
    if isinstance(expires_at, datetime):
        dt = expires_at
    elif isinstance(expires_at, str):
        try:
            dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        except ValueError:
            # Unparseable expiry → treat as no expiry (defensive; validated at
            # write time by the Pydantic schema, so this is belt-and-braces).
            return False
    else:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt < now


#: What a license is judged by: a stored policy, or one with exceptions added.
JudgingPolicy = LicensePolicy | AppliedPolicy


__all__ = [
    "JudgingPolicy",
    "AppliedPolicy",
    "get_applied_policies",
    "get_applied_policy",
    "has_exception",
    "list_license_exceptions",
    "LicensePolicyConflict",
    "LicensePolicyError",
    "LicensePolicyForbidden",
    "LicensePolicyNotFound",
    "LicensePolicyValidationError",
    "delete_team_policy",
    "effective_category",
    "get_effective_policy",
    "get_org_default_policy_row",
    "get_org_policy",
    "get_policy",
    "get_team_policy_row",
    "list_policies",
    "upsert_org_policy",
    "upsert_team_policy",
]
