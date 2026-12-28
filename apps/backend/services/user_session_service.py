# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""See an account's live sign-ins, and end all of them.

For an administrator who believes an account is in somebody else's hands. A
session here is a refresh token that is neither revoked nor expired: a rotation
revokes the token it replaces, so each sign-in has one.

Two things end a sign-in, and both are needed. Deleting the refresh tokens stops
it being renewed, and ``users.sessions_revoked_at`` refuses the access tokens it
already has (``core.security.credential_change_invalidates``).

The rows are deleted rather than marked revoked. Presenting a revoked token is
treated as theft and ends every session of the user, so a browser that still
holds an old cookie would end the sign-in the person makes afterwards. A token
without a row is refused and nothing else happens.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import structlog
from sqlalchemy import ColumnElement, delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import get_audit_context
from core.config import WEBSOCKET_SESSION_RECHECK_SECONDS, permission_cache_ttl_seconds
from core.security import CurrentUser, forget_principal
from models import AuditLog, RefreshToken, User
from schemas.admin import AdminUserSession, AdminUserSessionList, AdminUserSessionsRevoked
from services.admin_user_service import AdminUserNotFound, refuse_outside_demo

log = structlog.get_logger("admin.user_sessions")

#: How many sessions the list returns. A person has a handful; a script that
#: signs in on every run can leave thousands.
SESSION_LIST_LIMIT = 100


def _live(user_id: uuid.UUID, now: datetime) -> tuple[ColumnElement[bool], ...]:
    return (
        RefreshToken.user_id == user_id,
        RefreshToken.revoked_at.is_(None),
        RefreshToken.expires_at > now,
    )


def ends_within_seconds() -> int:
    """The longest that access opened before a revocation can go on.

    Another worker may answer from its cached principal for the cache lifetime,
    and an open scan stream looks at its sign-in on its own interval.
    """
    return max(permission_cache_ttl_seconds(), WEBSOCKET_SESSION_RECHECK_SECONDS)


async def list_user_sessions(session: AsyncSession, *, user_id: uuid.UUID) -> AdminUserSessionList:
    """The account's live sign-ins, the most recently renewed first."""
    await refuse_outside_demo(session, user_id)
    account = (
        await session.execute(
            select(User.id, User.sessions_revoked_at).where(
                User.id == user_id, User.is_service_account.is_(False)
            )
        )
    ).one_or_none()
    if account is None:
        raise AdminUserNotFound(f"user {user_id} not found")

    live = _live(user_id, datetime.now(UTC))
    total = (
        await session.execute(select(func.count()).select_from(RefreshToken).where(*live))
    ).scalar_one()
    rows = (
        await session.execute(
            # The three times and nothing else, so no token material is loaded.
            select(
                RefreshToken.session_started_at,
                RefreshToken.created_at,
                RefreshToken.expires_at,
            )
            .where(*live)
            .order_by(RefreshToken.created_at.desc(), RefreshToken.id)
            .limit(SESSION_LIST_LIMIT)
        )
    ).all()
    return AdminUserSessionList(
        items=[
            AdminUserSession(started_at=started, last_renewed_at=renewed, expires_at=expires)
            for started, renewed, expires in rows
        ],
        total=total,
        truncated=total > len(rows),
        sessions_revoked_at=account.sessions_revoked_at,
        ends_within_seconds=ends_within_seconds(),
    )


async def revoke_user_sessions(
    session: AsyncSession, *, actor: CurrentUser, user_id: uuid.UUID
) -> AdminUserSessionsRevoked:
    """End every sign-in of the account. Commits.

    Safe to repeat, and allowed on a deactivated account: its access tokens
    would work again if it were activated within their lifetime. Allowed on
    oneself too, which signs the caller out.
    """
    # NO KEY UPDATE rather than UPDATE. Everything that opens or renews a
    # session takes the row FOR UPDATE and still waits for this. An audit row
    # only references its actor, and two administrators ending each other's
    # sessions must not wait for each other over that.
    locked = (
        await session.execute(
            select(User.id)
            .where(User.id == user_id, User.is_service_account.is_(False))
            .with_for_update(key_share=True)
        )
    ).scalar_one_or_none()
    if locked is None:
        raise AdminUserNotFound(f"user {user_id} not found")

    # Read once the lock is held. A renewal that held it before us minted an
    # access token while we waited, and the moment has to be later than that.
    now = datetime.now(UTC)
    revoked = (
        await session.execute(
            select(func.count()).select_from(RefreshToken).where(*_live(user_id, now))
        )
    ).scalar_one()
    await session.execute(
        delete(RefreshToken)
        .where(RefreshToken.user_id == user_id)
        .execution_options(synchronize_session=False)
    )
    # Also with nothing to delete: after a sign-out on the last device the
    # access token it had still works for the rest of its lifetime.
    await session.execute(
        update(User)
        .where(User.id == user_id)
        .values(sessions_revoked_at=now)
        .execution_options(synchronize_session=False)
    )
    # Written here because the audit listener sees neither statement above.
    ctx = get_audit_context()
    session.add(
        AuditLog(
            actor_user_id=actor.id,
            team_id=None,
            target_table="users",
            target_id=str(user_id),
            action="user.sessions_revoked",
            request_id=ctx.get("request_id"),
            ip=ctx.get("ip"),
            user_agent=ctx.get("user_agent"),
            diff={"sessions_revoked": revoked},
        )
    )
    await session.commit()
    forget_principal(user_id)

    log.info(
        "admin.user.sessions_revoked",
        actor_id=str(actor.id),
        target_user_id=str(user_id),
        sessions_revoked=revoked,
    )
    return AdminUserSessionsRevoked(
        revoked=revoked,
        sessions_revoked_at=now,
        ends_within_seconds=ends_within_seconds(),
    )


__all__ = [
    "SESSION_LIST_LIMIT",
    "ends_within_seconds",
    "list_user_sessions",
    "revoke_user_sessions",
]
