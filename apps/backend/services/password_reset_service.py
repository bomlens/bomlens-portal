# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Public password-reset service — Phase 6 PR #18.

Two operations:

  - :func:`request_password_reset`: handles one ``POST /auth/forgot-password``
    after the endpoint has answered (see
    :mod:`services.password_reset_requests`). The endpoint gives every request
    the same answer, so nothing here is reported back to it. When the address
    belongs to an active person with no link from the last few minutes, it
    sends one through :func:`send_reset_link`.

    A per-email cooldown (default 5 minutes via
    ``PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS``) prevents a single address
    from being hammered with reset emails even if the IP-level slowapi
    bucket is shared (e.g. attacker behind CGNAT).

  - :func:`consume_reset_token` — invoked by ``POST /auth/reset-password``
    with the token from the link and the new password. We:

      1. Read the one row the token names and compare one hash, off the event
         loop. A token that is malformed, or names no live row, is compared
         with a fixed hash instead, so every token costs one comparison.
      2. On a match, lock the user, read the row again, update the user's
         ``hashed_password``, mark the token as ``used_at = now()``, revoke
         ALL refresh tokens for the user (reuse-defence: a stolen access
         token cannot be refreshed after the password rotated), and commit.
      3. Otherwise raise :class:`InvalidResetToken`, the same for every
         reason, so the router emits a 422 RFC 7807 Problem Details response.

Design notes:

  - **What a token is.** ``<row id>.<secret>`` (:class:`ResetLink`). The id
    finds the row and is not a secret; it is in the logs and the audit trail.
    Only the secret is hashed, with bcrypt, and only the email carries it.

  - **Lock order.** The user's row first, the token's row second. Hashes are
    computed before the user's row is locked.

  - **Shared with the administrator's reset.** :func:`send_reset_link` and
    :func:`wait_before_next_reset` also serve
    ``POST /v1/admin/users/{id}/password-reset``
    (:func:`services.admin_user_service.initiate_password_reset`), so a link
    an administrator sends has the same format, lifetime, URL and recipient.
    What differs is the answer: this module's public request never says why
    nothing was sent, and the administrator's says exactly that.

  - **Links end with the password.** Whatever changes a password also ends
    the account's remaining links, in the same transaction
    (:func:`invalidate_reset_links`).

  - **Why revoke all refresh tokens on reset?** Without this, an attacker
    who obtained a valid refresh token before the reset could keep
    rotating new access tokens indefinitely. Resetting the password
    should sever every active session — that's the whole point of the
    flow.

  - **No PII in logs.** We log ``user_id`` UUIDs, not emails. The reset URL
    embedded in the notification email IS sensitive — the dispatcher
    forwards it to the SMTP send, which logs only correlation IDs.
"""

from __future__ import annotations

import asyncio
import re
import secrets
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_actor
from core.config import (
    password_reset_base_url,
    password_reset_email_cooldown_seconds,
)
from core.login_throttle import clear as clear_login_throttle
from core.security import (
    hash_password,
    hash_password_async,
    normalize_email,
    set_password_async,
    verify_password_async,
)
from models import PasswordResetToken, User
from notifications.dispatcher import (
    CHANNEL_EMAIL,
    NotificationKind,
)
from services.auth_service import _revoke_all_active_for_user

log = structlog.get_logger("auth.password_reset")


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Hard-coded TTL. CLAUDE.md core rule #11 forbids module-level env caching;
# if we want a configurable TTL later this becomes a runtime ``os.getenv()``
# inside :func:`request_password_reset`.
PASSWORD_RESET_TTL = timedelta(hours=1)

# What a token that names no live row is compared with. A literal input to
# :func:`hash_password`, not env-derived, so this is allowed at module scope.
_DUMMY_BCRYPT_HASH = hash_password("dummy-anti-enum-pw-reset")


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class PasswordResetError(Exception):
    """Base class. Each subclass carries an HTTP status the router can map."""

    status_code: int = 400
    title: str = "Password Reset Error"


class InvalidResetToken(PasswordResetError):
    status_code = 422
    title = "Invalid or Expired Token"


class ResetEmailNotQueued(Exception):
    """The email is not known to be queued, and the new link does not work."""

    def __init__(self, *, token_id: uuid.UUID, error_type: str) -> None:
        super().__init__(error_type)
        self.token_id = token_id
        self.error_type = error_type


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(tz=UTC)


def _build_reset_url(token: str) -> str:
    """The link to the frontend's reset page, with the token after the ``#``.

    A browser does not send that part, so no access log and no Referer has it.

    The base is ``PASSWORD_RESET_BASE_URL``, else the portal's own public
    address (:func:`core.config.password_reset_base_url`).
    """
    base = password_reset_base_url()
    return f"{base}/reset-password#token={token}"


#: ``<row id>.<secret>``: 32 hex digits, a dot, and ``token_urlsafe(32)``. All
#: of it is safe in a URL, and the secret is shorter than the 72 bytes bcrypt
#: reads.
_TOKEN = re.compile(r"([0-9a-f]{32})\.([A-Za-z0-9_-]{43})")


@dataclass(frozen=True)
class ResetLink:
    """A new one-time token, made before anything is locked."""

    token_id: uuid.UUID
    secret: str = field(repr=False)
    secret_hash: str = field(repr=False)

    @property
    def token(self) -> str:
        """What the emailed link carries. The only copy of the secret."""
        return f"{self.token_id.hex}.{self.secret}"

    def row(self, *, user_id: uuid.UUID) -> PasswordResetToken:
        """The row to store."""
        return PasswordResetToken(
            id=self.token_id,
            user_id=user_id,
            token_hash=self.secret_hash,
            expires_at=_now() + PASSWORD_RESET_TTL,
        )


async def new_reset_link() -> ResetLink:
    """Make a token and its hash. Touches no database."""
    secret = secrets.token_urlsafe(32)
    return ResetLink(
        token_id=uuid.uuid4(), secret=secret, secret_hash=await hash_password_async(secret)
    )


def _parse_reset_token(token: str) -> tuple[uuid.UUID, str] | None:
    match = _TOKEN.fullmatch(token)
    return None if match is None else (uuid.UUID(hex=match[1]), match[2])


def queue_reset_email(
    *,
    plaintext_token: str,
    user_email: str,
    user_id: uuid.UUID,
) -> None:
    """Queue the reset email for the worker, or raise within a few seconds.

    Blocks on the broker, so an async caller runs it in a thread.

    We deliberately avoid the request-thread fast path: the SMTP server
    might take seconds to respond and a synchronous send would block the
    auth endpoint past its budget. The worker carries the retry envelope.

    Email only, and to the account's own address only.
    """
    context: dict[str, Any] = {
        "reset_url": _build_reset_url(plaintext_token),
        "expires_minutes": str(int(PASSWORD_RESET_TTL.total_seconds() // 60)),
        # Masked beyond the first character: this is the hint shown in the
        # message body. Delivery uses the real address in the recipient list.
        "user_email_hint": _hint_email(user_email),
        "user_id": str(user_id),
    }

    # Late import: avoid pulling Celery's app object into request threads
    # during tests that mock the dispatcher directly.
    from tasks.notify import send_notification_task
    from tasks.publish import publish_within_limits

    publish_within_limits(
        send_notification_task,
        NotificationKind.PASSWORD_RESET.value,
        context,
        [CHANNEL_EMAIL],
        [user_email],
    )


async def invalidate_reset_links(
    session: AsyncSession, *, user_id: uuid.UUID, issued_before: datetime | None = None
) -> int:
    """End this account's live links, or only those older than ``issued_before``.

    Does not commit. Through the ORM, so each one is in the audit log.
    """
    now = _now()
    stmt = select(PasswordResetToken).where(
        PasswordResetToken.user_id == user_id,
        PasswordResetToken.used_at.is_(None),
        PasswordResetToken.invalidated_at.is_(None),
        PasswordResetToken.expires_at > now,
    )
    if issued_before is not None:
        stmt = stmt.where(PasswordResetToken.created_at < issued_before)
    live = (await session.execute(stmt)).scalars().all()
    for row in live:
        row.invalidated_at = now
    return len(live)


async def send_reset_link(
    session: AsyncSession,
    *,
    user: User,
    link: ResetLink,
    run_in_thread: Callable[..., Awaitable[None]],
) -> tuple[uuid.UUID, int]:
    """Email the user a new link, and end the earlier ones once it is queued.

    The caller made ``link`` and then took the user's row lock. Storing the
    token commits, which releases it: no lock and no connection is held while
    the broker is asked.
    Only links older than the new one are ended, so of two overlapping
    requests the newest link that was queued is the one that works.

    Returns the token's id and how many links it replaced. Raises
    :class:`ResetEmailNotQueued` after ending the new link instead, so the
    earlier ones keep working and the next request is not made to wait.
    """
    row = link.row(user_id=user.id)
    session.add(row)
    await session.commit()

    try:
        await run_in_thread(
            queue_reset_email,
            plaintext_token=link.token,
            user_email=user.email,
            user_id=user.id,
        )
    except Exception as exc:  # noqa: BLE001 (whatever the broker raised)
        row.invalidated_at = _now()
        await session.commit()
        # The type only: a broker error can quote the message it failed to send.
        raise ResetEmailNotQueued(token_id=row.id, error_type=type(exc).__name__) from None

    replaced = await invalidate_reset_links(
        session, user_id=user.id, issued_before=row.created_at
    )
    await session.commit()
    return row.id, replaced


def _hint_email(email: str) -> str:
    """Return a privacy-preserving hint for log / body display.

    ``alice@example.com`` -> ``a***@example.com``. The full address is only
    used for the SMTP envelope.
    """
    if "@" not in email:
        return "***"
    local, _, domain = email.partition("@")
    if not local:
        return f"***@{domain}"
    return f"{local[0]}***@{domain}"


async def wait_before_next_reset(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    cooldown: timedelta,
) -> timedelta | None:
    """How long until this user may be sent another link, or None for now.

    Counts live tokens issued within the cooldown. The newest one decides:
    two requests that overlap can each leave a live token.

    The cutoff is computed by Postgres rather than here, because the value it
    is compared against is one Postgres wrote: ``created_at`` defaults to
    ``now()``. Subtracting the window from a Python clock instead put the two
    sides on different clocks, and the app container is routinely a few tens of
    milliseconds behind the database. That made a token stamped moments ago
    read as being in the future, so a cooldown of 0 never expired: "off" became
    "permanently on" for as long as the skew lasted, and a drifting deployment
    had a cooldown longer than the one it configured.
    """
    stmt = select(
        func.max(PasswordResetToken.created_at) + cooldown - func.now()
    ).where(
        PasswordResetToken.user_id == user_id,
        PasswordResetToken.created_at >= func.now() - cooldown,
        PasswordResetToken.invalidated_at.is_(None),
        PasswordResetToken.used_at.is_(None),
    )
    # A timestamp less a timestamp; the stubs type it as another timestamp.
    return cast("timedelta | None", (await session.execute(stmt)).scalar_one_or_none())


# ---------------------------------------------------------------------------
# Public API — request
# ---------------------------------------------------------------------------


def _can_be_sent_a_link(user: User | None) -> bool:
    """A service account has no person to send a reset to, and its password is
    unusable by construction. Treated exactly like an unknown address."""
    return user is not None and user.is_active and not user.is_service_account


async def request_password_reset(
    session: AsyncSession,
    *,
    email: str,
    run_in_thread: Callable[..., Awaitable[None]] = asyncio.to_thread,
) -> dict[str, bool]:
    """Send a reset link if the address belongs to somebody who can use one.

    Returns ``{"matched", "cooldown_active", "queued"}`` for callers inside
    the application. The person asking is never told.
    """
    normalized_email = normalize_email(email)

    by_email = select(User).where(User.email == normalized_email)

    user = (await session.execute(by_email)).scalar_one_or_none()
    if _can_be_sent_a_link(user):
        # Hashing takes a while: no lock and no connection is held meanwhile.
        await session.rollback()
        link = await new_reset_link()
        # Locked until the token is stored, so of two overlapping requests the
        # second sees the first one's token. NO KEY UPDATE, so rows that refer
        # to this user can still be written.
        user = (
            await session.execute(
                by_email.with_for_update(key_share=True).execution_options(
                    populate_existing=True
                )
            )
        ).scalar_one_or_none()
    if user is None or not _can_be_sent_a_link(user):
        log.info(
            "password_reset_requested_unknown_email",
            # Deliberately do NOT log the email: the hint is what the operator
            # sees.
            email_hint=_hint_email(normalized_email),
        )
        return {"matched": False, "cooldown_active": False, "queued": False}

    cooldown_seconds = password_reset_email_cooldown_seconds()
    wait = await wait_before_next_reset(
        session, user_id=user.id, cooldown=timedelta(seconds=cooldown_seconds)
    )
    if wait is not None:
        log.info(
            "password_reset_cooldown_active",
            user_id=str(user.id),
            cooldown_seconds=cooldown_seconds,
        )
        return {"matched": True, "cooldown_active": True, "queued": False}

    try:
        token_id, replaced = await send_reset_link(
            session, user=user, link=link, run_in_thread=run_in_thread
        )
    except ResetEmailNotQueued as exc:
        log.warning(
            "password_reset_email_enqueue_failed",
            user_id=str(user.id),
            token_id=str(exc.token_id),
            error_type=exc.error_type,
        )
        return {"matched": True, "cooldown_active": False, "queued": False}

    log.info(
        "password_reset_email_enqueued",
        user_id=str(user.id),
        token_id=str(token_id),
        invalidated_count=replaced,
        channel="email",
    )
    return {"matched": True, "cooldown_active": False, "queued": True}


# ---------------------------------------------------------------------------
# Public API — consume
# ---------------------------------------------------------------------------


async def _live_token(
    session: AsyncSession, *, token_id: uuid.UUID, now: datetime
) -> PasswordResetToken | None:
    """The row as it is now, if its link can still be used."""
    stmt = select(PasswordResetToken).where(
        PasswordResetToken.id == token_id,
        PasswordResetToken.used_at.is_(None),
        PasswordResetToken.invalidated_at.is_(None),
        PasswordResetToken.expires_at > now,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def consume_reset_token(
    session: AsyncSession,
    *,
    plaintext_token: str,
    new_password: str,
) -> User:
    """Verify the token + rotate the user's password.

    Returns the updated :class:`User`. Raises :class:`InvalidResetToken`
    unless the token names a live row and carries its secret.

    Side effects on success:
      - ``users.hashed_password`` rotated.
      - matching ``password_reset_tokens.used_at = now()``.
      - the user's other live reset links invalidated.
      - all of the user's refresh tokens marked
        ``revoked_reason='password_reset'`` to invalidate any stolen
        sessions.
    """
    now = _now()
    parsed = _parse_reset_token(plaintext_token)
    row = None
    if parsed is not None:
        row = await _live_token(session, token_id=parsed[0], now=now)

    # One comparison whatever was sent. A malformed token is not itself hashed:
    # bcrypt refuses some strings without doing any work.
    matched = await verify_password_async(
        parsed[1] if parsed is not None else "malformed",
        row.token_hash if row is not None else _DUMMY_BCRYPT_HASH,
    )
    if row is None or not matched:
        log.info("password_reset_consume_no_match")
        raise InvalidResetToken("token is invalid or expired")

    user_result = await session.execute(
        select(User)
        .where(User.id == row.user_id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    user = user_result.scalar_one_or_none()
    # A service account has no person to send a reset to, and its password is
    # unusable by construction. Treated exactly like an unknown address so the
    # response cannot be used to find out which addresses are automation.
    if user is None or not user.is_active or user.is_service_account:
        raise InvalidResetToken("token is invalid or expired")

    # Read again under the user's lock: a password change that finished while
    # the hash was being compared has ended this link.
    used = await _live_token(session, token_id=row.id, now=now)
    if used is None:
        raise InvalidResetToken("token is invalid or expired")

    # The token went to the account's own mailbox, so whoever presents it is the
    # person. Asking for one names nobody: anybody can ask for any address.
    bind_audit_actor(user.id)

    # Rotate the password. `set_password_async` also stamps `password_changed_at`,
    # which is what refuses the access tokens already in circulation; assigning
    # the hash directly would leave those alive until they expire.
    await set_password_async(user, new_password)

    # Mark the token consumed.
    used.used_at = now

    # Send the user UPDATE now rather than at commit. That row is the lock every
    # session-creating path takes before it inserts (see the LOCK ORDER note in
    # services.auth_service), and holding it from here is what puts the sweep
    # below and any in-flight login or rotation in a defined order. Left to
    # autoflush, the lock would be taken at some point inside the sweep instead,
    # and a creation could still slip its row in behind it.
    await session.flush()

    links_ended = await invalidate_reset_links(session, user_id=user.id)

    # Revoke every refresh token the user still has. One statement rather than a
    # read-then-assign loop: the loop revoked the rows visible at SELECT time,
    # and a session created while this transaction ran was not among them.
    #
    # The reason is 'reuse_detected' because the schema's CHECK constraint
    # enumerates 'rotated' | 'logout' | 'reuse_detected' | 'expired' and the
    # operational meaning is the same: every existing session is to be treated
    # as compromised. A later migration can add a dedicated reason if the audit
    # query needs to tell a reset apart from a genuine reuse.
    revoked_count = await _revoke_all_active_for_user(
        session, user_id=user.id, reason="reuse_detected", now=now
    )

    await session.commit()
    await session.refresh(user)

    # The way back that an attacker cannot stand in front of. Somebody who
    # locked this address out by guessing at it cannot stop its owner reading
    # the reset mail, so consuming the token is what clears the count -- not
    # asking for one, which anybody can do for any address and which would
    # otherwise refill a guessing budget on demand.
    await clear_login_throttle(user.email)

    log.info(
        "password_reset_consumed",
        user_id=str(user.id),
        token_id=str(used.id),
        # From the statement's own rowcount, so the number is what the database
        # actually changed. The old loop reported nothing and the count came
        # from len() of a list read a moment earlier.
        sessions_revoked=revoked_count,
        links_ended=links_ended,
    )

    return user


__all__ = [
    "InvalidResetToken",
    "PASSWORD_RESET_TTL",
    "PasswordResetError",
    "ResetEmailNotQueued",
    "ResetLink",
    "consume_reset_token",
    "invalidate_reset_links",
    "new_reset_link",
    "queue_reset_email",
    "request_password_reset",
    "send_reset_link",
    "wait_before_next_reset",
]
