# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A sign-in or renewal running alongside something that ends every session.

Two real transactions on two connections, held apart on purpose, in both
orders. Whoever has the user's row goes first:

* the session first: it is in range of the ending when that gets the row, and
  so is the access token it minted, whatever second it was minted in;
* the ending first: a renewal finds its token gone, and a sign-in whose
  credential was checked before is refused. One started afterwards, which is
  what the person does next, is a session like any other.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable, Coroutine
from functools import partial
from typing import Any

import pytest
from sqlalchemy import func, select, text

from core.security import (
    TOKEN_TYPE_ACCESS,
    TOKEN_TYPE_MFA_PENDING,
    CurrentUser,
    create_mfa_pending_token,
    decode_token,
)
from models import AuditLog, RefreshToken, User
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_team, make_user

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def factory() -> AsyncIterator:
    from core.db import _ensure_state
    from main import app as fastapi_app

    yield getattr(fastapi_app.state, "session_factory", None) or _ensure_state(fastapi_app)


class Gate:
    """Stops one coroutine at a point and says when it got there."""

    def __init__(self) -> None:
        self.reached = asyncio.Event()
        self.release = asyncio.Event()

    async def wait(self) -> None:
        self.reached.set()
        await self.release.wait()


def _hold_commit(session) -> Gate:
    """Hold a session's transaction, and so its locks, open at its commit."""
    gate = Gate()
    commit = session.commit

    async def held() -> None:
        if not gate.reached.is_set():
            await gate.wait()
        await commit()

    session.commit = held
    return gate


def _hold_creator_after_lock(monkeypatch: pytest.MonkeyPatch) -> Gate:
    """Hold the first session creator right after it gets the user's row."""
    from services import auth_service

    gate = Gate()
    take = auth_service._lock_user_row

    async def held(session, user_id):
        result = await take(session, user_id)
        if not gate.reached.is_set():
            await gate.wait()
        return result

    monkeypatch.setattr(auth_service, "_lock_user_row", held)
    return gate


async def _until_blocked(factory, count: int = 1) -> None:
    """Until ``count`` connections of this database wait for a row lock."""
    query = text(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE datname = current_database() AND wait_event_type = 'Lock'"
    )
    for _ in range(100):
        async with factory() as session:
            if (await session.scalar(query)) >= count:
                return
        await asyncio.sleep(0.05)
    raise AssertionError("nothing is waiting for the lock, so nothing is being raced")


async def _live(factory, user_id: uuid.UUID) -> int:
    async with factory() as session:
        return int(
            await session.scalar(
                select(func.count())
                .select_from(RefreshToken)
                .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
            )
        )


async def _accepted(factory, access: str) -> bool:
    """Whether the token gets past the check every request makes."""
    from api.v1.ws import _resolve_user

    claims = decode_token(access, expected_type=TOKEN_TYPE_ACCESS)
    async with factory() as session:
        user = await _resolve_user(
            session, uuid.UUID(claims["sub"]), issued_at=claims["iat"]
        )
    return user is not None


def _actor(user: User) -> CurrentUser:
    return CurrentUser(id=user.id, email=user.email, role="super_admin", is_superuser=True)


# ---------------------------------------------------------------------------
# What opens or renews a session, and what ends them all
# ---------------------------------------------------------------------------


async def _sign_in(session, user_id: uuid.UUID, _cookie: str) -> tuple[str, str]:
    from services.auth_service import issue_token_pair

    user = (await session.execute(select(User).where(User.id == user_id))).scalar_one()
    access, refresh, _ = await issue_token_pair(session, user=user, second_factor_satisfied=True)
    return access, refresh


def _pending_token(user_id: uuid.UUID) -> str:
    """What the first step hands out once the password is accepted."""
    return create_mfa_pending_token(subject=str(user_id), token_type=TOKEN_TYPE_MFA_PENDING)


async def _finish_with_code(
    session, user_id: uuid.UUID, _cookie: str, *, token: str | None = None
) -> tuple[str, str]:
    """What the second step does once the code is accepted.

    ``token`` is the first step's, or one it hands out now.
    """
    from services.auth_service import issue_token_pair

    pending = decode_token(
        token or _pending_token(user_id), expected_type=TOKEN_TYPE_MFA_PENDING
    )
    user = (await session.execute(select(User).where(User.id == user_id))).scalar_one()
    access, refresh, _ = await issue_token_pair(
        session, user=user, second_factor_satisfied=True, proof_issued_at=pending["iat"]
    )
    return access, refresh


async def _provider_sign_in(session, user_id: uuid.UUID, _cookie: str) -> tuple[str, str]:
    from services.oauth_service import _issue_token_pair_in_session

    user = (await session.execute(select(User).where(User.id == user_id))).scalar_one()
    access, refresh, _ = await _issue_token_pair_in_session(
        session, user=user, second_factor_satisfied=True
    )
    return access, refresh


async def _renewal(session, _user_id: uuid.UUID, cookie: str) -> tuple[str, str]:
    from services.auth_service import rotate_refresh

    access, refresh, _, _ = await rotate_refresh(session, raw_refresh=cookie)
    return access, refresh


async def _sign_out_everywhere(session, user_id: uuid.UUID, admin: User) -> None:
    from services.user_session_service import revoke_user_sessions

    await revoke_user_sessions(session, actor=_actor(admin), user_id=user_id)


async def _clear_second_factor(session, user_id: uuid.UUID, _admin: User) -> None:
    from services.mfa_service import clear_for_user

    # Loaded beforehand, as the endpoint does.
    await clear_for_user(session, user=await session.get(User, user_id))


async def _reset_password(session, user_id: uuid.UUID, _admin: User) -> None:
    from services.password_reset_service import consume_reset_token

    await consume_reset_token(
        session, plaintext_token=_reset_links[user_id], new_password="a reset in a race 12"
    )


#: The token of the reset link each subject was sent.
_reset_links: dict[uuid.UUID, str] = {}

Open = Callable[..., Coroutine[Any, Any, tuple[str, str]]]
End = Callable[..., Coroutine[Any, Any, None]]

OPENS = [
    pytest.param(_sign_in, id="sign-in"),
    pytest.param(_finish_with_code, id="second-factor"),
    pytest.param(_provider_sign_in, id="provider"),
    pytest.param(_renewal, id="renewal"),
]


async def _people(factory) -> tuple[uuid.UUID, User, str]:
    """(subject, administrator, a refresh token of the subject)."""
    from services.password_reset_service import new_reset_link

    async with factory() as session:
        subject = await make_user(session)
        admin = await make_user(session, is_superuser=True)
        link = await new_reset_link()
        session.add(link.row(user_id=subject.id))
        _reset_links[subject.id] = link.token
        _access, cookie = await _sign_in(session, subject.id, "")
    return subject.id, admin, cookie


@pytest.mark.parametrize(
    "end",
    [
        pytest.param(_sign_out_everywhere, id="sign-out"),
        pytest.param(_clear_second_factor, id="clear-second-factor"),
        pytest.param(_reset_password, id="reset"),
    ],
)
@pytest.mark.parametrize("open_session", OPENS)
async def test_a_session_that_had_the_row_first_ends(
    factory, monkeypatch: pytest.MonkeyPatch, open_session: Open, end: End
) -> None:
    """Its access token is minted a second after the ending began to wait.

    A moment read before the wait would be older than the token, which would
    then work for the rest of its half hour.
    """
    subject_id, admin, cookie = await _people(factory)

    gate = _hold_creator_after_lock(monkeypatch)
    async with factory() as opening, factory() as ending:
        opened = asyncio.create_task(open_session(opening, subject_id, cookie))
        await asyncio.wait_for(gate.reached.wait(), 10)
        ended = asyncio.create_task(end(ending, subject_id, admin))
        await _until_blocked(factory)
        await asyncio.sleep(1.1)
        gate.release.set()
        access, _refresh = await asyncio.wait_for(opened, 10)
        await asyncio.wait_for(ended, 10)

    assert await _live(factory, subject_id) == 0
    assert not await _accepted(factory, access)


@pytest.mark.parametrize("open_session", OPENS)
async def test_every_way_in_records_when_the_session_started(factory, open_session: Open) -> None:
    subject_id, _admin, cookie = await _people(factory)
    async with factory() as session:
        _access, refresh = await open_session(session, subject_id, cookie)
        jti = decode_token(refresh, expected_type="refresh")["jti"]
        row = (
            await session.execute(select(RefreshToken).where(RefreshToken.jti == jti))
        ).scalar_one()
        opened = (
            await session.execute(
                select(func.min(RefreshToken.session_started_at)).where(
                    RefreshToken.user_id == subject_id
                )
            )
        ).scalar_one()

    assert row.session_started_at is not None
    assert (row.session_started_at == opened) is (open_session is _renewal)


async def test_a_renewal_behind_the_sign_out_is_refused(factory) -> None:
    from services.auth_service import InvalidRefreshToken

    subject_id, admin, cookie = await _people(factory)

    async with factory() as ending, factory() as renewing:
        gate = _hold_commit(ending)
        ended = asyncio.create_task(_sign_out_everywhere(ending, subject_id, admin))
        await asyncio.wait_for(gate.reached.wait(), 10)
        renewed = asyncio.create_task(_renewal(renewing, subject_id, cookie))
        await _until_blocked(factory)
        gate.release.set()
        await asyncio.wait_for(ended, 10)
        with pytest.raises(InvalidRefreshToken):
            await asyncio.wait_for(renewed, 10)

    assert await _live(factory, subject_id) == 0


@pytest.mark.parametrize(
    "end",
    [
        pytest.param(_sign_out_everywhere, id="sign-out"),
        pytest.param(_clear_second_factor, id="clear-second-factor"),
    ],
)
@pytest.mark.parametrize("open_session", OPENS[:3])
async def test_a_sign_in_checked_before_the_ending_is_refused(
    factory, open_session: Open, end: End
) -> None:
    """The account is read, then the ending commits, then the row is free."""
    from services.auth_service import StaleCredential

    subject_id, admin, _cookie = await _people(factory)
    # The first step was before the ending too, whatever second it is by now.
    checked = (
        partial(_finish_with_code, token=_pending_token(subject_id))
        if open_session is _finish_with_code
        else open_session
    )

    async with factory() as ending, factory() as opening:
        gate = _hold_commit(ending)
        ended = asyncio.create_task(end(ending, subject_id, admin))
        await asyncio.wait_for(gate.reached.wait(), 10)
        opened = asyncio.create_task(checked(opening, subject_id, ""))
        await _until_blocked(factory)
        gate.release.set()
        await asyncio.wait_for(ended, 10)
        with pytest.raises(StaleCredential):
            await asyncio.wait_for(opened, 10)

    assert await _live(factory, subject_id) == 0

    # Starting again works. An access token of the ending's own second is
    # refused by the one-second rule, and the browser renews on that answer.
    await asyncio.sleep(1.05)
    async with factory() as session:
        access, _refresh = await open_session(session, subject_id, "")
    assert await _live(factory, subject_id) == 1
    assert await _accepted(factory, access)


async def test_a_sign_out_of_one_browser_behind_it_still_succeeds(factory) -> None:
    """The row that request came to mark is gone by the time it gets there."""
    from services.auth_service import revoke_refresh

    subject_id, admin, cookie = await _people(factory)

    async with factory() as ending, factory() as leaving:
        gate = _hold_commit(ending)
        ended = asyncio.create_task(_sign_out_everywhere(ending, subject_id, admin))
        await asyncio.wait_for(gate.reached.wait(), 10)
        left = asyncio.create_task(revoke_refresh(leaving, raw_refresh=cookie))
        await _until_blocked(factory)
        gate.release.set()
        await asyncio.wait_for(ended, 10)
        await asyncio.wait_for(left, 10)


async def test_two_administrators_can_sign_each_other_out_at_once(factory) -> None:
    """Each audit row names its actor, whose row the other transaction holds."""
    async with factory() as session:
        one = await make_user(session, is_superuser=True)
        two = await make_user(session, is_superuser=True)
        for admin in (one, two):
            await _sign_in(session, admin.id, "")

    async with factory() as first, factory() as second:
        # Both rows are held before either audit row is written: the insert
        # goes out with the commit.
        gates = [_hold_commit(first), _hold_commit(second)]
        both = [
            asyncio.create_task(_sign_out_everywhere(first, two.id, one)),
            asyncio.create_task(_sign_out_everywhere(second, one.id, two)),
        ]
        for gate in gates:
            await asyncio.wait_for(gate.reached.wait(), 10)
        for gate in gates:
            gate.release.set()
        await asyncio.wait_for(asyncio.gather(*both), 10)

    assert [await _live(factory, admin.id) for admin in (one, two)] == [0, 0]


# ---------------------------------------------------------------------------
# An administrator taking another one's access away at the same time
# ---------------------------------------------------------------------------


async def _demote(session, actor: User, user_id: uuid.UUID) -> None:
    from schemas.admin import AdminUserRoleUpdate
    from services.admin_user_service import update_user_role

    team = await make_team(session, organization=await make_organization(session))
    await update_user_role(
        session,
        actor=_actor(actor),
        user_id=user_id,
        payload=AdminUserRoleUpdate(role="developer", team_id=team.id),
    )


async def _deactivate(session, actor: User, user_id: uuid.UUID) -> None:
    from services.admin_user_service import deactivate_user

    await deactivate_user(session, actor=_actor(actor), user_id=user_id)


CHANGES = pytest.mark.parametrize(
    "change", [pytest.param(_demote, id="demote"), pytest.param(_deactivate, id="deactivate")]
)


async def _three_administrators(factory) -> tuple[User, User, User]:
    """In id order, which is the order the change takes their rows in."""
    async with factory() as session:
        admins = [await make_user(session, is_superuser=True) for _ in range(3)]
        for admin in admins:
            await _sign_in(session, admin.id, "")
    first, second, third = sorted(admins, key=lambda admin: admin.id)
    return first, second, third


def _hold_admin_lock(monkeypatch: pytest.MonkeyPatch) -> Gate:
    """Hold the change right after it gets every super admin's row."""
    from services import admin_user_service

    gate = Gate()
    take = admin_user_service._lock_and_count_active_super_admins

    async def held(session):
        count = await take(session)
        await gate.wait()
        return count

    monkeypatch.setattr(admin_user_service, "_lock_and_count_active_super_admins", held)
    return gate


async def _ended_and_changed(factory, subject_id: uuid.UUID, signer: User) -> None:
    async with factory() as session:
        subject = await session.get(User, subject_id)
        assert not (subject.is_active and subject.is_superuser)
        assert subject.sessions_revoked_at is not None
        actors = (
            await session.execute(
                select(AuditLog.actor_user_id).where(
                    AuditLog.target_id == str(subject_id),
                    AuditLog.action == "user.sessions_revoked",
                )
            )
        ).scalars()
        assert list(actors) == [signer.id]
    assert await _live(factory, subject_id) == 0


@CHANGES
async def test_a_sign_out_during_a_change_of_the_same_administrator(
    factory, monkeypatch: pytest.MonkeyPatch, change: Callable[..., Coroutine[Any, Any, None]]
) -> None:
    signer, changer, subject = await _three_administrators(factory)
    gate = _hold_admin_lock(monkeypatch)

    async with factory() as changing, factory() as ending:
        changed = asyncio.create_task(change(changing, changer, subject.id))
        await asyncio.wait_for(gate.reached.wait(), 10)
        ended = asyncio.create_task(_sign_out_everywhere(ending, subject.id, signer))
        await _until_blocked(factory)
        gate.release.set()
        await asyncio.wait_for(asyncio.gather(changed, ended), 10)

    await _ended_and_changed(factory, subject.id, signer)


@CHANGES
async def test_a_change_during_a_sign_out_of_the_same_administrator(
    factory, change: Callable[..., Coroutine[Any, Any, None]]
) -> None:
    """The change holds the signer's row by the time the audit row names them."""
    signer, changer, subject = await _three_administrators(factory)

    async with factory() as ending, factory() as changing:
        gate = _hold_commit(ending)
        ended = asyncio.create_task(_sign_out_everywhere(ending, subject.id, signer))
        await asyncio.wait_for(gate.reached.wait(), 10)
        changed = asyncio.create_task(change(changing, changer, subject.id))
        await _until_blocked(factory)
        gate.release.set()
        await asyncio.wait_for(asyncio.gather(ended, changed), 10)

    await _ended_and_changed(factory, subject.id, signer)


async def test_a_change_does_not_hold_up_an_unrelated_sign_out(
    factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    signer, changer, subject = await _three_administrators(factory)
    async with factory() as session:
        somebody = await make_user(session)
        await _sign_in(session, somebody.id, "")
    gate = _hold_admin_lock(monkeypatch)

    async with factory() as changing, factory() as ending:
        changed = asyncio.create_task(_deactivate(changing, changer, subject.id))
        await asyncio.wait_for(gate.reached.wait(), 10)
        try:
            await asyncio.wait_for(_sign_out_everywhere(ending, somebody.id, signer), 5)
        finally:
            gate.release.set()
        await asyncio.wait_for(changed, 10)

    assert await _live(factory, somebody.id) == 0


async def test_super_admin_rows_are_taken_in_id_order(factory) -> None:
    """The later id is stored first, so reading the table in order takes it first."""
    from services.admin_user_service import _lock_and_count_active_super_admins

    low, high = sorted((uuid.uuid4(), uuid.uuid4()))
    async with factory() as session:
        for user_id in (high, low):
            session.add(
                User(
                    id=user_id,
                    email=f"order-{user_id}@example.com",
                    hashed_password="!",
                    is_active=True,
                    is_superuser=True,
                )
            )
            await session.commit()

    async with factory() as holding, factory() as locking, factory() as probing:
        await holding.execute(select(User.id).where(User.id == low).with_for_update())
        taking = asyncio.create_task(_lock_and_count_active_super_admins(locking))
        await _until_blocked(factory)
        # Refused at once if the waiting transaction already had it.
        await probing.execute(
            select(User.id).where(User.id == high).with_for_update(nowait=True)
        )
        await probing.rollback()
        await holding.rollback()
        assert await asyncio.wait_for(taking, 10) >= 2
        await locking.rollback()
