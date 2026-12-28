# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Seeing an account's sign-ins and ending them: the two admin endpoints.

Every sign-in here goes through the real endpoints, so the cookies and tokens
are the ones a browser would hold. The transactions that race a sign-out are in
``test_user_session_revoke_races.py``.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text
from structlog.testing import capture_logs

from core import totp
from core.crypto import encrypt_secret
from core.security import create_access_token, decode_token, hash_password
from models import AuditLog, RefreshToken, User
from services.mfa_service import ENCRYPTION_PURPOSE
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_team,
    make_user,
    unique_suffix,
)

pytestmark = pytest.mark.integration

PASSWORD = "a long enough password 7"
TOTP_SEED = base64.b32encode(b"12345678901234567890").decode("ascii")
MISSING = uuid.UUID(int=0)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app as fastapi_app

    transport = ASGITransport(app=fastapi_app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
async def factory():
    from core.db import _ensure_state
    from main import app as fastapi_app

    return getattr(fastapi_app.state, "session_factory", None) or _ensure_state(fastapi_app)


async def _account(factory, **fields) -> User:
    async with factory() as session:
        user = await make_user(session, is_superuser=fields.pop("is_superuser", False))
        user.hashed_password = hash_password(PASSWORD)
        for name, value in fields.items():
            setattr(user, name, value)
        await session.commit()
        return user


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _admin_headers(admin: User) -> dict[str, str]:
    return _bearer(create_access_token(subject=str(admin.id), role="super_admin"))


async def _sign_in(client: AsyncClient, email: str) -> tuple[str, str]:
    """(access token, refresh cookie) of a new sign-in, kept out of the jar."""
    response = await client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert response.status_code == 200, response.text
    cookie = response.cookies["refresh_token"]
    client.cookies.clear()
    return str(response.json()["access_token"]), str(cookie)


async def _renew(client: AsyncClient, cookie: str):
    response = await client.post("/auth/refresh", headers={"Cookie": f"refresh_token={cookie}"})
    renewed = response.cookies.get("refresh_token")
    client.cookies.clear()
    return response, renewed


async def _me(client: AsyncClient, access: str) -> int:
    return (await client.get("/auth/me", headers=_bearer(access))).status_code


async def _revoke(client: AsyncClient, admin: User, user_id: uuid.UUID):
    return await client.post(
        f"/v1/admin/users/{user_id}/sessions/revoke", headers=_admin_headers(admin)
    )


async def _list(client: AsyncClient, admin: User, user_id: uuid.UUID):
    return await client.get(f"/v1/admin/users/{user_id}/sessions", headers=_admin_headers(admin))


def _next_second() -> None:
    """Tokens carry whole seconds, and one minted in the second of a sign-out is
    refused with the older ones."""
    time.sleep(1.05)


# ---------------------------------------------------------------------------
# Who may
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("target", ["existing", "missing", "deactivated"])
@pytest.mark.parametrize(
    ("caller", "expected"),
    [("anonymous", 401), ("developer", 404), ("group_admin", 404)],
)
async def test_only_a_super_admin_gets_past_the_door(
    client: AsyncClient, factory, caller: str, expected: int, target: str
) -> None:
    """The same answer whatever the target is, and nothing is ended."""
    subject = await _account(factory, is_active=target != "deactivated")
    async with factory() as session:
        session.add(
            RefreshToken(
                user_id=subject.id,
                jti=f"jti-{unique_suffix()}",
                token_hash="not-a-real-hash",
                expires_at=datetime.now(UTC) + timedelta(days=1),
            )
        )
        await session.commit()
    headers: dict[str, str] = {}
    if caller != "anonymous":
        async with factory() as session:
            person = await make_user(session)
            team = await make_team(session, organization=await make_organization(session))
            await make_membership(session, user=person, team=team, role=caller)
        headers = _bearer(create_access_token(subject=str(person.id)))
    user_id = MISSING if target == "missing" else subject.id

    listed = await client.get(f"/v1/admin/users/{user_id}/sessions", headers=headers)
    revoked = await client.post(f"/v1/admin/users/{user_id}/sessions/revoke", headers=headers)

    for response in (listed, revoked):
        assert response.status_code == expected
        assert response.headers["content-type"].startswith("application/problem+json")
        assert "not found" not in response.json()["detail"], "the service answered, not the door"
    async with factory() as session:
        assert await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == subject.id)
        ) == 1
        assert (await session.get(User, subject.id)).sessions_revoked_at is None


@pytest.mark.parametrize("kind", ["missing", "service_account"])
async def test_an_account_that_is_not_a_person_is_not_found(
    client: AsyncClient, factory, kind: str
) -> None:
    admin = await _account(factory, is_superuser=True)
    user_id = MISSING
    if kind == "service_account":
        user_id = (await _account(factory, is_service_account=True)).id

    assert (await _list(client, admin, user_id)).status_code == 404
    assert (await _revoke(client, admin, user_id)).status_code == 404

    async with factory() as session:
        assert not await session.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.target_id == str(user_id), AuditLog.action == "user.sessions_revoked")
        )


async def test_the_demo_hides_accounts_outside_it(
    client: AsyncClient, factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import false

    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    monkeypatch.setattr("services.admin_user_service.demo_user_predicate", lambda: false())

    assert (await _list(client, admin, subject.id)).status_code == 404


# ---------------------------------------------------------------------------
# The list
# ---------------------------------------------------------------------------


async def test_a_renewal_keeps_the_start_and_moves_the_renewal(
    client: AsyncClient, factory
) -> None:
    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    _access, cookie = await _sign_in(client, subject.email)
    opened = (await _list(client, admin, subject.id)).json()
    response, _renewed = await _renew(client, cookie)
    assert response.status_code == 200
    renewed = (await _list(client, admin, subject.id)).json()

    assert opened["total"] == renewed["total"] == 1, "a renewal is not a second session"
    before, after = opened["items"][0], renewed["items"][0]
    assert before["started_at"] is not None
    assert after["started_at"] == before["started_at"]
    assert after["last_renewed_at"] > before["last_renewed_at"]
    assert after["expires_at"] >= before["expires_at"]
    assert renewed["truncated"] is False
    assert renewed["sessions_revoked_at"] is None
    assert renewed["ends_within_seconds"] == 30


async def test_a_session_from_before_the_column_stays_unknown(
    client: AsyncClient, factory
) -> None:
    """The row the previous version writes: no start, also after a renewal."""
    from core.security import create_refresh_token, hash_refresh_token

    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    token, jti, expires = create_refresh_token(subject=str(subject.id))
    async with factory() as session:
        await session.execute(
            text(
                "INSERT INTO refresh_tokens (user_id, jti, token_hash, expires_at) "
                "VALUES (:u, :j, :h, :e)"
            ),
            {"u": subject.id, "j": jti, "h": hash_refresh_token(token), "e": expires},
        )
        await session.commit()

    assert (await _list(client, admin, subject.id)).json()["items"][0]["started_at"] is None
    response, _ = await _renew(client, token)
    assert response.status_code == 200
    items = (await _list(client, admin, subject.id)).json()["items"]
    assert [item["started_at"] for item in items] == [None]


async def test_ended_and_expired_sign_ins_are_not_listed_and_the_list_is_cut(
    client: AsyncClient, factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    now = datetime.now(UTC)

    def row(age: int, **fields) -> RefreshToken:
        return RefreshToken(
            user_id=subject.id,
            jti=f"jti-{unique_suffix()}",
            token_hash="not-a-real-hash",
            created_at=now - timedelta(minutes=age),
            **{"expires_at": now + timedelta(days=1), **fields},
        )

    async with factory() as session:
        session.add_all(
            [
                row(3),
                row(1),
                row(2),
                row(0, expires_at=now - timedelta(seconds=1)),
                row(0, revoked_at=now, revoked_reason="logout"),
            ]
        )
        await session.commit()

    whole = (await _list(client, admin, subject.id)).json()
    assert whole["total"] == 3 and whole["truncated"] is False
    renewed = [datetime.fromisoformat(item["last_renewed_at"]) for item in whole["items"]]
    assert renewed == [now - timedelta(minutes=age) for age in (1, 2, 3)]

    monkeypatch.setattr("services.user_session_service.SESSION_LIST_LIMIT", 2)
    cut = (await _list(client, admin, subject.id)).json()
    assert cut["items"] == whole["items"][:2]
    assert cut["total"] == 3 and cut["truncated"] is True


# ---------------------------------------------------------------------------
# Signing out everywhere
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cache_seconds", [0, 300])
async def test_every_token_stops_and_a_new_sign_in_works(
    client: AsyncClient, factory, monkeypatch: pytest.MonkeyPatch, cache_seconds: int
) -> None:
    from core.config import permission_cache_ttl_seconds
    from core.security import _principal_cache, reset_principal_cache

    monkeypatch.setenv("PERMISSION_CACHE_TTL_SECONDS", str(cache_seconds))
    assert permission_cache_ttl_seconds() == cache_seconds
    reset_principal_cache()
    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    first, first_cookie = await _sign_in(client, subject.email)
    second, second_cookie = await _sign_in(client, subject.email)
    assert [await _me(client, token) for token in (first, second)] == [200, 200]
    assert (subject.id in _principal_cache) is (cache_seconds > 0)

    response = await _revoke(client, admin, subject.id)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["revoked"] == 2
    assert body["ends_within_seconds"] == max(30, cache_seconds)
    assert [await _me(client, token) for token in (first, second)] == [401, 401]
    for cookie in (first_cookie, second_cookie):
        assert (await _renew(client, cookie))[0].status_code == 401

    _next_second()
    fresh, _cookie = await _sign_in(client, subject.email)
    assert await _me(client, fresh) == 200
    # Again, now that the cached principal carries the moment: the old token
    # must not ride the entry the new one filled.
    assert await _me(client, first) == 401
    listed = (await _list(client, admin, subject.id)).json()
    assert listed["total"] == 1
    assert datetime.fromisoformat(listed["sessions_revoked_at"]) == datetime.fromisoformat(
        body["sessions_revoked_at"]
    )
    reset_principal_cache()


async def test_a_worker_with_a_warm_cache_refuses_once_it_reads_the_row(
    client: AsyncClient, factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other worker: its entry is not dropped, only outlived."""
    from core import security

    monkeypatch.setenv("PERMISSION_CACHE_TTL_SECONDS", "300")
    security.reset_principal_cache()
    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    access, _cookie = await _sign_in(client, subject.email)
    assert await _me(client, access) == 200
    warm = security._principal_cache[subject.id]
    await _revoke(client, admin, subject.id)

    security._principal_cache[subject.id] = warm
    assert await _me(client, access) == 200, "the stated delay is there for this"
    security._principal_cache[subject.id] = (warm[0], time.monotonic() - 1)
    assert await _me(client, access) == 401
    security.reset_principal_cache()


async def test_an_old_cookie_does_not_touch_the_next_sign_in(client: AsyncClient, factory) -> None:
    """Both kinds: one that was live at the sign-out, one spent before it."""
    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    _access, spent = await _sign_in(client, subject.email)
    response, live = await _renew(client, spent)
    assert response.status_code == 200 and live
    assert (await _revoke(client, admin, subject.id)).json()["revoked"] == 1

    _next_second()
    _access, fresh = await _sign_in(client, subject.email)
    for old in (live, spent):
        assert (await _renew(client, old))[0].status_code == 401
    response, renewed = await _renew(client, fresh)
    assert response.status_code == 200, "an old cookie ended the new session"

    # Reuse detection itself is as it was: a token spent after the sign-out
    # and presented again ends everything.
    assert (await _renew(client, fresh))[0].status_code == 401
    assert (await _renew(client, renewed))[0].status_code == 401


async def test_repeating_it_and_an_account_without_sessions_succeed(
    client: AsyncClient, factory
) -> None:
    """Zero still moves the moment: a signed-out browser's access token lives on."""
    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    access, cookie = await _sign_in(client, subject.email)
    signed_out = await client.post("/auth/logout", headers={"Cookie": f"refresh_token={cookie}"})
    assert signed_out.status_code == 204
    assert await _me(client, access) == 200

    first = await _revoke(client, admin, subject.id)
    assert first.status_code == 200 and first.json()["revoked"] == 0
    assert await _me(client, access) == 401

    second = await _revoke(client, admin, subject.id)
    assert second.status_code == 200 and second.json()["revoked"] == 0
    assert second.json()["sessions_revoked_at"] > first.json()["sessions_revoked_at"]


async def test_a_deactivated_account_stays_signed_out_when_activated(
    client: AsyncClient, factory
) -> None:
    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    access, _cookie = await _sign_in(client, subject.email)
    path = f"/v1/admin/users/{subject.id}"
    assert (
        await client.patch(f"{path}/deactivate", headers=_admin_headers(admin))
    ).status_code == 200

    response = await _revoke(client, admin, subject.id)
    assert response.status_code == 200 and response.json()["revoked"] == 0

    assert (
        await client.patch(f"{path}/activate", headers=_admin_headers(admin))
    ).status_code == 200
    assert await _me(client, access) == 401


async def test_an_anonymised_account_answers_with_zero(client: AsyncClient, factory) -> None:
    subject_id = uuid.uuid4()
    admin = await _account(factory, is_superuser=True)
    async with factory() as session:
        session.add(
            User(
                id=subject_id,
                email=f"anonymised-{subject_id}@invalid.example",
                hashed_password="!",
                is_active=False,
            )
        )
        await session.commit()

    assert (await _list(client, admin, subject_id)).json()["items"] == []
    response = await _revoke(client, admin, subject_id)
    assert response.status_code == 200 and response.json()["revoked"] == 0


async def test_an_administrator_can_sign_themselves_out(client: AsyncClient, factory) -> None:
    admin = await _account(factory, is_superuser=True)
    access, cookie = await _sign_in(client, admin.email)

    response = await client.post(
        f"/v1/admin/users/{admin.id}/sessions/revoke", headers=_bearer(access)
    )

    assert response.status_code == 200, response.text
    assert response.json()["revoked"] == 1
    assert await _me(client, access) == 401
    assert (await _renew(client, cookie))[0].status_code == 401


# ---------------------------------------------------------------------------
# A sign-in that still owes its code
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("moment", [None, "sessions_revoked_at", "password_changed_at"])
async def test_a_sign_in_waiting_for_its_code_ends_too(
    client: AsyncClient, factory, moment: str | None
) -> None:
    """The first half of a sign-in is worth as much as the password check was."""
    admin = await _account(factory, is_superuser=True)
    subject = await _account(
        factory,
        mfa_enabled=True,
        mfa_secret_encrypted=encrypt_secret(TOTP_SEED, purpose=ENCRYPTION_PURPOSE),
    )
    started = await client.post("/auth/login", json={"email": subject.email, "password": PASSWORD})
    assert started.status_code == 202, started.text

    if moment == "sessions_revoked_at":
        assert (await _revoke(client, admin, subject.id)).status_code == 200
    elif moment is not None:
        async with factory() as session:
            (await session.get(User, subject.id)).password_changed_at = datetime.now(UTC)
            await session.commit()

    code = totp.code_at(TOTP_SEED, counter=int(time.time()) // totp.PERIOD_SECONDS)
    finished = await client.post(
        "/auth/mfa/verify", json={"mfa_token": started.json()["mfa_token"], "code": code}
    )
    client.cookies.clear()

    assert finished.status_code == (200 if moment is None else 401)
    async with factory() as session:
        spent = (await session.get(User, subject.id)).mfa_last_counter
    assert (spent is None) is (moment is not None), "a refused sign-in must not spend the code"


async def test_a_sign_in_whose_sessions_end_while_its_code_is_checked(
    client: AsyncClient, factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Judged by the time in the pending token, not by the row as it is then.

    The row is read again after the sign-out here, so it holds the new time.
    """
    from services.mfa_service import verify_second_factor

    admin = await _account(factory, is_superuser=True)
    subject = await _account(
        factory,
        mfa_enabled=True,
        mfa_secret_encrypted=encrypt_secret(TOTP_SEED, purpose=ENCRYPTION_PURPOSE),
    )
    started = await client.post("/auth/login", json={"email": subject.email, "password": PASSWORD})

    async def _then_signed_out(session, *, user, code) -> None:
        await verify_second_factor(session, user=user, code=code)
        assert (await _revoke(client, admin, subject.id)).status_code == 200
        await session.refresh(user)

    monkeypatch.setattr("api.v1.auth.verify_second_factor", _then_signed_out)
    code = totp.code_at(TOTP_SEED, counter=int(time.time()) // totp.PERIOD_SECONDS)
    finished = await client.post(
        "/auth/mfa/verify", json={"mfa_token": started.json()["mfa_token"], "code": code}
    )

    assert finished.status_code == 401
    assert "refresh_token" not in finished.cookies
    async with factory() as session:
        rows = await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == subject.id)
        )
    assert rows == 0


# ---------------------------------------------------------------------------
# What is written down
# ---------------------------------------------------------------------------


async def test_one_audit_row_says_who_signed_whom_out(client: AsyncClient, factory) -> None:
    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    await _sign_in(client, subject.email)
    async with factory() as session:
        before = set((await session.execute(select(AuditLog.id))).scalars())

    response = await client.post(
        f"/v1/admin/users/{subject.id}/sessions/revoke",
        headers={**_admin_headers(admin), "X-Request-ID": f"req-{unique_suffix()}"},
    )
    assert response.status_code == 200

    async with factory() as session:
        rows = [
            row
            for row in (
                await session.execute(
                    select(AuditLog).where(AuditLog.target_id == str(subject.id))
                )
            ).scalars()
            if row.id not in before
        ]
    assert [(row.action, row.target_table) for row in rows] == [
        ("user.sessions_revoked", "users")
    ]
    assert rows[0].actor_user_id == admin.id
    assert rows[0].request_id == response.headers["X-Request-ID"]
    assert rows[0].diff == {"sessions_revoked": 1}


async def test_no_answer_log_or_audit_row_holds_token_material(
    client: AsyncClient, factory
) -> None:
    admin = await _account(factory, is_superuser=True)
    subject = await _account(factory)
    access, cookie = await _sign_in(client, subject.email)
    async with factory() as session:
        stored = (
            await session.execute(select(RefreshToken).where(RefreshToken.user_id == subject.id))
        ).scalar_one()
    secrets = {
        "access token": access,
        "refresh token": cookie,
        "token id": str(decode_token(cookie, expected_type="refresh")["jti"]),
        "token hash": stored.token_hash,
        "row id": str(stored.id),
    }

    with capture_logs() as logs:
        listed = await _list(client, admin, subject.id)
        revoked = await _revoke(client, admin, subject.id)

    assert listed.json()["total"] == 1 and revoked.json()["revoked"] == 1
    assert any(entry["event"] == "admin.user.sessions_revoked" for entry in logs)
    async with factory() as session:
        audit = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.target_id == str(subject.id),
                    AuditLog.action == "user.sessions_revoked",
                )
            )
        ).scalar_one()
    places = {
        "list": listed.text,
        "answer": revoked.text,
        "logs": json.dumps(logs, default=str),
        "audit": json.dumps(audit.diff),
    }
    found = [
        (what, where)
        for what, value in secrets.items()
        for where, content in places.items()
        if value in content
    ]
    assert found == []
    assert set(listed.json()["items"][0]) == {"started_at", "last_renewed_at", "expires_at"}
