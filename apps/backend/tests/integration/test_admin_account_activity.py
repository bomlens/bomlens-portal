# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Finding accounts and API keys nobody has used for a long time.

Last activity is the latest of: the last sign-in, the newest refresh token row,
the newest audit row the person is the actor of, and the last use of a key they
issued. Refresh token rows are pruned a day after expiry, so the audit trail is
what still shows somebody who only ever refreshes, which needs the refresh's
audit rows to carry an actor.

Sign-ins and refreshes are real requests. Only their timestamps are moved.
``audit_logs`` refuses UPDATE by trigger, so the move runs in one transaction
with ``session_replication_role = replica``, which skips triggers in the test
database (the role the tests connect as is a superuser, as on CI).
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text

from core.security import create_access_token, hash_password
from models import APIKey, AuditLog, RefreshToken, User
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_team,
    make_user,
    principal_for,
    unique_suffix,
)

pytestmark = pytest.mark.integration

PROBLEM_JSON = "application/problem+json"
PASSWORD = "a long enough password 7"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
async def factory(app):
    from core.db import _ensure_state

    return getattr(app.state, "session_factory", None) or _ensure_state(app)


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    token = create_access_token(subject=str(user.id), role=role)
    return {"Authorization": f"Bearer {token}"}


def _ago(days: float) -> datetime:
    return datetime.now(tz=UTC) - timedelta(days=days)


async def _person(factory, **kwargs: Any) -> User:
    """A user whose password the test knows."""
    async with factory() as session:
        user = await make_user(session, email=f"act-{unique_suffix()}@example.com", **kwargs)
        user.hashed_password = hash_password(PASSWORD)
        await session.commit()
        return user


async def _login(client: AsyncClient, user: User) -> tuple[str, str]:
    """A real sign-in. Returns (refresh cookie, request id of its audit rows)."""
    request_id = f"login-{uuid.uuid4().hex}"
    response = await client.post(
        "/auth/login",
        json={"email": user.email, "password": PASSWORD},
        headers={"X-Request-ID": request_id},
    )
    assert response.status_code == 200, response.text
    cookie = response.cookies["refresh_token"]
    client.cookies.clear()
    return cookie, request_id


async def _refresh(client: AsyncClient, cookie: str) -> tuple[int, str | None, str]:
    request_id = f"refresh-{uuid.uuid4().hex}"
    client.cookies.clear()
    response = await client.post(
        "/auth/refresh",
        cookies={"refresh_token": cookie},
        headers={"X-Request-ID": request_id},
    )
    new_cookie = response.cookies.get("refresh_token")
    client.cookies.clear()
    return response.status_code, new_cookie, request_id


async def _age(
    factory,
    *,
    user: User,
    last_login_days: float | None = None,
    audit: dict[str, float] | None = None,
    refresh_days: float | None = None,
    drop_refresh_rows: bool = False,
) -> None:
    """Move the recorded times. ``audit`` maps a request id to a new age."""
    async with factory() as session:
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        if last_login_days is not None:
            await session.execute(
                text("UPDATE users SET last_login_at = :at WHERE id = :id"),
                {"at": _ago(last_login_days), "id": user.id},
            )
        for request_id, days in (audit or {}).items():
            result = await session.execute(
                text("UPDATE audit_logs SET created_at = :at WHERE request_id = :rid"),
                {"at": _ago(days), "rid": request_id},
            )
            assert result.rowcount > 0, f"no audit rows for {request_id}"
        if drop_refresh_rows:
            await session.execute(
                text("DELETE FROM refresh_tokens WHERE user_id = :id"), {"id": user.id}
            )
        elif refresh_days is not None:
            await session.execute(
                text("UPDATE refresh_tokens SET created_at = :at WHERE user_id = :id"),
                {"at": _ago(refresh_days), "id": user.id},
            )
        await session.commit()


async def _actor_rows(factory, user: User) -> int:
    async with factory() as session:
        return int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(AuditLog)
                    .where(AuditLog.actor_user_id == user.id)
                )
            ).scalar_one()
        )


async def _list(
    client: AsyncClient, admin: User, user: User, **params: Any
) -> list[dict[str, Any]]:
    response = await client.get(
        "/v1/admin/users",
        params={"search": user.email, **params},
        headers=_bearer(admin),
    )
    assert response.status_code == 200, response.text
    items: list[dict[str, Any]] = response.json()["items"]
    return items


def _age_of(item: dict[str, Any]) -> timedelta:
    return datetime.now(tz=UTC) - datetime.fromisoformat(item["last_activity_at"])


@pytest.fixture
async def admin(factory) -> User:
    async with factory() as session:
        return await make_user(session, is_superuser=True)


# ---------------------------------------------------------------------------
# The refresh's audit rows name the person
# ---------------------------------------------------------------------------


async def test_refresh_audit_rows_carry_the_actor(client, factory) -> None:
    user = await _person(factory)
    cookie, _ = await _login(client, user)

    status, _, request_id = await _refresh(client, cookie)
    assert status == 200

    async with factory() as session:
        rows = (
            await session.execute(
                select(AuditLog.target_table, AuditLog.actor_user_id).where(
                    AuditLog.request_id == request_id
                )
            )
        ).all()
    assert {table for table, _ in rows} == {"refresh_tokens"}
    assert len(rows) == 2, rows  # the old row revoked, the new one created
    assert {actor for _, actor in rows} == {user.id}


@pytest.mark.parametrize("how", ["reused", "expired", "inactive"])
async def test_a_refused_refresh_is_not_activity(client, factory, how) -> None:
    """A refused ``/auth/refresh`` leaves nothing that names the person.

    What this can catch: only ``expired`` writes an audited row before refusing,
    so only it fails when the actor is bound above the checks. ``reused``
    revokes with a bulk UPDATE, which the audit listener does not see, and
    ``inactive`` writes nothing: both pin the 401 and today's empty audit trail,
    and would catch a binding only once their refusal wrote a row through the
    ORM.
    """
    user = await _person(factory)
    cookie, _ = await _login(client, user)
    if how == "reused":
        status, _, _ = await _refresh(client, cookie)
        assert status == 200
    async with factory() as session:
        if how == "expired":
            await session.execute(
                text("UPDATE refresh_tokens SET expires_at = :at WHERE user_id = :id"),
                {"at": _ago(1), "id": user.id},
            )
        if how == "inactive":
            await session.execute(
                text("UPDATE users SET is_active = false WHERE id = :id"), {"id": user.id}
            )
        await session.commit()
    before = await _actor_rows(factory, user)

    status, _, request_id = await _refresh(client, cookie)

    assert status == 401
    assert await _actor_rows(factory, user) == before
    async with factory() as session:
        actors = (
            await session.execute(
                select(AuditLog.actor_user_id).where(AuditLog.request_id == request_id)
            )
        ).scalars()
        assert set(actors) <= {None}


# ---------------------------------------------------------------------------
# What counts as activity
# ---------------------------------------------------------------------------


async def test_a_session_that_only_refreshes_is_not_unused(client, factory, admin) -> None:
    user = await _person(factory)
    cookie, login_id = await _login(client, user)
    status, _, refresh_id = await _refresh(client, cookie)
    assert status == 200
    await _age(
        factory,
        user=user,
        last_login_days=200,
        audit={login_id: 200, refresh_id: 200},
        refresh_days=1,
    )

    assert await _list(client, admin, user, activity="unused", unused_days=90) == []
    (item,) = await _list(client, admin, user)
    assert timedelta(days=0.9) < _age_of(item) < timedelta(days=1.1)


async def test_an_old_refresh_is_still_found_after_its_token_row_is_pruned(
    client, factory, admin
) -> None:
    user = await _person(factory)
    cookie, login_id = await _login(client, user)
    status, _, refresh_id = await _refresh(client, cookie)
    assert status == 200
    await _age(
        factory,
        user=user,
        last_login_days=200,
        audit={login_id: 200, refresh_id: 10},
        drop_refresh_rows=True,
    )

    assert await _list(client, admin, user, activity="unused", unused_days=90) == []
    (item,) = await _list(client, admin, user, activity="unused", unused_days=5)
    assert timedelta(days=9.9) < _age_of(item) < timedelta(days=10.1)


async def _key(factory, *, user: User, used_days: float | None, **fields: Any) -> APIKey:
    async with factory() as session:
        key = APIKey(
            key_prefix=f"tos_{uuid.uuid4().hex[:8]}",
            key_hash="not-a-real-hash",
            name=fields.pop("name", "ci"),
            scope=fields.pop("scope", "org"),
            permission_breadth="read_only",
            created_by_user_id=user.id,
            last_used_at=None if used_days is None else _ago(used_days),
            **fields,
        )
        session.add(key)
        await session.commit()
        return key


async def test_a_key_in_use_keeps_its_issuer_off_the_list(factory, client, admin) -> None:
    user = await _person(factory)
    await _age(factory, user=user, last_login_days=200)
    await _key(factory, user=user, used_days=1)

    assert await _list(client, admin, user, activity="unused") == []


async def test_only_an_old_key_use_is_unused(factory, client, admin) -> None:
    user = await _person(factory)
    await _key(factory, user=user, used_days=120)
    async with factory() as session:
        # The key's own creation is an audit row, attributed to nobody here
        # (no request bound it), so the key use is the only record.
        assert (
            await session.execute(select(AuditLog).where(AuditLog.actor_user_id == user.id))
        ).first() is None

    (item,) = await _list(client, admin, user, activity="unused")
    assert timedelta(days=119) < _age_of(item) < timedelta(days=121)


async def test_an_account_with_no_record_is_never_and_not_unused(
    factory, client, admin
) -> None:
    user = await _person(factory)

    assert await _list(client, admin, user, activity="unused", unused_days=1) == []
    (item,) = await _list(client, admin, user, activity="never")
    assert item["last_activity_at"] is None
    assert item["created_at"]


async def test_an_account_with_a_record_is_not_never(factory, client, admin) -> None:
    user = await _person(factory)
    await _age(factory, user=user, last_login_days=400)

    assert await _list(client, admin, user, activity="never") == []


async def test_exactly_the_limit_is_not_older_than_it(factory) -> None:
    """``now()`` is fixed for a transaction, so the boundary is exact here."""
    from services.admin_user_service import list_users

    user = await _person(factory)
    async with factory() as session:
        for offset, expected in (("0 seconds", 0), ("1 second", 1)):
            await session.execute(
                text(
                    "UPDATE users SET last_login_at = now() - interval '90 days'"
                    f" - interval '{offset}' WHERE id = :id"
                ),
                {"id": user.id},
            )
            page = await list_users(
                session,
                actor=None,  # type: ignore[arg-type]
                search=user.email,
                activity="unused",
                unused_days=90,
            )
            assert page.total == expected, offset
        await session.rollback()


async def test_inactive_accounts_are_listed_and_combine_with_active(
    factory, client, admin
) -> None:
    user = await _person(factory, is_active=False)
    await _age(factory, user=user, last_login_days=200)

    assert len(await _list(client, admin, user, activity="unused")) == 1
    assert len(await _list(client, admin, user, activity="unused", active=False)) == 1
    assert await _list(client, admin, user, activity="unused", active=True) == []


async def test_service_accounts_are_not_listed(factory, client, admin) -> None:
    user = await _person(factory)
    async with factory() as session:
        await session.execute(
            text("UPDATE users SET is_service_account = true WHERE id = :id"), {"id": user.id}
        )
        await session.commit()

    assert await _list(client, admin, user, activity="never") == []


async def test_what_an_administrator_does_to_an_account_is_not_its_activity(
    factory, client, admin
) -> None:
    user = await _person(factory)
    await _age(factory, user=user, last_login_days=200)
    for action in ("deactivate", "activate"):
        response = await client.patch(
            f"/v1/admin/users/{user.id}/{action}", headers=_bearer(admin)
        )
        assert response.status_code == 200, response.text

    (item,) = await _list(client, admin, user, activity="unused")
    assert timedelta(days=199) < _age_of(item) < timedelta(days=201)


async def test_unused_accounts_come_oldest_first(factory, client, admin) -> None:
    prefix = f"order-{uuid.uuid4().hex[:8]}"
    async with factory() as session:
        for name, days in (("b", 300), ("a", 100), ("c", 500)):
            user = await make_user(session, email=f"{prefix}-{name}@example.com")
            user.last_login_at = _ago(days)
        await session.commit()

    response = await client.get(
        "/v1/admin/users",
        params={"search": prefix, "activity": "unused", "page_size": 2},
        headers=_bearer(admin),
    )
    body = response.json()
    assert body["total"] == 3
    assert [item["email"].split("-")[-1][0] for item in body["items"]] == ["c", "b"]


async def test_detail_carries_last_activity(factory, client, admin) -> None:
    user = await _person(factory)
    await _key(factory, user=user, used_days=3)

    response = await client.get(f"/v1/admin/users/{user.id}", headers=_bearer(admin))

    assert response.status_code == 200
    assert timedelta(days=2.9) < _age_of(response.json()) < timedelta(days=3.1)
    assert response.json()["last_login_at"] is None


# ---------------------------------------------------------------------------
# Parameters and authorisation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "params",
    [
        {"unused_days": 30},
        {"activity": "never", "unused_days": 30},
        {"activity": "unused", "unused_days": 0},
        {"activity": "unused", "unused_days": 3651},
        {"activity": "sometimes"},
    ],
)
async def test_bad_parameters_are_422_problems(client, admin, params) -> None:
    response = await client.get("/v1/admin/users", params=params, headers=_bearer(admin))

    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


@pytest.mark.parametrize("who", ["anonymous", "developer", "group_admin"])
@pytest.mark.parametrize(
    "params",
    [{"activity": "unused"}, {"unused_days": 30}, {"activity": "unused", "unused_days": 0}],
)
async def test_authorisation_is_refused_before_the_parameters_are_judged(
    client, factory, who, params
) -> None:
    headers: dict[str, str] = {}
    expected = 401
    if who != "anonymous":
        async with factory() as session:
            team = await make_team(session, organization=await make_organization(session))
            user = await make_user(session)
            await make_membership(session, user=user, team=team, role=who)
        headers = _bearer(user)
        expected = 404

    response = await client.get("/v1/admin/users", params=params, headers=headers)

    assert response.status_code == expected, response.text


async def test_the_refresh_token_row_alone_counts(client, factory, admin) -> None:
    """The token row by itself is enough, with no audit row for the person."""
    user = await _person(factory)
    async with factory() as session:
        session.add(
            RefreshToken(
                user_id=user.id,
                jti=uuid.uuid4().hex,
                token_hash="x",
                expires_at=_ago(-1),
            )
        )
        await session.commit()

    (item,) = await _list(client, admin, user)
    assert _age_of(item) < timedelta(minutes=5)


# ---------------------------------------------------------------------------
# GET /v1/api-keys?unused_days=
# ---------------------------------------------------------------------------


async def _stale_names(client: AsyncClient, actor: User, **params: Any) -> set[str]:
    response = await client.get(
        "/v1/api-keys", params={"page_size": 200, **params}, headers=_bearer(actor)
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total"] == len(body["items"])
    return {item["name"] for item in body["items"]}


async def _team_member(factory, role: str = "developer"):
    async with factory() as session:
        team = await make_team(session, organization=await make_organization(session))
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role=role)
    return team, user


async def test_unused_keys(client, factory) -> None:
    team, user = await _team_member(factory, "group_admin")
    team_scope = {"scope": "team", "group_id": team.id}

    async def key(name: str, used: float | None, issued: float, **fields: Any) -> None:
        await _key(
            factory,
            user=user,
            used_days=used,
            name=name,
            created_at=_ago(issued),
            **team_scope,
            **fields,
        )

    await key("used-long-ago", 100, 400)
    await key("used-recently", 1, 400)
    await key("never-used-old", None, 100)
    await key("never-used-new", None, 1)
    await key("expired", 100, 400, expires_at=_ago(1))
    await key("revoked", 100, 400, revoked_at=_ago(1))
    await key("expires-later", 100, 400, expires_at=_ago(-30))

    stale = {"used-long-ago", "never-used-old", "expires-later"}
    assert await _stale_names(client, user, unused_days=90) == stale
    # Revoked and expired keys stay out even when revoked keys are asked for.
    assert await _stale_names(client, user, unused_days=90, include_revoked=True) == stale
    assert await _stale_names(client, user, unused_days=101) == set()


async def test_exactly_the_limit_is_not_a_stale_key(factory) -> None:
    from core.security import CurrentUser
    from services.api_key_service import list_api_keys

    user = await _person(factory, is_superuser=True)
    key = await _key(factory, user=user, used_days=None)
    actor = CurrentUser(
        id=user.id,
        email=user.email,
        role="super_admin",
        team_ids=[],
        team_roles={},
        is_active=True,
        is_superuser=True,
    )
    async with factory() as session:
        for offset, expected in (("0 seconds", False), ("1 second", True)):
            await session.execute(
                text(
                    "UPDATE api_keys SET last_used_at = now() - interval '90 days'"
                    f" - interval '{offset}' WHERE id = :id"
                ),
                {"id": key.id},
            )
            rows, _ = await list_api_keys(session, actor, unused_days=90, page_size=200)
            assert (key.id in {r.id for r in rows}) is expected, offset
        await session.rollback()


@pytest.mark.parametrize("role", ["developer", "group_admin"])
async def test_the_filter_does_not_reveal_another_teams_keys(client, factory, role) -> None:
    _mine, user = await _team_member(factory, role)
    theirs, owner = await _team_member(factory)
    await _key(
        factory,
        user=owner,
        used_days=200,
        name="not-yours",
        scope="team",
        group_id=theirs.id,
    )

    assert await _stale_names(client, user, unused_days=90) == set()
    assert await _stale_names(client, user, unused_days=90, team_id=str(theirs.id)) == set()


@pytest.mark.parametrize("value", [0, 3651, "soon"])
async def test_bad_key_filter_values_are_422(client, factory, value) -> None:
    _team, user = await _team_member(factory)

    response = await client.get(
        "/v1/api-keys", params={"unused_days": value}, headers=_bearer(user)
    )

    assert response.status_code == 422
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


async def test_anonymous_cannot_use_the_key_filter(client) -> None:
    response = await client.get("/v1/api-keys", params={"unused_days": 0})

    assert response.status_code == 401


async def test_accounts_with_the_same_activity_time_come_by_id(factory, client, admin) -> None:
    tag = f"tie-{unique_suffix()}"
    at = _ago(200)
    async with factory() as session:
        users = [await make_user(session, email=f"{tag}-{n}@example.com") for n in range(6)]
    ids = sorted(str(u.id) for u in users)
    # Updated from the largest id down, so that the table's own order is not
    # already the expected one.
    async with factory() as session:
        for user_id in reversed(ids):
            await session.execute(
                text("UPDATE users SET last_login_at = :at WHERE id = :id"),
                {"at": at, "id": user_id},
            )
        await session.commit()

    response = await client.get(
        "/v1/admin/users",
        params={"search": tag, "activity": "unused"},
        headers=_bearer(admin),
    )

    assert [item["id"] for item in response.json()["items"]] == ids


async def test_a_viewer_is_refused_before_the_key_filter_is_judged(client, factory) -> None:
    _team, user = await _team_member(factory, "viewer")

    response = await client.get("/v1/api-keys", params={"unused_days": 0}, headers=_bearer(user))

    assert response.status_code == 403, response.text


async def test_a_deactivated_issuers_key_is_listed_refused_and_still_stamped(
    client, factory
) -> None:
    """The guides say so: the key shows as unused until somebody presents it."""
    from services.api_key_service import issue_api_key

    async with factory() as session:
        issuer = await make_user(session, is_superuser=True)
        actor = principal_for(issuer, role="super_admin")
        team = await make_team(session, organization=await make_organization(session))
        key, plaintext = await issue_api_key(
            session,
            actor,
            name="ci",
            scope="team",
            team_id=team.id,
            project_id=None,
        )
    headers = {"Authorization": f"Bearer {plaintext}"}
    async with factory() as session:
        await session.execute(
            text("UPDATE users SET is_active = false WHERE id = :id"), {"id": issuer.id}
        )
        await session.execute(
            text("UPDATE api_keys SET created_at = :at WHERE id = :id"),
            {"at": _ago(200), "id": key.id},
        )
        await session.commit()
        operator = await make_user(session, is_superuser=True)

    async def listed() -> bool:
        response = await client.get(
            "/v1/api-keys",
            params={"unused_days": 90, "page_size": 200, "team_id": str(team.id)},
            headers=_bearer(operator),
        )
        assert response.status_code == 200, response.text
        return str(key.id) in {item["id"] for item in response.json()["items"]}

    assert await listed()

    # A route that takes API keys; the scan does not exist.
    response = await client.get(f"/v1/scans/{uuid.uuid4()}", headers=headers)

    assert response.status_code == 401, response.text
    async with factory() as session:
        stamped = await session.get(APIKey, key.id)
        assert stamped is not None and stamped.last_used_at is not None
    assert not await listed()
