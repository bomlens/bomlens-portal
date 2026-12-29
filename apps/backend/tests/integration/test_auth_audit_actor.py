# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who the audit log names for requests that arrive without a session.

Signing up, signing in, renewing and ending a session, and finishing a password
reset all write rows, and none of them carries an access token that would name
the caller. Each names the person once the request has shown it is theirs, and
before it writes. A request anybody can make for somebody else's account names
nobody: the audit log must not say that person did it.

Every case goes through HTTP and looks at all the audit rows the request wrote,
found by the request id it sent.
"""

from __future__ import annotations

import base64
import secrets
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from core import totp
from core.audit import audit_context, get_audit_context
from core.crypto import encrypt_secret
from core.login_throttle import clear
from core.security import set_password
from models import OAuthIdentity, User
from scripts.anonymise_user import anonymise
from services.mfa_service import ENCRYPTION_PURPOSE
from services.user_anonymisation_service import approve, open_request
from tests._db_required import migrate_to_head
from tests._helpers import make_user

pytestmark = pytest.mark.integration

PASSWORD = "a long enough password 7"  # noqa: S105
REFRESH = "refresh_token"

Factory = async_sessionmaker[AsyncSession]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def factory() -> Factory:
    """The application's own sessions, so fixtures are audited as its writes are."""
    from core.db import _ensure_state
    from main import app

    return getattr(app.state, "session_factory", None) or _ensure_state(app)


@dataclass(frozen=True)
class Row:
    action: str
    table: str
    actor: uuid.UUID | None
    ip: str | None
    user_agent: str | None


@dataclass
class Browser:
    """One caller: an address, a user agent, and a request id per request."""

    factory: Factory
    ip: str = field(default_factory=lambda: f"203.0.113.{secrets.randbelow(250) + 1}")
    user_agent: str = field(default_factory=lambda: f"Browser/{uuid.uuid4().hex}")

    async def send(
        self, method: str, path: str, *, cookie: str | None = None, **kwargs: Any
    ) -> tuple[Response, list[Row]]:
        from main import app
        from services.password_reset_requests import reset_requests

        request_id = str(uuid.uuid4())
        headers = {"X-Request-ID": request_id, "User-Agent": self.user_agent}
        if cookie is not None:
            headers["Cookie"] = cookie if "=" in cookie else f"{REFRESH}={cookie}"
        transport = ASGITransport(app=app, raise_app_exceptions=False, client=(self.ip, 40000))
        async with _REAL_CLIENT(transport=transport, base_url="http://testserver") as client:
            response = await client.request(method, path, headers=headers, **kwargs)
        # A reset request is handled after it is answered.
        await reset_requests(app).settle()
        async with self.factory() as session:
            found = await session.execute(
                text(
                    "SELECT action, target_table, actor_user_id, host(ip), user_agent "
                    "FROM audit_logs WHERE request_id = :r ORDER BY target_table, action"
                ),
                {"r": request_id},
            )
            return response, [Row(*row) for row in found]

    async def login(self, email: str, password: str = PASSWORD) -> tuple[Response, list[Row]]:
        return await self.send("POST", "/auth/login", json={"email": email, "password": password})


class _RealClient(AsyncClient):
    """The test's own client, untouched by the provider mock below."""


_REAL_CLIENT = _RealClient


@pytest.fixture
def browser(factory: Factory) -> Browser:
    return Browser(factory)


@pytest.fixture
async def user(factory: Factory) -> AsyncIterator[User]:
    async with factory() as session:
        made = await make_user(session, email=f"actor-{uuid.uuid4().hex[:12]}@example.com")
        set_password(made, PASSWORD)
        # Backdated: a sign-in started in the same second as a password change
        # is refused, and these tests sign in at once.
        made.password_changed_at = datetime.now(UTC) - timedelta(seconds=5)
        await session.commit()
    yield made


@pytest.fixture
def reset_tokens(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The plaintext reset tokens that would have been mailed."""
    import services.password_reset_service as service

    sent: list[str] = []

    def _keep(*, plaintext_token: str, user_email: str, user_id: uuid.UUID) -> None:
        sent.append(plaintext_token)

    monkeypatch.setattr(service, "queue_reset_email", _keep)
    return sent


def _written(rows: list[Row]) -> set[tuple[str, str]]:
    return {(row.action, row.table) for row in rows}


def _assert_named(rows: list[Row], who: uuid.UUID, browser: Browser) -> None:
    assert rows, "the request wrote no audit row, so this proves nothing"
    wrong = [row for row in rows if row.actor != who]
    assert not wrong, f"not attributed to the person whose request it was: {wrong}"
    assert {(row.ip, row.user_agent) for row in rows} == {(browser.ip, browser.user_agent)}


def _assert_nobody_named(rows: list[Row], browser: Browser) -> None:
    assert rows, "the request wrote no audit row, so this proves nothing"
    assert {row.actor for row in rows} == {None}
    assert {(row.ip, row.user_agent) for row in rows} == {(browser.ip, browser.user_agent)}


def _record_actor_at(
    monkeypatch: pytest.MonkeyPatch, target: str, name: str
) -> list[Any]:
    """The actor bound when a function runs, for steps that write no audit row."""
    import importlib

    module = importlib.import_module(target)
    real = getattr(module, name)
    seen: list[Any] = []

    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        seen.append(get_audit_context().get("user_id"))
        return real(*args, **kwargs)

    monkeypatch.setattr(module, name, _wrapped)
    return seen


# ---------------------------------------------------------------------------
# Signing up and signing in
# ---------------------------------------------------------------------------


async def test_a_sign_up_names_the_new_account(browser: Browser) -> None:
    response, rows = await browser.send(
        "POST",
        "/auth/register",
        json={
            "email": f"new-{uuid.uuid4().hex[:12]}@example.com",
            "password": PASSWORD,
            "full_name": "New Person",
        },
    )

    assert response.status_code == 201, response.text
    assert _written(rows) == {
        ("create", "users"),
        ("create", "organizations"),
        ("create", "groups"),
        ("create", "memberships"),
    }
    _assert_named(rows, uuid.UUID(response.json()["id"]), browser)


async def test_a_refused_sign_up_writes_nothing(
    browser: Browser, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _record_actor_at(monkeypatch, "api.v1.auth", "_problem_for_auth_error")

    response, rows = await browser.send(
        "POST",
        "/auth/register",
        json={"email": user.email, "password": PASSWORD, "full_name": "Again"},
    )

    assert response.status_code == 409, response.text
    assert rows == []
    assert seen == [None], "the account that was never created stayed the actor"


async def test_a_sign_in_names_the_person(browser: Browser, user: User) -> None:
    response, rows = await browser.login(user.email)

    assert response.status_code == 200, response.text
    assert _written(rows) == {("create", "refresh_tokens"), ("update", "users")}
    _assert_named(rows, user.id, browser)


async def test_a_wrong_password_names_nobody(browser: Browser, user: User) -> None:
    response, rows = await browser.login(user.email, "not the password 7")

    await clear(user.email)  # the counted failure would outlive the test in Redis
    assert response.status_code == 401
    assert rows == []


async def _enrol(factory: Factory, user: User) -> str:
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    async with factory() as session:
        row = await session.get(User, user.id)
        assert row is not None
        row.mfa_enabled = True
        row.mfa_secret_encrypted = encrypt_secret(secret, purpose=ENCRYPTION_PURPOSE)
        await session.commit()
    return secret


async def test_only_the_second_factor_names_the_person(
    browser: Browser, factory: Factory, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = await _enrol(factory, user)
    seen = _record_actor_at(monkeypatch, "api.v1.auth", "create_mfa_pending_token")

    started, rows = await browser.login(user.email)
    assert started.status_code == 202, started.text
    assert rows == []
    assert seen == [None], "a password alone named the person"

    token = started.json()["mfa_token"]
    good = totp.code_at(secret, counter=int(time.time()) // 30)
    bad = f"{(int(good) + 500_000) % 1_000_000:06d}"
    refused, rows = await browser.send(
        "POST", "/auth/mfa/verify", json={"mfa_token": token, "code": bad}
    )
    assert refused.status_code == 401, refused.text
    assert rows == []

    done, rows = await browser.send(
        "POST", "/auth/mfa/verify", json={"mfa_token": token, "code": good}
    )
    assert done.status_code == 200, done.text
    assert _written(rows) == {("create", "refresh_tokens"), ("update", "users")}
    _assert_named(rows, user.id, browser)


# ---------------------------------------------------------------------------
# Renewing and ending a session
# ---------------------------------------------------------------------------


async def _session_cookie(browser: Browser, user: User) -> str:
    response, _ = await browser.login(user.email)
    assert response.status_code == 200, response.text
    return response.cookies[REFRESH]


async def test_a_rotation_names_the_person(browser: Browser, user: User) -> None:
    cookie = await _session_cookie(browser, user)

    response, rows = await browser.send("POST", "/auth/refresh", cookie=cookie)

    assert response.status_code == 200, response.text
    assert _written(rows) == {("create", "refresh_tokens"), ("update", "refresh_tokens")}
    _assert_named(rows, user.id, browser)


async def test_a_reused_token_names_nobody(
    browser: Browser, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whoever presents a spent token may be the one who stole it."""
    cookie = await _session_cookie(browser, user)
    await browser.send("POST", "/auth/refresh", cookie=cookie)
    seen = _record_actor_at(monkeypatch, "services.auth_service", "_revoke_all_active_for_user")

    response, rows = await browser.send("POST", "/auth/refresh", cookie=cookie)

    assert response.status_code == 401
    assert response.json()["title"] == "Refresh Token Reuse Detected"
    assert seen == [None]
    assert rows == []


async def test_a_token_past_its_expiry_names_nobody(
    browser: Browser, factory: Factory, user: User
) -> None:
    cookie = await _session_cookie(browser, user)
    async with factory() as session:
        await session.execute(
            text("UPDATE refresh_tokens SET expires_at = now() WHERE user_id = :u"),
            {"u": user.id},
        )
        await session.commit()

    response, rows = await browser.send("POST", "/auth/refresh", cookie=cookie)

    assert response.status_code == 401
    assert _written(rows) == {("update", "refresh_tokens")}
    _assert_nobody_named(rows, browser)


async def test_a_sign_out_names_the_person(browser: Browser, user: User) -> None:
    cookie = await _session_cookie(browser, user)

    response, rows = await browser.send("POST", "/auth/logout", cookie=cookie)

    assert response.status_code == 204
    assert _written(rows) == {("update", "refresh_tokens")}
    _assert_named(rows, user.id, browser)


@pytest.mark.parametrize("path", ["/auth/refresh", "/auth/logout"])
async def test_a_token_we_did_not_issue_writes_nothing(browser: Browser, path: str) -> None:
    _response, rows = await browser.send("POST", path, cookie="not.a.token")
    assert rows == []


# ---------------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------------


async def test_asking_for_a_reset_names_nobody_and_finishing_one_does(
    browser: Browser,
    user: User,
    reset_tokens: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Anybody can ask for a reset of any address. Only its reader has the token."""
    asked, rows = await browser.send("POST", "/auth/forgot-password", json={"email": user.email})
    assert asked.status_code == 204
    assert _written(rows) == {("create", "password_reset_tokens")}
    _assert_nobody_named(rows, browser)

    # A refusal writes no row, so the actor is read where the answer is made. The
    # second token names the live row, which is no secret, without its secret.
    refusals = _record_actor_at(monkeypatch, "api.v1.auth", "problem_response")
    for token in ("malformed", reset_tokens[-1].split(".")[0] + "." + "x" * 43):
        refused, rows = await browser.send(
            "POST",
            "/auth/reset-password",
            json={"token": token, "new_password": "another long password 8"},
        )
        assert refused.status_code == 422
        assert rows == []
    assert refusals == [None, None]

    done, rows = await browser.send(
        "POST",
        "/auth/reset-password",
        json={"token": reset_tokens[-1], "new_password": "another long password 8"},
    )
    assert done.status_code == 204, done.text
    assert _written(rows) == {("update", "password_reset_tokens"), ("update", "users")}
    _assert_named(rows, user.id, browser)


# ---------------------------------------------------------------------------
# Signing in through a provider
# ---------------------------------------------------------------------------


@dataclass
class Provider:
    account: int = field(default_factory=lambda: secrets.randbelow(10**9) + 1)
    email: str = field(default_factory=lambda: f"gh-{uuid.uuid4().hex[:12]}@example.com")

    def answer(self, request: httpx.Request) -> httpx.Response:
        body: Any = {
            "/login/oauth/access_token": {"access_token": "t", "token_type": "bearer"},
            "/user": {
                "id": self.account,
                "email": self.email,
                "name": "Provider Person",
                "avatar_url": f"https://cdn.test/{uuid.uuid4().hex}.png",
            },
            "/user/emails": [{"email": self.email, "primary": True, "verified": True}],
        }[request.url.path]
        return httpx.Response(200, json=body)


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> Provider:
    monkeypatch.setenv("GITHUB_CLIENT_ID", "github-test-client-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "github-test-client-secret")
    made = Provider()
    real_init: Callable[..., None] = httpx.AsyncClient.__init__

    def _init(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> None:
        if not isinstance(self, _RealClient):
            kwargs["transport"] = httpx.MockTransport(made.answer)
        real_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", _init)
    return made


async def _callback(browser: Browser) -> tuple[Response, list[Row]]:
    from api.v1.oauth import _login_cookie_name
    from services.oauth_service import _signed_state

    secret = uuid.uuid4().hex
    state = _signed_state(provider="github", redirect_after=None, browser_secret=secret)
    return await browser.send(
        "GET",
        "/auth/oauth/github/callback",
        cookie=f"{_login_cookie_name(state)}={secret}",
        params={"code": "abc", "state": state},
    )


async def _owner_of(factory: Factory, provider: Provider) -> uuid.UUID:
    async with factory() as session:
        found = await session.execute(
            text(
                "SELECT user_id FROM oauth_identities "
                "WHERE provider = 'github' AND provider_user_id = :p"
            ),
            {"p": str(provider.account)},
        )
        return uuid.UUID(str(found.scalar_one()))


def _signed_in(response: Response) -> bool:
    return response.status_code == 302 and REFRESH in response.cookies


async def test_a_first_provider_sign_in_names_the_new_account(
    browser: Browser, factory: Factory, provider: Provider
) -> None:
    response, rows = await _callback(browser)

    assert _signed_in(response), response.headers.get("location")
    assert {
        ("create", "users"),
        ("create", "organizations"),
        ("create", "groups"),
        ("create", "memberships"),
        ("create", "oauth_identities"),
        ("create", "refresh_tokens"),
    } <= _written(rows)
    _assert_named(rows, await _owner_of(factory, provider), browser)


async def test_a_returning_provider_sign_in_names_the_person(
    browser: Browser, factory: Factory, provider: Provider
) -> None:
    await _callback(browser)

    # The profile picture changed, so the identity row is written as well.
    response, rows = await _callback(browser)

    assert _signed_in(response)
    assert ("update", "oauth_identities") in _written(rows)
    _assert_named(rows, await _owner_of(factory, provider), browser)


async def test_a_provider_answer_names_the_person_before_the_second_factor(
    browser: Browser, factory: Factory, provider: Provider
) -> None:
    """The provider said who it is; what is still owed is the session."""
    await _callback(browser)
    owner = await _owner_of(factory, provider)
    async with factory() as session:
        account = await session.get(User, owner)
        assert account is not None
        await _enrol(factory, account)

    response, rows = await _callback(browser)

    assert "mfa_token=" in response.headers["location"]
    assert REFRESH not in response.cookies
    assert _written(rows) == {("update", "oauth_identities")}
    _assert_named(rows, owner, browser)


async def test_linking_a_provider_names_the_existing_account(
    browser: Browser, user: User, provider: Provider
) -> None:
    provider.email = user.email

    response, rows = await _callback(browser)

    assert _signed_in(response)
    assert ("create", "oauth_identities") in _written(rows)
    _assert_named(rows, user.id, browser)


@contextmanager
def _another_request() -> Iterator[None]:
    """Keep a rival's rows out of the request under test."""
    token = audit_context.set(None)
    try:
        yield
    finally:
        audit_context.reset(token)


async def test_a_sign_up_that_lost_a_race_names_the_account_that_won(
    browser: Browser, factory: Factory, provider: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first attempt is rolled back; its actor must not stay on the retry."""
    import services.oauth_service as service

    winner: list[uuid.UUID] = []
    real = service._create_user_with_personal_team

    async def _beaten(session: AsyncSession, *, info: Any) -> Any:
        with _another_request():
            async with factory() as other:
                winner.append((await make_user(other, email=provider.email)).id)
                await other.commit()
        return await real(session, info=info)

    monkeypatch.setattr(service, "_create_user_with_personal_team", _beaten)
    seen = _record_actor_at(monkeypatch, "services.oauth_service", "_refuse_unvouched_link")

    response, rows = await _callback(browser)

    assert _signed_in(response), response.headers.get("location")
    assert ("create", "users") not in _written(rows)
    assert seen == [None], "the account that was rolled back stayed the actor"
    _assert_named(rows, winner[0], browser)


async def test_a_link_that_lost_a_race_names_the_account_that_won(
    browser: Browser, factory: Factory, user: User, provider: Provider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider.email = user.email
    async with factory() as session:
        winner = await make_user(session)
        await session.commit()
    real_flush = AsyncSession.flush
    beaten: list[bool] = []

    async def _flush(self: AsyncSession, objects: Any = None) -> None:
        if not beaten and any(isinstance(row, OAuthIdentity) for row in self.new):
            beaten.append(True)
            with _another_request():
                async with factory() as other:
                    other.add(
                        OAuthIdentity(
                            user_id=winner.id,
                            provider="github",
                            provider_user_id=str(provider.account),
                            email=provider.email,
                        )
                    )
                    await other.commit()
        await real_flush(self, objects)

    monkeypatch.setattr(AsyncSession, "flush", _flush)

    response, rows = await _callback(browser)

    assert beaten and _signed_in(response), response.headers.get("location")
    _assert_named(rows, winner.id, browser)


# ---------------------------------------------------------------------------
# What this is for
# ---------------------------------------------------------------------------


async def test_anonymising_leaves_none_of_these_requests_behind(
    factory: Factory, reset_tokens: list[str]
) -> None:
    person, somebody = Browser(factory), Browser(factory)
    email = f"leaver-{uuid.uuid4().hex[:12]}@example.com"
    registered, _ = await person.send(
        "POST", "/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Kim"}
    )
    subject = uuid.UUID(registered.json()["id"])
    signed_in, _ = await person.login(email)
    rotated, _ = await person.send(
        "POST", "/auth/refresh", cookie=signed_in.cookies[REFRESH]
    )
    signed_out, _ = await person.send("POST", "/auth/logout", cookie=rotated.cookies[REFRESH])
    # Asked for from another browser, because nothing shows who asked.
    asked, _ = await somebody.send("POST", "/auth/forgot-password", json={"email": email})
    done, _ = await person.send(
        "POST",
        "/auth/reset-password",
        json={"token": reset_tokens[-1], "new_password": "another long password 8"},
    )
    statuses = [r.status_code for r in (registered, signed_in, rotated, signed_out, asked, done)]
    assert statuses == [201, 200, 200, 204, 204, 204]

    left = text("SELECT count(*) FROM audit_logs WHERE user_agent = :a")
    async with factory() as session:
        assert (await session.execute(left, {"a": person.user_agent})).scalar_one() > 0
        requester = await make_user(session, is_superuser=True)
        approver = await make_user(session, is_superuser=True)
        request = await open_request(
            session, subject_user_id=subject, requested_by_user_id=requester.id
        )
        await approve(session, request_id=request.id, approved_by_user_id=approver.id)
        await anonymise(session, subject_id=subject)

    async with factory() as session:
        assert (await session.execute(left, {"a": person.user_agent})).scalar_one() == 0
        rows = await session.execute(
            text("SELECT host(ip), user_agent FROM audit_logs WHERE actor_user_id = :u"),
            {"u": subject},
        )
        assert {tuple(row) for row in rows} == {(None, None)}
        # The request nobody is named for is about this account, so it goes too.
        assert (await session.execute(left, {"a": somebody.user_agent})).scalar_one() == 0
