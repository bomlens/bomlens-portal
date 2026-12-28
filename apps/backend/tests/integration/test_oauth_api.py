"""
Integration tests for the OAuth (GitHub + Google) endpoints — Phase 8 PR #23.

Endpoints exercised:
  - GET /auth/oauth/{provider}/authorize  → 302 to provider with signed state
  - GET /auth/oauth/{provider}/callback   → either 302 → success URL with
                                            refresh cookie OR 302 → failure URL

Provider HTTP calls are mocked via ``httpx.MockTransport`` patched onto
``httpx.AsyncClient``. The test stack runs against the real Postgres
configured by ``DATABASE_URL`` so the user / team / oauth_identity row
graph is created end-to-end.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import AsyncIterator, Callable
from importlib import import_module
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _oauth_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configure all OAuth env so the providers are 'enabled' by default."""
    monkeypatch.setenv("GITHUB_CLIENT_ID", "github-test-client-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "github-test-client-secret")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "google-test-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "google-test-client-secret")
    monkeypatch.setenv(
        "OAUTH_LOGIN_REDIRECT_DEFAULT", "http://localhost:5173/dashboard"
    )
    monkeypatch.setenv(
        "OAUTH_LOGIN_REDIRECT_FAILURE", "http://localhost:5173/login"
    )
    # Stable secret for state-JWT round-trip across the fastapi process.
    monkeypatch.setenv("SECRET_KEY", "oauth-int-test-secret-min-32-chars-XXXXXXXX")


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
async def seed_organization(db_factory: async_sessionmaker[Any]) -> AsyncIterator[None]:
    """Make sure at least one organization exists (personal-team bootstrap)."""
    from models import Organization

    async with db_factory() as session:
        existing = (
            await session.execute(select(Organization).limit(1))
        ).scalar_one_or_none()
        if existing is None:
            session.add(
                Organization(
                    name=f"OAuthTestOrg-{uuid.uuid4().hex[:6]}",
                    slug=f"oauth-test-org-{uuid.uuid4().hex[:6]}",
                )
            )
            await session.commit()
    yield


@pytest.fixture
def patch_async_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Callable[[Callable[[httpx.Request], httpx.Response]], None]:
    real_init = httpx.AsyncClient.__init__

    def install(handler: Callable[[httpx.Request], httpx.Response]) -> None:
        def _patched_init(self: httpx.AsyncClient, *args, **kwargs) -> None:
            kwargs["transport"] = httpx.MockTransport(handler)
            real_init(self, *args, **kwargs)

        monkeypatch.setattr(httpx.AsyncClient, "__init__", _patched_init)

    return install


# ---------------------------------------------------------------------------
# /authorize
# ---------------------------------------------------------------------------


async def test_authorize_redirects_to_github(client: AsyncClient) -> None:
    response = await client.get(
        "/auth/oauth/github/authorize",
        params={"redirect_after": "/projects/abc"},
    )
    assert response.status_code == 302
    target = response.headers["location"]
    assert target.startswith("https://github.com/login/oauth/authorize?")
    qs = parse_qs(urlsplit(target).query)
    assert qs["client_id"] == ["github-test-client-id"]
    # state is signed JWT → not directly inspectable, but it MUST be present.
    assert "state" in qs and qs["state"][0]
    # callback redirect_uri is built from the route URL.
    assert qs["redirect_uri"][0].endswith("/auth/oauth/github/callback")


async def test_authorize_refuses_to_carry_an_off_site_redirect(
    client: AsyncClient,
) -> None:
    """A5 - the query parameter is public and used to be unchecked.

    `?redirect_after=https://evil.example` travelled into the signed state
    and out of the callback as a 302, in the response that sets the refresh
    cookie: a genuine sign-in delivering the user elsewhere. The service
    tests cover the rule; this covers the endpoint that receives it, and the
    state it hands to the provider.
    """
    import jwt

    from core.config import secret_key
    from core.security import JWT_ALGORITHM

    response = await client.get(
        "/auth/oauth/github/authorize",
        params={"redirect_after": "https://evil.example/steal"},
    )
    assert response.status_code == 302

    qs = parse_qs(urlsplit(response.headers["location"]).query)
    claims = jwt.decode(qs["state"][0], secret_key(), algorithms=[JWT_ALGORITHM])
    # Not merely absent from the redirect: never written into the token.
    assert "redirect_after" not in claims


async def test_callback_location_stays_on_our_own_front_end(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
    seed_organization: None,
) -> None:
    """The header a browser actually follows, not just the claim behind it.

    The state here is correctly signed by this deployment and carries a
    target it would never mint today: the shape a rolling deploy leaves
    behind, or any caller that reaches `_signed_state` directly. It runs the
    full success path, so the assertion is on the `Location` a browser would
    obey, and a change to how the response is built is caught here rather
    than in production.
    """
    monkeypatch.setenv("OAUTH_LOGIN_REDIRECT_DEFAULT", "https://portal.example")

    email = f"redirect-guard-{uuid.uuid4().hex[:8]}@example.com"
    patch_async_client(
        _github_handler(user_id=910_001, email=email, name="Redirect Guard")
    )
    state = await _mint_state(client, "github", "https://evil.example/steal")

    response = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "abc", "state": state},
        follow_redirects=False,
    )

    assert response.status_code == 302
    location = response.headers["location"]
    assert "evil.example" not in location
    assert location.startswith("https://portal.example")


async def test_authorize_unknown_provider_returns_422(client: AsyncClient) -> None:
    """Literal['github', 'google'] gate triggers Pydantic 422 problem+json."""
    response = await client.get("/auth/oauth/facebook/authorize")
    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")


async def test_authorize_disabled_provider_returns_503_problem_details(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_CLIENT_ID", raising=False)
    monkeypatch.delenv("GITHUB_CLIENT_SECRET", raising=False)

    response = await client.get("/auth/oauth/github/authorize")
    assert response.status_code == 503
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    assert body["status"] == 503
    assert body.get("oauth_provider_disabled") is True


# ---------------------------------------------------------------------------
# M-1 — demo read-only blocks OAuth (authorize + callback)
# ---------------------------------------------------------------------------


async def test_authorize_blocked_when_demo_read_only(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M-1: even with a fully-configured provider, demo read-only mode 403s the
    authorize endpoint (OAuth sign-in is a write — it can create a user/team)."""
    monkeypatch.setenv("DEMO_READ_ONLY", "true")
    response = await client.get("/auth/oauth/github/authorize")
    assert response.status_code == 403
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    assert body["status"] == 403
    assert body.get("demo_read_only") is True
    # It must NOT redirect to the provider.
    assert "location" not in {k.lower() for k in response.headers}


async def test_callback_blocked_when_demo_read_only_creates_no_user(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    seed_organization: None,
    monkeypatch: pytest.MonkeyPatch,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
) -> None:
    """M-1: the callback 403s BEFORE any token exchange / DB write under demo
    read-only — no User / OAuthIdentity / Team is created."""
    from models import OAuthIdentity, User

    monkeypatch.setenv("DEMO_READ_ONLY", "true")

    email = f"demo-block-{uuid.uuid4().hex[:8]}@example.com"
    user_id = abs(hash(email)) % (10**9)
    patch_async_client(_github_handler(user_id=user_id, email=email, name="Blocked"))
    state = await _mint_state(client, "github", "/dashboard")

    response = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "abc", "state": state},
    )
    assert response.status_code == 403
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json().get("demo_read_only") is True
    # No write happened.
    async with db_factory() as session:
        user = (
            await session.execute(select(User).where(User.email == email))
        ).scalar_one_or_none()
        assert user is None
        any_identity = (
            await session.execute(
                select(OAuthIdentity).where(
                    OAuthIdentity.provider_user_id == str(user_id)
                )
            )
        ).scalar_one_or_none()
        assert any_identity is None


async def test_authorize_allowed_when_demo_read_only_off(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sanity: with the flag off the authorize endpoint still redirects."""
    monkeypatch.setenv("DEMO_READ_ONLY", "false")
    response = await client.get("/auth/oauth/github/authorize")
    assert response.status_code == 302
    assert response.headers["location"].startswith(
        "https://github.com/login/oauth/authorize?"
    )


# ---------------------------------------------------------------------------
# /callback — happy path: brand new user
# ---------------------------------------------------------------------------


def _github_handler(
    *,
    user_id: int,
    email: str,
    name: str | None,
    avatar_url: str = "https://cdn.test/avatar.png",
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login/oauth/access_token":
            return httpx.Response(200, json={"access_token": "gh-tok-int", "token_type": "bearer"})
        if path == "/user":
            return httpx.Response(
                200,
                json={
                    "id": user_id,
                    "email": email,
                    "name": name,
                    "avatar_url": avatar_url,
                },
            )
        if path == "/user/emails":
            return httpx.Response(
                200,
                json=[{"email": email, "primary": True, "verified": True}],
            )
        raise AssertionError(f"unexpected url {request.url}")

    return handler


async def _mint_state(client: AsyncClient, provider: str, redirect_after: str | None) -> str:
    """A state, and in ``client`` the cookie of the sign-in it belongs to."""
    from api.v1.oauth import _login_cookie_name
    from services.oauth_service import _signed_state

    secret = uuid.uuid4().hex
    state = _signed_state(
        provider=provider, redirect_after=redirect_after, browser_secret=secret
    )
    client.cookies.set(_login_cookie_name(state), secret)
    return state


async def test_callback_creates_new_user_and_personal_team(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    seed_organization: None,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
) -> None:
    from models import AuditLog, Membership, OAuthIdentity, Team, User

    email = f"newoauth-{uuid.uuid4().hex[:8]}@example.com"
    user_id = abs(hash(email)) % (10**9)

    patch_async_client(_github_handler(user_id=user_id, email=email, name="OAuth Newbie"))
    state = await _mint_state(client, "github", "/dashboard")

    response = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "abc", "state": state},
    )
    assert response.status_code == 302, response.text
    # A5: the path is resolved against the front end's ORIGIN, not returned
    # verbatim. A relative Location resolves against whoever sent it, and
    # that is this API, which in the dev profile is a different port from
    # the SPA. The configured default carries its own path here
    # (".../dashboard"), which is deliberately not part of the answer.
    assert response.headers["location"] == "http://localhost:5173/dashboard"
    # refresh cookie set, HttpOnly + SameSite=Lax (Secure off in dev).
    raw_cookie = response.headers.get("set-cookie", "")
    assert "refresh_token=" in raw_cookie
    assert "HttpOnly" in raw_cookie
    assert "SameSite=lax".lower() in raw_cookie.lower()

    # DB invariants: User + OAuthIdentity + personal Team + team_admin membership.
    async with db_factory() as session:
        user = (
            await session.execute(select(User).where(User.email == email))
        ).scalar_one()
        identity = (
            await session.execute(
                select(OAuthIdentity).where(OAuthIdentity.user_id == user.id)
            )
        ).scalar_one()
        assert identity.provider == "github"
        assert identity.provider_user_id == str(user_id)
        membership = (
            await session.execute(
                select(Membership).where(Membership.user_id == user.id)
            )
        ).scalar_one()
        assert membership.role == "group_admin"
        team = (
            await session.execute(select(Team).where(Team.id == membership.team_id))
        ).scalar_one()
        assert team.slug.startswith("github-")
        # ER32: the name is an identifier, not the person. It renders in the
        # team list and the switcher, so a name or an address here would keep
        # showing after the account was anonymised.
        assert team.name == f"Personal team ({user.id.hex[:12]})"
        assert email not in team.name
        assert "OAuth Newbie" not in team.name
        assert team.description is None
        # The sign-in's session row names the person, which is what the last
        # activity of the account is read from.
        written = (
            await session.execute(
                select(AuditLog.target_table).where(AuditLog.actor_user_id == user.id)
            )
        ).scalars()
        assert "refresh_tokens" in set(written)


async def test_callback_creates_own_organization_not_the_seeded_one(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    seed_organization: None,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
) -> None:
    """security review, self-resource-validation-plan-2026-08-30.md §6-5: a
    new OAuth signup must get its OWN Organization, not the deployment's
    existing (oldest) one -- org-scoped data (OrganizationComponentVerdict
    and similar) must not pool across unrelated signups in a multi-org
    (demo SaaS) deployment. Two separate new-user signups must also each get
    a DIFFERENT organization from each other.
    """
    from models import Organization, Team

    async with db_factory() as session:
        seeded_org_ids = set(
            (await session.execute(select(Organization.id))).scalars().all()
        )

    def _signup(suffix: str) -> str:
        email = f"orgiso-{suffix}@example.com"
        user_id = abs(hash(email)) % (10**9)
        patch_async_client(_github_handler(user_id=user_id, email=email, name="Org Isolation"))
        return email

    email_a = _signup(uuid.uuid4().hex[:8])
    state_a = await _mint_state(client, "github", "/dashboard")
    resp_a = await client.get(
        "/auth/oauth/github/callback", params={"code": "abc", "state": state_a}
    )
    assert resp_a.status_code == 302, resp_a.text

    email_b = _signup(uuid.uuid4().hex[:8])
    state_b = await _mint_state(client, "github", "/dashboard")
    resp_b = await client.get(
        "/auth/oauth/github/callback", params={"code": "abc", "state": state_b}
    )
    assert resp_b.status_code == 302, resp_b.text

    async def _org_id_for(session: Any, email: str) -> uuid.UUID:
        from models import Membership, User

        user = (await session.execute(select(User).where(User.email == email))).scalar_one()
        membership = (
            await session.execute(select(Membership).where(Membership.user_id == user.id))
        ).scalar_one()
        team = (
            await session.execute(select(Team).where(Team.id == membership.team_id))
        ).scalar_one()
        return uuid.UUID(str(team.organization_id))

    async with db_factory() as session:
        org_a = await _org_id_for(session, email_a)
        org_b = await _org_id_for(session, email_b)

    assert org_a not in seeded_org_ids
    assert org_b not in seeded_org_ids
    assert org_a != org_b


@pytest.mark.parametrize("slug_taken", [False, True], ids=["first_try", "slug_collision"])
async def test_callback_organization_asks_for_approval_of_a_loosening(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
    slug_taken: bool,
) -> None:
    """Both places that create the organization leave the stored value at the
    default. The retry runs when the team's slug is taken in the new
    organization, so a listener takes it on the same connection just before
    the team's own INSERT, and the unique constraint does the rest."""
    from sqlalchemy import event, text

    from models import Membership, Organization, Team, User

    refused: list[str] = []

    def take_the_slug(_mapper: Any, connection: Any, team: Any) -> None:
        if not refused:
            refused.append(team.slug)
            connection.execute(
                text("INSERT INTO groups (organization_id, name, slug) VALUES (:org, 'x', :slug)"),
                {"org": team.organization_id, "slug": team.slug},
            )

    email = f"oauthmode-{uuid.uuid4().hex[:8]}@example.com"
    patch_async_client(
        _github_handler(user_id=uuid.uuid4().int % 10**9, email=email, name="OAuth Mode")
    )
    state = await _mint_state(client, "github", "/dashboard")
    if slug_taken:
        event.listen(Team, "before_insert", take_the_slug)
    try:
        response = await client.get(
            "/auth/oauth/github/callback", params={"code": "abc", "state": state}
        )
    finally:
        if slug_taken:
            event.remove(Team, "before_insert", take_the_slug)
    assert response.headers["location"].endswith("/dashboard"), response.headers["location"]

    async with db_factory() as session:
        slug, mode = (
            await session.execute(
                select(Team.slug, Organization.policy_change_approval)
                .join(Organization, Organization.id == Team.organization_id)
                .join(Membership, Membership.team_id == Team.id)
                .join(User, User.id == Membership.user_id)
                .where(User.email == email)
            )
        ).one()
    assert mode == "loosening_only"
    # The retry draws another slug, so this is the branch that ran.
    assert len(refused) == int(slug_taken)
    assert slug not in refused


# ---------------------------------------------------------------------------
# /callback — existing OAuth identity reused
# ---------------------------------------------------------------------------


async def test_callback_reuses_existing_oauth_identity(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    seed_organization: None,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
) -> None:
    """A second sign-in with the same external account must NOT create a new user."""
    from models import OAuthIdentity, User

    email = f"repeatoauth-{uuid.uuid4().hex[:8]}@example.com"
    user_id = abs(hash(email)) % (10**9)

    # First sign-in — creates everything.
    patch_async_client(_github_handler(user_id=user_id, email=email, name="Repeat OAuth"))
    state1 = await _mint_state(client, "github", None)
    r1 = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "code1", "state": state1},
    )
    assert r1.status_code == 302

    async with db_factory() as session:
        users_before = list(
            (await session.execute(select(User).where(User.email == email))).scalars().all()
        )
        assert len(users_before) == 1
        identities_before = list(
            (
                await session.execute(
                    select(OAuthIdentity).where(OAuthIdentity.user_id == users_before[0].id)
                )
            )
            .scalars()
            .all()
        )
        assert len(identities_before) == 1
        first_login_at = identities_before[0].last_login_at

    # Second sign-in — same provider id. Should reuse, NOT create a duplicate.
    state2 = await _mint_state(client, "github", None)
    r2 = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "code2", "state": state2},
    )
    assert r2.status_code == 302

    async with db_factory() as session:
        users_after = list(
            (await session.execute(select(User).where(User.email == email))).scalars().all()
        )
        assert len(users_after) == 1
        identities_after = list(
            (
                await session.execute(
                    select(OAuthIdentity).where(OAuthIdentity.user_id == users_after[0].id)
                )
            )
            .scalars()
            .all()
        )
        assert len(identities_after) == 1
        # last_login_at must have advanced (or at least be set).
        assert identities_after[0].last_login_at is not None
        if first_login_at is not None:
            assert identities_after[0].last_login_at >= first_login_at


# ---------------------------------------------------------------------------
# /callback — link to existing password-only user by email
# ---------------------------------------------------------------------------


async def test_callback_links_existing_password_user_by_email(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    seed_organization: None,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
) -> None:
    from core.security import hash_password
    from models import OAuthIdentity, User

    email = f"linkoauth-{uuid.uuid4().hex[:8]}@example.com"
    user_id = abs(hash(email)) % (10**9)

    # Pre-create a password-only User (no OAuth identity yet).
    async with db_factory() as session:
        u = User(
            email=email,
            hashed_password=hash_password("Sup3rSecret!password"),
            full_name="Pre-Existing",
            is_active=True,
            is_superuser=False,
            is_verified=False,
        )
        session.add(u)
        await session.commit()
        await session.refresh(u)
        existing_user_id = u.id

    patch_async_client(_github_handler(user_id=user_id, email=email, name="GitHub Name"))
    state = await _mint_state(client, "github", None)
    response = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "abc", "state": state},
    )
    assert response.status_code == 302

    async with db_factory() as session:
        # Same User, now with one identity attached.
        users = list(
            (await session.execute(select(User).where(User.email == email))).scalars().all()
        )
        assert len(users) == 1
        assert users[0].id == existing_user_id
        identities = list(
            (
                await session.execute(
                    select(OAuthIdentity).where(OAuthIdentity.user_id == existing_user_id)
                )
            )
            .scalars()
            .all()
        )
        assert len(identities) == 1
        assert identities[0].provider == "github"


# ---------------------------------------------------------------------------
# /callback — failure modes
# ---------------------------------------------------------------------------


async def test_callback_provider_denied_redirects_to_failure(
    client: AsyncClient,
) -> None:
    """User clicked Cancel on the consent page — provider sends ?error=access_denied."""
    response = await client.get(
        "/auth/oauth/github/callback",
        params={"error": "access_denied"},
    )
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("http://localhost:5173/login")
    assert "error=oauth_denied" in location


async def test_callback_invalid_state_redirects_to_failure(
    client: AsyncClient,
) -> None:
    """A garbage state JWT must NOT crash; we 302 to the failure URL."""
    response = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "abc", "state": "definitely-not-a-jwt"},
    )
    assert response.status_code == 302
    assert "error=oauth_invalid_state" in response.headers["location"]


async def test_callback_missing_params_redirects_to_failure(
    client: AsyncClient,
) -> None:
    response = await client.get("/auth/oauth/github/callback")
    assert response.status_code == 302
    assert "error=oauth_missing_params" in response.headers["location"]


async def test_callback_provider_5xx_redirects_to_failure(
    client: AsyncClient,
    seed_organization: None,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        # Fail the token exchange with a 500 — service should redirect.
        return httpx.Response(500, json={"error": "internal"})

    patch_async_client(handler)
    state = await _mint_state(client, "github", None)
    response = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "abc", "state": state},
    )
    assert response.status_code == 302
    assert "error=oauth_failed" in response.headers["location"]


# ---------------------------------------------------------------------------
# /callback — Google happy path
# ---------------------------------------------------------------------------


async def test_callback_google_happy_path(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    seed_organization: None,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
) -> None:
    from models import OAuthIdentity, User

    email = f"goog-{uuid.uuid4().hex[:8]}@example.com"
    sub = f"google-sub-{uuid.uuid4().hex[:12]}"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "oauth2.googleapis.com":
            return httpx.Response(200, json={"access_token": "ya29.fake", "expires_in": 3600})
        if request.url.host == "openidconnect.googleapis.com":
            return httpx.Response(
                200,
                json={
                    "sub": sub,
                    "email": email,
                    "email_verified": True,
                    "name": "Google User",
                    "picture": "https://lh3.test/pic",
                },
            )
        raise AssertionError(f"unexpected url {request.url}")

    patch_async_client(handler)
    state = await _mint_state(client, "google", None)
    response = await client.get(
        "/auth/oauth/google/callback",
        params={"code": "abc", "state": state},
    )
    assert response.status_code == 302
    # Default redirect when state has no redirect_after.
    assert response.headers["location"] == "http://localhost:5173/dashboard"

    async with db_factory() as session:
        user = (
            await session.execute(select(User).where(User.email == email))
        ).scalar_one()
        identity = (
            await session.execute(
                select(OAuthIdentity).where(OAuthIdentity.user_id == user.id)
            )
        ).scalar_one()
        assert identity.provider == "google"
        assert identity.provider_user_id == sub


# ---------------------------------------------------------------------------
# Defence-in-depth: unique constraint on (provider, provider_user_id)
# ---------------------------------------------------------------------------


async def test_oauth_identity_unique_constraint_present(
    db_factory: async_sessionmaker[Any],
) -> None:
    """The DB layer must reject (provider, provider_user_id) collision."""
    async with db_factory() as session:
        rows = (
            await session.execute(
                text(
                    "SELECT indexname FROM pg_indexes "
                    "WHERE schemaname = 'public' AND tablename = 'oauth_identities'"
                )
            )
        ).scalars().all()
        names = set(rows)
    # Both the explicit FK index and the (provider, provider_user_id) unique
    # constraint must be present.
    assert "ix_oauth_identities_user_id" in names
    # Unique constraint name from migration 0010.
    assert any("provider_pid" in n for n in names) or "uq_oauth_identities_provider_pid" in names


# ---------------------------------------------------------------------------
# Generic OIDC provider (N6)
# ---------------------------------------------------------------------------


def _oidc_handler(
    *,
    issuer: str,
    subject: str,
    userinfo: dict[str, Any],
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": f"{issuer}/authorize",
                    "token_endpoint": f"{issuer}/token",
                    "userinfo_endpoint": f"{issuer}/userinfo",
                },
            )
        if path == "/token":
            return httpx.Response(200, json={"access_token": "oidc-tok"})
        if path == "/userinfo":
            return httpx.Response(200, json={"sub": subject, **userinfo})
        raise AssertionError(f"unexpected url {request.url}")

    return handler


@pytest.mark.parametrize("answer", ["no network", "not found", "other issuer"])
async def test_oidc_authorize_answers_503_while_the_issuer_does_not(
    client: AsyncClient,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
    monkeypatch: pytest.MonkeyPatch,
    answer: str,
) -> None:
    from integrations.oauth.oidc import reset_discovery_cache

    issuer = "https://idp-down.example.test"
    monkeypatch.setenv("OIDC_ISSUER", issuer)
    monkeypatch.setenv("OIDC_CLIENT_ID", "client-id")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "client-secret")
    reset_discovery_cache()

    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        if answer == "no network":
            raise httpx.ConnectError("refused", request=request)
        if answer == "not found":
            return httpx.Response(404)
        return httpx.Response(200, json={"issuer": "https://else.example.test"})

    patch_async_client(handler)
    try:
        response = await client.get("/auth/oauth/oidc/authorize")
    finally:
        reset_discovery_cache()
    assert asked == [f"{issuer}/.well-known/openid-configuration"]
    assert response.status_code == 503, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    assert body["oauth_provider_unreachable"] is True
    assert "oauth_provider_disabled" not in body
    assert "idp-down" not in response.text


async def test_the_loop_stays_free_while_a_sign_in_waits_for_the_issuer(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    from integrations.oauth import oidc
    from integrations.oauth.base import OAuthExchangeError

    for name in ("ISSUER", "CLIENT_ID", "CLIENT_SECRET"):
        monkeypatch.setenv(f"OIDC_{name}", "https://idp-slow.example.test")

    def slow() -> None:
        time.sleep(0.5)
        raise OAuthExchangeError("slow")

    monkeypatch.setattr(oidc, "discover", slow)
    task = asyncio.ensure_future(client.get("/auth/oauth/oidc/authorize"))
    ticks = 0
    while not task.done():
        await asyncio.sleep(0.01)
        ticks += 1
    assert (await task).status_code == 503
    assert ticks > 10


async def test_oidc_callback_creates_the_user_and_stores_the_identity(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    seed_organization: None,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The whole path, through the database.

    Worth its own case because the identity row is typed with a Postgres enum
    that the provider list does not touch: the button can report itself
    configured, the sign-in can complete at the provider, and the insert can
    still be rejected. Only a test that reaches the write sees that.

    ``AUTH_AUTO_REGISTER`` is set here because creating the account on first
    sign-in became a deployment's decision (N4) rather than the behaviour of
    this path. The assertions are unchanged: this is still what happens when a
    deployment admits unknown people, and the refusal when it does not has its
    own case in ``test_auto_registration.py``.
    """
    from integrations.oauth.oidc import reset_discovery_cache
    from models import OAuthIdentity, User

    issuer = "https://idp.example.test"
    email = f"oidcuser-{uuid.uuid4().hex[:8]}@example.com"
    monkeypatch.setenv("AUTH_AUTO_REGISTER", "true")
    monkeypatch.setenv("OIDC_ISSUER", issuer)
    monkeypatch.setenv("OIDC_CLIENT_ID", "client-id")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "client-secret")
    reset_discovery_cache()

    handler = _oidc_handler(
        issuer=issuer,
        subject=f"sub-{uuid.uuid4().hex[:8]}",
        userinfo={"email": email, "email_verified": True, "name": "OIDC Person"},
    )
    patch_async_client(handler)

    state = await _mint_state(client, "oidc", None)
    response = await client.get(
        "/auth/oauth/oidc/callback",
        params={"code": "abc", "state": state},
    )

    assert response.status_code == 302, response.text
    async with db_factory() as session:
        user = (
            await session.execute(select(User).where(User.email == email))
        ).scalar_one()
        identity = (
            await session.execute(
                select(OAuthIdentity).where(OAuthIdentity.user_id == user.id)
            )
        ).scalar_one()
        assert identity.provider == "oidc"


async def test_oidc_refuses_a_sign_in_the_provider_did_not_verify(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    seed_organization: None,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unverified address does not sign anyone in, and touches nothing.

    The account already under that address is the reason: without the refusal
    the holder of an unverified claim reaches it. The provider now refuses
    before the service layer is asked, so nothing is created either.
    """
    from core.security import hash_password
    from integrations.oauth.oidc import reset_discovery_cache
    from models import OAuthIdentity, User

    issuer = "https://idp.example.test"
    email = f"victim-{uuid.uuid4().hex[:8]}@example.com"
    async with db_factory() as session:
        session.add(
            User(
                email=email,
                hashed_password=hash_password("Sup3rSecret!password"),
                full_name="Account Owner",
                is_active=True,
                is_superuser=False,
                is_verified=True,
            )
        )
        await session.commit()

    monkeypatch.setenv("OIDC_ISSUER", issuer)
    monkeypatch.setenv("OIDC_CLIENT_ID", "client-id")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "client-secret")
    reset_discovery_cache()

    handler = _oidc_handler(
        issuer=issuer,
        subject=f"sub-{uuid.uuid4().hex[:8]}",
        userinfo={"email": email},
    )
    patch_async_client(handler)

    state = await _mint_state(client, "oidc", None)
    response = await client.get(
        "/auth/oauth/oidc/callback",
        params={"code": "abc", "state": state},
    )

    assert response.status_code == 302
    assert "error=oauth_failed" in response.headers["location"]
    async with db_factory() as session:
        identities = list((await session.execute(select(OAuthIdentity))).scalars().all())
        assert all(identity.email != email for identity in identities)


async def test_the_callback_stops_for_a_second_factor_and_leaves_no_session(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    seed_organization: None,
    patch_async_client: Callable[[Callable[[httpx.Request], httpx.Response]], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A provider proves the provider account, not the second factor.

    The user guide says OAuth still asks for the code, and this is the only
    place that can be true or false. The branch is easy to get wrong in a way
    that looks fine: a cookie set here plus a code screen in the SPA leaves a
    complete session sitting behind that screen, and a client that skips the
    screen and calls ``/auth/refresh`` is signed in having supplied no code.
    """
    from core.security import TOKEN_TYPE_MFA_PENDING, TokenError, decode_token
    from models import User

    email = f"mfaoauth-{uuid.uuid4().hex[:8]}@example.com"
    user_id = abs(hash(email)) % (10**9)

    # Sign in once to create the account, then turn the factor on for it.
    patch_async_client(_github_handler(user_id=user_id, email=email, name="Has MFA"))
    first = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "abc", "state": await _mint_state(client, "github", "/dashboard")},
    )
    assert first.status_code == 302
    assert "refresh_token=" in first.headers.get("set-cookie", "")

    async with db_factory() as session:
        user = (
            await session.execute(select(User).where(User.email == email))
        ).scalar_one()
        user.mfa_enabled = True
        user.mfa_secret_encrypted = "not-read-on-this-path"
        await session.commit()

    async with db_factory() as session:
        first_login_at = (
            await session.execute(select(User).where(User.email == email))
        ).scalar_one().last_login_at
    assert first_login_at is not None, "the first sign-in recorded nothing to compare"

    from services.admin_user_service import _last_activity_of

    async with db_factory() as session:
        activity_before = (await _last_activity_of(session, [user.id]))[user.id]

    # The provider reports a new avatar, so this callback writes the identity
    # row. Stopped at the second factor, it is not the person's activity.
    client.cookies.clear()
    patch_async_client(
        _github_handler(
            user_id=user_id,
            email=email,
            name="Has MFA",
            avatar_url="https://cdn.test/another.png",
        )
    )
    state = await _mint_state(client, "github", "/dashboard")
    # The exchange takes a while: the token below counts from before it.
    oauth_routes: Any = import_module("api.v1.oauth")
    complete = oauth_routes.complete_oauth

    async def slow_exchange(*args: Any, **kwargs: Any) -> Any:
        result = await complete(*args, **kwargs)
        await asyncio.sleep(2.1)
        return result

    monkeypatch.setattr(oauth_routes, "complete_oauth", slow_exchange)
    asked_at = time.time()
    second = await client.get(
        "/auth/oauth/github/callback", params={"code": "abc", "state": state}
    )

    assert second.status_code == 302
    assert "refresh_token=" not in second.headers.get("set-cookie", "")

    location = second.headers["location"]
    # The fragment, not the query: a fragment never reaches a server, so it
    # stays out of Referer headers and access logs on the way to the SPA.
    assert "#mfa_token=" in location, location
    assert "?mfa_token=" not in location
    fragment = location.split("#", 1)[1]
    token = parse_qs(fragment)["mfa_token"][0]

    # What rode along proves the provider account and nothing else.
    claims = decode_token(token, expected_type=TOKEN_TYPE_MFA_PENDING)
    assert claims["sub"] == str(user.id)
    assert int(asked_at) <= claims["iat"] <= asked_at + 1
    with pytest.raises(TokenError):
        decode_token(token, expected_type="access")

    # And no session was written on the way. Minting one and discarding the
    # value leaves a live refresh row for an account that has not supplied its
    # code, which is a session by every measure except the cookie. The count is
    # taken against the row created by the first sign-in, so this is asking
    # whether the second one added anything rather than whether any exist.
    from models import OAuthIdentity, RefreshToken

    async with db_factory() as session:
        identity = (
            await session.execute(select(OAuthIdentity).where(OAuthIdentity.user_id == user.id))
        ).scalar_one()
        assert identity.avatar_url == "https://cdn.test/another.png"
        assert (await _last_activity_of(session, [user.id]))[user.id] == activity_before

    async with db_factory() as session:
        live = (
            (
                await session.execute(
                    select(RefreshToken).where(
                        RefreshToken.user_id == user.id,
                        RefreshToken.revoked_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
    assert len(live) == 1, (
        f"{len(live)} live refresh tokens: the callback minted a session for "
        "an account that still owes a second factor"
    )

    # Nor was it recorded as a sign-in. last_login_at feeds dormant-account
    # reaping and the admin list, and an attempt that stopped at the code
    # screen is not one.
    async with db_factory() as session:
        again = (
            await session.execute(select(User).where(User.email == email))
        ).scalar_one()
        assert again.last_login_at == first_login_at, (
            "last_login_at moved on a sign-in that never completed"
        )
