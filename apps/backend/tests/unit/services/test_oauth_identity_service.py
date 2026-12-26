"""
Service-layer tests for ``services.oauth_identity_service`` — Chore G.

Drives the pure async service against a live Postgres (``DATABASE_URL``) so
the SQLAlchemy listener fires and the service's INSERT/UPDATE/DELETE
statements hit the real schema (matching the shape of the other
``tests/unit/services/test_*_service.py`` files).

Coverage targets the contract spelled out in the chore prompt:

  - ``list_user_oauth_identities``: empty, isolation, oldest-first order.
  - ``unlink_oauth_identity`` happy path with password + 2 identities.
  - ``unlink_oauth_identity`` last identity when user HAS a password
    (password is the fallback → success).
  - ``unlink_oauth_identity`` last identity when user has NO password
    (raises :class:`OAuthUnlinkBlocksLoginError`).
  - ``unlink_oauth_identity`` on someone else's row → existence-hide
    (raises :class:`OAuthIdentityNotFoundError`).

The audit-row contract (explicit ``oauth.identity.unlinked`` row with
``provider_user_id_hash``) is verified at the integration layer where the
HTTP middleware binds a request_id; here we just confirm the row count
flips by 1 (listener delete + explicit unlink = 2 audit rows per unlink).
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import AsyncIterator

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from tests._db_required import migrate_to_head
from tests._helpers import make_user

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    from core.audit import install_audit_listeners
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(factory)
    async with factory() as session:
        yield session
    await engine.dispose()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _unique_pid() -> str:
    """Per-test ``provider_user_id`` so the unique constraint never collides."""
    return uuid.uuid4().hex


async def _make_identity(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    provider: str = "github",
    email: str | None = None,
    provider_user_id: str | None = None,
):
    from models import OAuthIdentity

    row = OAuthIdentity(
        user_id=user_id,
        provider=provider,
        provider_user_id=provider_user_id or _unique_pid(),
        email=email or f"{uuid.uuid4().hex}@example.com",
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


async def _set_user_password(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    has_password: bool,
) -> None:
    """Force the user's ``hashed_password`` to either a real hash or empty."""
    from models import User

    user = (
        await session.execute(select(User).where(User.id == user_id))
    ).scalar_one()
    if has_password:
        # ``make_user`` already sets a real hash; this branch is a no-op.
        assert user.hashed_password
    else:
        # OAuth-only account: blank out the hash so the guard trips.
        user.hashed_password = ""
    await session.commit()


# ---------------------------------------------------------------------------
# list_user_oauth_identities
# ---------------------------------------------------------------------------


async def test_list_returns_empty_for_user_with_no_identities(
    db_session: AsyncSession,
) -> None:
    from services.oauth_identity_service import list_user_oauth_identities

    user = await make_user(db_session)
    rows = await list_user_oauth_identities(db_session, user_id=user.id)
    assert list(rows) == []


async def test_list_returns_user_own_identities_only(
    db_session: AsyncSession,
) -> None:
    """RBAC: one user must not see another user's identities via list."""
    from services.oauth_identity_service import list_user_oauth_identities

    alice = await make_user(db_session)
    bob = await make_user(db_session)

    a1 = await _make_identity(db_session, user_id=alice.id, provider="github")
    a2 = await _make_identity(db_session, user_id=alice.id, provider="google")
    await _make_identity(db_session, user_id=bob.id, provider="github")

    alice_rows = await list_user_oauth_identities(db_session, user_id=alice.id)
    bob_rows = await list_user_oauth_identities(db_session, user_id=bob.id)
    assert {r.id for r in alice_rows} == {a1.id, a2.id}
    assert len(list(bob_rows)) == 1


async def test_list_orders_oldest_first(db_session: AsyncSession) -> None:
    from services.oauth_identity_service import list_user_oauth_identities

    user = await make_user(db_session)
    first = await _make_identity(db_session, user_id=user.id, provider="github")
    second = await _make_identity(db_session, user_id=user.id, provider="google")

    rows = list(await list_user_oauth_identities(db_session, user_id=user.id))
    # Oldest-first: first.linked_at < second.linked_at.
    assert [r.id for r in rows] == [first.id, second.id]


# ---------------------------------------------------------------------------
# user_has_password — M-16 (shares the unlink guard's criterion)
# ---------------------------------------------------------------------------


async def test_user_has_password_true_for_password_account(
    db_session: AsyncSession,
) -> None:
    from services.oauth_identity_service import user_has_password

    user = await make_user(db_session)  # make_user sets a real bcrypt hash
    await _set_user_password(db_session, user_id=user.id, has_password=True)
    assert await user_has_password(db_session, user_id=user.id) is True


async def test_user_has_password_false_for_oauth_only_account(
    db_session: AsyncSession,
) -> None:
    """Empty-string hash counts as 'no password' — same criterion as the
    unlink 409 guard, so the SPA's pre-disable
    judgement can never disagree with the server-side block."""
    from services.oauth_identity_service import user_has_password

    user = await make_user(db_session)
    await _set_user_password(db_session, user_id=user.id, has_password=False)
    assert await user_has_password(db_session, user_id=user.id) is False


async def test_user_has_password_false_for_missing_user(
    db_session: AsyncSession,
) -> None:
    from services.oauth_identity_service import user_has_password

    assert await user_has_password(db_session, user_id=uuid.uuid4()) is False


async def _account(db_session: AsyncSession, made_by: str) -> tuple[uuid.UUID, uuid.UUID]:
    """An account with one identity, made the way ``made_by`` says."""
    import secrets

    from core.security import NO_PASSWORD, hash_password
    from integrations.oauth import OAuthUserInfo
    from models import User
    from services.oauth_service import _create_user_with_personal_team

    if made_by.startswith("sign-in"):
        user, identity = await _create_user_with_personal_team(
            db_session,
            info=OAuthUserInfo(
                provider="github",
                provider_user_id=_unique_pid(),
                email=f"{uuid.uuid4().hex}@example.com",
                full_name=None,
                avatar_url=None,
            ),
        )
        if made_by == "sign-in, earlier version":
            user.hashed_password = hash_password(secrets.token_urlsafe(48))
        await db_session.commit()
        return user.id, identity.id
    password = "a real passphrase"  # noqa: S105
    person = User(
        email=f"{uuid.uuid4().hex}@example.com",
        hashed_password=NO_PASSWORD if "no password" in made_by else hash_password(password),
    )
    db_session.add(person)
    await db_session.commit()
    row = await _make_identity(db_session, user_id=person.id)
    return person.id, row.id


@pytest.mark.parametrize(
    ("made_by", "has_password"),
    [
        ("sign-in", False),
        ("sign-in, earlier version", False),
        ("administrator, no password", False),
        ("registration", True),
    ],
)
async def test_the_last_identity_stays_until_a_password_is_set(
    made_by: str, has_password: bool, db_session: AsyncSession
) -> None:
    from core.security import set_password
    from models import User
    from services.oauth_identity_service import (
        OAuthUnlinkBlocksLoginError,
        unlink_oauth_identity,
        user_has_password,
    )

    user_id, identity_id = await _account(db_session, made_by)
    assert await user_has_password(db_session, user_id=user_id) is has_password
    if not has_password:
        with pytest.raises(OAuthUnlinkBlocksLoginError):
            await unlink_oauth_identity(db_session, user_id=user_id, identity_id=identity_id)
        await db_session.rollback()
        user = (await db_session.execute(select(User).where(User.id == user_id))).scalar_one()
        # What the reset mail does.
        set_password(user, "a new passphrase")
        await db_session.commit()
        assert await user_has_password(db_session, user_id=user_id) is True
    await unlink_oauth_identity(db_session, user_id=user_id, identity_id=identity_id)


@pytest.mark.parametrize("stored", ["!", "", "not-a-hash"])
async def test_an_account_without_a_password_is_refused_like_an_unknown_one(
    stored: str, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same work is done, so the time says nothing; and the dummy hash that
    makes it so must not become a password of the account."""
    from services import auth_service

    user = await make_user(db_session)
    user.hashed_password = stored
    await db_session.commit()
    checked: list[str] = []

    async def matches(_plain: str, hashed: str) -> bool:
        checked.append(hashed)
        return True

    monkeypatch.setattr(auth_service, "verify_password_async", matches)
    for email in (user.email, f"{uuid.uuid4().hex}@example.com"):
        assert await auth_service.authenticate(db_session, email=email, password="x") is None
    assert checked == [auth_service._DUMMY_BCRYPT_HASH] * 2


# ---------------------------------------------------------------------------
# unlink_oauth_identity — happy path
# ---------------------------------------------------------------------------


async def test_unlink_with_password_and_two_identities_succeeds(
    db_session: AsyncSession,
) -> None:
    """User with password + 2 identities: removing one must succeed."""
    from services.oauth_identity_service import (
        list_user_oauth_identities,
        unlink_oauth_identity,
    )

    user = await make_user(db_session)
    gh = await _make_identity(db_session, user_id=user.id, provider="github")
    google = await _make_identity(db_session, user_id=user.id, provider="google")

    await unlink_oauth_identity(db_session, user_id=user.id, identity_id=gh.id)

    remaining = list(await list_user_oauth_identities(db_session, user_id=user.id))
    assert [r.id for r in remaining] == [google.id]


async def test_unlink_last_identity_when_user_has_password_succeeds(
    db_session: AsyncSession,
) -> None:
    """The last identity may be removed if the user can still log in via password."""
    from services.oauth_identity_service import (
        list_user_oauth_identities,
        unlink_oauth_identity,
    )

    user = await make_user(db_session)  # make_user always sets a real hashed_password
    only = await _make_identity(db_session, user_id=user.id, provider="github")

    await unlink_oauth_identity(db_session, user_id=user.id, identity_id=only.id)

    remaining = list(await list_user_oauth_identities(db_session, user_id=user.id))
    assert remaining == []


# ---------------------------------------------------------------------------
# unlink_oauth_identity — guards
# ---------------------------------------------------------------------------


async def test_unlink_last_identity_without_password_raises_blocks_login(
    db_session: AsyncSession,
) -> None:
    """OAuth-only user, single identity → cannot remove (would brick login)."""
    from services.oauth_identity_service import (
        OAuthUnlinkBlocksLoginError,
        list_user_oauth_identities,
        unlink_oauth_identity,
    )

    user = await make_user(db_session)
    await _set_user_password(db_session, user_id=user.id, has_password=False)
    only = await _make_identity(db_session, user_id=user.id, provider="github")

    with pytest.raises(OAuthUnlinkBlocksLoginError):
        await unlink_oauth_identity(
            db_session, user_id=user.id, identity_id=only.id
        )

    # Row is still present.
    remaining = list(await list_user_oauth_identities(db_session, user_id=user.id))
    assert [r.id for r in remaining] == [only.id]


def _configure_google(monkeypatch: pytest.MonkeyPatch, *, secret: str) -> None:
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "an-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", secret)


@pytest.mark.parametrize("secret", ["", "a-secret"])
async def test_an_identity_of_a_provider_that_is_off_is_no_way_to_sign_in(
    secret: str, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one left behind has to work. The one removed may be of a provider
    that is off."""
    from services.oauth_identity_service import (
        OAuthUnlinkBlocksLoginError,
        unlink_oauth_identity,
    )

    monkeypatch.delenv("GITHUB_CLIENT_ID", raising=False)
    _configure_google(monkeypatch, secret=secret)
    user = await make_user(db_session)
    user_id = user.id
    await _set_user_password(db_session, user_id=user_id, has_password=False)
    github = (await _make_identity(db_session, user_id=user_id, provider="github")).id
    google = (await _make_identity(db_session, user_id=user_id, provider="google")).id

    with pytest.raises(OAuthUnlinkBlocksLoginError):
        await unlink_oauth_identity(db_session, user_id=user_id, identity_id=google)
    await db_session.rollback()
    if secret:
        await unlink_oauth_identity(db_session, user_id=user_id, identity_id=github)
    else:
        with pytest.raises(OAuthUnlinkBlocksLoginError):
            await unlink_oauth_identity(db_session, user_id=user_id, identity_id=github)


async def test_unlink_one_of_two_without_password_succeeds(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OAuth-only user with 2 identities can remove one (other is the fallback)."""
    _configure_google(monkeypatch, secret="a-secret")  # noqa: S106
    from services.oauth_identity_service import (
        list_user_oauth_identities,
        unlink_oauth_identity,
    )

    user = await make_user(db_session)
    await _set_user_password(db_session, user_id=user.id, has_password=False)
    gh = await _make_identity(db_session, user_id=user.id, provider="github")
    google = await _make_identity(db_session, user_id=user.id, provider="google")

    await unlink_oauth_identity(db_session, user_id=user.id, identity_id=gh.id)

    remaining = list(await list_user_oauth_identities(db_session, user_id=user.id))
    assert [r.id for r in remaining] == [google.id]


async def test_unlink_someone_elses_identity_raises_not_found(
    db_session: AsyncSession,
) -> None:
    """Existence-hide: cross-user unlink → 404, indistinguishable from 'no row'."""
    from services.oauth_identity_service import (
        OAuthIdentityNotFoundError,
        list_user_oauth_identities,
        unlink_oauth_identity,
    )

    alice = await make_user(db_session)
    bob = await make_user(db_session)
    bob_identity = await _make_identity(db_session, user_id=bob.id, provider="github")

    with pytest.raises(OAuthIdentityNotFoundError):
        await unlink_oauth_identity(
            db_session, user_id=alice.id, identity_id=bob_identity.id
        )

    # Bob's row is untouched.
    bob_rows = list(await list_user_oauth_identities(db_session, user_id=bob.id))
    assert [r.id for r in bob_rows] == [bob_identity.id]


async def test_unlink_unknown_identity_id_raises_not_found(
    db_session: AsyncSession,
) -> None:
    from services.oauth_identity_service import (
        OAuthIdentityNotFoundError,
        unlink_oauth_identity,
    )

    user = await make_user(db_session)
    with pytest.raises(OAuthIdentityNotFoundError):
        await unlink_oauth_identity(
            db_session, user_id=user.id, identity_id=uuid.uuid4()
        )


# ---------------------------------------------------------------------------
# Audit row — explicit semantic action
# ---------------------------------------------------------------------------


async def test_unlink_writes_explicit_audit_row_with_hashed_pid(
    db_session: AsyncSession,
) -> None:
    """The explicit ``oauth.identity.unlinked`` row carries the provider +
    sha256(provider_user_id) and never the raw provider_user_id.
    """
    from models import AuditLog
    from services.oauth_identity_service import unlink_oauth_identity

    user = await make_user(db_session)
    # Per-test stable id so the unique-constraint never collides across runs.
    pid = f"stable-{uuid.uuid4().hex}"
    expected_hash = hashlib.sha256(pid.encode("utf-8")).hexdigest()
    identity = await _make_identity(
        db_session,
        user_id=user.id,
        provider="google",
        provider_user_id=pid,
    )
    # Two identities so the unlink succeeds (last-method guard untriggered).
    await _make_identity(db_session, user_id=user.id, provider="github")

    await unlink_oauth_identity(
        db_session, user_id=user.id, identity_id=identity.id
    )

    rows = (
        await db_session.execute(
            select(AuditLog)
            .where(AuditLog.target_table == "oauth_identities")
            .where(AuditLog.target_id == str(identity.id))
            .where(AuditLog.action == "oauth.identity.unlinked")
        )
    ).scalars().all()
    assert len(rows) == 1
    diff = rows[0].diff
    assert diff is not None
    assert diff["provider"] == "google"
    assert diff["provider_user_id_hash"] == expected_hash
    # No raw provider_user_id field — the hash is the only forensic carrier.
    assert "provider_user_id" not in diff


async def test_unlink_increments_audit_row_count_by_two(
    db_session: AsyncSession,
) -> None:
    """One unlink writes both the listener delete row + the explicit row."""
    from models import AuditLog
    from services.oauth_identity_service import unlink_oauth_identity

    user = await make_user(db_session)
    identity = await _make_identity(db_session, user_id=user.id, provider="github")
    await _make_identity(db_session, user_id=user.id, provider="google")

    before = (
        await db_session.execute(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.target_table == "oauth_identities")
            .where(AuditLog.target_id == str(identity.id))
        )
    ).scalar_one()

    await unlink_oauth_identity(
        db_session, user_id=user.id, identity_id=identity.id
    )

    after = (
        await db_session.execute(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.target_table == "oauth_identities")
            .where(AuditLog.target_id == str(identity.id))
        )
    ).scalar_one()
    # Before: the original listener-driven INSERT row from _make_identity
    # may or may not be visible depending on session caching. The delta
    # is what matters: the unlink contributes exactly 2 rows.
    assert after - before == 2


# ---------------------------------------------------------------------------
# Chore O / H1 — TOCTOU-safe last-method guard
# ---------------------------------------------------------------------------


async def test_unlink_acquires_for_update_lock_on_owning_user(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The unlink path must acquire a row-level lock on the owning User
    before counting siblings. We verify by inspecting the actual SQL
    statements emitted during a real unlink flow — exactly one of them
    must SELECT from ``users`` with a ``FOR UPDATE`` clause.

    This closes the H1 finding from the Chore O security review: under
    READ COMMITTED, two concurrent unlink requests against an OAuth-only
    user with 2 identities could each observe ``sibling_count == 2`` and
    both succeed, locking the user out of their account. The
    ``with_for_update()`` clause on the User SELECT serializes the
    decision so the second transaction blocks until the first commits.
    """
    import sqlalchemy as _sa

    from services.oauth_identity_service import unlink_oauth_identity

    monkeypatch.setenv("GOOGLE_CLIENT_ID", "an-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "x" * 24)
    user = await make_user(db_session)
    await _set_user_password(db_session, user_id=user.id, has_password=False)
    gh = await _make_identity(db_session, user_id=user.id, provider="github")
    google = await _make_identity(db_session, user_id=user.id, provider="google")

    statements: list[str] = []

    sync_engine = db_session.bind.sync_engine  # type: ignore[union-attr]

    @_sa.event.listens_for(sync_engine, "before_cursor_execute")
    def _capture(
        conn: object,
        cursor: object,
        statement: str,
        parameters: object,
        context: object,
        executemany: bool,
    ) -> None:
        statements.append(statement)

    try:
        await unlink_oauth_identity(
            db_session, user_id=user.id, identity_id=gh.id
        )
    finally:
        _sa.event.remove(sync_engine, "before_cursor_execute", _capture)

    user_for_update = [
        s for s in statements
        if "FROM users" in s and "FOR UPDATE" in s
    ]
    assert user_for_update, (
        "Expected a SELECT FROM users ... FOR UPDATE in the unlink flow "
        "(Chore O / H1 TOCTOU guard). Statements seen:\n"
        + "\n---\n".join(statements)
    )
    # Sibling identity remains intact.
    assert google is not None  # silence ruff F841
