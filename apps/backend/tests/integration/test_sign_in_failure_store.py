# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Saving the failed sign-ins: what ends up in the table, and what happens
when something else holds the rows or the database does not answer."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
import structlog
from httpx import ASGITransport, AsyncClient
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import AsyncEngine

from core.db import DISPOSE_SECONDS, dispose_engine
from core.security import set_password
from core.sign_in_failures import SignInFailures, failures, hour_of
from services import sign_in_failure_store as store
from services.sign_in_failure_store import ENDED_HOUR_ROWS, OPEN_HOUR_ROWS, FailureSaver, save
from tests._db_required import migrate_to_head, require_database_url
from tests._helpers import make_user, unique_suffix
from tests.integration._sign_in_failures import (
    Factory,
    add_user,
    clear_rows,
    outcomes,
    rows,
    save_all,
    this_hour,
)

pytestmark = pytest.mark.integration

PASSWORD = "a long enough password 7"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def factory() -> AsyncIterator[Factory]:
    from core.db import _ensure_state
    from main import app

    made: Factory = _ensure_state(app)
    await clear_rows(made)
    yield made
    await clear_rows(made)


def _email(name: str = "p") -> str:
    return f"{name}-{unique_suffix()}@example.com"


async def _until(condition: Callable[[], Any], seconds: float = 5) -> None:
    async with asyncio.timeout(seconds):
        while not await condition():
            await asyncio.sleep(0.02)


async def _blocked(factory: Factory, count: int = 1) -> None:
    """Until ``count`` connections of this database wait for a lock."""

    async def waiting() -> bool:
        async with factory() as session:
            found = await session.scalar(
                sa.text(
                    "SELECT count(*) FROM pg_stat_activity"
                    " WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
            )
        return int(found or 0) >= count

    await _until(waiting, 0.9)


# -- the hours ------------------------------------------------------------------


async def test_a_late_save_goes_to_the_hour_of_the_attempt(factory: Factory) -> None:
    ten = datetime(2026, 3, 4, 10, tzinfo=UTC)
    counted = SignInFailures()
    counted.note(
        "wrong_password", address="203.0.113.7", at=ten + timedelta(minutes=59, seconds=50)
    )
    await save_all(factory, counted, now=ten + timedelta(hours=1, seconds=5))
    counted.note("wrong_code", address="203.0.113.7", at=ten + timedelta(minutes=30))
    # Two hours of failing saves later.
    await save_all(factory, counted, now=ten + timedelta(hours=2, minutes=40))
    [total] = await rows(factory, "total")
    assert (total.bucket_start, outcomes(total)) == (ten, (1, 1, 0, 0))
    [address] = await rows(factory, "address")
    assert (address.bucket_start, outcomes(address)) == (ten, (1, 1, 0, 0))


async def test_counts_that_waited_for_two_hours_keep_their_hours(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = this_hour()
    email = _email()
    user_id = await add_user(factory, email)
    counted = SignInFailures()
    saver = FailureSaver(counted)

    async def refuse(_work: Any, *, seconds: float) -> None:  # noqa: ARG001
        raise ConnectionError("no")

    with monkeypatch.context() as patched:
        patched.setattr(store, "bounded_write", refuse)
        for hours in (2, 1, 0):
            counted.note(
                "wrong_password",
                address="203.0.113.7",
                email=email,
                at=now - timedelta(hours=hours),
            )
            assert await saver.save_now() is False
    assert await saver.save_now() is True
    expected = [now - timedelta(hours=hours) for hours in (2, 1, 0)]
    for kind in ("total", "address", "user"):
        found = await rows(factory, kind)
        assert [row.bucket_start for row in found] == expected, kind
        assert {outcomes(row) for row in found} == {(1, 0, 0, 0)}
    assert {row.user_id for row in await rows(factory, "user")} == {user_id}


# -- which account ---------------------------------------------------------------


async def test_an_account_is_found_whatever_the_case_of_its_address(factory: Factory) -> None:
    suffix = unique_suffix()
    user_id = await add_user(factory, f"Mixed.Case-{suffix}@Example.com")
    counted = SignInFailures()
    for typed in (f"mixed.case-{suffix}@example.com", f"MIXED.CASE-{suffix}@example.COM"):
        counted.note("wrong_password", address="203.0.113.7", email=typed)
    counted.note("wrong_password", address="203.0.113.7", email=_email("nobody"))
    await save_all(factory, counted)
    [row] = await rows(factory, "user")
    assert (row.user_id, outcomes(row)) == (user_id, (2, 0, 0, 0))
    [total] = await rows(factory, "total")
    assert (total.unknown_account_count, total.unresolved_account_count) == (1, 0)


async def test_an_account_is_accounted_for_among_thousands_of_unknown_ones(
    factory: Factory,
) -> None:
    email = _email()
    user_id = await add_user(factory, email)
    counted = SignInFailures()
    hour = this_hour()
    for i in range(5_000):
        counted.note("wrong_password", address="203.0.113.7", email=f"none{i}@example.com", at=hour)
    counted.note("wrong_password", address="203.0.113.7", email=email, at=hour)
    await save_all(factory, counted)
    [total] = await rows(factory, "total")
    assert outcomes(total) == (5_001, 0, 0, 0)
    assert (total.unknown_account_count, total.unresolved_account_count) == (999, 4_001)
    [row] = await rows(factory, "user")
    assert (row.user_id, outcomes(row)) == (user_id, (1, 0, 0, 0))


# -- how many rows an hour keeps --------------------------------------------------


async def _fill(factory: Factory, hour: datetime, kind: str, count: int, times: int = 1) -> None:
    """``count`` rows of one hour, with ``times`` attempts each."""
    async with factory() as session:
        if kind == "user":
            await session.execute(
                sa.text(
                    "INSERT INTO users (email, hashed_password)"
                    " SELECT 'fill-' || gen_random_uuid() || '@example.com', 'x'"
                    " FROM generate_series(1, :count)"
                ),
                {"count": count},
            )
            source = (
                "NULL, id FROM users WHERE email LIKE 'fill-%' AND NOT EXISTS (SELECT 1 FROM"
                " sign_in_failure_counts c WHERE c.user_id = users.id AND c.bucket_start = :hour)"
            )
        else:
            source = "CAST('10.0.0.0' AS inet) + g, NULL FROM generate_series(1, :count) AS g"
        await session.execute(
            sa.text(
                "INSERT INTO sign_in_failure_counts"
                " (bucket_start, kind, wrong_password_count, address, user_id)"
                f" SELECT :hour, '{kind}', :times, {source}"
            ),
            {"hour": hour, "times": times, "count": count}
            if kind == "address"
            else {"hour": hour, "times": times},
        )
        await session.commit()


@pytest.fixture
async def _no_filler_users(factory: Factory) -> AsyncIterator[None]:
    yield
    async with factory() as session:
        await session.execute(sa.text("DELETE FROM users WHERE email LIKE 'fill-%'"))
        await session.commit()


async def _sizes(factory: Factory) -> dict[tuple[datetime, str], int]:
    found: dict[tuple[datetime, str], int] = {}
    for row in await rows(factory):
        found[row.bucket_start, row.kind] = found.get((row.bucket_start, row.kind), 0) + 1
    return found


@pytest.mark.usefixtures("_no_filler_users")
@pytest.mark.parametrize(("hours_ago", "limit"), [(0, OPEN_HOUR_ROWS), (3, ENDED_HOUR_ROWS)])
async def test_an_hour_keeps_its_largest_rows(factory: Factory, hours_ago: int, limit: int) -> None:
    now = datetime.now(UTC)
    hour = hour_of(now) - timedelta(hours=hours_ago)
    for kind in ("address", "user"):
        await _fill(factory, hour, kind, limit)
    email = _email()
    user_id = await add_user(factory, email)
    counted = SignInFailures()
    for _ in range(4):
        counted.note("wrong_password", address="203.0.113.7", email=email, at=hour)
    await save_all(factory, counted, now=now)

    assert await _sizes(factory) == {
        (hour, "total"): 1,
        (hour, "address"): limit,
        (hour, "user"): limit,
    }
    # They came last, when every place was taken.
    [address] = [r for r in await rows(factory, "address") if r.address == "203.0.113.7"]
    [account] = [r for r in await rows(factory, "user") if r.user_id == user_id]
    assert (outcomes(address)[0], outcomes(account)[0]) == (4, 4)


async def test_an_address_with_few_attempts_per_save_adds_up(factory: Factory) -> None:
    """In the running hour, next to 1,900 others that were seen once."""
    now = datetime.now(UTC)
    hour = hour_of(now)
    await _fill(factory, hour, "address", 1_900)
    counted = SignInFailures()
    for _ in range(10):
        counted.note("wrong_password", address="203.0.113.7", at=hour)
        await save_all(factory, counted, now=now)
    found = [outcomes(r)[0] for r in await rows(factory, "address") if r.address == "203.0.113.7"]
    assert found == [10]


async def test_an_hour_that_ended_is_reduced_without_new_attempts(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    ended = this_hour() - timedelta(hours=1)
    async with factory() as session:
        await session.execute(
            sa.text(
                "INSERT INTO sign_in_failure_counts (bucket_start, kind, wrong_password_count)"
                " VALUES (:hour, 'total', 600)"
            ),
            {"hour": ended},
        )
        await session.commit()
    await _fill(factory, ended, "address", 600)
    saver = FailureSaver(SignInFailures())
    assert await saver.save_now() is True
    assert await _sizes(factory) == {(ended, "total"): 1, (ended, "address"): ENDED_HOUR_ROWS}

    # And the next time the hour turns, not only when the process starts.
    await _fill(factory, ended - timedelta(hours=1), "address", 600)
    saver._settled = ended - timedelta(hours=1)
    assert await saver.save_now() is True
    assert (await _sizes(factory))[ended - timedelta(hours=1), "address"] == ENDED_HOUR_ROWS

    # With that done and nothing counted, the database is left alone.
    async def never(_work: Any, *, seconds: float) -> None:  # noqa: ARG001
        raise AssertionError("nothing to save")

    monkeypatch.setattr(store, "bounded_write", never)
    if this_hour() == ended + timedelta(hours=1):
        assert await saver.save_now() is True


# -- at the same time --------------------------------------------------------------


async def test_two_processes_add_up(factory: Factory) -> None:
    emails = [_email(f"p{i}") for i in range(20)]
    for email in emails:
        await add_user(factory, email)
    hour = this_hour()
    counted = [SignInFailures(), SignInFailures()]
    savers = [FailureSaver(one) for one in counted]
    for _ in range(5):
        for order, one in zip((emails, emails[::-1]), counted, strict=True):
            for i, email in enumerate(order):
                one.note("wrong_password", address=f"203.0.113.{i}", email=email, at=hour)
        assert await asyncio.gather(*(saver.save_now() for saver in savers)) == [True, True]
    [total] = await rows(factory, "total")
    assert outcomes(total) == (200, 0, 0, 0)
    for kind in ("address", "user"):
        found = await rows(factory, kind)
        assert len(found) == 20
        assert {outcomes(row) for row in found} == {(10, 0, 0, 0)}


async def test_saves_take_turns_whatever_hours_they_have(factory: Factory) -> None:
    """Reducing an hour can touch rows that another save is adding to."""
    first, second = SignInFailures(), SignInFailures()
    first.note("wrong_password", address="203.0.113.7", email=None, at=this_hour())
    second.note(
        "wrong_password", address="203.0.113.7", email=None, at=this_hour() - timedelta(hours=1)
    )
    async with factory() as saving:
        await save(saving, first.take(), now=datetime.now(UTC))
        waiting = asyncio.create_task(save_all(factory, second))
        await _blocked(factory)
        await saving.commit()
    await waiting
    assert [outcomes(row)[0] for row in await rows(factory, "total")] == [1, 1]


async def _subject_and_other(factory: Factory) -> tuple[uuid.UUID, uuid.UUID, SignInFailures]:
    """Two accounts with a saved failure each, and one more each to save."""
    subject, other = _email("subject"), _email("other")
    subject_id, other_id = await add_user(factory, subject), await add_user(factory, other)
    counted = SignInFailures()
    for _ in range(2):
        for email in (subject, other):
            counted.note("wrong_password", address="203.0.113.7", email=email, at=this_hour())
        if not await rows(factory):
            await save_all(factory, counted)
    return subject_id, other_id, counted


#: What anonymisation does to the account and to its counts, in its order.
_ERASE = (
    "SELECT id FROM users WHERE id = :id FOR UPDATE",
    "DELETE FROM sign_in_failure_counts WHERE user_id = :id",
    "UPDATE users SET email = 'gone-' || id || '@invalid' WHERE id = :id",
)


async def test_an_account_anonymised_while_a_save_waits_for_it_is_not_found(
    factory: Factory,
) -> None:
    subject_id, other_id, counted = await _subject_and_other(factory)
    async with factory() as erasing:
        for statement in _ERASE:
            await erasing.execute(sa.text(statement), {"id": subject_id})
        saving = asyncio.create_task(save_all(factory, counted))
        await _blocked(factory)
        await erasing.commit()
    await saving
    assert {row.user_id: outcomes(row)[0] for row in await rows(factory, "user")} == {other_id: 2}
    [total] = await rows(factory, "total")
    assert (outcomes(total)[0], total.unknown_account_count) == (4, 1)


async def test_an_account_anonymised_after_a_save_began_loses_its_rows(factory: Factory) -> None:
    """The save has the account first, so the erasure waits and sees its rows."""
    subject_id, other_id, counted = await _subject_and_other(factory)

    async def erase() -> None:
        async with factory() as session:
            for statement in _ERASE:
                await session.execute(sa.text(statement), {"id": subject_id})
            await session.commit()

    async with factory() as saving:
        await save(saving, counted.take(), now=datetime.now(UTC))
        erasing = asyncio.create_task(erase())
        await _blocked(factory)
        await saving.commit()
    await erasing
    assert {row.user_id: outcomes(row)[0] for row in await rows(factory, "user")} == {other_id: 2}


async def test_a_save_after_the_anonymisation_finds_nobody(factory: Factory) -> None:
    subject_id, other_id, counted = await _subject_and_other(factory)
    async with factory() as session:
        for statement in _ERASE:
            await session.execute(sa.text(statement), {"id": subject_id})
        await session.commit()
    await save_all(factory, counted)
    assert {row.user_id: outcomes(row)[0] for row in await rows(factory, "user")} == {other_id: 2}


@pytest.mark.parametrize("first", ["deletion", "save"])
async def test_an_account_deleted_during_a_save(factory: Factory, first: str) -> None:
    subject_id, other_id, counted = await _subject_and_other(factory)
    delete = sa.text("DELETE FROM users WHERE id = :id")

    async def remove() -> None:
        async with factory() as session:
            await session.execute(delete, {"id": subject_id})
            await session.commit()

    async with factory() as session:
        if first == "deletion":
            await session.execute(delete, {"id": subject_id})
            second = asyncio.create_task(save_all(factory, counted))
        else:
            await save(session, counted.take(), now=datetime.now(UTC))
            second = asyncio.create_task(remove())
        await _blocked(factory)
        await session.commit()
    await second
    assert {row.user_id: outcomes(row)[0] for row in await rows(factory, "user")} == {other_id: 2}
    [total] = await rows(factory, "total")
    assert outcomes(total)[0] == 4


async def test_reducing_an_hour_does_not_wait_for_an_account_being_deleted(
    factory: Factory,
) -> None:
    """The deletion holds the account's rows, and may wait for one of ours."""
    hour = this_hour() - timedelta(hours=2)
    user_id = await add_user(factory, _email())
    async with factory() as session:
        await session.execute(
            sa.text(
                "INSERT INTO sign_in_failure_counts"
                " (bucket_start, kind, user_id, wrong_password_count)"
                " VALUES (:hour, 'user', :id, 1)"
            ),
            {"hour": hour, "id": user_id},
        )
        await session.commit()
    await _fill(factory, hour, "address", ENDED_HOUR_ROWS + 1)
    async with factory() as deleting, factory() as saving:
        await deleting.execute(
            sa.text("DELETE FROM sign_in_failure_counts WHERE wrong_password_count = 1")
        )
        counted = SignInFailures()
        counted.note("wrong_password", address="203.0.113.7", at=hour)
        async with asyncio.timeout(1):
            await save(saving, counted.take(), now=datetime.now(UTC))
            await saving.commit()
        await deleting.rollback()


# -- signing in while saves fail -----------------------------------------------------


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    number = uuid.uuid4().int
    address = f"100.{64 + number % 64}.{number // 64 % 256}.{number // 16384 % 256}"
    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://testserver",
        headers={"X-Forwarded-For": address},
    ) as made:
        yield made


async def _login(client: AsyncClient, email: str, password: str) -> tuple[int, float]:
    began = time.monotonic()
    answer = await client.post("/auth/login", json={"email": email, "password": password})
    return answer.status_code, time.monotonic() - began


async def _account(factory: Factory) -> tuple[uuid.UUID, str]:
    async with factory() as session:
        user = await make_user(session, email=_email("signs-in"))
        set_password(user, PASSWORD)
        await session.commit()
        return user.id, user.email


async def test_signing_in_does_not_wait_for_a_save(client: AsyncClient, factory: Factory) -> None:
    """One account is held for long, and the save that wants it holds another."""
    held_email = _email("held")
    held_id = await add_user(factory, held_email)
    # The save locks in the order of the ids: this one, then the one held.
    _, email = await _account(factory)
    async with factory() as session:
        await session.execute(
            sa.text("UPDATE users SET id = :low WHERE email = :email"),
            {"low": uuid.UUID(int=uuid.uuid4().int >> 32), "email": email},
        )
        await session.commit()
    failures.note("wrong_password", address="203.0.113.7", email=held_email)
    failures.note("wrong_password", address="203.0.113.7", email=email)
    saver = FailureSaver(failures)
    async with factory() as holding:
        await holding.execute(
            sa.text("SELECT id FROM users WHERE id = :id FOR UPDATE"), {"id": held_id}
        )
        saving = asyncio.create_task(saver.save_now())
        await _blocked(factory)
        status, took = await _login(client, email, PASSWORD)
        assert status == 200
        assert took < 1.5
        began = time.monotonic()
        assert await saving is False
        assert time.monotonic() - began < 1.5
        await holding.rollback()
    assert await saver.save_now() is True
    assert len(await rows(factory, "user")) == 2


@pytest.mark.parametrize("trouble", ["locked", "refused"])
async def test_a_save_that_fails_changes_nothing_for_who_signs_in(
    client: AsyncClient, factory: Factory, monkeypatch: pytest.MonkeyPatch, trouble: str
) -> None:
    user_id, email = await _account(factory)
    unknown = _email("typed-by-mistake")
    saver = FailureSaver(failures)
    with structlog.testing.capture_logs() as logs, monkeypatch.context() as patched:
        async with factory() as other:
            if trouble == "locked":
                await other.execute(sa.text("LOCK TABLE sign_in_failure_counts"))
            else:
                # The lookup fails with the addresses in its values.
                patched.setattr(
                    store,
                    "_ACCOUNTS",
                    sa.text("SELECT id, email FROM no_such_table WHERE email = ANY(:emails)"),
                )
            assert (await _login(client, unknown, "not the password 1"))[0] == 401
            assert (await _login(client, email, "not the password 1"))[0] == 401
            saving = asyncio.create_task(saver.save_now())
            if trouble == "locked":
                await _blocked(factory)
            status, took = await _login(client, email, "not the password 1")
            assert (status, took < 1.5) == (401, True)
            assert (await _login(client, email, PASSWORD))[0] == 200
            assert await saving is False
            assert await saver.save_now() is False
            await other.rollback()
    reported = [entry for entry in logs if entry["event"].startswith("sign_in_failure")]
    assert [entry["event"] for entry in reported] == ["sign_in_failures_not_saved"]
    assert set(reported[0]) == {"event", "log_level", "error_type", "sqlstate"}
    for typed in (email, unknown):
        assert typed not in str(logs)

    with structlog.testing.capture_logs() as logs:
        assert await saver.save_now() is True
    assert [entry["event"] for entry in logs] == ["sign_in_failures_saved_again"]
    [total] = await rows(factory, "total")
    assert (outcomes(total), total.unknown_account_count) == ((3, 0, 0, 0), 1)
    [row] = await rows(factory, "user")
    assert (row.user_id, outcomes(row)) == (user_id, (2, 0, 0, 0))


# -- the application's lifespan --------------------------------------------------------


async def test_the_application_saves_on_a_timer_and_when_it_stops(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from main import app

    monkeypatch.setattr(store, "SAVE_SECONDS", 0.2)
    before = app.state.engine, app.state.session_factory
    try:
        async with app.router.lifespan_context(app):
            failures.note("wrong_password", address="203.0.113.7")

            async def saved() -> bool:
                return bool(await rows(factory, "total"))

            await _until(saved)
            monkeypatch.setattr(store, "SAVE_SECONDS", 60)
            await asyncio.sleep(0.3)
            failures.note("wrong_code", address="203.0.113.7")
        [total] = await rows(factory, "total")
        assert outcomes(total) == (1, 1, 0, 0)
    finally:
        app.state.engine, app.state.session_factory = before


async def test_the_counts_are_saved_after_the_reset_requests_even_if_those_break(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    ended: list[str] = []
    save = FailureSaver.close

    async def breaks(_app: Any) -> None:
        ended.append("reset requests")
        raise RuntimeError("no")

    async def saves(self: FailureSaver) -> None:
        ended.append("counts")
        await save(self)

    async def disposes(engine: AsyncEngine) -> None:
        ended.append("engine")
        await dispose_engine(engine)

    app = main.app
    before = app.state.engine, app.state.session_factory
    monkeypatch.setattr(main, "close_reset_requests", breaks)
    monkeypatch.setattr(FailureSaver, "close", saves)
    monkeypatch.setattr(main, "dispose_engine", disposes)
    try:
        async with app.router.lifespan_context(app):
            failures.note("wrong_password", address="203.0.113.7")
        assert ended == ["reset requests", "counts", "engine"]
        [total] = await rows(factory, "total")
        assert outcomes(total) == (1, 0, 0, 0)
    finally:
        app.state.engine, app.state.session_factory = before


async def test_stopping_does_not_wait_for_a_database_that_is_silent(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from main import app

    disposed: list[float] = []
    dispose = AsyncEngine.dispose

    async def noted(self: AsyncEngine, close: bool = True) -> None:
        disposed.append(time.monotonic())
        await dispose(self, close)

    async def silent(_work: Any, *, seconds: float) -> None:  # noqa: ARG001
        await asyncio.sleep(3600)

    before = app.state.engine, app.state.session_factory
    try:
        async with app.router.lifespan_context(app):
            monkeypatch.setattr(AsyncEngine, "dispose", noted)
            monkeypatch.setattr(store, "bounded_write", silent)
            failures.note("wrong_password", address="203.0.113.7")
            began = time.monotonic()
        assert len(disposed) == 1
        assert 2.5 < disposed[0] - began < 3.5
    finally:
        monkeypatch.setattr(AsyncEngine, "dispose", dispose)
        app.state.engine, app.state.session_factory = before


async def test_the_shutdown_goes_on_when_the_last_save_breaks(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    ended: list[str] = []

    async def breaks(self: FailureSaver) -> None:  # noqa: ARG001
        ended.append("saver")
        raise RuntimeError("no")

    async def disposed(self: AsyncEngine, close: bool = True) -> None:  # noqa: ARG001
        ended.append("engine")
        raise RuntimeError("no")

    async def closed() -> None:
        ended.append("throttle")

    app = main.app
    before = app.state.engine, app.state.session_factory
    try:
        with monkeypatch.context() as patched:
            async with app.router.lifespan_context(app):
                saver_task = [t for t in asyncio.all_tasks() if "FailureSaver" in repr(t)]
                engine = app.state.engine
                patched.setattr(FailureSaver, "close", breaks)
                patched.setattr(AsyncEngine, "dispose", disposed)
                patched.setattr(main, "close_login_throttle_client", closed)
        assert ended == ["saver", "engine", "throttle"]
        for task in saver_task:
            task.cancel()
        await engine.dispose()
    finally:
        app.state.engine, app.state.session_factory = before


class _Silence:
    """In front of the database, until it stops passing anything on."""

    def __init__(self, database: URL) -> None:
        self._database = database
        self.silent = False
        self._tasks: set[asyncio.Task[None]] = set()

    async def __aenter__(self) -> _Silence:
        self._server = await asyncio.start_server(self._accept, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self._server.close()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        host, port = self._database.host, self._database.port or 5432
        there, back = await asyncio.open_connection(host, port)
        for one, other in ((reader, back), (there, writer)):
            self._tasks.add(asyncio.create_task(self._pass_on(one, other)))

    async def _pass_on(self, one: asyncio.StreamReader, other: asyncio.StreamWriter) -> None:
        try:
            while data := await one.read(65536):
                while self.silent:
                    await asyncio.sleep(0.05)
                other.write(data)
                await other.drain()
        finally:
            other.close()


async def test_the_application_stops_in_time_when_its_connections_are_silent(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from main import app

    before = app.state.engine, app.state.session_factory
    url = make_url(require_database_url())
    async with _Silence(url) as proxy:
        silent = url.set(host="127.0.0.1", port=proxy.port)
        monkeypatch.setenv("DATABASE_URL", silent.render_as_string(hide_password=False))
        try:
            with structlog.testing.capture_logs() as logs:
                async with asyncio.timeout(30):
                    async with app.router.lifespan_context(app):
                        assert app.state.engine.pool.checkedin() >= 1
                        failures.note("wrong_password", address="203.0.113.7")
                        proxy.silent = True
                        began = time.monotonic()
                    took = time.monotonic() - began
        finally:
            app.state.engine, app.state.session_factory = before
    ended = [entry["event"] for entry in logs]
    assert "sign_in_failures_left_at_shutdown" in ended
    assert "db.connections_left_at_shutdown" in ended
    assert DISPOSE_SECONDS < took < store.CLOSE_SECONDS + store.CANCEL_SECONDS + DISPOSE_SECONDS + 1


async def test_closing_saves_once_more_after_the_save_that_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    saved: list[int] = []
    running = asyncio.Event()

    async def slow(work: Any, *, seconds: float) -> None:  # noqa: ARG001
        running.set()
        await asyncio.sleep(0.2)
        saved.append(sum(sum(c) for c in work.keywords["batch"].totals.values()))

    monkeypatch.setattr(store, "bounded_write", slow)
    monkeypatch.setattr(store, "SAVE_SECONDS", 0.01)
    counted = SignInFailures()
    counted.note("wrong_password", address="203.0.113.7")
    saver = FailureSaver(counted)
    saver.start()
    await running.wait()
    counted.note("wrong_password", address="203.0.113.7")
    await saver.close()
    assert saved == [1, 1]
