# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What one process keeps of the failed sign-ins until it saves them."""

from __future__ import annotations

import asyncio
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
import structlog

from core import sign_in_failures as module
from core.sign_in_failures import (
    MAX_ACCOUNTS,
    MAX_ADDRESSES,
    Batch,
    SignInFailures,
    group_address,
    hour_of,
    record_rate_limited,
)
from services import sign_in_failure_store as store
from services.sign_in_failure_store import FailureSaver

TEN = datetime(2026, 3, 4, 10, tzinfo=UTC)
ELEVEN = TEN + timedelta(hours=1)


def _fail(
    failures: SignInFailures,
    email: str | None,
    address: str = "203.0.113.7",
    times: int = 1,
    at: datetime = TEN,
) -> None:
    for _ in range(times):
        failures.note("wrong_password", address=address, email=email, at=at)


def _accounted(batch: Batch, hour: datetime = TEN) -> int:
    """Attempts on accounts: the ones kept by name and the ones counted as lost."""
    kept = sum(sum(c) for (h, _), c in batch.accounts.counts.items() if h == hour)
    return kept + batch.unresolved.get(hour, 0)


def test_each_outcome_has_its_own_count() -> None:
    failures = SignInFailures()
    for times, outcome in enumerate(module.OUTCOMES, start=1):
        for _ in range(times):
            failures.note(
                outcome,
                address="203.0.113.7",
                email=None if outcome == "rate_limited" else " Person@Example.com",
                at=TEN,
            )
    batch = failures.take()
    assert batch.totals == {TEN: [1, 2, 3, 4]}
    assert batch.addresses.counts == {(TEN, "203.0.113.7"): [1, 2, 3, 4]}
    assert batch.accounts.counts == {(TEN, "person@example.com"): [1, 2, 3, 0]}
    assert batch.unresolved == {}
    assert not failures.take()


def test_the_hour_is_the_one_the_attempt_failed_in() -> None:
    failures = SignInFailures()
    for at in (
        datetime(2026, 3, 4, 10, 59, 59, 999_999, tzinfo=UTC),
        datetime(2026, 3, 4, 11, 0, tzinfo=UTC),
        TEN + timedelta(minutes=30),
    ):
        _fail(failures, "a@example.com", at=at)
    batch = failures.take()
    assert batch.totals == {TEN: [2, 0, 0, 0], ELEVEN: [1, 0, 0, 0]}
    assert set(batch.accounts.counts) == {(TEN, "a@example.com"), (ELEVEN, "a@example.com")}


def test_an_ipv6_address_stands_for_its_64() -> None:
    assert group_address("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64"
    assert group_address("2001:db8:1:2::ffff") == "2001:db8:1:2::/64"
    assert group_address("203.0.113.7") == "203.0.113.7"
    assert group_address("::ffff:203.0.113.7") == "203.0.113.7"


def test_an_attempt_without_an_address_is_in_the_total() -> None:
    failures = SignInFailures()
    failures.note("rate_limited", address=None, at=TEN)
    batch = failures.take()
    assert batch.totals == {TEN: [0, 0, 0, 1]}
    assert batch.addresses.counts == {}


def test_a_count_that_cannot_be_made_does_not_raise() -> None:
    failures = SignInFailures()
    failures.note("wrong_password", address="not an address", email="a@example.com", at=TEN)
    assert not failures.take()


# -- the limits --------------------------------------------------------------


def test_up_to_the_limit_nothing_is_lost() -> None:
    failures = SignInFailures()
    for i in range(MAX_ACCOUNTS):
        _fail(failures, f"p{i}@example.com", address=f"10.0.{i // 250}.{i % 250}")
    batch = failures.take()
    assert len(batch.accounts.counts) == MAX_ACCOUNTS
    assert len(batch.addresses.counts) == MAX_ADDRESSES
    assert batch.unresolved == {}


def test_a_new_account_takes_the_place_of_the_oldest_seen_once() -> None:
    failures = SignInFailures()
    _fail(failures, "often@example.com", times=2)
    for i in range(MAX_ACCOUNTS - 1):
        _fail(failures, f"p{i}@example.com")
    _fail(failures, "late@example.com", times=3)
    _fail(failures, "p1@example.com")

    batch = failures.take()
    kept = {email: sum(counts) for (_, email), counts in batch.accounts.counts.items()}
    assert len(kept) == MAX_ACCOUNTS
    assert kept["often@example.com"] == 2
    assert kept["late@example.com"] == 3
    assert "p0@example.com" not in kept
    assert kept["p1@example.com"] == 2
    assert batch.unresolved == {TEN: 1}
    assert batch.totals == {TEN: [MAX_ACCOUNTS + 5, 0, 0, 0]}
    assert _accounted(batch) == MAX_ACCOUNTS + 5


def test_nobody_seen_twice_makes_room() -> None:
    failures = SignInFailures()
    for i in range(MAX_ACCOUNTS):
        _fail(failures, f"p{i}@example.com", address=f"10.0.{i // 250}.{i % 250}", times=2)
    _fail(failures, "late@example.com", address="203.0.113.99", times=3)
    batch = failures.take()
    assert (TEN, "late@example.com") not in batch.accounts.counts
    assert (TEN, "203.0.113.99") not in batch.addresses.counts
    assert len(batch.accounts.counts) == MAX_ACCOUNTS
    assert batch.unresolved == {TEN: 3}
    assert batch.totals == {TEN: [MAX_ACCOUNTS * 2 + 3, 0, 0, 0]}


def test_a_lost_account_is_counted_in_its_own_hour() -> None:
    failures = SignInFailures()
    for i in range(MAX_ACCOUNTS):
        _fail(failures, f"p{i}@example.com")
    _fail(failures, "next@example.com", at=ELEVEN)
    batch = failures.take()
    assert batch.unresolved == {TEN: 1}
    assert _accounted(batch, TEN) == MAX_ACCOUNTS
    assert _accounted(batch, ELEVEN) == 1


def test_a_flood_of_addresses_leaves_every_attempt_accounted_for() -> None:
    failures = SignInFailures()
    for i in range(5_000):
        _fail(failures, f"nobody{i}@example.com", address=f"10.{i // 62500}.{i // 250}.{i % 250}")
    _fail(failures, "person@example.com")
    batch = failures.take()
    assert batch.totals == {TEN: [5_001, 0, 0, 0]}
    assert len(batch.accounts.counts) == MAX_ACCOUNTS
    assert len(batch.addresses.counts) == MAX_ADDRESSES
    assert (TEN, "person@example.com") in batch.accounts.counts
    assert batch.unresolved == {TEN: 5_001 - MAX_ACCOUNTS}


# -- a save that failed ------------------------------------------------------


def test_what_is_put_back_is_added_to_what_came_since() -> None:
    failures = SignInFailures()
    _fail(failures, "a@example.com", times=2)
    taken = failures.take()
    _fail(failures, "a@example.com")
    _fail(failures, "b@example.com", address="203.0.113.8", at=ELEVEN)
    failures.put_back(taken)

    batch = failures.take()
    assert batch.totals == {TEN: [3, 0, 0, 0], ELEVEN: [1, 0, 0, 0]}
    assert batch.accounts.counts == {
        (TEN, "a@example.com"): [3, 0, 0, 0],
        (ELEVEN, "b@example.com"): [1, 0, 0, 0],
    }
    assert batch.addresses.counts == {
        (TEN, "203.0.113.7"): [3, 0, 0, 0],
        (ELEVEN, "203.0.113.8"): [1, 0, 0, 0],
    }


def test_the_limits_hold_when_counts_are_put_back() -> None:
    failures = SignInFailures()
    for i in range(MAX_ACCOUNTS):
        _fail(failures, f"old{i}@example.com", address=f"10.0.{i // 250}.{i % 250}")
    taken = failures.take()
    for i in range(600):
        _fail(failures, f"new{i}@example.com", address=f"10.1.{i // 250}.{i % 250}")
    failures.put_back(taken)

    batch = failures.take()
    assert len(batch.accounts.counts) == MAX_ACCOUNTS
    assert len(batch.addresses.counts) == MAX_ADDRESSES
    assert batch.totals == {TEN: [MAX_ACCOUNTS + 600, 0, 0, 0]}
    assert batch.unresolved == {TEN: 600}


def test_counts_are_dropped_a_day_after_their_hour_ended() -> None:
    failures = SignInFailures()
    _fail(failures, "a@example.com", times=2)
    _fail(failures, "b@example.com", at=ELEVEN)
    assert failures.forget_unsaved(TEN + timedelta(hours=24, minutes=59)) == 0
    assert failures.forget_unsaved(TEN + timedelta(hours=25)) == 2
    batch = failures.take()
    assert batch.totals == {ELEVEN: [1, 0, 0, 0]}
    assert set(batch.accounts.counts) == {(ELEVEN, "b@example.com")}
    assert set(batch.addresses.counts) == {(ELEVEN, "203.0.113.7")}


# -- asking for a save -------------------------------------------------------


def test_a_save_is_asked_for_once_when_a_limit_comes_near() -> None:
    failures = SignInFailures()
    asked: list[int] = []
    failures.on_filling(lambda: asked.append(1))
    for i in range(799):
        _fail(failures, f"p{i}@example.com")
    assert asked == []
    for i in range(799, 900):
        _fail(failures, f"p{i}@example.com")
    assert asked == [1]
    failures.take()
    for i in range(900):
        failures.note("rate_limited", address=f"10.0.{i // 250}.{i % 250}", at=TEN)
    assert asked == [1, 1]


async def test_a_failing_database_is_asked_once_per_period(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """However many attempts fail meanwhile, and full as the counts are."""
    saves: list[float] = []
    loop = asyncio.get_running_loop()

    async def refuse(_work: Any, *, seconds: float) -> None:  # noqa: ARG001
        saves.append(loop.time())
        raise ConnectionError("no")

    monkeypatch.setattr(store, "bounded_write", refuse)
    monkeypatch.setattr(store, "SAVE_SECONDS", 0.2)
    failures = SignInFailures()
    saver = FailureSaver(failures)
    saver.start()
    until = loop.time() + 1.1
    i = 0
    while loop.time() < until:
        for _ in range(100):
            i += 1
            _fail(failures, f"p{i}@example.com", at=datetime.now(UTC))
        await asyncio.sleep(0.01)
    assert i > 1_000
    assert 3 <= len(saves) <= 7, len(saves)
    # The first may come early, asked for by the counts. The others do not.
    gaps = [later - earlier for earlier, later in zip(saves, saves[1:], strict=False)]
    assert min(gaps) >= 0.19, gaps
    await saver.close()
    assert sum(sum(c) for c in failures.take().totals.values()) == i


def test_counts_that_were_put_back_do_not_ask_for_a_save() -> None:
    failures = SignInFailures()
    woken: list[int] = []
    failures.on_filling(lambda: woken.append(1))
    for i in range(MAX_ACCOUNTS):
        _fail(failures, f"p{i}@example.com")
    assert woken == [1]
    failures.put_back(failures.take())
    _fail(failures, "one-more@example.com")
    assert woken == [1]


async def test_counts_that_fill_up_during_a_failing_save_wait_for_the_next(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The save was asked for before anybody knew that this one fails."""
    saves: list[int] = []
    failures = SignInFailures()

    async def refuse(_work: Any, *, seconds: float) -> None:  # noqa: ARG001
        saves.append(1)
        for i in range(MAX_ACCOUNTS):
            _fail(failures, f"s{len(saves)}-{i}@example.com", at=datetime.now(UTC))
        await asyncio.sleep(0.01)
        raise ConnectionError("no")

    monkeypatch.setattr(store, "bounded_write", refuse)
    monkeypatch.setattr(store, "SAVE_SECONDS", 0.5)
    saver = FailureSaver(failures)
    saver.start()
    await asyncio.sleep(0.8)
    assert len(saves) == 1
    await saver.close()


async def test_a_cancelled_save_is_a_failed_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """Something inside the save was cancelled, not the task that saves."""
    answers: list[BaseException | None] = [asyncio.CancelledError(), None]
    taken: list[Batch] = []

    async def once_cancelled(work: Any, *, seconds: float) -> None:  # noqa: ARG001
        if (error := answers.pop(0)) is not None:
            raise error
        taken.append(work.keywords["batch"])

    monkeypatch.setattr(store, "bounded_write", once_cancelled)
    monkeypatch.setattr(store, "SAVE_SECONDS", 0.05)
    failures = SignInFailures()
    _fail(failures, "a@example.com", at=datetime.now(UTC))
    saver = FailureSaver(failures)
    saver.start()
    async with asyncio.timeout(3):
        while not taken:
            await asyncio.sleep(0.01)
    assert [sum(sum(c) for c in batch.totals.values()) for batch in taken] == [1]
    await saver.close()


async def test_a_saver_that_is_cancelled_ends_and_keeps_its_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running = asyncio.Event()

    async def silent(_work: Any, *, seconds: float) -> None:  # noqa: ARG001
        running.set()
        await asyncio.sleep(3600)

    monkeypatch.setattr(store, "bounded_write", silent)
    failures = SignInFailures()
    _fail(failures, "a@example.com", at=datetime.now(UTC))
    saving = asyncio.create_task(FailureSaver(failures).save_now())
    await running.wait()
    saving.cancel()
    with pytest.raises(asyncio.CancelledError):
        await saving
    assert sum(sum(c) for c in failures.take().totals.values()) == 1


async def test_hours_that_waited_a_day_are_dropped_and_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    taken: list[Batch] = []

    async def keep(work: Any, *, seconds: float) -> None:  # noqa: ARG001
        taken.append(work.keywords["batch"])

    monkeypatch.setattr(store, "bounded_write", keep)
    failures = SignInFailures()
    now = datetime.now(UTC)
    _fail(failures, "old@example.com", times=3, at=now - timedelta(hours=26))
    _fail(failures, "kept@example.com", times=2, at=now - timedelta(hours=23))
    with structlog.testing.capture_logs() as logs:
        assert await FailureSaver(failures).save_now() is True
    assert logs == [{"event": "sign_in_failures_dropped", "attempts": 3, "log_level": "error"}]
    [batch] = taken
    assert batch.totals == {hour_of(now - timedelta(hours=23)): [2, 0, 0, 0]}


async def test_the_hours_to_reduce_are_kept_until_a_save_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[datetime | None] = []
    answers: list[Exception | None] = [ConnectionError("no"), None, ConnectionError("no"), None]

    async def answer(work: Any, *, seconds: float) -> None:  # noqa: ARG001
        asked.append(work.keywords["settle_since"])
        if (error := answers.pop(0)) is not None:
            raise error

    clock = [TEN + timedelta(minutes=5)]
    monkeypatch.setattr(store, "bounded_write", answer)
    monkeypatch.setattr(store, "datetime", SimpleNamespace(now=lambda _tz: clock[-1]))
    saver = FailureSaver(SignInFailures())
    # The first save of a process looks at the days before it.
    assert [await saver.save_now(), await saver.save_now()] == [False, True]
    assert asked == [clock[0] - store.SETTLE_AT_START] * 2
    clock.append(clock[0] + timedelta(hours=1))
    assert [await saver.save_now(), await saver.save_now()] == [False, True]
    assert asked[2:] == [TEN, TEN]


async def test_saves_that_are_asked_for_keep_their_distance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The counts fill up again and again. Closing does not wait for its turn."""
    began: list[float] = []
    loop = asyncio.get_running_loop()

    async def keep(_work: Any, *, seconds: float) -> None:  # noqa: ARG001
        began.append(loop.time())

    monkeypatch.setattr(store, "bounded_write", keep)
    monkeypatch.setattr(store, "WAKE_SECONDS", 0.3)
    failures = SignInFailures()
    saver = FailureSaver(failures)
    saver.start()
    until, i = loop.time() + 1.0, 0
    while loop.time() < until:
        for _ in range(200):
            i += 1
            _fail(failures, f"p{i}@example.com", at=datetime.now(UTC))
        await asyncio.sleep(0.01)
    gaps = [later - earlier for earlier, later in zip(began, began[1:], strict=False)]
    assert 3 <= len(began) <= 4, began
    assert min(gaps) >= 0.29, gaps

    await asyncio.sleep(0.4)
    monkeypatch.setattr(store, "WAKE_SECONDS", 60)
    for _ in range(MAX_ACCOUNTS):
        i += 1
        _fail(failures, f"p{i}@example.com", at=datetime.now(UTC))
    before = len(began)
    await asyncio.sleep(0.4)
    assert len(began) == before
    closing = loop.time()
    await saver.close()
    assert (len(began), loop.time() - closing < 0.5) == (before + 1, True)


def test_the_distance_between_saves_is_three_seconds() -> None:
    assert store.WAKE_SECONDS == 3


async def test_other_threads_count_and_wake_the_save(monkeypatch: pytest.MonkeyPatch) -> None:
    taken: list[Batch] = []

    async def keep(work: Any, *, seconds: float) -> None:  # noqa: ARG001
        taken.append(work.keywords["batch"])

    monkeypatch.setattr(store, "bounded_write", keep)
    failures = SignInFailures()
    saver = FailureSaver(failures)
    saver.start()

    def attempts(thread: int) -> None:
        for i in range(250):
            _fail(failures, f"t{thread}-{i}@example.com", at=datetime.now(UTC))

    threads = [threading.Thread(target=attempts, args=(n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    # The period is fifteen seconds, so only the counts can have asked.
    async with asyncio.timeout(3):
        while not taken:
            await asyncio.sleep(0.01)
    for thread in threads:
        await asyncio.to_thread(thread.join)
    await saver.close()
    assert sum(sum(c) for batch in taken for c in batch.totals.values()) == 1_000
    assert sum(sum(c) for batch in taken for c in batch.accounts.counts.values()) == 1_000


async def test_a_closed_loop_is_ignored() -> None:
    failures = SignInFailures()

    def run() -> None:
        async def start() -> None:
            FailureSaver(failures).start()

        asyncio.run(start())

    await asyncio.to_thread(run)
    for i in range(MAX_ACCOUNTS):
        _fail(failures, f"p{i}@example.com")
    assert failures.take().totals == {TEN: [MAX_ACCOUNTS, 0, 0, 0]}


# -- which refusals of the per-address limit count ----------------------------


@pytest.mark.parametrize(
    ("path", "counted"),
    [
        ("/auth/login", 1),
        ("/auth/mfa/verify", 1),
        ("/auth/register", 0),
        ("/auth/refresh", 0),
        ("/auth/forgot-password", 0),
        ("/v1/projects/{project_id}/scans", 0),
        (None, 0),
    ],
)
def test_only_the_two_sign_in_routes_count(path: str | None, counted: int) -> None:
    request: Any = SimpleNamespace(
        scope={"route": SimpleNamespace(path=path)} if path else {},
        headers={"x-forwarded-for": "203.0.113.9"},
        client=SimpleNamespace(host="10.0.0.1"),
    )
    record_rate_limited(request)
    batch = module.failures.take()
    assert sum(sum(counts) for counts in batch.totals.values()) == counted
    assert {address for _, address in batch.addresses.counts} == (
        {"203.0.113.9"} if counted else set()
    )
    assert batch.accounts.counts == {}


def test_the_hour_of_a_moment_is_in_utc() -> None:
    from datetime import timezone

    india = timezone(timedelta(hours=5, minutes=30))
    assert hour_of(datetime(2026, 3, 4, 16, 10, tzinfo=india)) == TEN
