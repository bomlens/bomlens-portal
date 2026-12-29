# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which attempts the sign-in routes count, and what a request does for it."""

from __future__ import annotations

import base64
import json
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient, Response

from core import totp
from core.crypto import encrypt_secret
from core.security import set_password
from core.sign_in_failures import Batch, failures
from services.mfa_service import ENCRYPTION_PURPOSE
from tests._db_required import migrate_to_head
from tests._helpers import make_user, unique_suffix
from tests.integration._sign_in_failures import (
    Factory,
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


@pytest.fixture(autouse=True)
def _throttle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOGIN_THROTTLE_ENABLED", "true")
    monkeypatch.setenv("LOGIN_THROTTLE_FAILURES", "3")
    monkeypatch.setenv("LOGIN_THROTTLE_WINDOWS", "60")


@pytest.fixture
async def factory() -> AsyncIterator[Factory]:
    from core.db import _ensure_state
    from main import app

    made: Factory = _ensure_state(app)
    await clear_rows(made)
    yield made
    await clear_rows(made)


@pytest.fixture
def address() -> str:
    """A client address of this test's own, so that no other uses up its limit."""
    number = uuid.uuid4().int
    return f"100.{64 + number % 64}.{number // 64 % 256}.{number // 16384 % 256}"


@pytest.fixture
async def client(address: str) -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(
        transport=transport,
        base_url="http://testserver",
        headers={"X-Forwarded-For": address},
    ) as made:
        yield made


async def _account(factory: Factory, *, active: bool = True, mfa: bool = False) -> tuple[Any, str]:
    secret = base64.b32encode(b"12345678901234567890").decode("ascii").rstrip("=")
    async with factory() as session:
        user = await make_user(
            session, email=f"failed-{unique_suffix()}@example.com", is_active=active
        )
        set_password(user, PASSWORD)
        # A code step whose password check is not newer than this is refused, and
        # the check's time is kept in whole seconds.
        user.password_changed_at = datetime.now(UTC) - timedelta(minutes=1)
        if mfa:
            user.mfa_enabled = True
            user.mfa_secret_encrypted = encrypt_secret(secret, purpose=ENCRYPTION_PURPOSE)
        await session.commit()
        return user, secret


async def _login(
    client: AsyncClient, email: str, password: str = "definitely not it 1"
) -> Response:
    return await client.post("/auth/login", json={"email": email, "password": password})


async def _pending_token(client: AsyncClient, email: str) -> str:
    started = await _login(client, email, PASSWORD)
    assert started.status_code == 202, started.text
    return str(started.json()["mfa_token"])


def _counted(batch: Batch) -> list[int]:
    return [sum(column) for column in zip(*batch.totals.values(), strict=True)]


@contextmanager
def _statements(factory: Factory) -> Iterator[list[str]]:
    engine = factory.kw["bind"].sync_engine
    seen: list[str] = []

    def note(_c: Any, _cur: Any, statement: str, *_rest: Any) -> None:
        seen.append(" ".join(statement.split()))

    sa.event.listen(engine, "before_cursor_execute", note)
    try:
        yield seen
    finally:
        sa.event.remove(engine, "before_cursor_execute", note)


# -- the answer and the work do not say whether an account exists -------------


async def test_every_wrong_password_is_answered_and_handled_alike(
    client: AsyncClient, factory: Factory
) -> None:
    known, _ = await _account(factory)
    inactive, _ = await _account(factory, active=False)
    answers: list[tuple[int, dict[str, str], Any]] = []
    work: list[list[str]] = []
    for email in (known.email, f"nobody-{unique_suffix()}@example.com", inactive.email):
        with _statements(factory) as seen:
            answer = await _login(client, email)
        headers = {
            name: value
            for name, value in answer.headers.items()
            if name not in ("x-request-id", "date")
        }
        answers.append((answer.status_code, headers, answer.json()))
        work.append(seen)

    assert answers[0][0] == 401
    assert answers[0] == answers[1] == answers[2]
    # The lookup by address that signing in always did, and nothing more.
    assert work[0] == work[1] == work[2]
    [lookup] = work[0]
    assert lookup.startswith("SELECT users.") and lookup.endswith("WHERE users.email = $1")
    assert _counted(failures.take()) == [3, 0, 0, 0]
    assert await rows(factory) == []


async def test_the_accounts_are_found_when_the_counts_are_saved(
    client: AsyncClient, factory: Factory, address: str
) -> None:
    known, _ = await _account(factory)
    inactive, _ = await _account(factory, active=False)
    typed = f"my-Secret-{unique_suffix()}@example.com"
    for email in (known.email.upper(), known.email, inactive.email, typed):
        assert (await _login(client, email)).status_code == 401
    await save_all(factory, failures)

    [total] = await rows(factory, "total")
    assert outcomes(total) == (4, 0, 0, 0)
    assert (total.unknown_account_count, total.unresolved_account_count) == (1, 0)
    [by_address] = await rows(factory, "address")
    assert (by_address.address, outcomes(by_address)) == (address, (4, 0, 0, 0))
    assert {row.user_id: outcomes(row) for row in await rows(factory, "user")} == {
        known.id: (2, 0, 0, 0),
        inactive.id: (1, 0, 0, 0),
    }
    async with factory() as session:
        stored = await session.scalars(
            sa.text("SELECT to_jsonb(c)::text FROM sign_in_failure_counts c")
        )
        assert not [row for row in stored if typed.split("@")[0].lower() in row.lower()]


# -- one attempt, one count ----------------------------------------------------


async def test_the_failure_that_starts_a_pause_is_counted_once(
    client: AsyncClient, factory: Factory
) -> None:
    user, _ = await _account(factory)
    statuses = [(await _login(client, user.email)).status_code for _ in range(5)]
    assert statuses == [401, 401, 429, 429, 429]
    batch = failures.take()
    assert _counted(batch) == [3, 0, 2, 0]
    assert [counts for counts in batch.accounts.counts.values()] == [[3, 0, 2, 0]]


async def test_the_address_limit_is_counted_for_both_routes(
    client: AsyncClient, factory: Factory, address: str
) -> None:
    for _ in range(5):
        await _login(client, f"nobody-{unique_suffix()}@example.com")
    assert (await _login(client, "nobody@example.com")).json()["title"] == "Too Many Requests"
    for _ in range(5):
        await client.post("/auth/mfa/verify", json={"mfa_token": "x", "code": "000000"})
    refused = await client.post("/auth/mfa/verify", json={"mfa_token": "x", "code": "000000"})
    assert refused.status_code == 429
    batch = failures.take()
    # Unreadable tokens are not counted: they prove no password.
    assert _counted(batch) == [5, 0, 0, 2]
    assert {key[1]: counts for key, counts in batch.addresses.counts.items()} == {
        address: [5, 0, 0, 2]
    }
    assert sum(sum(counts) for counts in batch.accounts.counts.values()) == 5


async def test_the_address_limit_of_another_route_is_not_counted(client: AsyncClient) -> None:
    answers = [
        await client.post("/auth/forgot-password", json={"email": "nobody@example.com"})
        for _ in range(6)
    ]
    assert answers[-1].status_code == 429
    assert not failures.take()


async def test_a_wrong_code_is_counted_and_a_used_up_token_is_not(
    client: AsyncClient, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LOGIN_THROTTLE_FAILURES", "50")
    user, _ = await _account(factory, mfa=True)
    token = await _pending_token(client, user.email)
    for _ in range(4):
        answer = await client.post("/auth/mfa/verify", json={"mfa_token": token, "code": "000000"})
        assert answer.status_code == 401
    batch = failures.take()
    assert _counted(batch) == [0, 3, 0, 0]
    assert [email for _, email in batch.accounts.counts] == [user.email]


async def test_a_pause_is_counted_at_the_code_step_too(
    client: AsyncClient, factory: Factory
) -> None:
    from core.login_throttle import record_failure

    user, _ = await _account(factory, mfa=True)
    token = await _pending_token(client, user.email)
    for _ in range(3):
        await record_failure(user.email)
    answer = await client.post("/auth/mfa/verify", json={"mfa_token": token, "code": "000000"})
    assert answer.status_code == 429
    assert _counted(failures.take()) == [0, 0, 1, 0]


async def test_an_account_that_lost_its_second_factor_is_not_counted(
    client: AsyncClient, factory: Factory
) -> None:
    user, _ = await _account(factory, mfa=True)
    token = await _pending_token(client, user.email)
    async with factory() as session:
        await session.execute(
            sa.text("UPDATE users SET mfa_enabled = false WHERE id = :id"), {"id": user.id}
        )
        await session.commit()
    answer = await client.post("/auth/mfa/verify", json={"mfa_token": token, "code": "000000"})
    assert answer.status_code == 401
    assert not failures.take()


async def test_a_right_password_that_was_just_replaced_is_not_counted(
    client: AsyncClient, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.v1 import auth
    from services.auth_service import StaleCredential

    async def stale(*_args: Any, **_kwargs: Any) -> None:
        raise StaleCredential("the password changed while this request was in flight")

    user, _ = await _account(factory)
    monkeypatch.setattr(auth, "issue_token_pair", stale)
    assert (await _login(client, user.email, PASSWORD)).status_code == 401
    assert not failures.take()


async def test_signing_in_and_a_malformed_request_are_not_counted(
    client: AsyncClient, factory: Factory
) -> None:
    user, secret = await _account(factory, mfa=True)
    token = await _pending_token(client, user.email)
    code = totp.code_at(secret, counter=int(time.time()) // 30)
    done = await client.post("/auth/mfa/verify", json={"mfa_token": token, "code": code})
    assert done.status_code == 200, done.text
    assert (await _login(client, "not an address")).status_code == 422
    assert not failures.take()


# -- the audit log ---------------------------------------------------------------


async def test_a_row_leaves_no_audit_row(factory: Factory) -> None:
    from models import SignInFailureCount

    async def audited() -> int:
        async with factory() as session:
            return int(await session.scalar(sa.text("SELECT count(*) FROM audit_logs")) or 0)

    before = await audited()
    async with factory() as session:
        row = SignInFailureCount(bucket_start=this_hour(), kind="total", wrong_password_count=1)
        session.add(row)
        await session.commit()
        row.wrong_password_count = 2
        await session.commit()
        await session.delete(row)
        await session.commit()
    assert await audited() == before


# -- the report --------------------------------------------------------------------


@pytest.fixture
async def admin(factory: Factory) -> dict[str, str]:
    from core.security import create_access_token

    async with factory() as session:
        user = await make_user(session, is_superuser=True)
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


async def test_the_report_adds_up(
    client: AsyncClient, factory: Factory, admin: dict[str, str], address: str
) -> None:
    user, _ = await _account(factory)
    typed = f"typed-{unique_suffix()}@example.com"
    for email in (user.email, user.email, typed):
        await _login(client, email)
    failures.note("rate_limited", address="2001:db8:9:9::1")
    await save_all(factory, failures)

    for days, period, entries in ((1, "hour", 24), (2, "hour", 48), (7, "day", 7), (90, "day", 90)):
        answer = await client.get(f"/v1/admin/sign-in-failures?days={days}", headers=admin)
        assert answer.status_code == 200, answer.text
        assert typed not in answer.text
        report = answer.json()
        assert (report["period"], len(report["periods"])) == (period, entries)
        expected = {"wrong_password": 3, "wrong_code": 0, "account_paused": 0, "rate_limited": 1}
        assert report["totals"] == {**expected, "total": 4}
        last = report["periods"][-1]
        # The hour may have turned since the attempts.
        assert last["total"] + report["periods"][-2]["total"] == 4
        assert (report["unknown_account"], report["unresolved_account"]) == (1, 0)
        assert (report["other_addresses"], report["other_accounts"]) == (0, 0)
        assert [(a["address"], a["total"]) for a in report["addresses"]] == [
            (address, 3),
            ("2001:db8:9:9::/64", 1),
        ]
        assert report["address_count"] == 2
        [account] = report["accounts"]
        assert (account["user_id"], account["email"], account["wrong_password"]) == (
            str(user.id),
            user.email,
            2,
        )


async def test_what_has_no_row_is_reported_as_other(
    client: AsyncClient, factory: Factory, admin: dict[str, str]
) -> None:
    user, _ = await _account(factory)
    async with factory() as session:
        await session.execute(
            sa.text(
                "INSERT INTO sign_in_failure_counts (bucket_start, kind, address, user_id,"
                " wrong_password_count, wrong_code_count, account_paused_count,"
                " rate_limited_count, unknown_account_count, unresolved_account_count) VALUES"
                " (:hour, 'total', NULL, NULL, 50, 5, 5, 40, 11, 7),"
                " (:hour, 'address', '203.0.113.7', NULL, 30, 0, 0, 20, 0, 0),"
                " (:hour, 'user', NULL, :user, 20, 2, 1, 0, 0, 0)"
            ),
            {"hour": this_hour(), "user": user.id},
        )
        await session.commit()
    report = (await client.get("/v1/admin/sign-in-failures?days=1", headers=admin)).json()
    assert report["other_addresses"] == 100 - 50
    assert report["other_accounts"] == 100 - 40 - 11 - 7 - 23


async def test_the_lists_show_the_twenty_largest(
    client: AsyncClient, factory: Factory, admin: dict[str, str]
) -> None:
    for i in range(1, 26):
        for _ in range(i):
            failures.note("wrong_password", address=f"203.0.113.{i}", email="x@example.com")
    await save_all(factory, failures)
    report = (await client.get("/v1/admin/sign-in-failures?days=1", headers=admin)).json()
    assert [a["total"] for a in report["addresses"]] == list(range(25, 5, -1))
    assert report["address_count"] == 25
    # The five that are not listed have counts, so they are not "other".
    assert report["other_addresses"] == 0


async def test_the_report_reads_one_moment(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A save between two of its statements is not half in it."""
    from services import sign_in_failure_report as report

    failures.note("wrong_password", address="203.0.113.7", email=None)
    await save_all(factory, failures)
    async with factory() as session:
        execute = session.execute

        async def with_a_save_between(statement: Any, *args: Any, **kwargs: Any) -> Any:
            if statement is report._ADDRESSES:
                failures.note("wrong_password", address="203.0.113.8", email=None)
                await save_all(factory, failures)
            return await execute(statement, *args, **kwargs)

        monkeypatch.setattr(session, "execute", with_a_save_between)
        found = await report.read_sign_in_failures(session, days=1)
    assert (found.totals.total, found.address_count) == (1, 1)
    assert len(await rows(factory, "address")) == 2


@pytest.mark.parametrize("days", ["0", "91", "x"])
async def test_days_outside_the_kept_ones_are_refused(
    client: AsyncClient, admin: dict[str, str], days: str
) -> None:
    answer = await client.get(f"/v1/admin/sign-in-failures?days={days}", headers=admin)
    assert answer.status_code == 422


async def test_a_report_that_takes_too_long_is_a_503(
    client: AsyncClient, admin: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import sign_in_failure_report as report

    monkeypatch.setattr(report, "STATEMENT_SECONDS", 1)
    monkeypatch.setattr(
        report,
        "_ADDRESSES",
        sa.text("SELECT pg_sleep(5) WHERE CAST(:since AS timestamptz) IS NOT NULL LIMIT :rows"),
    )
    answer = await client.get("/v1/admin/sign-in-failures", headers=admin)
    assert answer.status_code == 503, answer.text
    assert answer.headers["content-type"].startswith("application/problem+json")
    assert json.loads(answer.text)["type"].endswith("sign_in_failures_too_slow")


async def test_the_metric_is_the_hour_that_ended(factory: Factory) -> None:
    from datetime import timedelta

    from services.sign_in_failure_report import last_full_hour

    hour = this_hour()
    for hours, times in ((0, 1), (1, 2), (2, 4)):
        for _ in range(times):
            failures.note("wrong_code", address="203.0.113.7", at=hour - timedelta(hours=hours))
    async with factory() as session:
        assert set((await last_full_hour(session)).values()) == {0}
    await save_all(factory, failures)
    async with factory() as session:
        assert await last_full_hour(session) == {
            "wrong_password": 0,
            "wrong_code": 2,
            "account_paused": 0,
            "rate_limited": 0,
        }
