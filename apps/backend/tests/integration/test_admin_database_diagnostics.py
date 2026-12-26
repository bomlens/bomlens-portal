# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GET /v1/admin/database`` against real PostgreSQL sessions.

Every diagnosed situation is made with a real second connection: a
transaction left open, two sessions blocking each other, another role's
session and a session on another database. Each is read both as the owner and
as a role without ``pg_read_all_stats``.

Assertions name this test's own backends, or use lower bounds, so other
sessions on the same server do not move them.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, Connection, Engine, make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from structlog.testing import capture_logs

from core.security import create_access_token
from services import database_diagnostics_service as service
from tests._db_required import migrate_to_head, require_database_url
from tests._helpers import make_user

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _url(**changes: str) -> URL:
    url = make_url(require_database_url()).set(drivername="postgresql+psycopg2")
    return url.set(**changes) if changes else url


@pytest.fixture
def engine() -> Iterator[Engine]:
    eng = create_engine(_url(), future=True)
    yield eng
    eng.dispose()


def _admin(engine: Engine, sql: str) -> None:
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(text(sql))


@dataclass(frozen=True)
class Role:
    name: str
    password: str


def _make_role(engine: Engine) -> Role:
    role = Role(f"am10_probe_{secrets.token_hex(4)}", secrets.token_hex(16))
    _admin(engine, f"CREATE ROLE {role.name} LOGIN PASSWORD '{role.password}'")
    _admin(engine, f"GRANT USAGE ON SCHEMA public TO {role.name}")
    return role


def _drop_role(engine: Engine, role: Role) -> None:
    _admin(engine, f"DROP OWNED BY {role.name}")
    _admin(engine, f"DROP ROLE {role.name}")


@pytest.fixture
def narrow_role(engine: Engine) -> Iterator[Role]:
    """A login with no ``pg_read_all_stats``, like a role-separated install."""
    role = _make_role(engine)
    try:
        yield role
    finally:
        _drop_role(engine, role)


@pytest.fixture
def stranger_role(engine: Engine) -> Iterator[Role]:
    role = _make_role(engine)
    try:
        yield role
    finally:
        _drop_role(engine, role)


@dataclass
class Opened:
    conn: Connection
    pid: int


@pytest.fixture
def open_session() -> Iterator[Callable[..., Opened]]:
    """Open further connections; every one is closed after the test."""
    engines: list[Engine] = []
    conns: list[Connection] = []

    def _open(url: URL | None = None, *, app_name: str = "am10-test") -> Opened:
        eng = create_engine(
            url if url is not None else _url(),
            future=True,
            connect_args={"application_name": app_name},
        )
        engines.append(eng)
        conn = eng.connect()
        conns.append(conn)
        pid = conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
        conn.rollback()
        return Opened(conn, pid)

    yield _open
    for conn in conns:
        conn.close()
    for eng in engines:
        eng.dispose()


@pytest.fixture
def table(engine: Engine) -> Iterator[str]:
    """A table of this test's own, large enough to be among the biggest."""
    name = f"am10_table_{secrets.token_hex(4)}"
    _admin(engine, f"CREATE TABLE {name} (id int PRIMARY KEY, filler text)")
    _admin(
        engine,
        f"INSERT INTO {name} SELECT g, repeat('x', 500) FROM generate_series(1, 30000) g",
    )
    _admin(engine, f"ANALYZE {name}")
    try:
        yield name
    finally:
        # A test that locks the table lists this fixture before
        # ``open_session``, so the locking session is closed first.
        _admin(engine, f"SET lock_timeout = '10s'; DROP TABLE {name}")


async def _diagnose(role: Role | None = None):
    url = _url(username=role.name, password=role.password) if role else _url()
    eng = create_async_engine(url.set(drivername="postgresql+asyncpg"))
    try:
        async with async_sessionmaker(eng, class_=AsyncSession)() as session:
            return await service.get_database_diagnostics(session)
    finally:
        await eng.dispose()


@pytest.fixture
def short_threshold(monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setattr(service, "LONG_TRANSACTION_SECONDS", 1)
    return 1


def _hold_transaction(opened: Opened, marker: str = "held") -> None:
    opened.conn.execute(text(f"SELECT '{marker}'"))


# ---------------------------------------------------------------------------
# Long transactions and connections
# ---------------------------------------------------------------------------


async def test_owner_lists_a_transaction_left_open(
    open_session, short_threshold: int
) -> None:
    holder = open_session()
    _hold_transaction(holder)
    time.sleep(1.2)

    out = await _diagnose()

    assert out.long_transactions is not None and out.long_transactions.items is not None
    row = next(i for i in out.long_transactions.items if i.pid == holder.pid)
    assert row.state == "idle in transaction"
    assert row.transaction_seconds >= 1
    assert row.statement_seconds is None
    assert row.portal_account is True
    assert out.connections is not None
    assert out.connections.hidden == 0
    assert out.connections.idle_in_transaction is not None
    assert out.connections.idle_in_transaction >= 1


async def test_a_running_statement_reports_its_age_and_wait(
    open_session, short_threshold: int
) -> None:
    sleeper = open_session()
    thread = threading.Thread(
        target=lambda: sleeper.conn.execute(text("SELECT pg_sleep(4)")), daemon=True
    )
    thread.start()
    time.sleep(1.5)
    out = await _diagnose()
    thread.join(timeout=20)

    assert out.long_transactions is not None and out.long_transactions.items is not None
    row = next(i for i in out.long_transactions.items if i.pid == sleeper.pid)
    assert row.state == "active"
    assert row.statement_seconds is not None and row.statement_seconds >= 1
    assert row.wait_type == "Timeout"
    assert out.connections is not None and out.connections.running is not None
    assert out.connections.running >= 1


async def test_a_young_transaction_is_not_listed(open_session) -> None:
    holder = open_session()
    _hold_transaction(holder)

    out = await _diagnose()

    assert service.LONG_TRANSACTION_SECONDS == 30
    assert out.long_transactions is not None
    assert out.long_transactions.threshold_seconds == 30
    assert holder.pid not in [i.pid for i in out.long_transactions.items or []]


async def test_longest_first_and_the_account_is_told_apart(
    open_session, stranger_role: Role, short_threshold: int
) -> None:
    first = open_session()
    _hold_transaction(first)
    time.sleep(0.2)
    second = open_session(
        _url(username=stranger_role.name, password=stranger_role.password)
    )
    _hold_transaction(second)
    time.sleep(1.2)

    out = await _diagnose()

    assert out.long_transactions is not None and out.long_transactions.items is not None
    rows = {i.pid: i for i in out.long_transactions.items}
    assert rows[first.pid].portal_account is True
    assert rows[second.pid].portal_account is False
    order = [i.pid for i in out.long_transactions.items]
    assert order.index(first.pid) < order.index(second.pid)


async def test_narrow_role_says_it_cannot_see_rather_than_none(
    open_session, narrow_role: Role, short_threshold: int
) -> None:
    holder = open_session()
    _hold_transaction(holder)
    time.sleep(1.2)

    out = await _diagnose(narrow_role)

    assert out.long_transactions is not None
    assert out.long_transactions.items is None, "an empty list would read as healthy"
    assert out.long_transactions.hidden_open_transactions >= 1
    assert out.connections is not None
    assert out.connections.hidden >= 1
    assert out.connections.idle_in_transaction is None, "0 would claim to know"
    assert out.connections.this_database >= out.connections.hidden


async def test_pg_read_all_stats_shows_what_was_hidden(
    engine: Engine, open_session, narrow_role: Role, short_threshold: int
) -> None:
    """The grant the admin guide tells operators to make."""
    holder = open_session()
    _hold_transaction(holder)
    time.sleep(1.2)
    _admin(engine, f"GRANT pg_read_all_stats TO {narrow_role.name}")

    out = await _diagnose(narrow_role)

    assert out.long_transactions is not None and out.long_transactions.items is not None
    assert holder.pid in [i.pid for i in out.long_transactions.items]
    assert out.long_transactions.hidden_open_transactions == 0
    assert out.connections is not None and out.connections.hidden == 0


async def test_narrow_role_still_sees_its_own_sessions(
    open_session, narrow_role: Role, short_threshold: int
) -> None:
    own = open_session(_url(username=narrow_role.name, password=narrow_role.password))
    _hold_transaction(own)
    other = open_session()
    _hold_transaction(other)
    time.sleep(1.2)

    out = await _diagnose(narrow_role)

    assert out.long_transactions is not None and out.long_transactions.items is not None
    pids = [i.pid for i in out.long_transactions.items]
    assert own.pid in pids
    assert other.pid not in pids
    assert out.long_transactions.hidden_open_transactions >= 1
    assert out.connections is not None
    assert out.connections.idle_in_transaction is not None
    assert out.connections.idle_in_transaction >= 1


@pytest.mark.parametrize("narrow", [False, True], ids=["owner", "narrow"])
async def test_other_databases_are_only_a_total(
    engine: Engine,
    open_session,
    narrow_role: Role,
    short_threshold: int,
    narrow: bool,
) -> None:
    other_db = f"am10_other_{secrets.token_hex(4)}"
    _admin(engine, f"CREATE DATABASE {other_db}")
    opened: list[Opened] = []
    thread = None
    try:
        elsewhere = open_session(_url(database=other_db))
        opened.append(elsewhere)
        elsewhere.conn.execute(text("CREATE TABLE t (id int PRIMARY KEY, v int)"))
        elsewhere.conn.execute(text("INSERT INTO t VALUES (1, 0)"))
        elsewhere.conn.commit()
        elsewhere.conn.execute(text("UPDATE t SET v = 1"))
        waiter = open_session(_url(database=other_db))
        opened.append(waiter)
        waiter.conn.execute(text("SET LOCAL lock_timeout = '20s'"))
        thread = threading.Thread(
            target=lambda: waiter.conn.execute(text("UPDATE t SET v = 2")), daemon=True
        )
        thread.start()
        await asyncio.sleep(1.2)

        out = await _diagnose(narrow_role if narrow else None)

        assert out.connections is not None
        assert out.connections.other_databases >= 2
        assert out.connections.max_connections > out.connections.reserved >= 1
        assert other_db not in out.model_dump_json()
        assert out.long_transactions is not None
        listed = [i.pid for i in out.long_transactions.items or []]
        assert elsewhere.pid not in listed and waiter.pid not in listed
        assert out.lock_waits is not None
        assert waiter.pid not in [i.waiting_pid for i in out.lock_waits.items]
    finally:
        if opened:
            opened[0].conn.rollback()
        if thread is not None:
            thread.join(timeout=25)
        for item in opened:
            item.conn.close()
        _admin(engine, f"DROP DATABASE {other_db} WITH (FORCE)")


async def test_a_hidden_session_without_a_transaction_is_not_counted_as_one(
    open_session, narrow_role: Role
) -> None:
    holder = open_session()
    _hold_transaction(holder)
    open_session()  # connected, no transaction

    out = await _diagnose(narrow_role)

    assert out.connections is not None and out.long_transactions is not None
    open_count = out.long_transactions.hidden_open_transactions
    assert 1 <= open_count <= out.connections.hidden - 1


async def test_the_request_does_not_list_itself() -> None:
    eng = create_async_engine(_url().set(drivername="postgresql+asyncpg"), pool_size=1)
    try:
        async with async_sessionmaker(eng, class_=AsyncSession)() as session:
            own = (await session.execute(text("SELECT pg_backend_pid()"))).scalar_one()
            await session.execute(text("SELECT pg_sleep(1.2)"))
            original = service.LONG_TRANSACTION_SECONDS
            service.LONG_TRANSACTION_SECONDS = -1
            try:
                out = await service.get_database_diagnostics(session)
            finally:
                service.LONG_TRANSACTION_SECONDS = original
    finally:
        await eng.dispose()
    assert out.long_transactions is not None
    assert own not in [i.pid for i in out.long_transactions.items or []]
    # Every session on the database is in one state but this one.
    c = out.connections
    assert c is not None
    counted = sum(n or 0 for n in (c.running, c.idle, c.idle_in_transaction, c.hidden))
    assert counted == c.this_database - 1


# ---------------------------------------------------------------------------
# Lock waits
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("narrow", [False, True], ids=["owner", "narrow"])
async def test_lock_wait_names_waiter_blocker_and_table(
    table: str, open_session, narrow_role: Role, narrow: bool
) -> None:
    blocker = open_session()
    blocker.conn.execute(text(f"UPDATE {table} SET filler = 'a' WHERE id = 1"))
    waiter = open_session()

    def _wait() -> None:
        waiter.conn.execute(text("SET LOCAL lock_timeout = '20s'"))
        waiter.conn.execute(text(f"UPDATE {table} SET filler = 'b' WHERE id = 1"))

    thread = threading.Thread(target=_wait, daemon=True)
    thread.start()
    try:
        await asyncio.sleep(1.2)
        out = await _diagnose(narrow_role if narrow else None)
    finally:
        blocker.conn.rollback()
        thread.join(timeout=25)

    assert out.lock_waits is not None
    row = next(i for i in out.lock_waits.items if i.waiting_pid == waiter.pid)
    assert row.blocking_pid == blocker.pid
    assert row.table == table
    assert row.lock_type == "transactionid"
    assert row.lock_mode == "ShareLock"
    assert row.waited_seconds is not None and row.waited_seconds >= 1


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("narrow", [False, True], ids=["owner", "narrow"])
async def test_largest_tables_with_sizes_and_statistics(
    engine: Engine, table: str, narrow_role: Role, narrow: bool
) -> None:
    with engine.connect() as conn:
        conn.execute(text(f"DELETE FROM {table} WHERE id <= 1000"))
        conn.execute(text("SELECT pg_stat_force_next_flush()"))
        conn.commit()

    out = await _diagnose(narrow_role if narrow else None)

    assert out.tables is not None
    assert 0 < len(out.tables.items) <= 20
    sizes = [t.total_bytes for t in out.tables.items]
    assert sizes == sorted(sizes, reverse=True)
    row = next(t for t in out.tables.items if t.name == table)
    assert row.total_bytes > row.index_bytes > 0
    assert row.estimated_rows == 30000
    assert row.dead_rows is not None and row.dead_rows >= 1000
    assert row.last_analyze is not None


# ---------------------------------------------------------------------------
# Time limit, failure isolation, and what never leaves
# ---------------------------------------------------------------------------


async def test_a_section_over_the_limit_fails_alone_and_leaves_no_limit(
    table: str, open_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service, "STATEMENT_TIMEOUT_MS", 300)
    locker = open_session()
    locker.conn.execute(text(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
    eng = create_async_engine(
        _url().set(drivername="postgresql+asyncpg"), pool_size=1, max_overflow=0
    )
    try:
        factory = async_sessionmaker(eng, class_=AsyncSession)
        async with factory() as session:
            before = (
                await session.execute(
                    text("SELECT pg_backend_pid(), current_setting('statement_timeout')")
                )
            ).one()
            with capture_logs() as logs:
                out = await service.get_database_diagnostics(session)
        async with factory() as session:
            after = (
                await session.execute(
                    text("SELECT pg_backend_pid(), current_setting('statement_timeout')")
                )
            ).one()
    finally:
        await eng.dispose()

    assert out.tables is None
    assert out.connections is not None
    assert out.long_transactions is not None
    assert out.lock_waits is not None
    assert tuple(after) == tuple(before), "same pooled connection, same setting"
    failed = [e for e in logs if e["event"] == "database_diagnostics_section_failed"]
    assert [(e["section"], e["sqlstate"]) for e in failed] == [("tables", "57014")]
    assert "SELECT" not in repr(logs), "the driver's message quotes the statement"


async def test_query_text_addresses_and_names_never_leave(
    engine: Engine,
    table: str,
    stranger_role: Role,
    open_session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from main import app

    monkeypatch.setattr(service, "LONG_TRANSACTION_SECONDS", 1)
    monkeypatch.setattr(service, "STATEMENT_TIMEOUT_MS", 300)
    marker = f"am10marker{secrets.token_hex(6)}"
    app_name = f"am10app{secrets.token_hex(6)}"
    other_db = f"am10_other_{secrets.token_hex(4)}"
    _admin(engine, f"CREATE DATABASE {other_db}")
    elsewhere = holder = None
    try:
        elsewhere = open_session(_url(database=other_db), app_name=app_name)
        _hold_transaction(elsewhere, marker)
        holder = open_session(
            _url(username=stranger_role.name, password=stranger_role.password),
            app_name=app_name,
        )
        _hold_transaction(holder, marker)
        locker = open_session(app_name=app_name)
        locker.conn.execute(text(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
        time.sleep(1.2)

        from core.db import _ensure_state

        async with _ensure_state(app)() as session:
            admin_user = await make_user(session, is_superuser=True)
        token = create_access_token(subject=str(admin_user.id), role="super_admin")
        holder_pid = holder.pid
        with engine.connect() as conn:
            client_addr = conn.execute(
                text("SELECT host(client_addr) FROM pg_stat_activity WHERE pid = :pid"),
                {"pid": holder_pid},
            ).scalar_one()
        transport = ASGITransport(app=app, raise_app_exceptions=False)
        with capture_logs() as logs:
            async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
                response = await ac.get(
                    "/v1/admin/database", headers={"Authorization": f"Bearer {token}"}
                )
    finally:
        for opened in (elsewhere, holder):
            if opened is not None:
                opened.conn.close()
        _admin(engine, f"DROP DATABASE {other_db} WITH (FORCE)")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["tables"] is None, "the failing path must run for the log check"
    assert holder.pid in [i["pid"] for i in body["long_transactions"]["items"]]
    url = _url()
    assert client_addr, "a TCP connection has an address to leak"
    everything = json.dumps(body) + repr(logs) + caplog.text
    for secret in (
        marker,
        app_name,
        other_db,
        stranger_role.name,
        str(url.password) + "@",
        f"{url.host}:{url.port}",
        client_addr,
        "client_addr",
    ):
        assert secret not in everything, secret
    assert str(url.username) not in json.dumps(body), "the portal's account name"
    assert set(body["long_transactions"]["items"][0]) == {
        "pid",
        "state",
        "transaction_seconds",
        "statement_seconds",
        "wait_type",
        "portal_account",
    }


# ---------------------------------------------------------------------------
# One connection and one time limit for the request
# ---------------------------------------------------------------------------


def _single_connection_engine(**kwargs):
    return create_async_engine(
        _url().set(drivername="postgresql+asyncpg"),
        pool_size=1,
        max_overflow=0,
        **kwargs,
    )


async def _timed_diagnosis(eng):
    started = time.monotonic()
    async with async_sessionmaker(eng, class_=AsyncSession)() as session:
        out = await service.get_database_diagnostics(session)
    return out, time.monotonic() - started


def _sections(out):
    return (out.connections, out.long_transactions, out.lock_waits, out.tables)


async def test_a_full_pool_is_waited_for_once() -> None:
    eng = _single_connection_engine(pool_timeout=1)
    try:
        async with eng.connect():
            with capture_logs() as logs:
                out, elapsed = await _timed_diagnosis(eng)
    finally:
        await eng.dispose()

    assert _sections(out) == (None, None, None, None)
    assert elapsed < 2, "four sections waiting in turn would take four seconds"
    assert [e["section"] for e in logs] == ["connection"]


async def test_the_request_limit_covers_the_wait_for_a_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(service, "REQUEST_LIMIT_SECONDS", 1.0)
    eng = _single_connection_engine(pool_timeout=30)
    try:
        async with eng.connect():
            out, elapsed = await _timed_diagnosis(eng)
        assert _sections(out) == (None, None, None, None)
        assert elapsed < 3
        # The abandoned wait did not cost the pool its connection.
        monkeypatch.setattr(service, "REQUEST_LIMIT_SECONDS", 10.0)
        out, _ = await _timed_diagnosis(eng)
        assert out.connections is not None
    finally:
        await eng.dispose()


async def test_slow_sections_share_one_time_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(service, "REQUEST_LIMIT_SECONDS", 1.0)
    monkeypatch.setattr(service, "_CONNECTIONS_SQL", text("SELECT pg_sleep(5)"))
    eng = _single_connection_engine()
    try:
        out, elapsed = await _timed_diagnosis(eng)
    finally:
        await eng.dispose()

    assert _sections(out) == (None, None, None, None)
    assert elapsed < 2, "the statement limit alone would allow 2.5 seconds"


async def test_a_lost_connection_fails_the_rest_without_another_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: list[str] = []

    async def _cut(reader):
        await reader.execute(text("SELECT pg_terminate_backend(pg_backend_pid())"))

    async def _later(reader):
        called.append("later")

    monkeypatch.setattr(service, "_long_transactions", _cut)
    monkeypatch.setattr(service, "_lock_waits", _later)
    monkeypatch.setattr(service, "_tables", _later)
    eng = _single_connection_engine()
    try:
        out, _ = await _timed_diagnosis(eng)
    finally:
        await eng.dispose()

    assert out.connections is not None
    assert (out.long_transactions, out.lock_waits, out.tables) == (None, None, None)
    assert called == []


# ---------------------------------------------------------------------------
# What is counted, and what cannot be known
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("narrow", [False, True], ids=["owner", "narrow"])
async def test_parallel_workers_are_left_out_only_when_they_can_be_told_apart(
    table: str, open_session, narrow_role: Role, narrow: bool
) -> None:
    observer = open_session()
    leader = open_session()
    for setting in (
        "max_parallel_workers_per_gather = 2",
        "parallel_setup_cost = 0",
        "parallel_tuple_cost = 0",
        "min_parallel_table_scan_size = 0",
        "parallel_leader_participation = off",
    ):
        leader.conn.execute(text(f"SET {setting}"))
    leader.conn.commit()
    thread = threading.Thread(
        target=lambda: leader.conn.execute(
            text(f"SELECT count(pg_sleep(0.0004)) FROM {table}")
        ),
        daemon=True,
    )
    thread.start()
    try:
        await asyncio.sleep(1.5)
        row = observer.conn.execute(
            text(
                "SELECT count(*) FILTER (WHERE backend_type = 'client backend'), "
                "count(*) FILTER (WHERE leader_pid = :leader "
                "                 AND backend_type = 'parallel worker') "
                "FROM pg_stat_activity WHERE datname = current_database()"
            ),
            {"leader": leader.pid},
        ).one()
        observer.conn.rollback()
        clients, workers = row
        out = await _diagnose(narrow_role if narrow else None)
    finally:
        thread.join(timeout=30)

    assert workers >= 1, "no parallel worker was running, so nothing was tested"
    assert out.connections is not None
    # The request's own connection is the one client the observer did not see.
    expected = clients + 1 + (workers if narrow else 0)
    assert out.connections.this_database == expected


async def test_reserved_slots_add_the_two_settings() -> None:
    row = SimpleNamespace(
        running=0, idle=0, idle_tx=0, hidden=0, this_database=1, other_databases=0,
        max_connections=100, superuser_reserved=3, role_reserved=5, tracking=True,
    )

    class _Reader:
        async def execute(self, statement):
            return SimpleNamespace(one=lambda: row)

    assert (await service._connections(_Reader())).reserved == 8
    row.role_reserved = None
    assert (await service._connections(_Reader())).reserved == 3


async def test_tracking_off_with_nothing_open_is_still_not_an_empty_list() -> None:
    class _Reader:
        async def execute(self, statement, params=None):
            return SimpleNamespace(
                all=list, one=lambda: SimpleNamespace(hidden=0, tracking=False)
            )

    out = await service._long_transactions(_Reader())

    assert out.items is None


def test_the_three_session_statements_count_the_same_sessions() -> None:
    predicate = (
        "a.usesysid IS NOT NULL AND a.datname IS NOT NULL AND a.leader_pid IS NULL "
        "AND coalesce(a.backend_type, 'client backend') = 'client backend'"
    )
    for statement in (service._CONNECTIONS_SQL, service._LONG_SQL, service._HIDDEN_OPEN_SQL):
        assert predicate in " ".join(statement.text.split()), statement.text


async def test_a_lock_without_a_transaction_is_not_a_hidden_transaction(
    open_session, narrow_role: Role
) -> None:
    before = await _diagnose(narrow_role)
    holder = open_session()
    holder.conn.execute(text("SELECT pg_advisory_lock(7310, 1)"))
    holder.conn.commit()

    out = await _diagnose(narrow_role)

    assert before.long_transactions is not None and out.long_transactions is not None
    assert (
        out.long_transactions.hidden_open_transactions
        == before.long_transactions.hidden_open_transactions
    )


async def test_tracking_off_is_told_apart_from_another_account(
    open_session, short_threshold: int
) -> None:
    holder = open_session()
    holder.conn.execute(text("SET track_activities = off"))
    holder.conn.commit()
    _hold_transaction(holder)
    time.sleep(1.2)
    eng = create_async_engine(
        _url().set(drivername="postgresql+asyncpg"),
        connect_args={"server_settings": {"track_activities": "off"}},
    )
    try:
        out, _ = await _timed_diagnosis(eng)
    finally:
        await eng.dispose()

    assert out.connections is not None and out.long_transactions is not None
    assert out.connections.activity_tracking is False
    assert out.connections.hidden >= 1
    assert out.long_transactions.activity_tracking is False
    assert out.long_transactions.items is None, "an empty list would read as healthy"
    assert out.long_transactions.hidden_open_transactions >= 1


async def test_a_transaction_begun_between_the_two_reads_is_not_hidden(
    open_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """pg_stat_activity is one snapshot per transaction and pg_locks is live."""
    busy = open_session()
    execute = service._Reader.execute
    begun: list[int] = []

    async def _begin_first(self, statement, params=None):
        if statement is service._HIDDEN_OPEN_SQL:
            busy.conn.execute(text("SELECT 1"))
            begun.append(busy.pid)
        return await execute(self, statement, params)

    monkeypatch.setattr(service._Reader, "execute", _begin_first)
    out = await _diagnose()

    assert begun
    assert out.long_transactions is not None
    assert out.long_transactions.hidden_open_transactions == 0
    assert out.long_transactions.items is not None


async def test_a_server_that_stops_answering_does_not_hold_the_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its own statement timeout never arrives then, so the client gives up."""
    url = _url()
    silent = asyncio.Event()
    tasks: list[asyncio.Task[None]] = []
    links: list[asyncio.StreamWriter] = []

    async def _pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while data := await reader.read(65536):
            if silent.is_set():
                await asyncio.Event().wait()
            writer.write(data)
            await writer.drain()
        writer.close()

    async def _serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_reader, up_writer = await asyncio.open_connection(url.host, url.port or 5432)
        links.extend((writer, up_writer))
        tasks.append(asyncio.create_task(_pump(reader, up_writer)))
        tasks.append(asyncio.create_task(_pump(up_reader, writer)))

    original = service._lock_waits

    async def _go_silent(reader: service._Reader):
        silent.set()
        return await original(reader)

    monkeypatch.setattr(service, "REQUEST_LIMIT_SECONDS", 1.0)
    monkeypatch.setattr(service, "_lock_waits", _go_silent)
    proxy = await asyncio.start_server(_serve, "127.0.0.1", 0)
    port = proxy.sockets[0].getsockname()[1]
    eng = create_async_engine(
        url.set(drivername="postgresql+asyncpg", host="127.0.0.1", port=port)
    )
    try:
        async with async_sessionmaker(eng, class_=AsyncSession)() as session:
            started = time.monotonic()
            # Not ``wait_for``: it would wait for the cancelled call as well.
            call = asyncio.create_task(service.get_database_diagnostics(session))
            await asyncio.wait({call}, timeout=5)
            took = time.monotonic() - started
            if not call.done():
                # Ending the proxied sockets lets the call and the session end.
                for link in links:
                    link.transport.abort()
                await asyncio.wait({call}, timeout=5)
                pytest.fail("the request was still waiting for a silent server")
            out = call.result()
        assert silent.is_set()
        assert took < 1 + service.SILENT_SERVER_GRACE_SECONDS + 1
        assert out.connections is not None and out.long_transactions is not None
        assert out.lock_waits is None and out.tables is None
        assert eng.pool.checkedout() == 0  # type: ignore[attr-defined]
    finally:
        for task in tasks:
            task.cancel()
        proxy.close()
        await eng.dispose()


async def test_a_table_never_analyzed_has_no_row_estimate(engine: Engine) -> None:
    name = f"am10_table_{secrets.token_hex(4)}"
    _admin(
        engine,
        f"CREATE TABLE {name} (id int, filler text) WITH (autovacuum_enabled = false)",
    )
    try:
        _admin(
            engine,
            f"INSERT INTO {name} SELECT g, repeat('x', 500) FROM generate_series(1, 30000) g",
        )
        with engine.connect() as conn:
            estimate = conn.execute(
                text("SELECT reltuples FROM pg_class WHERE relname = :name"), {"name": name}
            ).scalar_one()
        assert estimate == -1
        out = await _diagnose()
    finally:
        _admin(engine, f"DROP TABLE {name}")

    assert out.tables is not None
    row = next(t for t in out.tables.items if t.name == name)
    assert row.estimated_rows is None


async def test_temporary_tables_are_not_listed(open_session) -> None:
    owner = open_session()
    name = f"am10_temp_{secrets.token_hex(4)}"
    owner.conn.execute(text(f"CREATE TEMP TABLE {name} (filler text)"))
    owner.conn.execute(
        text(f"INSERT INTO {name} SELECT repeat('x', 500) FROM generate_series(1, 30000)")
    )
    owner.conn.commit()

    out = await _diagnose()

    assert out.tables is not None and out.tables.items
    assert not [t.name for t in out.tables.items if name in t.name]


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


async def test_super_admin_reads_every_section(client: AsyncClient) -> None:
    from core.db import _ensure_state
    from main import app

    async with _ensure_state(app)() as session:
        user = await make_user(session, is_superuser=True)
    token = create_access_token(subject=str(user.id), role="super_admin")

    response = await client.get(
        "/v1/admin/database", headers={"Authorization": f"Bearer {token}"}
    )

    assert response.status_code == 200, response.text
    body = response.json()
    for key in ("connections", "long_transactions", "lock_waits", "tables"):
        assert body[key] is not None, key
    assert body["read_at"]
