# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the database is doing right now, for ``GET /v1/admin/database``.

Read-only and limited to the current database. The page is opened when the
portal looks stuck, so the request takes one connection and reads each section
in its own short transaction on it: one section that cannot be read leaves the
others, and a full pool is waited for once. The whole request has a time limit.

A role without ``pg_read_all_stats`` sees another role's row in
``pg_stat_activity`` (pid, database, role id) but not its state or times.
``pg_locks`` is complete for every role, which is how an open transaction with
a hidden start is still counted (see ``audit_export_service``).

The queries select no query text, address, application name or role name, so
none can reach the response or a log line.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import Any, TypeVar, cast

import structlog
from sqlalchemy import CursorResult, TextClause, text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession

from schemas.database_diagnostics import (
    DatabaseConnections,
    DatabaseDiagnosticsOut,
    DatabaseLockWait,
    DatabaseLockWaits,
    DatabaseLongTransaction,
    DatabaseLongTransactions,
    DatabaseTable,
    DatabaseTables,
)

log = structlog.get_logger("admin.database")

# A web request's transaction normally ends in well under a second, so one still
# open after 30 seconds is worth looking at and short bursts do not fill the
# list. A backup (pg_dump), a restore or a migration holds its transaction for
# as long as it runs; the page and the guide say not to end those.
LONG_TRANSACTION_SECONDS = 30

# Per statement. Short, because the page must answer while the database is busy.
STATEMENT_TIMEOUT_MS = 2500

# For the whole request, waiting for a connection included. Each statement gets
# what is left of it, up to the limit above.
REQUEST_LIMIT_SECONDS = 10.0

# The server ends its own statements at the limit. If it no longer answers at
# all, the connection is dropped this much later. Dropped rather than cancelled:
# after a cancelled query asyncpg waits for the server without a limit.
SILENT_SERVER_GRACE_SECONDS = 0.5

LIST_LIMIT = 20

# The three statements over ``pg_stat_activity`` count client sessions the same
# way (a unit test compares them): a role and a database, and not a parallel
# worker. ``leader_pid`` and ``backend_type`` are hidden for another role's
# rows, so an account without ``pg_read_all_stats`` counts that role's parallel
# workers as sessions. Nothing else it can read tells them apart.

_CONNECTIONS_SQL = text(
    "SELECT "
    " count(*) FILTER (WHERE here AND NOT self AND state = 'active') AS running, "
    " count(*) FILTER (WHERE here AND NOT self AND state = 'idle') AS idle, "
    " count(*) FILTER (WHERE here AND NOT self "
    "                  AND state LIKE 'idle in transaction%') AS idle_tx, "
    " count(*) FILTER (WHERE here AND NOT self "
    "                  AND coalesce(state, 'disabled') = 'disabled') AS hidden, "
    " count(*) FILTER (WHERE here) AS this_database, "
    " count(*) FILTER (WHERE NOT here) AS other_databases, "
    " current_setting('max_connections')::int AS max_connections, "
    " current_setting('superuser_reserved_connections')::int AS superuser_reserved, "
    " current_setting('reserved_connections', true)::int AS role_reserved, "
    " current_setting('track_activities')::boolean AS tracking "
    "FROM (SELECT a.datname = current_database() AS here, "
    "             a.pid = pg_backend_pid() AS self, a.state "
    "      FROM pg_stat_activity a "
    "      WHERE a.usesysid IS NOT NULL AND a.datname IS NOT NULL "
    "        AND a.leader_pid IS NULL "
    "        AND coalesce(a.backend_type, 'client backend') = 'client backend') s"
)

_LONG_SQL = text(
    "SELECT a.pid, a.state, "
    " extract(epoch FROM clock_timestamp() - a.xact_start)::bigint AS tx_seconds, "
    " CASE WHEN a.state = 'active' THEN "
    "  extract(epoch FROM clock_timestamp() - a.query_start)::bigint END AS stmt_seconds, "
    " a.wait_event_type AS wait_type, "
    " a.usesysid = (SELECT oid FROM pg_roles WHERE rolname = current_user) AS portal "
    "FROM pg_stat_activity a "
    "WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() "
    "AND a.usesysid IS NOT NULL AND a.datname IS NOT NULL "
    "        AND a.leader_pid IS NULL "
    "        AND coalesce(a.backend_type, 'client backend') = 'client backend' "
    "AND a.xact_start < clock_timestamp() - make_interval(secs => :threshold) "
    "ORDER BY a.xact_start LIMIT :limit"
)

# Open transactions whose start is hidden: every open transaction holds its own
# virtual transaction id, and pg_locks shows that to any role. The lock type and
# mode matter: a session can hold other granted locks with no transaction open,
# a session-level advisory lock for one. The state must be hidden too:
# pg_stat_activity is one snapshot per transaction and pg_locks is live, so a
# session that was idle in the snapshot can hold a lock by now.
_HIDDEN_OPEN_SQL = text(
    "SELECT count(*) AS hidden, "
    " current_setting('track_activities')::boolean AS tracking "
    "FROM pg_stat_activity a "
    "WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() "
    "AND a.usesysid IS NOT NULL AND a.datname IS NOT NULL "
    "        AND a.leader_pid IS NULL "
    "        AND coalesce(a.backend_type, 'client backend') = 'client backend' "
    "AND a.xact_start IS NULL AND coalesce(a.state, 'disabled') = 'disabled' "
    "AND EXISTS (SELECT 1 FROM pg_locks l WHERE l.pid = a.pid AND l.granted "
    "            AND l.locktype = 'virtualxid' AND l.mode = 'ExclusiveLock')"
)

# pg_blocking_pids briefly holds every lock manager partition, so it is called
# only for sessions that are waiting, and for at most LIST_LIMIT of them.
# A wait for a row shows as a wait on a transaction id; the waiter then holds a
# tuple lock naming the table.
_LOCK_WAITS_SQL = text(
    "WITH waiting AS MATERIALIZED ("
    " SELECT l.pid, l.locktype, l.mode, l.waitstart, "
    "  coalesce(l.relation, (SELECT t.relation FROM pg_locks t "
    "    WHERE t.pid = l.pid AND t.locktype = 'tuple' LIMIT 1)) AS relation "
    " FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid "
    " WHERE NOT l.granted AND a.datname = current_database() "
    "  AND l.pid <> pg_backend_pid() "
    " ORDER BY l.waitstart NULLS LAST, l.pid LIMIT :limit"
    ") "
    "SELECT w.pid AS waiting_pid, b.pid AS blocking_pid, "
    " CASE WHEN n.nspname = 'public' THEN c.relname "
    "      ELSE n.nspname || '.' || c.relname END AS table_name, "
    " w.locktype, w.mode, "
    " extract(epoch FROM clock_timestamp() - w.waitstart)::bigint AS waited "
    "FROM waiting w "
    "CROSS JOIN LATERAL ("
    " SELECT DISTINCT unnest(pg_blocking_pids(w.pid)) AS pid) b "
    "LEFT JOIN pg_class c ON c.oid = w.relation "
    "LEFT JOIN pg_namespace n ON n.oid = c.relnamespace "
    "ORDER BY w.waitstart NULLS LAST, w.pid, b.pid LIMIT :limit"
)

_TABLES_SQL = text(
    "SELECT CASE WHEN n.nspname = 'public' THEN c.relname "
    "            ELSE n.nspname || '.' || c.relname END AS name, "
    " coalesce(pg_total_relation_size(c.oid), 0) AS total_bytes, "
    " coalesce(pg_indexes_size(c.oid), 0) AS index_bytes, "
    " CASE WHEN c.reltuples >= 0 THEN c.reltuples::bigint END AS estimated_rows, "
    " s.n_dead_tup AS dead_rows, s.last_autovacuum, "
    " greatest(s.last_analyze, s.last_autoanalyze) AS last_analyze "
    "FROM pg_class c "
    "JOIN pg_namespace n ON n.oid = c.relnamespace "
    "LEFT JOIN pg_stat_all_tables s ON s.relid = c.oid "
    "WHERE c.relkind IN ('r', 'm') AND c.relpersistence <> 't' "
    " AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') "
    "ORDER BY total_bytes DESC, name LIMIT :limit"
)

_SET_TIMEOUT_SQL = text("SELECT set_config('statement_timeout', :value, true)")

_Section = TypeVar("_Section")


class _Reader:
    """Runs statements on the request's one connection, within its time limit."""

    def __init__(self, conn: AsyncConnection, deadline: float) -> None:
        self.conn = conn
        self.deadline = deadline

    async def execute(
        self, statement: TextClause, params: Mapping[str, Any] | None = None
    ) -> CursorResult[Any]:
        left_ms = int((self.deadline - asyncio.get_running_loop().time()) * 1000)
        if left_ms <= 0:
            raise TimeoutError
        # Local to the transaction, so the pooled connection goes back without it.
        await self.conn.execute(
            _SET_TIMEOUT_SQL, {"value": str(min(STATEMENT_TIMEOUT_MS, left_ms))}
        )
        return await self.conn.execute(statement, params)


async def _connections(reader: _Reader) -> DatabaseConnections:
    row = (await reader.execute(_CONNECTIONS_SQL)).one()

    def seen(count: int) -> int | None:
        # A zero next to hidden sessions is not knowledge of zero.
        return None if count == 0 and row.hidden else count

    return DatabaseConnections(
        running=seen(row.running),
        idle=seen(row.idle),
        idle_in_transaction=seen(row.idle_tx),
        hidden=row.hidden,
        this_database=row.this_database,
        other_databases=row.other_databases,
        max_connections=row.max_connections,
        # ``reserved_connections`` does not exist before PostgreSQL 16.
        reserved=row.superuser_reserved + (row.role_reserved or 0),
        activity_tracking=row.tracking,
    )


async def _long_transactions(reader: _Reader) -> DatabaseLongTransactions:
    rows = (
        await reader.execute(
            _LONG_SQL, {"threshold": LONG_TRANSACTION_SECONDS, "limit": LIST_LIMIT}
        )
    ).all()
    opened = (await reader.execute(_HIDDEN_OPEN_SQL)).one()
    items = [
        DatabaseLongTransaction(
            pid=r.pid,
            state=r.state,
            transaction_seconds=r.tx_seconds,
            statement_seconds=r.stmt_seconds,
            wait_type=r.wait_type,
            portal_account=r.portal,
        )
        for r in rows
    ]
    # With tracking off no start time is recorded, so an empty list says nothing.
    unknown = not opened.tracking or (opened.hidden > 0 and not items)
    return DatabaseLongTransactions(
        threshold_seconds=LONG_TRANSACTION_SECONDS,
        items=None if unknown else items,
        hidden_open_transactions=opened.hidden,
        activity_tracking=opened.tracking,
    )


async def _lock_waits(reader: _Reader) -> DatabaseLockWaits:
    rows = (await reader.execute(_LOCK_WAITS_SQL, {"limit": LIST_LIMIT})).all()
    return DatabaseLockWaits(
        items=[
            DatabaseLockWait(
                waiting_pid=r.waiting_pid,
                blocking_pid=r.blocking_pid,
                table=r.table_name,
                lock_type=r.locktype,
                lock_mode=r.mode,
                waited_seconds=r.waited,
            )
            for r in rows
        ]
    )


async def _tables(reader: _Reader) -> DatabaseTables:
    rows = (await reader.execute(_TABLES_SQL, {"limit": LIST_LIMIT})).all()
    return DatabaseTables(
        items=[DatabaseTable.model_validate(dict(r._mapping)) for r in rows]
    )


def _log_failure(section: str, exc: Exception) -> None:
    # The type and SQLSTATE only: the message can quote SQL or a DSN.
    orig: Any = getattr(exc, "orig", None)
    log.warning(
        "database_diagnostics_section_failed",
        section=section,
        error_type=type(exc).__name__,
        sqlstate=getattr(orig, "sqlstate", None),
    )


async def _read(
    reader: _Reader,
    name: str,
    query: Callable[[_Reader], Awaitable[_Section]],
) -> _Section | None:
    # A connection lost by an earlier section would be replaced on next use,
    # which means waiting for the pool again. Fail at once instead.
    if reader.conn.invalidated:
        log.warning("database_diagnostics_section_skipped", section=name)
        return None
    try:
        async with reader.conn.begin():
            return await query(reader)
    except Exception as exc:  # noqa: BLE001 - any failure costs one section only
        _log_failure(name, exc)
        return None


async def _dropper(conn: AsyncConnection) -> Callable[[], None]:
    """``asyncpg.Connection.terminate``: ends the socket without the server."""
    raw: Any = (await conn.get_raw_connection()).driver_connection
    return cast(Callable[[], None], raw.terminate)


async def get_database_diagnostics(session: AsyncSession) -> DatabaseDiagnosticsOut:
    # The caller's session may hold the transaction that authenticated the
    # request; give its connection back before taking one.
    await session.commit()
    deadline = asyncio.get_running_loop().time() + REQUEST_LIMIT_SECONDS
    try:
        async with asyncio.timeout_at(deadline):
            conn = await cast(AsyncEngine, session.bind).connect()
    except Exception as exc:  # noqa: BLE001 - the page still answers
        _log_failure("connection", exc)
        return DatabaseDiagnosticsOut(
            read_at=datetime.now(UTC),
            connections=None,
            long_transactions=None,
            lock_waits=None,
            tables=None,
        )
    drop: asyncio.TimerHandle | None = None
    try:
        # Fails whatever waits on the connection, closing it below included,
        # unless the request itself was cancelled.
        drop = asyncio.get_running_loop().call_at(
            deadline + SILENT_SERVER_GRACE_SECONDS, await _dropper(conn)
        )
        reader = _Reader(conn, deadline)
        return DatabaseDiagnosticsOut(
            read_at=datetime.now(UTC),
            connections=await _read(reader, "connections", _connections),
            long_transactions=await _read(reader, "long_transactions", _long_transactions),
            lock_waits=await _read(reader, "lock_waits", _lock_waits),
            tables=await _read(reader, "tables", _tables),
        )
    finally:
        try:
            await conn.close()
        except Exception as exc:  # noqa: BLE001 - the answer is already read
            _log_failure("close", exc)
        finally:
            if drop is not None:
                drop.cancel()


__all__ = [
    "LIST_LIMIT",
    "LONG_TRANSACTION_SECONDS",
    "REQUEST_LIMIT_SECONDS",
    "STATEMENT_TIMEOUT_MS",
    "get_database_diagnostics",
]
