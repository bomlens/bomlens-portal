# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the database is doing right now, for ``GET /v1/admin/database``.

Read-only and limited to the current database. The page is opened when the
portal looks stuck, so each section runs in its own short transaction with its
own statement timeout: one section that cannot be read leaves the others.

A role without ``pg_read_all_stats`` sees another role's row in
``pg_stat_activity`` (pid, database, role id) but not its state or times.
``pg_locks`` is complete for every role, which is how an open transaction with
a hidden start is still counted (see ``audit_export_service``).

The queries select no query text, address, application name or role name, so
none can reach the response or a log line.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any, TypeVar

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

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

# A web request's transaction normally ends in well under a second. Scans and
# backups do their long work outside a transaction, so one still open after 30
# seconds is worth looking at and short bursts do not fill the list.
LONG_TRANSACTION_SECONDS = 30

# Per statement. Short, because the page must answer while the database is busy.
STATEMENT_TIMEOUT_MS = 2500

LIST_LIMIT = 20

# Client sessions, as far as any role can tell: they have a role and a database
# and are not a parallel worker. ``backend_type`` is hidden for other roles.
_CLIENT_SESSION = (
    "a.usesysid IS NOT NULL AND a.datname IS NOT NULL AND a.leader_pid IS NULL "
    "AND coalesce(a.backend_type, 'client backend') = 'client backend'"
)

_CONNECTIONS_SQL = text(
    "SELECT "  # noqa: S608
    " count(*) FILTER (WHERE here AND NOT self AND state = 'active') AS running, "
    " count(*) FILTER (WHERE here AND NOT self AND state = 'idle') AS idle, "
    " count(*) FILTER (WHERE here AND NOT self "
    "                  AND state LIKE 'idle in transaction%') AS idle_tx, "
    " count(*) FILTER (WHERE here AND NOT self "
    "                  AND coalesce(state, 'disabled') = 'disabled') AS hidden, "
    " count(*) FILTER (WHERE here) AS this_database, "
    " count(*) FILTER (WHERE NOT here) AS other_databases, "
    " current_setting('max_connections')::int AS max_connections, "
    " current_setting('superuser_reserved_connections')::int "
    "  + coalesce(current_setting('reserved_connections', true)::int, 0) AS reserved, "
    " current_setting('track_activities')::boolean AS tracking "
    "FROM (SELECT a.datname = current_database() AS here, "
    "             a.pid = pg_backend_pid() AS self, a.state "
    f"      FROM pg_stat_activity a WHERE {_CLIENT_SESSION}) s"
)

_LONG_SQL = text(
    "SELECT a.pid, a.state, "  # noqa: S608
    " extract(epoch FROM clock_timestamp() - a.xact_start)::bigint AS tx_seconds, "
    " CASE WHEN a.state = 'active' THEN "
    "  extract(epoch FROM clock_timestamp() - a.query_start)::bigint END AS stmt_seconds, "
    " a.wait_event_type AS wait_type, "
    " a.usesysid = (SELECT oid FROM pg_roles WHERE rolname = current_user) AS portal "
    "FROM pg_stat_activity a "
    f"WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() AND {_CLIENT_SESSION} "
    "AND a.xact_start < clock_timestamp() - make_interval(secs => :threshold) "
    "ORDER BY a.xact_start LIMIT :limit"
)

# Open transactions whose start is hidden: every open transaction holds its own
# virtual transaction id, and pg_locks shows that to any role.
_HIDDEN_OPEN_SQL = text(
    "SELECT count(*) FROM pg_stat_activity a "  # noqa: S608
    f"WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() AND {_CLIENT_SESSION} "
    "AND a.xact_start IS NULL "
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

_Section = TypeVar("_Section")


async def _connections(session: AsyncSession) -> DatabaseConnections:
    row = (await session.execute(_CONNECTIONS_SQL)).one()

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
        reserved=row.reserved,
        activity_tracking=row.tracking,
    )


async def _long_transactions(session: AsyncSession) -> DatabaseLongTransactions:
    rows = (
        await session.execute(
            _LONG_SQL, {"threshold": LONG_TRANSACTION_SECONDS, "limit": LIST_LIMIT}
        )
    ).all()
    hidden = (await session.execute(_HIDDEN_OPEN_SQL)).scalar_one()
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
    return DatabaseLongTransactions(
        threshold_seconds=LONG_TRANSACTION_SECONDS,
        items=None if hidden and not items else items,
        hidden_open_transactions=hidden,
    )


async def _lock_waits(session: AsyncSession) -> DatabaseLockWaits:
    rows = (await session.execute(_LOCK_WAITS_SQL, {"limit": LIST_LIMIT})).all()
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


async def _tables(session: AsyncSession) -> DatabaseTables:
    rows = (await session.execute(_TABLES_SQL, {"limit": LIST_LIMIT})).all()
    return DatabaseTables(
        items=[DatabaseTable.model_validate(dict(r._mapping)) for r in rows]
    )


async def _read(
    session: AsyncSession,
    name: str,
    query: Callable[[AsyncSession], Awaitable[_Section]],
) -> _Section | None:
    try:
        async with session.begin():
            # Local to this transaction, so the pooled connection goes back
            # without it.
            await session.execute(
                text("SELECT set_config('statement_timeout', :value, true)"),
                {"value": str(STATEMENT_TIMEOUT_MS)},
            )
            return await query(session)
    except Exception as exc:  # noqa: BLE001 - any failure costs one section only
        # The type and SQLSTATE only: the message can quote SQL or a DSN.
        orig: Any = getattr(exc, "orig", None)
        log.warning(
            "database_diagnostics_section_failed",
            section=name,
            error_type=type(exc).__name__,
            sqlstate=getattr(orig, "sqlstate", None),
        )
        return None


async def get_database_diagnostics(session: AsyncSession) -> DatabaseDiagnosticsOut:
    # The caller's session may hold the transaction that authenticated the
    # request; each section needs its own.
    await session.commit()
    return DatabaseDiagnosticsOut(
        read_at=datetime.now(UTC),
        connections=await _read(session, "connections", _connections),
        long_transactions=await _read(session, "long_transactions", _long_transactions),
        lock_waits=await _read(session, "lock_waits", _lock_waits),
        tables=await _read(session, "tables", _tables),
    )


__all__ = [
    "LIST_LIMIT",
    "LONG_TRANSACTION_SECONDS",
    "STATEMENT_TIMEOUT_MS",
    "get_database_diagnostics",
]
