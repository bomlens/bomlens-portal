"""
Integration test for the L1 PostgreSQL role-separation contract
(Marathon bundle 8). Connects as the runtime ``trustedoss_app`` role
(created on the fly with a per-test password) and verifies the
privilege model:

  - INSERT on audit_logs            → ALLOWED.
  - SELECT on audit_logs            → ALLOWED.
  - UPDATE on audit_logs            → permission denied.
  - DELETE on audit_logs            → permission denied.
  - TRUNCATE on audit_logs          → permission denied.
  - DDL on any table                → permission denied (e.g. CREATE TABLE).

The test is the structural guarantee that even an attacker who acquires
the runtime role's credentials cannot tamper with the audit trail. The
0012 immutable trigger is the row-level guarantee; this is the
catalog-level one.

The test creates and drops the role itself, so it is hermetic — no
test fixture pollution. It runs as the migration-owning role to
provision the runtime role + grants.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import AsyncIterator

import asyncpg
import pytest

from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _parse_owner_dsn() -> dict[str, str]:
    """Parse the owner DATABASE_URL into asyncpg connect kwargs."""
    from urllib.parse import unquote, urlparse

    raw = os.getenv("DATABASE_URL", "")
    if "+" in raw.split("://", 1)[0]:
        scheme, rest = raw.split("://", 1)
        raw = f"{scheme.split('+', 1)[0]}://{rest}"
    parsed = urlparse(raw)
    return {
        "host": parsed.hostname or "localhost",
        "port": str(parsed.port or 5432),
        "user": unquote(parsed.username or "trustedoss"),
        "password": unquote(parsed.password or ""),
        "database": parsed.path.lstrip("/") or "trustedoss",
    }


@pytest.fixture
async def app_role() -> AsyncIterator[tuple[asyncpg.Connection, str]]:
    """Provision the ``trustedoss_app`` role for the test, yield
    ``(connection, role_name)``, then drop the role.

    Returns the role name explicitly (not via ``connection._params``)
    so a future asyncpg internal rename cannot silently neutralize
    the privilege assertions (security review, high severity).
    """
    owner = _parse_owner_dsn()
    role_name = f"trustedoss_app_test_{secrets.token_hex(4)}"
    password = secrets.token_hex(16)

    owner_conn = await asyncpg.connect(
        host=owner["host"],
        port=int(owner["port"]),
        user=owner["user"],
        password=owner["password"],
        database=owner["database"],
    )
    try:
        await owner_conn.execute(
            f"CREATE ROLE {role_name} WITH LOGIN PASSWORD '{password}'"
        )
        # Mirror migration 0014's grants for the test role (the
        # migration grants to the literal "trustedoss_app"; we use a
        # randomized name to avoid colliding with any real role on
        # this DB).
        await owner_conn.execute(f"GRANT USAGE ON SCHEMA public TO {role_name}")
        await owner_conn.execute(
            f"GRANT SELECT, INSERT, UPDATE, DELETE "
            f"ON ALL TABLES IN SCHEMA public TO {role_name}"
        )
        await owner_conn.execute(
            f"REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM {role_name}"
        )
        await owner_conn.execute(
            f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role_name}"
        )
    finally:
        await owner_conn.close()

    app_conn = await asyncpg.connect(
        host=owner["host"],
        port=int(owner["port"]),
        user=role_name,
        password=password,
        database=owner["database"],
    )
    try:
        yield app_conn, role_name
    finally:
        await app_conn.close()
        cleanup_conn = await asyncpg.connect(
            host=owner["host"],
            port=int(owner["port"]),
            user=owner["user"],
            password=owner["password"],
            database=owner["database"],
        )
        try:
            await cleanup_conn.execute(
                f"REASSIGN OWNED BY {role_name} TO {owner['user']}"
            )
            await cleanup_conn.execute(f"DROP OWNED BY {role_name}")
            await cleanup_conn.execute(f"DROP ROLE {role_name}")
        finally:
            await cleanup_conn.close()


# ---------------------------------------------------------------------------
# Privilege contract
# ---------------------------------------------------------------------------


async def test_app_role_can_insert_into_audit_logs(
    app_role: tuple[asyncpg.Connection, str],
) -> None:
    """Append-only INSERT is the canonical happy path."""
    import uuid

    conn, _ = app_role
    await conn.execute(
        "INSERT INTO audit_logs (id, target_table, action, created_at) "
        "VALUES ($1, $2, $3, NOW())",
        uuid.uuid4(),
        "test_role_separation",
        "create",
    )
    row = await conn.fetchrow(
        "SELECT count(*) AS n FROM audit_logs WHERE target_table = $1",
        "test_role_separation",
    )
    assert row["n"] >= 1


async def test_the_diagnostics_export_can_be_recorded_as_the_app_role(
    app_role: tuple[asyncpg.Connection, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An install with separate roles writes this row with ``DATABASE_URL_APP``,
    over a connection of its own. Without the row no file is sent."""
    from types import SimpleNamespace
    from typing import Any, cast

    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from core.config import database_url
    from schemas.diagnostics import Diagnostics
    from services import bounded_reads, diagnostics_service
    from services.bounded_reads import bounded_write
    from tests._helpers import make_user

    conn, role_name = app_role

    def _as_the_role(*args: Any, connect_args: dict[str, Any], **kwargs: Any) -> Any:
        return create_async_engine(
            *args,
            connect_args={**connect_args, "server_settings": {"role": role_name}},
            **kwargs,
        )

    monkeypatch.setattr(bounded_reads, "create_async_engine", _as_the_role)
    asked: list[str] = []

    async def _who_writes(work: Any, *, seconds: float) -> None:
        async def _asked(session: Any) -> None:
            asked.append(await session.scalar(text("SELECT current_user")))
            await work(session)

        await bounded_write(_asked, seconds=seconds)

    monkeypatch.setattr(diagnostics_service, "bounded_write", _who_writes)
    engine = create_async_engine(database_url())
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            actor = (await make_user(session, is_superuser=True)).id
    finally:
        await engine.dispose()
    await diagnostics_service.record_export(
        cast(Diagnostics, SimpleNamespace(incomplete_sections=["disk"])), actor
    )
    assert asked == [role_name]
    rows = await conn.fetch(
        "SELECT actor_user_id FROM audit_logs"
        " WHERE action = 'diagnostics.exported' AND actor_user_id = $1",
        actor,
    )
    assert [row["actor_user_id"] for row in rows] == [actor]


async def test_the_operator_alert_check_runs_as_the_app_role(
    app_role: tuple[asyncpg.Connection, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """It locks, writes, changes and deletes its rows over a connection of its
    own, which is ``DATABASE_URL_APP`` on an install with separate roles."""
    import asyncio
    import uuid
    from datetime import UTC, datetime, timedelta
    from typing import Any

    import sqlalchemy as sa

    from services.operator_alert_readings import Checked
    from services.operator_alert_rules import Reading
    from tasks import operator_alert
    from tasks.notify import send_notification_task

    conn, role_name = app_role
    asked: list[str] = []
    readings = {"backup": Reading("bad")}

    def _as_the_role(url: str, **kwargs: Any) -> sa.Engine:
        engine = sa.create_engine(url, connect_args={"options": f"-c role={role_name}"}, **kwargs)

        @sa.event.listens_for(engine, "connect")
        def _who(connection: Any, _record: Any) -> None:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_user")
                asked.append(cursor.fetchone()[0])
            connection.rollback()

        return engine

    async def _read_all(_now: datetime) -> Checked:
        return Checked(dict(readings), frozenset(), None)

    monkeypatch.setattr(operator_alert, "create_engine", _as_the_role)
    monkeypatch.setattr(operator_alert, "read_all", _read_all)
    monkeypatch.setattr(
        send_notification_task, "apply_async", lambda *_a, **_k: None
    )

    async def _check() -> dict[str, Any]:
        # The task has an event loop of its own.
        result = await asyncio.to_thread(
            operator_alert.operator_alert_check_task.apply, task_id=uuid.uuid4().hex
        )
        assert result.successful(), result.traceback
        found: dict[str, Any] = result.result
        return found

    await conn.execute("DELETE FROM operator_alert_notices")
    await conn.execute("DELETE FROM operator_alert_states")
    await _check()
    await conn.execute(
        "UPDATE operator_alert_states SET bad_since = $1", datetime.now(UTC) - timedelta(hours=1)
    )
    assert (await _check())["sent"] == 1
    readings.clear()
    await conn.execute(
        "UPDATE operator_alert_notices SET created_at = $1", datetime.now(UTC) - timedelta(days=31)
    )
    await _check()
    assert asked == [role_name] * 3
    assert await conn.fetchval("SELECT count(*) FROM operator_alert_states") == 0
    assert await conn.fetchval("SELECT count(*) FROM operator_alert_notices") == 0


async def test_app_role_cannot_update_audit_logs(
    app_role: tuple[asyncpg.Connection, str],
) -> None:
    """UPDATE on audit_logs must fail with permission_denied (42501)."""
    conn, _ = app_role
    with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
        await conn.execute(
            "UPDATE audit_logs SET action = 'tampered' WHERE id IS NOT NULL"
        )


async def test_app_role_cannot_delete_audit_logs(
    app_role: tuple[asyncpg.Connection, str],
) -> None:
    """DELETE on audit_logs must fail with permission_denied."""
    conn, _ = app_role
    with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
        await conn.execute("DELETE FROM audit_logs WHERE id IS NOT NULL")


async def test_app_role_cannot_truncate_audit_logs(
    app_role: tuple[asyncpg.Connection, str],
) -> None:
    """TRUNCATE on audit_logs must fail with permission_denied — the
    privilege check is a hard gate ahead of the 0012 immutable trigger.
    """
    conn, _ = app_role
    with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
        await conn.execute("TRUNCATE TABLE audit_logs")


async def test_app_role_cannot_drop_audit_logs_trigger(
    app_role: tuple[asyncpg.Connection, str],
) -> None:
    """The bypass that L1 closes: the runtime role can't drop the
    immutable trigger because it doesn't own the table."""
    conn, _ = app_role
    with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
        await conn.execute(
            "DROP TRIGGER audit_logs_immutable_trigger ON audit_logs"
        )


async def test_app_role_can_dml_on_normal_table(
    app_role: tuple[asyncpg.Connection, str],
) -> None:
    """Non-audit tables (here: projects) keep full DML — the privilege
    revocation is scoped exactly to audit_logs."""
    conn, role_name = app_role
    has_update = await conn.fetchval(
        "SELECT has_table_privilege($1, 'projects', 'UPDATE')",
        role_name,
    )
    assert has_update is True
    has_delete = await conn.fetchval(
        "SELECT has_table_privilege($1, 'projects', 'DELETE')",
        role_name,
    )
    assert has_delete is True


async def test_app_role_cannot_create_table(
    app_role: tuple[asyncpg.Connection, str],
) -> None:
    """DDL on the public schema must be denied on PG 15+ (where the
    implicit GRANT CREATE ON SCHEMA public TO PUBLIC was removed).

    On PG < 15 the implicit grant is still in place; we skip with a
    clear marker so the gap is visible. Compose pins postgres:17.2,
    so production deployments always exercise the deny path.
    """
    conn, _ = app_role
    pg_version = await conn.fetchval(
        "SELECT setting::int FROM pg_settings WHERE name = 'server_version_num'"
    )
    if pg_version < 150000:
        pytest.skip(
            f"PG {pg_version} ships GRANT CREATE ON SCHEMA public TO PUBLIC — "
            "explicit REVOKE CREATE recommended (hardening follow-up)"
        )

    test_table = f"role_sep_check_{secrets.token_hex(4)}"
    with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
        await conn.execute(f"CREATE TABLE {test_table} (id INT)")


async def test_the_sign_in_failure_counts_are_kept_as_the_app_role(
    app_role: tuple[asyncpg.Connection, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Saving adds, changes and deletes rows and locks accounts, over a
    connection of its own as ``DATABASE_URL_APP``. The report and the daily
    retention use that role as well."""
    import uuid
    from datetime import UTC, datetime, timedelta
    from typing import Any

    import sqlalchemy as sa
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    from sqlalchemy.orm import Session

    from core.config import database_url, database_url_sync
    from core.sign_in_failures import SignInFailures, hour_of
    from services import bounded_reads
    from services.sign_in_failure_report import read_sign_in_failures
    from services.sign_in_failure_store import FailureSaver, delete_old

    conn, role_name = app_role
    await conn.execute("DELETE FROM sign_in_failure_counts")
    email = f"role-{uuid.uuid4().hex}@example.com"
    user_id = await conn.fetchval(
        "INSERT INTO users (email, hashed_password) VALUES ($1, 'x') RETURNING id", email
    )
    engines: list[Any] = []

    def _as_the_role(*args: Any, connect_args: dict[str, Any], **kwargs: Any) -> Any:
        engine = create_async_engine(
            *args,
            connect_args={**connect_args, "server_settings": {"role": role_name}},
            **kwargs,
        )
        engines.append(engine)
        return engine

    monkeypatch.setattr(bounded_reads, "create_async_engine", _as_the_role)
    now = datetime.now(UTC)
    failures = SignInFailures()
    # An hour that ended, with one address more than it keeps.
    for i in range(501):
        failures.note(
            "wrong_password",
            address=f"10.0.{i // 250}.{i % 250}",
            email=email,
            at=now - timedelta(hours=1),
        )
    saver = FailureSaver(failures)
    assert await saver.save_now()
    failures.note("wrong_password", address="203.0.113.7", email=email, at=now)
    assert await saver.save_now()
    assert engines

    engine = _as_the_role(database_url(), connect_args={})
    async with AsyncSession(engine) as session:
        report = await read_sign_in_failures(session, days=2)
        assert await session.scalar(sa.text("SELECT current_user")) == role_name
    await engine.dispose()
    assert (report.totals.total, report.address_count) == (502, 501)
    assert [(a.user_id, a.total) for a in report.accounts] == [(user_id, 502)]

    sync = sa.create_engine(
        database_url_sync(), connect_args={"options": f"-c role={role_name}"}
    )
    with Session(sync) as session_sync:
        assert delete_old(session_sync, hour_of(now) + timedelta(days=90)) == 502
    sync.dispose()
    await conn.execute("DELETE FROM sign_in_failure_counts")
