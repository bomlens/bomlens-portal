# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A restore from the admin screen that fails says so and changes nothing.

Runs the real task with real ``pg_dump`` and ``psql`` against a database of
its own, so what is asserted is what PostgreSQL holds afterwards.
"""

from __future__ import annotations

import gzip
import json
import os
import subprocess
import sys
import tarfile
import textwrap
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa

from core.config import database_url
from tests._db_required import require_database_url
from tests.integration.test_backup_task_round_trip import (
    _require_pg_client,
    _scope_factory,
    _SessionAccumulator,
)

pytestmark = pytest.mark.integration

_NAME = "manual-20260509T120000Z"


class _Install:
    """One database, one workspace and one backup of the two."""

    def __init__(self, url: sa.URL, workspace: Path, backup: Path) -> None:
        self.url = url
        self.workspace = workspace
        self.backup = backup
        self.audit = _SessionAccumulator()

    def sql(self, statement: str) -> list[Any]:
        engine = sa.create_engine(self.url)
        try:
            with engine.begin() as conn:
                result = conn.execute(sa.text(statement))
                return list(result.scalars()) if result.returns_rows else []
        finally:
            engine.dispose()

    def notes(self) -> list[str]:
        return self.sql("SELECT note FROM restore_probe ORDER BY note")

    def edit_dump(self, change: Callable[[str], str], *, checksums: bool = True) -> None:
        dump = self.backup / "postgres.sql.gz"
        text = gzip.decompress(dump.read_bytes()).decode()
        dump.write_bytes(gzip.compress(change(text).encode()))
        self.write_manifest(checksums=checksums)

    def write_manifest(self, *, checksums: bool = True) -> None:
        from tasks.backup import _sha256_file

        manifest: dict[str, Any] = {"alembic_head": "0001", "has_workspace": True}
        if checksums:
            manifest["checksums"] = {
                name: _sha256_file(self.backup / name)
                for name in ("postgres.sql.gz", "workspace.tar.gz")
            }
        (self.backup / "manifest.json").write_text(json.dumps(manifest))

    def restore(self) -> None:
        from tasks import backup as task_module

        task_module.restore_backup_task.run(name=_NAME, actor_user_id=str(uuid.uuid4()))

    def assert_failed_and_unchanged(self, reason: str) -> None:
        from tasks.backup import RestoreTaskError

        with pytest.raises(RestoreTaskError, match=reason):
            self.restore()
        (entry,) = self.audit.all_added
        assert entry.action == "backup.restore_failed"
        assert entry.diff["stage"] == "psql_restore"
        assert self.notes() == ["after-backup", "from-backup"]
        assert (self.workspace / "marker").read_text() == "after-backup"


@pytest.fixture
def install(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[_Install]:
    require_database_url()
    _require_pg_client()
    from tasks import backup as task_module

    base = sa.engine.make_url(database_url()).set(drivername="postgresql+psycopg2")
    name = f"restore_probe_{uuid.uuid4().hex[:8]}"
    admin = sa.create_engine(base, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    url = base.set(database=name)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    backup = tmp_path / "backups" / _NAME
    backup.mkdir(parents=True)
    monkeypatch.setenv("BACKUPS_ROOT", str(backup.parent))
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(workspace))
    monkeypatch.setenv("DATABASE_URL", url.render_as_string(hide_password=False))

    made = _Install(url, workspace, backup)
    monkeypatch.setattr(task_module, "sync_session_scope", _scope_factory(made.audit))
    try:
        made.sql("CREATE TABLE restore_probe (note text PRIMARY KEY)")
        made.sql("INSERT INTO restore_probe VALUES ('from-backup')")
        (workspace / "marker").write_text("from-backup")
        task_module._run_pg_dump(backup / "postgres.sql.gz")
        assert task_module._create_workspace_archive(backup / "workspace.tar.gz")
        made.write_manifest()
        made.sql("INSERT INTO restore_probe VALUES ('after-backup')")
        (workspace / "marker").write_text("after-backup")
        yield made
    finally:
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def test_a_backup_from_a_newer_schema_is_refused(install: _Install) -> None:
    from tasks.backup import RestoreTaskError

    manifest = json.loads((install.backup / "manifest.json").read_text())
    manifest |= {"alembic_head": "9999", "portal_version": "99.0.0"}
    (install.backup / "manifest.json").write_text(json.dumps(manifest))

    with pytest.raises(RestoreTaskError, match=r"schema 9999 \(release 99\.0\.0\)"):
        install.restore()
    (entry,) = install.audit.all_added
    assert entry.action == "backup.restore_failed"
    assert entry.diff["error"] == "schema_newer"
    assert install.notes() == ["after-backup", "from-backup"]
    assert (install.workspace / "marker").read_text() == "after-backup"


def test_a_manifest_with_an_invalid_schema_is_refused(install: _Install) -> None:
    from tasks.backup import RestoreTaskError

    manifest = json.loads((install.backup / "manifest.json").read_text())
    (install.backup / "manifest.json").write_text(json.dumps(manifest | {"alembic_head": 9999}))

    with pytest.raises(RestoreTaskError, match="invalid alembic_head"):
        install.restore()
    (entry,) = install.audit.all_added
    assert entry.diff["error"] == "manifest_invalid"
    assert install.notes() == ["after-backup", "from-backup"]


def test_a_whole_dump_restores_the_database_and_the_workspace(install: _Install) -> None:
    install.restore()
    assert install.notes() == ["from-backup"]
    assert (install.workspace / "marker").read_text() == "from-backup"
    assert [entry.action for entry in install.audit.all_added] == ["backup.restored"]


def test_a_backup_and_its_restore_sign_in_with_characters_that_are_not_encoded(
    install: _Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tasks import backup as task_module

    role, password = f"probe_{uuid.uuid4().hex[:8]}", "p/w#x?y"
    install.sql(f"CREATE ROLE {role} LOGIN PASSWORD '{password}'")
    try:
        install.sql(f"GRANT CREATE, USAGE ON SCHEMA public TO {role}")
        install.sql(f"ALTER TABLE restore_probe OWNER TO {role}")
        at = f"{install.url.host}:{install.url.port}/{install.url.database}"
        monkeypatch.setenv("DATABASE_URL", f"postgresql+asyncpg://{role}:{password}@{at}")

        taken = task_module.run_backup_task.run(kind="manual", actor_user_id=None)
        install.sql("INSERT INTO restore_probe VALUES ('later')")
        assert install.notes() == ["after-backup", "from-backup", "later"]
        task_module.restore_backup_task.run(name=taken["name"], actor_user_id=str(uuid.uuid4()))

        assert install.notes() == ["after-backup", "from-backup"]
        assert [entry.action for entry in install.audit.all_added] == [
            "backup.completed",
            "backup.restored",
        ]
    finally:
        install.sql(f"DROP OWNED BY {role}")
        install.sql(f"DROP ROLE {role}")


def test_the_key_newer_pg_dump_writes_last_is_accepted(tmp_path: Path) -> None:
    from tasks.backup import RestoreTaskError, _require_whole_dump

    block = b"--\n-- PostgreSQL database dump complete\n--\n\n"
    dump = tmp_path / "postgres.sql.gz"
    dump.write_bytes(gzip.compress(b"SELECT 1;\n" + block + b"\\unrestrict aB3\n\n"))
    _require_whole_dump(dump)
    dump.write_bytes(gzip.compress(b"SELECT 1;\n" + block + b"SELECT 2;\n"))
    with pytest.raises(RestoreTaskError, match="closing block"):
        _require_whole_dump(dump)


def test_a_dump_with_an_error_part_way_is_a_failed_restore(install: _Install) -> None:
    def _break(sql: str) -> str:
        cut = sql.index("CREATE TABLE public.restore_probe")
        assert "DROP TABLE IF EXISTS public.restore_probe" in sql[:cut]
        return sql[:cut] + "CREATE TABLE broken (,);\n" + sql[cut:]

    install.edit_dump(_break)
    install.assert_failed_and_unchanged("syntax error")


@pytest.mark.parametrize("checksums", [True, False], ids=["checksummed", "no-checksums"])
def test_a_dump_cut_at_a_line_boundary_is_a_failed_restore(
    install: _Install, checksums: bool
) -> None:
    """psql would end the COPY at the cut and commit the rows before it."""

    def _cut(sql: str) -> str:
        row = "\nfrom-backup\n"
        return sql[: sql.index(row, sql.index("COPY public.restore_probe")) + len(row)]

    install.edit_dump(_cut, checksums=checksums)
    install.assert_failed_and_unchanged("cut short")


def test_a_damaged_file_is_a_failed_restore(install: _Install) -> None:
    dump = install.backup / "postgres.sql.gz"
    dump.write_bytes(dump.read_bytes()[: dump.stat().st_size // 2])
    install.write_manifest(checksums=False)
    install.assert_failed_and_unchanged("does not read to the end")


def test_a_file_that_stops_reading_during_the_restore_is_rolled_back(
    install: _Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check before the restore reads the file once; this is the second read."""
    from tasks import backup as task_module

    monkeypatch.setattr(task_module, "_require_whole_dump", lambda _path: None)
    # Long enough that psql has the whole table before the read fails.
    padding = "".join(f"-- {uuid.uuid4()}\n" for _ in range(20_000))
    install.edit_dump(lambda sql: sql + padding)
    dump = install.backup / "postgres.sql.gz"
    dump.write_bytes(dump.read_bytes()[:-20])
    install.write_manifest(checksums=False)
    install.assert_failed_and_unchanged("stopped reading")


def test_a_role_that_does_not_own_the_tables_cannot_restore(
    install: _Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The runtime role of a role-separated installation."""
    role = f"probe_{uuid.uuid4().hex[:8]}"
    install.sql(f"CREATE ROLE {role} LOGIN PASSWORD 'probe'")
    try:
        install.sql(f"GRANT ALL ON restore_probe TO {role}")
        runtime = install.url.set(username=role, password="probe")  # noqa: S106
        monkeypatch.setenv("DATABASE_URL", runtime.render_as_string(hide_password=False))
        install.assert_failed_and_unchanged("scripts/restore.sh")
    finally:
        install.sql(f"DROP OWNED BY {role}")
        install.sql(f"DROP ROLE {role}")


def test_a_failed_row_is_not_quoted_in_the_reason(install: _Install) -> None:
    """psql's CONTEXT line for a COPY error holds the row."""

    def _break(sql: str) -> str:
        row = "\nfrom-backup\n"
        at = sql.index(row, sql.index("COPY public.restore_probe")) + len(row)
        return sql[:at] + "a-stored-secret\tone-column-too-many\n" + sql[at:]

    install.edit_dump(_break)
    install.assert_failed_and_unchanged("extra data after last expected column")
    (entry,) = install.audit.all_added
    assert "a-stored-secret" not in str(entry.diff)


def _killed_worker(install: _Install, when: str) -> int:
    """Run the restore in a process that kills itself in the feeder; psql's pid.

    ``when`` is ``"read"`` (at the end of the dump, before the feeder goes on)
    or ``"waiting"`` (once psql is waiting for a lock).
    """
    script = textwrap.dedent(
        """
        import os, signal, sys, threading, time
        from pathlib import Path

        import sqlalchemy as sa
        from tasks import backup

        class _KilledAtTheEnd:
            def __init__(self, source): self.source = source
            def read(self, size):
                chunk = self.source.read(size)
                if not chunk:
                    os.kill(os.getpid(), signal.SIGKILL)
                return chunk

        def _kill_when_waiting():
            engine = sa.create_engine(sys.argv[3], isolation_level="AUTOCOMMIT")
            with engine.connect() as conn:
                while not conn.scalar(sa.text(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                    "AND application_name = 'psql' AND wait_event_type = 'Lock'"
                )):
                    time.sleep(0.05)
            time.sleep(1)  # the feeder has written what it is going to write
            os.kill(os.getpid(), signal.SIGKILL)

        feed = backup._feed_stdin
        def _feed(source, sink, proc, *rest):
            print(proc.pid, flush=True)
            if sys.argv[2] == "read":
                source = _KilledAtTheEnd(source)
            else:
                threading.Thread(target=_kill_when_waiting, daemon=True).start()
            feed(source, sink, proc, *rest)
        backup._feed_stdin = _feed
        backup._run_psql_restore(Path(sys.argv[1]))
        """
    )
    killed = subprocess.run(
        [
            sys.executable,
            "-c",
            script,
            str(install.backup / "postgres.sql.gz"),
            when,
            install.url.render_as_string(hide_password=False),
        ],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert killed.returncode == -9, killed.stderr
    return int(killed.stdout)


def _wait_for_the_end_of_psql(install: _Install, pid: int) -> None:
    """Wait for the process, not for its session: right after the worker is
    killed psql may not have connected yet, and no session then says nothing."""
    stat = Path(f"/proc/{pid}/stat")
    for _ in range(300):
        try:
            # Z: ended, and not collected by whoever took it over.
            if stat.read_text().rpartition(")")[2].split()[0] == "Z":
                return
        except (FileNotFoundError, ProcessLookupError):
            return
        time.sleep(0.1)
    left = install.sql(
        "SELECT format('%s %s, waits for %s %s: %s', pid, state, wait_event_type, wait_event, "
        "left(query, 200)) FROM pg_stat_activity "
        "WHERE datname = current_database() AND pid <> pg_backend_pid() "
        "AND backend_type = 'client backend'"
    )
    pytest.fail(f"psql ({pid}) still runs 30 s after its worker was killed; sessions: {left}")


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="reads /proc")
def test_a_worker_killed_during_the_restore_commits_nothing(install: _Install) -> None:
    """psql outlives the worker, sees the end of its input and must not take
    it for the end of the dump, however much of the dump it has."""
    _wait_for_the_end_of_psql(install, _killed_worker(install, "read"))
    assert install.notes() == ["after-backup", "from-backup"]


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="reads /proc")
def test_a_worker_killed_while_psql_is_behind_commits_nothing(install: _Install) -> None:
    """The whole dump fits in the pipe while psql waits for a lock. A COMMIT
    written after it would run once the lock is free, with no worker left."""
    engine = sa.create_engine(install.url)
    try:
        with engine.connect() as reader:
            reader.execute(sa.text("SELECT note FROM restore_probe")).all()
            pid = _killed_worker(install, "waiting")
            assert Path(f"/proc/{pid}").exists(), "psql did not outlive the worker"
        _wait_for_the_end_of_psql(install, pid)
    finally:
        engine.dispose()
    assert install.notes() == ["after-backup", "from-backup"]


def test_a_restore_ended_by_a_time_limit_leaves_no_psql(
    install: _Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The task fails at its soft limit while psql waits for a lock. A psql that
    was left would commit the failed restore once the lock is free."""
    from celery.exceptions import SoftTimeLimitExceeded

    from tasks import backup

    started: list[subprocess.Popen[bytes]] = []

    class _Popen(subprocess.Popen):  # type: ignore[type-arg]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            started.append(self)

        def wait(self, timeout: float | None = None) -> int:
            if timeout is None or self is not started[-1] or len(started) > 1:
                return super().wait(timeout)
            for _ in range(200):
                if install.sql(
                    "SELECT 1 FROM pg_stat_activity WHERE datname = current_database() "
                    "AND application_name = 'psql' AND wait_event_type = 'Lock'"
                ):
                    raise SoftTimeLimitExceeded
                time.sleep(0.1)
            raise AssertionError("psql never waited for the lock")

    monkeypatch.setattr(backup, "_require_table_owner", lambda: None)
    monkeypatch.setattr(subprocess, "Popen", _Popen)
    engine = sa.create_engine(install.url)
    try:
        with engine.connect() as reader:
            reader.execute(sa.text("SELECT note FROM restore_probe")).all()
            with pytest.raises(SoftTimeLimitExceeded):
                backup._run_psql_restore(install.backup / "postgres.sql.gz")
            assert started[0].poll() is not None, "psql still runs"
    finally:
        engine.dispose()
    assert install.notes() == ["after-backup", "from-backup"]


def test_a_psql_that_leaves_before_the_end_is_a_failed_restore(install: _Install) -> None:
    """It exits 0, so its exit status alone would read as a restore."""
    install.edit_dump(lambda sql: "\\q\n" + sql)
    install.assert_failed_and_unchanged("ended before the end of the dump")


def test_a_hard_link_to_a_file_left_out_is_kept_as_a_file(install: _Install) -> None:
    from tasks import backup as task_module

    (install.workspace / ".git").write_text("gitdir: elsewhere")
    os.link(install.workspace / ".git", install.workspace / "same-file")
    archive = install.backup / "workspace.tar.gz"
    task_module._create_workspace_archive(archive)
    with tarfile.open(archive) as tar:
        names = tar.getnames()
    assert "workspace/.git" not in names and "workspace/same-file" in names
    install.write_manifest()
    install.restore()
    assert (install.workspace / "same-file").read_text() == "gitdir: elsewhere"


def test_a_link_to_nothing_in_the_archive_is_a_recorded_failure(install: _Install) -> None:
    from tasks.backup import RestoreTaskError

    link = tarfile.TarInfo("workspace/link")
    link.type = tarfile.LNKTYPE
    link.linkname = "workspace/.git"
    with tarfile.open(install.backup / "workspace.tar.gz", "w:gz") as tar:
        tar.addfile(link)
    install.write_manifest()
    with pytest.raises(RestoreTaskError, match="workspace extract failed"):
        install.restore()
    (entry,) = install.audit.all_added
    assert (entry.action, entry.diff["stage"]) == ("backup.restore_failed", "workspace_extract")


def test_a_failure_record_does_not_wait_for_a_locked_audit_log(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The psql of a stopped restore can still hold the table."""
    from tasks import backup as task_module

    name = f"locked-{uuid.uuid4()}"
    monkeypatch.setattr(task_module, "_FAILURE_RECORD_LOCK_TIMEOUT", "300ms")
    require_database_url()
    engine = sa.create_engine(
        sa.engine.make_url(database_url()).set(drivername="postgresql+psycopg2")
    )
    count = sa.text("SELECT count(*) FROM audit_logs WHERE target_id = :name")
    try:
        with engine.connect() as holder:
            holder.execute(sa.text("SET LOCAL statement_timeout = '20s'"))
            holder.execute(sa.text("LOCK TABLE audit_logs IN ACCESS EXCLUSIVE MODE"))
            started = time.monotonic()
            task_module._emit_restore_failed(actor_user_id=None, name=name, diff={"stage": "x"})
            assert time.monotonic() - started < 10
            holder.rollback()
            assert holder.execute(count, {"name": name}).scalar_one() == 0
            holder.rollback()
            task_module._emit_restore_failed(actor_user_id=None, name=name, diff={"stage": "x"})
            assert holder.execute(count, {"name": name}).scalar_one() == 1
    finally:
        engine.dispose()
