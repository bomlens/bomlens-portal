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

        manifest: dict[str, Any] = {"alembic_head": "rev1", "has_workspace": True}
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


def test_a_whole_dump_restores_the_database_and_the_workspace(install: _Install) -> None:
    install.restore()
    assert install.notes() == ["from-backup"]
    assert (install.workspace / "marker").read_text() == "from-backup"
    assert [entry.action for entry in install.audit.all_added] == ["backup.restored"]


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


def test_a_worker_killed_during_the_restore_commits_nothing(install: _Install) -> None:
    """psql outlives the worker, sees the end of its input and must not take
    it for the end of the dump, however much of the dump it has."""
    script = textwrap.dedent(
        """
        import gzip, os, signal, sys
        from pathlib import Path
        from tasks import backup

        class _KilledAtTheEnd:
            def __init__(self, source): self.source = source
            def read(self, size):
                chunk = self.source.read(size)
                if not chunk:
                    os.kill(os.getpid(), signal.SIGKILL)
                return chunk

        feed = backup._feed_stdin
        backup._feed_stdin = lambda source, *rest: feed(_KilledAtTheEnd(source), *rest)
        backup._run_psql_restore(Path(sys.argv[1]))
        """
    )
    killed = subprocess.run(
        [sys.executable, "-c", script, str(install.backup / "postgres.sql.gz")],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert killed.returncode == -9, killed.stderr
    others = (
        "SELECT format('%s %s %s: %s', pid, backend_type, state, left(query, 200)) "
        "FROM pg_stat_activity "
        "WHERE datname = current_database() AND pid <> pg_backend_pid() "
        "AND backend_type = 'client backend'"
    )
    for _ in range(100):
        left = install.sql(others)
        if not left:
            break
        time.sleep(0.1)
    assert left == [], "the restore's session is still open"
    assert install.notes() == ["after-backup", "from-backup"]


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
