# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0132 (unit 4-10): ``content_pruned_at`` on the runs whose
content retention removed before 0131 recorded it.

What this pins:

* on a throwaway database at 0131, seeded with SQL, the upgrade marks a
  completed upload that stored results and has none left, and a completed
  upload of a gate that keeps a copy whose copy is gone; it leaves a run
  with its results, a clean secret detection run, a failed run, a portal
  scan run and an already marked run as they were; running the rule again
  marks nothing; batches of one reach every row;
* against what the content sweep really leaves behind: runs ingested and
  pruned by ``prune_run_content`` on the test database, with the mark
  cleared as if pruned before 0131, are exactly the ones the rule marks.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import SecurityCheckRun
from tasks.security_check_retention import security_check_retention_task
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team
from tests._security_check_ingest import get_run, ingest_run, results_of, seed_upload
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
MIGRATION = BACKEND_ROOT / "alembic" / "versions" / "0132_backfill_content_pruned_at.py"
DOCUMENT = (fx.FIXTURES / fx.SEMGREP).read_bytes()


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("mig_0132", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


# ---------------------------------------------------------------------------
# Upgrade from 0131 data
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def at_0131() -> Iterator[tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_mig0132_{uuid.uuid4().hex[:10]}"
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    target = url.set(database=name)
    env_url = target.set(drivername="postgresql+asyncpg").render_as_string(hide_password=False)

    def upgrade(to: str) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "DATABASE_URL": env_url}
        env.pop("DATABASE_URL_OWNER", None)
        env.pop("DATABASE_URL_APP", None)
        return subprocess.run(
            ["alembic", "upgrade", to],
            cwd=BACKEND_ROOT,
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=600,
        )

    engine = sa.create_engine(target)
    try:
        assert _migration().down_revision == "0131"
        result = upgrade("0131")
        assert result.returncode == 0, result.stderr[-2000:]
        yield engine, upgrade
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


MARKED_BEFORE = datetime(2026, 1, 2, tzinfo=UTC)

#: name: (check_type, source, processing_status, results_stored, has copy,
#: content_pruned_at)
_RUNS: dict[str, tuple[str, str, str, int, bool, datetime | None]] = {
    "results_gone": ("sast", "sarif_upload", "completed", 3, True, None),
    "secret_results_gone": ("secret_detection", "sarif_upload", "completed", 2, False, None),
    "copy_gone": ("sast", "sarif_upload", "completed", 0, False, None),
    "clean_with_copy": ("sast", "sarif_upload", "completed", 0, True, None),
    "clean_secret": ("secret_detection", "sarif_upload", "completed", 0, False, None),
    "failed": ("sast", "sarif_upload", "failed", 0, False, None),
    "queued": ("sast", "sarif_upload", "queued", 0, False, None),
    "self_scan": ("sca", "self_scan", "completed", 0, False, None),
    "already_marked": ("sast", "sarif_upload", "completed", 3, False, MARKED_BEFORE),
}
_EXPECTED_MARKED = {"results_gone", "secret_results_gone", "copy_gone"}


def _seed(conn: sa.Connection) -> dict[str, uuid.UUID]:
    org = conn.execute(
        sa.text("INSERT INTO organizations (name, slug) VALUES ('O', 'o') RETURNING id")
    ).scalar_one()
    group = conn.execute(
        sa.text(
            "INSERT INTO groups (organization_id, name, slug) VALUES (:o, 'G', 'g') RETURNING id"
        ),
        {"o": org},
    ).scalar_one()
    project = conn.execute(
        sa.text("INSERT INTO projects (group_id, name, slug) VALUES (:g, 'P', 'p') RETURNING id"),
        {"g": group},
    ).scalar_one()
    ids: dict[str, uuid.UUID] = {}
    for name, (check_type, source, status, stored, copy, marked) in _RUNS.items():
        run_id = uuid.uuid4()
        failed = status == "failed"
        conn.execute(
            sa.text(
                """
                INSERT INTO security_check_runs (
                    id, project_id, check_type, source, processing_status,
                    processing_failure_code, document_sha256, document_bytes,
                    document_path, cleaned_document_sha256, result_count,
                    results_stored, baseline_eligible, baseline_ineligible_reasons,
                    content_pruned_at)
                VALUES (
                    :id, :project, :check_type, :source, :status,
                    :failure, :sha, :bytes, :path, :cleaned, :stored, :stored,
                    false, CAST(:reasons AS jsonb), :marked)
                """
            ),
            {
                "id": run_id,
                "project": project,
                "check_type": check_type,
                "source": source,
                "status": status,
                "failure": "document_invalid" if failed else None,
                "sha": None if source == "self_scan" else "a" * 64,
                "bytes": None if source == "self_scan" else 10,
                "path": f"{project}/{run_id}.sarif.gz" if copy else None,
                "cleaned": "b" * 64 if copy else None,
                "stored": stored,
                "reasons": (
                    '["processing_failed"]'
                    if failed
                    else ('["self_scan"]' if source == "self_scan" else '["not_designated_key"]')
                ),
                "marked": marked,
            },
        )
        ids[name] = run_id
    return ids


def _marks(engine: sa.Engine) -> dict[uuid.UUID, datetime | None]:
    with engine.connect() as conn:
        return {
            row.id: row.content_pruned_at
            for row in conn.execute(
                sa.text("SELECT id, content_pruned_at FROM security_check_runs")
            )
        }


def test_the_upgrade_marks_exactly_the_runs_retention_pruned(
    at_0131: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
) -> None:
    engine, upgrade = at_0131
    with engine.begin() as conn:
        ids = _seed(conn)

    result = upgrade("0132")
    assert result.returncode == 0, result.stderr[-2000:]

    marks = _marks(engine)
    marked = {name for name, run_id in ids.items() if marks[run_id] is not None}
    assert marked == _EXPECTED_MARKED | {"already_marked"}
    assert marks[ids["already_marked"]] == MARKED_BEFORE
    with engine.connect() as conn:
        assert conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0132"
        )
        # Again: nothing left to mark.
        assert _migration().mark_pruned_runs(conn) == 0
        conn.rollback()


def test_batches_of_one_reach_every_row(
    at_0131: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
) -> None:
    engine, _ = at_0131
    module = _migration()
    with engine.begin() as conn:
        ids = _seed_more(conn)
        assert module.mark_pruned_runs(conn, batch=1) == len(ids)
        assert module.mark_pruned_runs(conn, batch=1) == 0
    marks = _marks(engine)
    assert all(marks[run_id] is not None for run_id in ids)


def test_each_batch_starts_after_the_last_id_marked(
    at_0131: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
) -> None:
    engine, _ = at_0131
    module = _migration()
    seen: list[tuple[uuid.UUID, list[uuid.UUID]]] = []
    with engine.begin() as conn:
        _seed_more(conn)
        real = conn.execute

        def spy(statement: Any, params: Any = None, *args: Any, **kwargs: Any) -> Any:
            result = real(statement, params, *args, **kwargs)
            if statement is module._MARK:
                rows = list(result.scalars())
                seen.append((params["after"], rows))
                return _Rows(rows)
            return result

        conn.execute = spy  # type: ignore[method-assign,assignment]
        assert module.mark_pruned_runs(conn, batch=2) == 3
    assert [len(rows) for _, rows in seen] == [2, 1, 0]
    assert seen[0][0] == uuid.UUID(int=0)
    for (after, rows), (next_after, _) in zip(seen, seen[1:], strict=False):
        assert all(r > after for r in rows)
        assert next_after == max(rows)
    assert seen[-1][1] == []


def test_a_batch_takes_no_id_at_or_before_the_last(
    at_0131: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
) -> None:
    engine, _ = at_0131
    module = _migration()
    with engine.begin() as conn:
        ids = sorted(_seed_more(conn))
        rows = (
            conn.execute(
                module._MARK,
                {"no_document": ["secret_detection"], "batch": 10, "after": ids[1]},
            )
            .scalars()
            .all()
        )
        assert rows == [ids[2]]
        conn.rollback()


class _Rows:
    def __init__(self, rows: list[uuid.UUID]) -> None:
        self._rows = rows

    def scalars(self) -> _Rows:
        return self

    def all(self) -> list[uuid.UUID]:
        return self._rows


def _seed_more(conn: sa.Connection) -> list[uuid.UUID]:
    project = conn.execute(sa.text("SELECT id FROM projects LIMIT 1")).scalar_one()
    ids = []
    for _ in range(3):
        run_id = uuid.uuid4()
        conn.execute(
            sa.text(
                """
                INSERT INTO security_check_runs (
                    id, project_id, check_type, source, processing_status,
                    document_sha256, document_bytes, result_count, results_stored,
                    baseline_eligible, baseline_ineligible_reasons)
                VALUES (:id, :project, 'sast', 'sarif_upload', 'completed',
                        repeat('a', 64), 10, 1, 1, false, '["not_designated_key"]')
                """
            ),
            {"id": run_id, "project": project},
        )
        ids.append(run_id)
    return ids


# ---------------------------------------------------------------------------
# Against the real content sweep
# ---------------------------------------------------------------------------


@pytest.fixture
def _settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "security-checks").mkdir()
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_CHECK_RESULT_RETENTION_DAYS", "7")
    monkeypatch.setenv("SECURITY_CHECK_RESULT_KEEP_RUNS", "2")
    monkeypatch.setenv("SECURITY_CHECK_RUN_RETENTION_DAYS", "3650")
    monkeypatch.setenv("SECURITY_CHECK_TARGET_RETIRE_DAYS", "3650")
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


def _upload(project_id: uuid.UUID, days: float) -> uuid.UUID:
    run_id = seed_upload(
        project_id,
        DOCUMENT,
        check_type="sast",
        reasons=("not_designated_key",),
        received_at=datetime.now(tz=UTC) - timedelta(days=days),
    )
    ingest_run(run_id)
    assert get_run(run_id).processing_status == "completed"
    return run_id


@pytest.mark.usefixtures("_settings")
def test_the_rule_matches_what_the_content_sweep_leaves(project: Any) -> None:
    pruned = [_upload(project.id, days) for days in (30, 29)]
    kept = [_upload(project.id, days) for days in (2, 1)]
    assert all(results_of(r) for r in pruned + kept)

    security_check_retention_task.apply().get()

    assert all(get_run(r).content_pruned_at is not None for r in pruned)
    assert all(not results_of(r) and get_run(r).document_path is None for r in pruned)
    assert all(get_run(r).content_pruned_at is None for r in kept)
    with sync_session_scope() as session:
        # As if the sweep had run before 0131 recorded it.
        session.execute(
            sa.update(SecurityCheckRun)
            .where(SecurityCheckRun.project_id == project.id)
            .values(content_pruned_at=None)
        )
        _migration().mark_pruned_runs(session.connection())
        session.commit()

    assert all(get_run(r).content_pruned_at is not None for r in pruned)
    assert all(get_run(r).content_pruned_at is None for r in kept)
