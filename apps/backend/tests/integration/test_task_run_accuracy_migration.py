# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0146 on a throwaway database migrated to 0145 and holding the
runs that release recorded: the rows stay as they were, and both releases'
workers can write afterwards."""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from models.task_run import TASK_RUN_OUTCOME_VALUES, TaskRun
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]

_SEED = """
INSERT INTO task_runs
  (task_name, celery_task_id, attempt, started_at, finished_at, outcome,
   skipped_reason, result, error)
VALUES
  ('t.a', 'one', 1, now() - interval '3 h', now(), 'failed', NULL, NULL, NULL),
  ('t.a', 'one', 2, now() - interval '2 h', now(), 'succeeded', NULL,
   '{"detail_code": "x"}', NULL),
  ('t.b', 'two', 1, now() - interval '1 h', now(), 'skipped', 'disabled', NULL, NULL),
  ('t.b', 'three', 1, now(), NULL, NULL, NULL, NULL, NULL)
"""
_OLD_COLUMNS = (
    "id, task_name, celery_task_id, request_id, attempt, started_at, finished_at,"
    " outcome, skipped_reason, result, error"
)
_ROWS = f"SELECT {_OLD_COLUMNS} FROM task_runs ORDER BY id"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(scope="module")
def upgraded() -> Iterator[tuple[sa.Engine, list[dict[str, object]]]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_mig0146_{uuid.uuid4().hex[:10]}"
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    target = url.set(database=name)
    env = {
        **os.environ,
        "DATABASE_URL": target.set(drivername="postgresql+asyncpg").render_as_string(
            hide_password=False
        ),
    }
    env.pop("DATABASE_URL_OWNER", None)
    env.pop("DATABASE_URL_APP", None)

    def upgrade(to: str) -> None:
        result = subprocess.run(
            ["alembic", "upgrade", to],
            cwd=BACKEND_ROOT,
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=600,
        )
        assert result.returncode == 0, result.stderr[-2000:]

    engine = sa.create_engine(target)
    try:
        upgrade("0145")
        with engine.begin() as conn:
            conn.execute(sa.text(_SEED))
            before = [dict(row) for row in conn.execute(sa.text(_ROWS)).mappings()]
        upgrade("0146")
        yield engine, before
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


Upgraded = tuple[sa.Engine, list[dict[str, object]]]


def test_existing_runs_are_unchanged(upgraded: Upgraded) -> None:
    engine, before = upgraded
    with engine.connect() as conn:
        after = [dict(row) for row in conn.execute(sa.text(_ROWS)).mappings()]
        named = conn.scalar(
            sa.text("SELECT count(*) FROM task_runs WHERE schedule_name IS NOT NULL")
        )
    assert len(before) == 4
    assert after == before
    assert named == 0


def test_a_worker_of_the_previous_release_can_still_write(upgraded: Upgraded) -> None:
    engine, _ = upgraded
    with engine.connect() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO task_runs (task_name, celery_task_id, attempt, started_at)"
                " VALUES ('t.old', 'old', 1, now())"
            )
        )
        closed = conn.execute(
            sa.text(
                "UPDATE task_runs SET finished_at = now(), outcome = 'failed'"
                " WHERE celery_task_id = 'old' AND attempt = 1 AND finished_at IS NULL"
            )
        )
        assert closed.rowcount == 1
        conn.rollback()


@pytest.mark.parametrize("outcome", [*TASK_RUN_OUTCOME_VALUES, None])
def test_the_database_accepts_every_outcome_of_the_model(
    upgraded: Upgraded, outcome: str | None
) -> None:
    engine, _ = upgraded
    with engine.connect() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO task_runs (task_name, attempt, started_at, outcome, schedule_name)"
                " VALUES ('t.new', 1, now(), :outcome, 'nightly')"
            ),
            {"outcome": outcome},
        )
        conn.rollback()


def test_the_database_refuses_any_other_outcome(upgraded: Upgraded) -> None:
    engine, _ = upgraded
    with engine.connect() as conn, pytest.raises(sa.exc.IntegrityError, match="ck_task_runs"):
        conn.execute(
            sa.text(
                "INSERT INTO task_runs (task_name, attempt, started_at, outcome)"
                " VALUES ('t.new', 1, now(), 'finished')"
            )
        )


def test_the_schedule_index_is_the_models(upgraded: Upgraded) -> None:
    engine, _ = upgraded
    name = "ix_task_runs_schedule_started"
    with engine.connect() as conn:
        live = conn.scalar(
            sa.text("SELECT indexdef FROM pg_indexes WHERE indexname = :n"), {"n": name}
        )
    assert live is not None
    assert "(schedule_name, started_at DESC) WHERE (schedule_name IS NOT NULL)" in live
    table = TaskRun.__table__
    assert isinstance(table, sa.Table)
    assert name in {index.name for index in table.indexes}
