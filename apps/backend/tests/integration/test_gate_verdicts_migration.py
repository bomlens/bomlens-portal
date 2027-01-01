# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0131 (unit 4-10) on a throwaway database migrated to the
revision before it and seeded with SQL as that revision left it.

What this pins:

* existing projects, scans and security check runs keep every value they
  had, and the new table starts empty;
* the table, its CHECKs, the partial unique head index and the FK actions
  are what the model declares;
* the retention sweeps' inputs read the same on the upgraded database: no
  scan or run is pinned while the table is empty;
* a head verdict can be written on the upgraded database, and a second head
  for the same key is refused.
"""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from models import GateVerdict, GateVerdictStatusName
from models.gate_verdict import MAX_ASKED
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
#: What migration 0134 (unit 4-11) added to ``gate_verdicts``.
ADDED_BY_0134_COLUMNS = {
    "delivery_state",
    "delivery_reason",
    "delivery_pipeline_id",
    "delivery_description",
    "delivery_attempted_at",
    "delivery_maybe_sent_at",
}
#: What migration 0135 (unit 4-13) added.
ADDED_BY_0135_COLUMNS = {"evaluated_at"}
#: What migration 0136 (unit 4-14) added.
ADDED_BY_0136_COLUMNS = {"authorship_checked_at"}
#: What migration 0137 (unit 4-22a) added.
ADDED_BY_0137_COLUMNS = {"reevaluation_note", "window_started_at"}
#: What migration 0162 added.
ADDED_BY_0162_COLUMNS = {"ref"}
#: What migration 0163 added.
ADDED_BY_0163_COLUMNS = {"asked_refs"}
ADDED_BY_0163_CHECKS = {"ck_gate_verdicts_asked_refs"}
ADDED_BY_0163_INDEXES = {"ix_gate_verdicts_asked_refs"}
ADDED_BY_0137_CHECKS = {"ck_gate_verdicts_reevaluation_note"}
ADDED_BY_0134_CHECKS = {
    "ck_gate_verdicts_delivery_state",
    "ck_gate_verdicts_delivery_reason",
    "ck_gate_verdicts_posted_state",
    "ck_gate_verdicts_delivery_pipeline_id",
}
SHA = "0123456789abcdef0123456789abcdef01234567"


def _previous_revision() -> str:
    """The revision 0131 follows, read from the migration itself."""
    import importlib.util

    path = BACKEND_ROOT / "alembic" / "versions" / "0131_gate_verdicts.py"
    spec = importlib.util.spec_from_file_location("mig_0131_prev", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    previous = module.down_revision
    assert isinstance(previous, str)
    return previous


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(scope="module")
def before() -> Iterator[tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_mig0131_{uuid.uuid4().hex[:10]}"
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
        result = upgrade(_previous_revision())
        assert result.returncode == 0, result.stderr[-2000:]
        yield engine, upgrade
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


_SEED = f"""
WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O', 'o') RETURNING id),
g AS (INSERT INTO groups (organization_id, name, slug)
      SELECT id, 'G', 'g' FROM o RETURNING id),
p AS (INSERT INTO projects (group_id, name, slug, git_url)
      SELECT id, 'P', 'p', 'https://github.com/acme/api' FROM g RETURNING id),
s AS (INSERT INTO scans (project_id, kind, status, ref, metadata, progress_percent,
                         requested_sha, scanned_sha, sha_source)
      SELECT p.id, 'source'::scan_kind, v.status::scan_status, v.ref, '{{}}'::jsonb, 100,
             v.sha, v.sha, v.src
      FROM p, (VALUES ('succeeded', 'main', '{SHA}', 'pinned'),
                      ('failed', NULL, NULL, NULL)) AS v(status, ref, sha, src)
      RETURNING id)
INSERT INTO security_check_runs (project_id, check_type, source, processing_status,
                                 commit_sha, document_sha256, document_bytes,
                                 baseline_eligible, baseline_ineligible_reasons)
SELECT p.id, 'sast', 'sarif_upload', 'completed', '{SHA}', repeat('a', 64), 10,
       false, '["not_designated_key"]'::jsonb FROM p
"""

_SNAPSHOTS = {
    "projects": "SELECT id, group_id, slug, git_url, created_at FROM projects ORDER BY id",
    "scans": (
        "SELECT id, status::text, ref, requested_sha, scanned_sha, sha_source, created_at "
        "FROM scans ORDER BY id"
    ),
    "security_check_runs": (
        "SELECT id, check_type, processing_status, commit_sha, received_at "
        "FROM security_check_runs ORDER BY id"
    ),
}


@pytest.fixture(scope="module")
def upgraded(
    before: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
) -> tuple[sa.Engine, dict[str, list[tuple[object, ...]]]]:
    engine, upgrade = before
    with engine.begin() as conn:
        conn.execute(sa.text(_SEED))
        snapshot = {
            name: [tuple(r) for r in conn.execute(sa.text(sql))] for name, sql in _SNAPSHOTS.items()
        }
    assert len(snapshot["scans"]) == 2 and len(snapshot["security_check_runs"]) == 1
    result = upgrade("0131")
    assert result.returncode == 0, result.stderr[-2000:]
    return engine, snapshot


def test_existing_rows_keep_every_value_and_the_table_starts_empty(
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    engine, snapshot = upgraded
    with engine.connect() as conn:
        for name, sql in _SNAPSHOTS.items():
            assert [tuple(r) for r in conn.execute(sa.text(sql))] == snapshot[name], name
        assert conn.execute(sa.text("SELECT count(*) FROM gate_verdicts")).scalar_one() == 0
        # The new run column: nullable, no default, NULL on every existing row.
        column = conn.execute(
            sa.text(
                "SELECT is_nullable, column_default FROM information_schema.columns "
                "WHERE table_name = 'security_check_runs' AND column_name = 'content_pruned_at'"
            )
        ).one()
        assert tuple(column) == ("YES", None)
        assert (
            conn.execute(
                sa.text(
                    "SELECT count(*) FROM security_check_runs WHERE content_pruned_at IS NOT NULL"
                )
            ).scalar_one()
            == 0
        )
        assert conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0131"
        )


def test_the_schema_matches_the_model(
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    engine, _ = upgraded
    table = GateVerdict.__table__
    assert isinstance(table, sa.Table)
    inspector = sa.inspect(engine)
    # The model is at head; what 0134 and 0135 added is checked after them.
    columns = (
        set(table.columns.keys())
        - ADDED_BY_0134_COLUMNS
        - ADDED_BY_0135_COLUMNS
        - ADDED_BY_0136_COLUMNS
        - ADDED_BY_0137_COLUMNS
        - ADDED_BY_0162_COLUMNS
        - ADDED_BY_0163_COLUMNS
    )
    assert {c["name"] for c in inspector.get_columns("gate_verdicts")} == columns
    declared_checks = (
        {c.name for c in table.constraints if isinstance(c, sa.CheckConstraint)}
        - ADDED_BY_0134_CHECKS
        - ADDED_BY_0137_CHECKS
        - ADDED_BY_0163_CHECKS
    )
    assert {c["name"] for c in inspector.get_check_constraints("gate_verdicts")} == declared_checks
    declared_indexes = {str(i.name) for i in table.indexes} - ADDED_BY_0163_INDEXES
    assert {i["name"] for i in inspector.get_indexes("gate_verdicts")} == declared_indexes
    with engine.connect() as conn:
        actions: dict[str, str] = dict(
            conn.execute(
                sa.text(
                    "SELECT confrelid::regclass::text, confdeltype::text FROM pg_constraint "
                    "WHERE conrelid = 'gate_verdicts'::regclass AND contype = 'f'"
                )
            ).all()
        )
        head = conn.execute(
            sa.text("SELECT indexdef FROM pg_indexes WHERE indexname = 'uq_gate_verdicts_head'")
        ).scalar_one()
    assert actions == {"projects": "c", "scans": "n", "users": "n", "api_keys": "n"}
    assert "WHERE is_head" in head


def test_the_status_name_table_matches_the_model(
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    engine, _ = upgraded
    table = GateVerdictStatusName.__table__
    assert isinstance(table, sa.Table)
    inspector = sa.inspect(engine)
    name = "gate_verdict_status_names"
    assert {c["name"] for c in inspector.get_columns(name)} == set(table.columns.keys())
    declared_checks = {c.name for c in table.constraints if isinstance(c, sa.CheckConstraint)}
    assert {c["name"] for c in inspector.get_check_constraints(name)} == declared_checks
    declared_indexes = {i.name for i in table.indexes}
    live_indexes = {i["name"]: i for i in inspector.get_indexes(name)}
    assert set(live_indexes) == declared_indexes
    for index in declared_indexes:
        assert live_indexes[index]["unique"]
        assert "released_at IS NULL" in str(
            live_indexes[index]["dialect_options"]["postgresql_where"]
        )
    with engine.connect() as conn:
        actions = conn.execute(
            sa.text(
                "SELECT confrelid::regclass::text, confdeltype::text FROM pg_constraint "
                f"WHERE conrelid = '{name}'::regclass AND contype = 'f'"
            )
        ).all()
        assert conn.execute(sa.text(f"SELECT count(*) FROM {name}")).scalar_one() == 0
    assert [tuple(a) for a in actions] == [("projects", "c")]


def test_a_head_can_be_written_and_a_second_is_refused(
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    engine, _ = upgraded
    insert = sa.text(
        "INSERT INTO gate_verdicts (project_id, commit_sha, status_name, checks, overall, "
        "target_state, evidence_scan_id) SELECT p.id, :sha, 'bomlens-portal/p', '[]'::jsonb, "
        "'fail', 'failure', (SELECT id FROM scans WHERE ref = 'main') FROM projects p"
    )
    with engine.begin() as conn:
        conn.execute(insert, {"sha": SHA})
        row = conn.execute(
            sa.text(
                "SELECT is_head, delivery_posted, delivery_attempts, evidence_run_ids, "
                "exception_ids FROM gate_verdicts"
            )
        ).one()
    assert tuple(row) == (True, False, 0, [], [])
    with pytest.raises(sa.exc.IntegrityError, match="uq_gate_verdicts_head"):
        with engine.begin() as conn:
            conn.execute(insert, {"sha": SHA})


def test_0134_adds_the_delivery_state_and_existing_rows_read_none(
    before: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    """Migration 0134 (unit 4-11), run last on the same database: the verdict
    written above keeps its values and reads ``none``; the table then matches
    the model at head; a posted state without an accepted post is refused."""
    engine, upgrade = before
    result = upgrade("0134")
    assert result.returncode == 0, result.stderr[-2000:]
    table = GateVerdict.__table__
    assert isinstance(table, sa.Table)
    inspector = sa.inspect(engine)
    assert {c["name"] for c in inspector.get_columns("gate_verdicts")} == (
        set(table.columns.keys())
        - ADDED_BY_0135_COLUMNS
        - ADDED_BY_0136_COLUMNS
        - ADDED_BY_0137_COLUMNS
        - ADDED_BY_0162_COLUMNS
        - ADDED_BY_0163_COLUMNS
    )
    declared = (
        {c.name for c in table.constraints if isinstance(c, sa.CheckConstraint)}
        - ADDED_BY_0137_CHECKS
        - ADDED_BY_0163_CHECKS
    )
    assert {c["name"] for c in inspector.get_check_constraints("gate_verdicts")} == declared
    with engine.connect() as conn:
        row = conn.execute(
            sa.text(
                "SELECT delivery_state, delivery_reason, delivery_pipeline_id, "
                "delivery_description, delivery_attempted_at, delivery_posted FROM gate_verdicts"
            )
        ).one()
    assert tuple(row) == ("none", None, None, None, None, False)
    with pytest.raises(sa.exc.IntegrityError, match="ck_gate_verdicts_posted_state"):
        with engine.begin() as conn:
            conn.execute(sa.text("UPDATE gate_verdicts SET delivery_state = 'posted'"))
    with pytest.raises(sa.exc.IntegrityError, match="ck_gate_verdicts_delivery_reason"):
        with engine.begin() as conn:
            conn.execute(sa.text("UPDATE gate_verdicts SET delivery_reason = 'other'"))


def test_0135_adds_evaluated_at_and_existing_rows_read_null(
    before: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    """Migration 0135 (unit 4-13), after 0134 on the same database: the
    verdict keeps its values, reads ``evaluated_at`` NULL (the safety net
    reads that as ``created_at``), and the table matches the model at head."""
    engine, upgrade = before
    result = upgrade("0135")
    assert result.returncode == 0, result.stderr[-2000:]
    table = GateVerdict.__table__
    assert isinstance(table, sa.Table)
    inspector = sa.inspect(engine)
    assert {c["name"] for c in inspector.get_columns("gate_verdicts")} == (
        set(table.columns.keys())
        - ADDED_BY_0136_COLUMNS
        - ADDED_BY_0137_COLUMNS
        - ADDED_BY_0162_COLUMNS
        - ADDED_BY_0163_COLUMNS
    )
    with engine.connect() as conn:
        row = conn.execute(
            sa.text("SELECT evaluated_at, delivery_state, is_head FROM gate_verdicts")
        ).one()
    assert tuple(row) == (None, "none", True)


def test_0136_adds_authorship_checked_at_and_existing_rows_read_null(
    before: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    """Migration 0136 (unit 4-14), after 0135 on the same database: the
    verdict keeps its values and reads ``authorship_checked_at`` NULL (the
    forgery check reads that as never checked), and the table matches the
    model at head."""
    engine, upgrade = before
    result = upgrade("0136")
    assert result.returncode == 0, result.stderr[-2000:]
    table = GateVerdict.__table__
    assert isinstance(table, sa.Table)
    inspector = sa.inspect(engine)
    assert {c["name"] for c in inspector.get_columns("gate_verdicts")} == (
        set(table.columns.keys())
        - ADDED_BY_0137_COLUMNS
        - ADDED_BY_0162_COLUMNS
        - ADDED_BY_0163_COLUMNS
    )
    with engine.connect() as conn:
        row = conn.execute(
            sa.text("SELECT authorship_checked_at, delivery_state, is_head FROM gate_verdicts")
        ).one()
    assert tuple(row) == (None, "none", True)
    from models import CommitStatusHookReceipt, CommitStatusPending

    for model in (CommitStatusPending, CommitStatusHookReceipt):
        new = model.__table__
        assert isinstance(new, sa.Table)
        assert {c["name"] for c in inspector.get_columns(new.name)} == set(new.columns.keys())
    checks = {
        c["name"]: c["sqltext"] for c in inspector.get_check_constraints("commit_status_pendings")
    }
    reasons = checks["ck_commit_status_pendings_delivery_reason"]
    for reason in (
        "observe_only",
        "name_changed",
        "other_target",
        "status_canceled",
        "verdict_carried",
    ):
        assert f"'{reason}'" in reasons


def test_0137_adds_the_reevaluation_note_and_existing_rows_read_null(
    before: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    """Migration 0137 (unit 4-22a), after 0136 on the same database: the
    verdict keeps its values and reads no note and no carried window, an unknown note is refused,
    the two exception notification kinds exist, and the table matches the
    model at head."""
    engine, upgrade = before
    result = upgrade("0137")
    assert result.returncode == 0, result.stderr[-2000:]
    table = GateVerdict.__table__
    assert isinstance(table, sa.Table)
    inspector = sa.inspect(engine)
    assert {c["name"] for c in inspector.get_columns("gate_verdicts")} == (
        set(table.columns.keys()) - ADDED_BY_0162_COLUMNS - ADDED_BY_0163_COLUMNS
    )
    declared = {
        c.name for c in table.constraints if isinstance(c, sa.CheckConstraint)
    } - ADDED_BY_0163_CHECKS
    assert {c["name"] for c in inspector.get_check_constraints("gate_verdicts")} == declared
    with engine.connect() as conn:
        row = conn.execute(
            sa.text(
                "SELECT reevaluation_note, window_started_at, delivery_state, is_head "
                "FROM gate_verdicts"
            )
        ).one()
        kinds = set(
            conn.execute(sa.text("SELECT unnest(enum_range(NULL::notification_kind))::text"))
            .scalars()
            .all()
        )
    assert tuple(row) == (None, None, "none", True)
    assert {"exception_requested", "exception_decided"} <= kinds
    with pytest.raises(sa.exc.IntegrityError, match="ck_gate_verdicts_reevaluation_note"):
        with engine.begin() as conn:
            conn.execute(sa.text("UPDATE gate_verdicts SET reevaluation_note = 'other'"))


def test_0138_gives_an_installation_that_ran_an_earlier_0137_the_same_table(
    before: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    """0137 had no ``window_started_at`` at first. A database that ran it then
    ends with the columns, types and defaults of one that runs it now."""

    def described() -> list[tuple[object, ...]]:
        with engine.connect() as conn:
            rows = conn.execute(
                sa.text(
                    "SELECT column_name, data_type, is_nullable, column_default "
                    "FROM information_schema.columns WHERE table_name = 'gate_verdicts' "
                    "ORDER BY column_name"
                )
            )
            return [tuple(r) for r in rows]

    engine, upgrade = before
    assert upgrade("0137").returncode == 0
    now_0137 = described()
    with engine.begin() as conn:
        conn.execute(sa.text("ALTER TABLE gate_verdicts DROP COLUMN window_started_at"))
    assert described() != now_0137
    result = upgrade("0138")
    assert result.returncode == 0, result.stderr[-2000:]
    assert described() == now_0137


def test_0162_adds_the_ref_and_existing_rows_read_null(
    before: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    engine, upgrade = before
    result = upgrade("0162")
    assert result.returncode == 0, result.stderr[-2000:]
    table = GateVerdict.__table__
    assert isinstance(table, sa.Table)
    [column] = [
        c for c in sa.inspect(engine).get_columns("gate_verdicts") if c["name"] == "ref"
    ]
    assert (str(column["type"]), column["nullable"]) == ("VARCHAR(255)", True)
    with engine.connect() as conn:
        rows = conn.execute(sa.text("SELECT ref, is_head FROM gate_verdicts")).all()
    assert [tuple(row) for row in rows] == [(None, True)]


def test_0163_adds_the_refs_asked_for_and_existing_rows_list_none(
    before: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    engine, upgrade = before
    result = upgrade("0163")
    assert result.returncode == 0, result.stderr[-2000:]
    table = GateVerdict.__table__
    assert isinstance(table, sa.Table)
    inspector = sa.inspect(engine)
    [column] = [c for c in inspector.get_columns("gate_verdicts") if c["name"] == "asked_refs"]
    assert (str(column["type"]), column["nullable"]) == ("JSONB", True)
    checks = {c["name"]: c for c in inspector.get_check_constraints("gate_verdicts")}
    table = GateVerdict.__table__
    assert isinstance(table, sa.Table)
    assert {c["name"] for c in inspector.get_columns("gate_verdicts")} == set(table.columns.keys())
    assert set(checks) == {
        c.name for c in table.constraints if isinstance(c, sa.CheckConstraint)
    }
    assert {i["name"] for i in inspector.get_indexes("gate_verdicts")} == {
        i.name for i in table.indexes
    }
    assert str(MAX_ASKED) in checks["ck_gate_verdicts_asked_refs"]["sqltext"]
    with engine.connect() as conn:
        rows = conn.execute(sa.text("SELECT asked_refs, is_head FROM gate_verdicts")).all()
        index = conn.execute(
            sa.text(
                "SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_gate_verdicts_asked_refs'"
            )
        ).scalar_one()
    assert [tuple(row) for row in rows] == [(None, True)]
    assert "USING gin (asked_refs jsonb_path_ops)" in index and "is_head" in index


def test_nothing_is_pinned_on_the_upgraded_database(
    before: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
    upgraded: tuple[sa.Engine, dict[str, list[tuple[object, ...]]]],
) -> None:
    """Read by the retention sweeps at head (the last step), table empty."""
    from datetime import UTC, datetime

    from sqlalchemy.orm import Session

    from models import Scan
    from services.gate_verdict_retention import pinned_run_ids, scan_pinned_by_verdict

    engine, upgrade = before
    assert upgrade("head").returncode == 0
    with engine.begin() as conn:
        conn.execute(sa.text("DELETE FROM gate_verdicts"))
    now = datetime.now(tz=UTC)
    with Session(engine) as session:
        assert (
            session.execute(sa.select(Scan.id).where(scan_pinned_by_verdict(now))).first() is None
        )
        project_id = session.execute(sa.text("SELECT id FROM projects")).scalar_one()
        assert pinned_run_ids(session, project_id, now) == set()
