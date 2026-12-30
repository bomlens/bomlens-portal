# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The source match tables on an empty database and on one that has a scan, and
their constraints against the names the code uses."""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from alembic.config import Config
from alembic.script import ScriptDirectory
from models import Base
from models.source_match import (
    EVIDENCE_STATES,
    SCAN_ORIGINS,
    SOURCE_MATCH_STATUSES,
    UNVERIFIED_REASONS,
    WITHDRAWN_REASONS,
    SourceMatchEvidence,
    SourceMatchResult,
    SourceMatchReview,
)
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
ORG, GROUP, PROJECT, SCAN = (uuid.UUID(int=n) for n in range(1, 5))
_SEED = f"""
INSERT INTO organizations (id, name, slug) VALUES ('{ORG}', 'o', 'o');
INSERT INTO groups (id, organization_id, name, slug) VALUES ('{GROUP}', '{ORG}', 'g', 'g');
INSERT INTO projects (id, group_id, name, slug) VALUES ('{PROJECT}', '{GROUP}', 'p', 'p');
INSERT INTO scans (id, project_id, kind, status)
VALUES ('{SCAN}', '{PROJECT}', 'source', 'succeeded')
"""


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _revisions(file: str) -> tuple[str, str]:
    """The migration of that file name and the one before it, whatever they are numbered."""
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    for script in ScriptDirectory.from_config(config).walk_revisions():
        if script.path.endswith(file):
            assert isinstance(script.down_revision, str)
            return script.revision, script.down_revision
    raise AssertionError("the migration is gone")


@pytest.fixture(params=["empty", "previous"])
def upgraded(request: pytest.FixtureRequest) -> Iterator[sa.Engine]:
    # 0157 replaced one of the constraints, 0159 added three columns.
    with database_after(
        "_source_match_storage.py",
        request.param,
        _SEED,
        through="_source_match_copy_digest.py",
    ) as engine:
        yield engine


@contextmanager
def database_after(
    file: str, start: str, seed: str, *, through: str | None = None
) -> Iterator[sa.Engine]:
    """A database of its own upgraded to the migration of that file, with the
    seed put in at the migration before it (``previous``) or afterwards. ``through``
    is a later migration to go on to."""
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_smatch_{uuid.uuid4().hex[:10]}"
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

    revision, previous = _revisions(file)
    engine = sa.create_engine(target)
    try:
        if start == "previous":
            upgrade(previous)
            with engine.begin() as conn:
                conn.execute(sa.text(seed))
        upgrade(revision)
        if through is not None:
            upgrade(_revisions(through)[0])
        if start == "empty":
            with engine.begin() as conn:
                conn.execute(sa.text(seed))
        yield engine
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def test_the_tables_can_be_used_and_go_with_what_they_belong_to(upgraded: sa.Engine) -> None:
    now = datetime.now(UTC)
    evidence = {
        "project_id": PROJECT,
        "components": [],
        "scan_id": SCAN,
        "scan_created_at": now,
        "generation": 1,
    }
    with upgraded.begin() as conn:
        for table in (SourceMatchResult, SourceMatchEvidence, SourceMatchReview):
            assert conn.scalar(sa.select(sa.func.count()).select_from(table)) == 0
        conn.execute(
            sa.insert(SourceMatchResult).values(
                scan_id=SCAN, status="verified", generation=1, host="h"
            )
        )
        conn.execute(
            sa.insert(SourceMatchReview).values(
                project_id=PROJECT, scan_id=SCAN, origin="branch", files={}, total_bytes=0
            )
        )
        for ref, origin in ((None, "branch"), (None, "upload"), ("main", "branch")):
            conn.execute(sa.insert(SourceMatchEvidence).values(ref=ref, origin=origin, **evidence))
    # Scans of one origin without a ref share one row.
    with upgraded.connect() as conn, pytest.raises(
        sa.exc.IntegrityError, match="uq_source_match_evidence_project_ref_origin"
    ):
        conn.execute(
            sa.insert(SourceMatchEvidence).values(ref=None, origin="branch", **evidence)
        )

    with upgraded.begin() as conn:
        conn.execute(sa.text("DELETE FROM scans"))
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchResult)) == 0
        assert conn.scalars(sa.select(SourceMatchReview.scan_id)).all() == [None]
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchEvidence)) == 3
        conn.execute(sa.text("DELETE FROM projects"))
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchReview)) == 0
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchEvidence)) == 0


def test_the_constraints_take_exactly_the_names_the_code_uses(upgraded: sa.Engine) -> None:
    reasons = (None, "other", *UNVERIFIED_REASONS, *WITHDRAWN_REASONS)
    accepted = set()
    for status in (*SOURCE_MATCH_STATUSES, "other"):
        for reason in reasons:
            with upgraded.connect() as conn:
                try:
                    conn.execute(
                        sa.insert(SourceMatchResult).values(
                            scan_id=SCAN, status=status, reason=reason, generation=1, host="h"
                        )
                    )
                except sa.exc.IntegrityError as exc:
                    assert "ck_source_match_results_" in str(exc)
                else:
                    accepted.add((status, reason))
    assert accepted == (
        {("verified", None)}
        | {("unverified", reason) for reason in UNVERIFIED_REASONS}
        | {("withdrawn", reason) for reason in WITHDRAWN_REASONS}
    )
    for name, values in (
        ("ck_source_match_evidence_state", EVIDENCE_STATES),
        ("ck_source_match_evidence_origin", SCAN_ORIGINS),
        ("ck_source_match_reviews_origin", SCAN_ORIGINS),
    ):
        with upgraded.connect() as conn:
            definition = conn.scalar(
                sa.text(
                    "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = :name"
                ),
                {"name": name},
            )
        assert set(str(definition).split("'")[1::2]) == set(values), name


@pytest.mark.parametrize(
    ("digest", "count", "released", "fits"),
    [
        (None, None, False, True),
        ("a" * 64, 1, False, True),
        ("a" * 64, 1, True, True),
        (None, None, True, False),
        ("a" * 64, None, False, False),
        (None, 1, False, False),
        ("a" * 64, 0, False, False),
    ],
)
def test_a_copy_has_a_digest_and_a_size_or_neither(
    digest: str | None, count: int | None, released: bool, fits: bool
) -> None:
    from core.config import database_url_sync

    values = {"copy_sha256": digest, "copy_count": count, "copy_released": released}
    engine = sa.create_engine(database_url_sync())
    try:
        with engine.connect() as conn:
            conn.execute(sa.text("SET LOCAL session_replication_role = replica"))
            insert = sa.insert(SourceMatchResult).values(
                scan_id=uuid.uuid4(), status="verified", generation=1, host="h", **values
            )
            if fits:
                conn.execute(insert)
            else:
                with pytest.raises(sa.exc.IntegrityError, match="ck_source_match_results_copy"):
                    conn.execute(insert)
    finally:
        engine.dispose()


def test_the_models_declare_what_the_migration_creates(upgraded: sa.Engine) -> None:
    """Constraint names and definitions, as PostgreSQL prints them back for a
    table made from the model."""
    query = sa.text(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint"
        " WHERE conrelid = to_regclass(:name) AND contype = 'c'"
    )
    indexes = sa.text(
        "SELECT indexname, replace(indexdef, 'public.', '') FROM pg_indexes WHERE tablename = :name"
    )
    tables = [
        Base.metadata.tables[model.__tablename__]
        for model in (SourceMatchResult, SourceMatchEvidence, SourceMatchReview)
    ]

    def described(conn: sa.Connection) -> dict[str, set[tuple[str, str]]]:
        return {
            table.name: {(row[0], row[1]) for row in conn.execute(query, {"name": table.name})}
            | {(row[0], row[1]) for row in conn.execute(indexes, {"name": table.name})}
            for table in tables
        }

    with upgraded.begin() as conn:
        migrated = described(conn)
        assert all(migrated.values())
        for table in tables:
            conn.execute(sa.text(f'DROP TABLE "{table.name}"'))
            conn.execute(sa.text(str(sa.schema.CreateTable(table).compile(conn))))
            for index in table.indexes:
                conn.execute(sa.text(str(sa.schema.CreateIndex(index).compile(conn))))
        assert described(conn) == migrated
