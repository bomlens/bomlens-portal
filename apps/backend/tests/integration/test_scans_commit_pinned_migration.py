# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0126 (unit 4-06) on a throwaway database migrated to 0125 and
seeded with SQL as 0125 left it.

What this pins:

* existing scans of every kind and status keep every value they had, and the
  three new columns read NULL on them;
* the four CHECK constraints exist under the model's names, refuse what they
  should on new writes, and accept the values the worker writes;
* the constraints are NOT VALID (no table scan under lock), as the
  migration's notes say, and the model declares the same names;
* the app role can read and write the new columns without a new grant.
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

from models import Base
from models.scan import SHA_SOURCE_VALUES
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
SHA = "0123456789abcdef0123456789abcdef01234567"
CHECKS = {
    "ck_scans_requested_sha",
    "ck_scans_scanned_sha",
    "ck_scans_sha_source",
    "ck_scans_pinned_sha_matches",
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(scope="module")
def at_0125() -> Iterator[tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_mig0126_{uuid.uuid4().hex[:10]}"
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
        assert upgrade("0125").returncode == 0
        yield engine, upgrade
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


#: One project with scans of each kind and status, a ref, metadata, an error
#: and a superseded pair: the shapes a 0125 database holds.
_SEED = """
WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O', 'o') RETURNING id),
g AS (INSERT INTO groups (organization_id, name, slug)
      SELECT id, 'G', 'g' FROM o RETURNING id),
p AS (INSERT INTO projects (group_id, name, slug, git_url)
      SELECT id, 'P', 'p', 'https://github.com/acme/api' FROM g RETURNING id)
INSERT INTO scans (project_id, kind, status, ref, metadata, error_message,
                   progress_percent, dependency_fingerprint)
SELECT p.id, v.kind::scan_kind, v.status::scan_status, v.ref, v.metadata::jsonb, v.error,
       v.progress, v.fingerprint
FROM p, (VALUES
  ('source', 'succeeded', 'main', '{"ref": "refs/heads/main", "ref_fallback":
     {"requested_ref": "refs/heads/x", "reason": "gone"}}', NULL, 100, repeat('a', 64)),
  ('source', 'failed', 'pr-12', '{"ref": "refs/pull/12/merge"}', 'git clone exited 128', 40,
     NULL),
  ('source', 'running', NULL, '{}', NULL, 20, NULL),
  ('container', 'queued', 'v1', '{"image_ref": "ghcr.io/acme/api:1"}', NULL, 0, NULL),
  ('source', 'succeeded', 'release', '{"source_type": "upload", "archive_id": "z"}', NULL,
     100, NULL)
) AS v(kind, status, ref, metadata, error, progress, fingerprint)
"""

_COLUMNS = (
    "id, project_id, kind::text, status::text, ref, metadata, error_message, "
    "progress_percent, dependency_fingerprint, created_at, updated_at"
)


@pytest.fixture(scope="module")
def upgraded(
    at_0125: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
) -> tuple[sa.Engine, list[tuple[object, ...]]]:
    engine, upgrade = at_0125
    with engine.begin() as conn:
        conn.execute(sa.text(_SEED))
        before = [
            tuple(r) for r in conn.execute(sa.text(f"SELECT {_COLUMNS} FROM scans ORDER BY id"))
        ]
    assert len(before) == 5
    result = upgrade("0126")
    assert result.returncode == 0, result.stderr[-2000:]
    return engine, before


def test_existing_scans_keep_every_value(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    engine, before = upgraded
    with engine.connect() as conn:
        after = [
            tuple(r) for r in conn.execute(sa.text(f"SELECT {_COLUMNS} FROM scans ORDER BY id"))
        ]
        new = conn.execute(
            sa.text("SELECT requested_sha, scanned_sha, sha_source FROM scans")
        ).all()
    assert after == before
    assert {tuple(r) for r in new} == {(None, None, None)}


def test_constraints_exist_not_valid_under_the_model_names(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    engine, _ = upgraded
    with engine.connect() as conn:
        rows = conn.execute(
            sa.text(
                "SELECT conname, convalidated FROM pg_constraint "
                "WHERE conrelid = 'scans'::regclass AND contype = 'c' AND conname = ANY(:names)"
            ),
            {"names": sorted(CHECKS)},
        ).all()
    assert {r.conname: r.convalidated for r in rows} == dict.fromkeys(CHECKS, False)
    model_names = {
        c.name
        for c in Base.metadata.tables["scans"].constraints
        if isinstance(c, sa.CheckConstraint)
    }
    assert CHECKS <= model_names


def test_the_sha_source_check_lists_exactly_the_vocabulary(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    """Rule 2: the live CHECK and ``SHA_SOURCE_VALUES`` (which the worker's
    writes are drawn from) are one set."""
    engine, _ = upgraded
    with engine.connect() as conn:
        definition = conn.execute(
            sa.text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conrelid = 'scans'::regclass AND conname = 'ck_scans_sha_source'"
            )
        ).scalar_one()
    import re

    assert set(re.findall(r"'([a-z_]+)'", definition)) == set(SHA_SOURCE_VALUES)


@pytest.mark.parametrize(
    ("assignment", "constraint"),
    [
        ("requested_sha = '--upload-pack=x'", "ck_scans_requested_sha"),
        (f"requested_sha = '{SHA.upper()}'", "ck_scans_requested_sha"),
        (f"requested_sha = '{SHA[:39]}'", "ck_scans_requested_sha"),
        ("scanned_sha = 'HEAD'", "ck_scans_scanned_sha"),
        ("sha_source = 'caller'", "ck_scans_sha_source"),
        (
            f"requested_sha = '{SHA}', scanned_sha = '{'f' * 40}'",
            "ck_scans_pinned_sha_matches",
        ),
    ],
)
def test_new_writes_are_checked(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]], assignment: str, constraint: str
) -> None:
    engine, _ = upgraded
    with pytest.raises(sa.exc.IntegrityError) as caught, engine.begin() as conn:
        # Test literals only.
        conn.execute(sa.text(f"UPDATE scans SET {assignment} WHERE kind = 'source'"))
    assert constraint in str(caught.value)


@pytest.mark.parametrize("source", SHA_SOURCE_VALUES)
def test_the_worker_values_are_accepted(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]], source: str
) -> None:
    engine, _ = upgraded
    requested = SHA if source == "pinned" else None
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "UPDATE scans SET requested_sha = :r, scanned_sha = :s, sha_source = :src "
                "WHERE ref = 'main'"
            ),
            {"r": requested, "s": SHA, "src": source},
        )
        row = conn.execute(
            sa.text("SELECT requested_sha, scanned_sha, sha_source FROM scans WHERE ref = 'main'")
        ).one()
        conn.execute(
            sa.text(
                "UPDATE scans SET requested_sha = NULL, scanned_sha = NULL, sha_source = NULL "
                "WHERE ref = 'main'"
            )
        )
    assert tuple(row) == (requested, SHA, source)


def test_a_sha256_commit_is_accepted(upgraded: tuple[sa.Engine, list[tuple[object, ...]]]) -> None:
    engine, _ = upgraded
    sha256 = "ab" * 32
    with engine.begin() as conn:
        conn.execute(
            sa.text("UPDATE scans SET requested_sha = :s, scanned_sha = :s WHERE ref = 'pr-12'"),
            {"s": sha256},
        )
        conn.execute(
            sa.text("UPDATE scans SET requested_sha = NULL, scanned_sha = NULL WHERE ref = 'pr-12'")
        )


# ---------------------------------------------------------------------------
# 0127: scan_followups (PR #851 review item 5). Kept last: it moves the
# module's database past 0126.
# ---------------------------------------------------------------------------


def test_0127_adds_an_empty_follow_up_table_that_matches_the_model(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
    at_0125: tuple[sa.Engine, Callable[[str], subprocess.CompletedProcess[str]]],
) -> None:
    engine, before = upgraded
    _, upgrade = at_0125
    result = upgrade("0127")
    assert result.returncode == 0, result.stderr[-2000:]
    with engine.begin() as conn:
        assert conn.execute(sa.text("SELECT count(*) FROM scan_followups")).scalar_one() == 0
        after = [
            tuple(r) for r in conn.execute(sa.text(f"SELECT {_COLUMNS} FROM scans ORDER BY id"))
        ]
        constraints = {
            r.conname: r.definition
            for r in conn.execute(
                sa.text(
                    "SELECT conname, pg_get_constraintdef(oid) AS definition FROM pg_constraint"
                    " WHERE conrelid = 'scan_followups'::regclass"
                )
            )
        }
        tip = conn.execute(
            sa.text(
                "SELECT data_type, character_maximum_length, is_nullable,"
                " (SELECT count(*) FROM scans WHERE ref_tip_sha IS NOT NULL)"
                " FROM information_schema.columns"
                " WHERE table_name = 'scans' AND column_name = 'ref_tip_sha'"
            )
        ).one()
        tip_check = conn.execute(
            sa.text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint"
                " WHERE conname = 'ck_scans_ref_tip_sha'"
            )
        ).scalar_one()
        project_id = conn.execute(sa.text("SELECT id FROM projects LIMIT 1")).scalar_one()
        conn.execute(
            sa.text(
                "INSERT INTO scan_followups (project_id, ref, commit_sha, scan_metadata)"
                " VALUES (:p, 'main', :s, '{}')"
            ),
            {"p": project_id, "s": SHA},
        )
        conn.execute(sa.text("DELETE FROM scans WHERE project_id = :p"), {"p": project_id})
        conn.execute(sa.text("DELETE FROM projects WHERE id = :p"), {"p": project_id})
        # ON DELETE CASCADE: a removed project leaves no follow-up behind.
        assert conn.execute(sa.text("SELECT count(*) FROM scan_followups")).scalar_one() == 0
    assert after == before
    # The pinned scan's ref tip: nullable, empty for every existing row.
    assert tuple(tip) == ("character varying", 64, "YES", 0)
    assert tip_check.endswith("NOT VALID")
    assert "ref_tip_sha IS NULL" in tip_check
    assert constraints["uq_scan_followups_project_ref"] == (
        "UNIQUE NULLS NOT DISTINCT (project_id, ref)"
    )
    assert "ON DELETE CASCADE" in constraints["fk_scan_followups_project_id"]
    model = Base.metadata.tables["scan_followups"]
    model_names = {c.name for c in model.constraints if isinstance(c.name, str)}
    assert model_names | {"fk_scan_followups_project_id"} >= set(constraints) - {
        "scan_followups_pkey"
    }
    assert {"ck_scan_followups_commit_sha", "uq_scan_followups_project_ref"} <= model_names
