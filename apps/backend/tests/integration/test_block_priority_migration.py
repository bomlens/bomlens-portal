# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0139 (unit 4-23) on a throwaway database migrated to 0138 and
seeded with SQL as 0138 left it.

What this pins:

* existing policy rows keep every value they had, and ``block_priority``
  reads NULL on them;
* the CHECK exists under the model's name, is validated, lists exactly the
  vocabulary, refuses a value outside it and accepts every tier and NULL;
* the app role can write the new column without a new grant (0121's grant
  covers the table).
"""

from __future__ import annotations

import os
import re
import subprocess
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from models import Base
from models.security_check_vocab import CHECK_POLICY_BLOCK_PRIORITY_VALUES
from tests._db_required import migrate_to_head, no_app_role

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
CHECK = "ck_security_check_policies_block_priority"
Upgrade = Callable[[str], subprocess.CompletedProcess[str]]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(scope="module")
def at_0138() -> Iterator[tuple[sa.Engine, Upgrade]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_mig0139_{uuid.uuid4().hex[:10]}"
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
        assert upgrade("0138").returncode == 0
        yield engine, upgrade
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


#: An organization row and a group row with every 0121 field set, and one
#: row that decides nothing: the shapes a 0138 database holds.
_SEED = """
WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O', 'o') RETURNING id),
g AS (INSERT INTO groups (organization_id, name, slug)
      SELECT id, 'G', 'g' FROM o RETURNING id, organization_id)
INSERT INTO security_check_policies
  (organization_id, group_id, check_type, block_severity, enforcement_mode, missing_run_mode)
SELECT g.organization_id, v.grp, v.check_type, v.sev, v.mode, v.missing
FROM g, LATERAL (VALUES
  (NULL::uuid, 'sca', 'high', 'block', 'failed'),
  (g.id, 'sast', 'medium', 'warn', 'pending'),
  (g.id, 'iac', NULL, NULL, NULL)
) AS v(grp, check_type, sev, mode, missing)
"""

#: A project with a pair state row, as the judgment leaves it.
_SEED_PAIR = """
WITH p AS (INSERT INTO projects (group_id, name, slug)
           SELECT id, 'P', 'p' FROM groups RETURNING id)
INSERT INTO security_check_judgment_states (project_id, check_type) SELECT id, 'sca' FROM p
"""

_COLUMNS = (
    "id, organization_id, group_id, check_type, block_severity, enforcement_mode, "
    "missing_run_mode, created_by_user_id, created_at, updated_at"
)


@pytest.fixture(scope="module")
def upgraded(at_0138: tuple[sa.Engine, Upgrade]) -> tuple[sa.Engine, list[tuple[object, ...]]]:
    engine, upgrade = at_0138
    with engine.begin() as conn:
        conn.execute(sa.text(_SEED))
        conn.execute(sa.text(_SEED_PAIR))
        before = [
            tuple(r)
            for r in conn.execute(
                sa.text(f"SELECT {_COLUMNS} FROM security_check_policies ORDER BY id")
            )
        ]
    assert len(before) == 3
    result = upgrade("0139")
    assert result.returncode == 0, result.stderr[-2000:]
    return engine, before


def test_existing_rows_keep_every_value_and_read_null(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    engine, before = upgraded
    with engine.connect() as conn:
        after = [
            tuple(r)
            for r in conn.execute(
                sa.text(f"SELECT {_COLUMNS} FROM security_check_policies ORDER BY id")
            )
        ]
        new = conn.execute(sa.text("SELECT block_priority FROM security_check_policies")).all()
    assert after == before
    assert {r[0] for r in new} == {None}


def test_an_existing_pair_owes_a_priority_computation(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    """Rows from before the revision, and one an old release still inserts."""
    engine, _ = upgraded
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO security_check_judgment_states (project_id, check_type) "
                "SELECT id, 'sast' FROM projects"
            )
        )
        rows = conn.execute(
            sa.text(
                "SELECT check_type, priority_inputs_revision, priority_settled_revision, "
                "priority_settled_model, priority_attempted_at "
                "FROM security_check_judgment_states ORDER BY 1"
            )
        ).all()
    assert [tuple(r) for r in rows] == [
        ("sast", 0, None, None, None),
        ("sca", 0, None, None, None),
    ]


def test_the_check_is_validated_and_lists_the_vocabulary(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    engine, _ = upgraded
    with engine.connect() as conn:
        row = conn.execute(
            sa.text(
                "SELECT convalidated, pg_get_constraintdef(oid) AS definition FROM pg_constraint "
                "WHERE conrelid = 'security_check_policies'::regclass AND conname = :name"
            ),
            {"name": CHECK},
        ).one()
        column = conn.execute(
            sa.text(
                "SELECT is_nullable, character_maximum_length FROM information_schema.columns "
                "WHERE table_name = 'security_check_policies' AND column_name = 'block_priority'"
            )
        ).one()
    assert row.convalidated is True
    assert set(re.findall(r"'([a-z_]+)'", row.definition)) == set(
        CHECK_POLICY_BLOCK_PRIORITY_VALUES
    )
    assert tuple(column) == ("YES", 16)
    model_names = {
        c.name
        for c in Base.metadata.tables["security_check_policies"].constraints
        if isinstance(c, sa.CheckConstraint)
    }
    assert CHECK in model_names


@pytest.mark.parametrize("value", ["critical", "URGENT", "", "none"])
def test_a_value_outside_the_tiers_is_refused(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]], value: str
) -> None:
    engine, _ = upgraded
    with pytest.raises(sa.exc.IntegrityError) as caught, engine.begin() as conn:
        conn.execute(
            sa.text("UPDATE security_check_policies SET block_priority = :v"), {"v": value}
        )
    assert CHECK in str(caught.value)


@pytest.mark.parametrize("value", [*CHECK_POLICY_BLOCK_PRIORITY_VALUES, None])
def test_every_tier_and_null_are_accepted(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]], value: str | None
) -> None:
    engine, _ = upgraded
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "UPDATE security_check_policies SET block_priority = :v WHERE check_type = 'sca'"
            ),
            {"v": value},
        )
        stored = conn.execute(
            sa.text("SELECT block_priority FROM security_check_policies WHERE check_type = 'sca'")
        ).scalar_one()
        conn.execute(sa.text("UPDATE security_check_policies SET block_priority = NULL"))
    assert stored == value


def test_the_app_role_needs_no_new_grant(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    engine, _ = upgraded
    with engine.connect() as conn:
        role = conn.execute(
            sa.text("SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app'")
        ).scalar_one_or_none()
        if role is None:
            no_app_role("no trustedoss_app role in this cluster")
        allowed = conn.execute(
            sa.text(
                "SELECT has_column_privilege('trustedoss_app', 'security_check_policies', "
                "'block_priority', 'INSERT') AND has_column_privilege('trustedoss_app', "
                "'security_check_policies', 'block_priority', 'UPDATE')"
            )
        ).scalar_one()
    assert allowed is True
