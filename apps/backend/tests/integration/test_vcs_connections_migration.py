# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0130 (unit 4-07) on a throwaway database migrated to 0129 and
seeded with an app credential as 0129 left it.

What this pins: existing app credentials keep every value and read
``post_commit_statuses = false``; the two new tables and their constraints
exist under the model's names; the host kind CHECK refuses an unknown kind;
the model and the migration declare the same columns.
"""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from models import Base
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
FROM = "0129"
TO = "0130"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(scope="module")
def upgraded() -> Iterator[tuple[sa.Engine, list[tuple[object, ...]]]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_mig0130_{uuid.uuid4().hex[:10]}"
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
        assert upgrade(FROM).returncode == 0
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    """
                    WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O', 'o')
                               RETURNING id),
                    g AS (INSERT INTO groups (organization_id, name, slug)
                          SELECT id, 'G', 'g' FROM o RETURNING id)
                    INSERT INTO github_app_credentials (team_id, app_id, app_slug,
                                                        private_key_encrypted)
                    SELECT id, '123', 'slug', 'ciphertext' FROM g
                    """
                )
            )
            before = [
                tuple(r)
                for r in conn.execute(
                    sa.text(
                        "SELECT id, team_id, app_id, app_slug, private_key_encrypted, "
                        "created_at, updated_at, revoked_at FROM github_app_credentials"
                    )
                )
            ]
        result = upgrade(TO)
        assert result.returncode == 0, result.stderr[-2000:]
        yield engine, before
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def test_existing_app_credentials_keep_their_values_and_start_off(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    engine, before = upgraded
    with engine.connect() as conn:
        after = [
            tuple(r)
            for r in conn.execute(
                sa.text(
                    "SELECT id, team_id, app_id, app_slug, private_key_encrypted, "
                    "created_at, updated_at, revoked_at FROM github_app_credentials"
                )
            )
        ]
        flags = conn.execute(
            sa.text(
                "SELECT post_commit_statuses, commit_status_namespaces FROM github_app_credentials"
            )
        ).all()
        assert after == before
        # Off, and no account-wide namespaces: an existing credential posts
        # nothing until a super_admin decides.
        assert [tuple(f) for f in flags] == [(False, [])]


def test_a_new_binding_starts_without_a_namespace_list(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    engine, _ = upgraded
    with engine.begin() as conn:
        group_id = conn.execute(sa.text("SELECT id FROM groups LIMIT 1")).scalar_one()
        connection_id = conn.execute(
            sa.text(
                "INSERT INTO vcs_connections (host_kind, name, base_url, api_base_url, "
                "token_encrypted, token_user_id) VALUES ('gitlab', 'n3', 'b', 'a', 't', '1') "
                "RETURNING id"
            )
        ).scalar_one()
        namespaces = conn.execute(
            sa.text(
                "INSERT INTO vcs_connection_groups (connection_id, group_id) VALUES (:c, :g) "
                "RETURNING allowed_namespaces"
            ),
            {"c": connection_id, "g": group_id},
        ).scalar_one()
        assert namespaces == []
        with pytest.raises(sa.exc.IntegrityError):
            conn.execute(sa.text("UPDATE vcs_connection_groups SET allowed_namespaces = NULL"))


def test_new_tables_match_the_model(upgraded: tuple[sa.Engine, list[tuple[object, ...]]]) -> None:
    engine, _ = upgraded
    inspector = sa.inspect(engine)
    for table in ("vcs_connections", "vcs_connection_groups", "github_app_credentials"):
        db_columns = {c["name"] for c in inspector.get_columns(table)}
        assert db_columns == set(Base.metadata.tables[table].columns.keys())
    assert {c["name"] for c in inspector.get_check_constraints("vcs_connections")} >= {
        "ck_vcs_connections_host_kind"
    }
    assert {u["name"] for u in inspector.get_unique_constraints("vcs_connections")} == {
        "uq_vcs_connections_name"
    }
    assert {u["name"] for u in inspector.get_unique_constraints("vcs_connection_groups")} == {
        "uq_vcs_connection_groups_connection_group"
    }
    assert "ix_vcs_connection_groups_group_id" in {
        i["name"] for i in inspector.get_indexes("vcs_connection_groups")
    }


def test_the_host_kind_check_refuses_an_unknown_kind(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    engine, _ = upgraded
    with pytest.raises(sa.exc.IntegrityError), engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO vcs_connections (host_kind, name, base_url, api_base_url, "
                "token_encrypted, token_user_id) VALUES ('bitbucket', 'n', 'b', 'a', 't', '1')"
            )
        )


def test_deleting_a_connection_removes_its_bindings(
    upgraded: tuple[sa.Engine, list[tuple[object, ...]]],
) -> None:
    engine, _ = upgraded
    with engine.begin() as conn:
        group_id = conn.execute(sa.text("SELECT id FROM groups LIMIT 1")).scalar_one()
        connection_id = conn.execute(
            sa.text(
                "INSERT INTO vcs_connections (host_kind, name, base_url, api_base_url, "
                "token_encrypted, token_user_id) VALUES ('gitlab', 'n2', 'b', 'a', 't', '1') "
                "RETURNING id"
            )
        ).scalar_one()
        conn.execute(
            sa.text("INSERT INTO vcs_connection_groups (connection_id, group_id) VALUES (:c, :g)"),
            {"c": connection_id, "g": group_id},
        )
        conn.execute(sa.text("DELETE FROM vcs_connections WHERE id = :c"), {"c": connection_id})
        left = conn.execute(
            sa.text("SELECT count(*) FROM vcs_connection_groups WHERE connection_id = :c"),
            {"c": connection_id},
        ).scalar_one()
    assert left == 0
