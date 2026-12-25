# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0144 on a throwaway database migrated to 0143 and seeded as 0143
left it: the rows stay as they were, and the new unique indexes accept and
refuse what the receivers rely on."""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from models import WebhookDelivery
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
P1, P2 = uuid.UUID(int=1), uuid.UUID(int=2)
UNIQUE = {
    "uq_webhook_deliveries_provider_project_delivery",
    "uq_webhook_deliveries_app_delivery",
}

_SEED = f"""
WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O', 'o') RETURNING id),
g AS (INSERT INTO groups (organization_id, name, slug)
      SELECT id, 'G', 'g' FROM o RETURNING id)
INSERT INTO projects (id, group_id, name, slug, git_url)
SELECT v.id::uuid, g.id, v.slug, v.slug, 'https://github.com/acme/api'
FROM g, (VALUES ('{P1}', 'p1'), ('{P2}', 'p2')) AS v(id, slug);
INSERT INTO webhook_deliveries
  (provider, delivery_id, event_type, payload_hash, project_id, outcome)
VALUES
  ('github', 'one', 'push', repeat('a', 64), '{P1}', 'enqueued'),
  ('gitlab', 'one', 'Push Hook', repeat('b', 64), '{P1}', 'skipped_team_at_capacity'),
  ('github', 'gone', 'push', repeat('c', 64), NULL, 'enqueued'),
  ('github', 'app:one', 'pull_request', repeat('d', 64), NULL, 'ignored'),
  ('github', 'old', 'push', repeat('e', 64), '{P2}', NULL);
"""

_ROWS = "SELECT * FROM webhook_deliveries ORDER BY id"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(scope="module")
def upgraded() -> Iterator[tuple[sa.Engine, list[dict[str, object]]]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_mig0144_{uuid.uuid4().hex[:10]}"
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
        upgrade("0143")
        with engine.begin() as conn:
            conn.execute(sa.text(_SEED))
            before = [dict(row) for row in conn.execute(sa.text(_ROWS)).mappings()]
        upgrade("0144")
        yield engine, before
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def test_existing_deliveries_are_unchanged(
    upgraded: tuple[sa.Engine, list[dict[str, object]]],
) -> None:
    engine, before = upgraded
    with engine.connect() as conn:
        after = [dict(row) for row in conn.execute(sa.text(_ROWS)).mappings()]
    assert len(before) == 5
    assert after == before


def test_the_unique_indexes_are_the_models(
    upgraded: tuple[sa.Engine, list[dict[str, object]]],
) -> None:
    engine, _ = upgraded
    live = {
        index["name"]: index["column_names"]
        for index in sa.inspect(engine).get_indexes("webhook_deliveries")
        if index["unique"]
    }
    table = WebhookDelivery.__table__
    assert isinstance(table, sa.Table)
    model = {
        index.name: [column.name for column in index.columns]
        for index in table.indexes
        if index.unique
    }
    assert live == model
    assert set(live) == UNIQUE


def _insert(
    conn: sa.Connection, provider: str, delivery_id: str, project_id: uuid.UUID | None
) -> None:
    conn.execute(
        sa.text(
            "INSERT INTO webhook_deliveries "
            "(provider, delivery_id, event_type, payload_hash, project_id) "
            "VALUES (:provider, :delivery, 'push', repeat('f', 64), :project)"
        ),
        {"provider": provider, "delivery": delivery_id, "project": project_id},
    )


@pytest.mark.parametrize(
    ("provider", "delivery_id", "project_id", "refused_by"),
    [
        ("github", "one", P1, "uq_webhook_deliveries_provider_project_delivery"),
        ("gitlab", "one", P1, "uq_webhook_deliveries_provider_project_delivery"),
        ("github", "app:one", None, "uq_webhook_deliveries_app_delivery"),
        ("github", "one", P2, None),
        ("gitlab", "old", P2, None),
    ],
)
def test_what_counts_as_a_duplicate(
    upgraded: tuple[sa.Engine, list[dict[str, object]]],
    provider: str,
    delivery_id: str,
    project_id: uuid.UUID | None,
    refused_by: str | None,
) -> None:
    engine, _ = upgraded
    with engine.connect() as conn:
        if refused_by is None:
            _insert(conn, provider, delivery_id, project_id)
        else:
            with pytest.raises(sa.exc.IntegrityError, match=refused_by):
                _insert(conn, provider, delivery_id, project_id)
        conn.rollback()


def test_deleting_two_projects_with_one_delivery_id(
    upgraded: tuple[sa.Engine, list[dict[str, object]]],
) -> None:
    engine, _ = upgraded
    with engine.connect() as conn:
        _insert(conn, "github", "one", P2)
        for project_id in (P1, P2):
            conn.execute(sa.text("DELETE FROM projects WHERE id = :p"), {"p": project_id})
        projects = conn.execute(
            sa.text(
                "SELECT project_id FROM webhook_deliveries "
                "WHERE provider = 'github' AND delivery_id = 'one'"
            )
        ).scalars()
        assert list(projects) == [None, None]
        conn.rollback()
