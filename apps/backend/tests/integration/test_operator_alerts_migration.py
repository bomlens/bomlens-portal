# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The operator alert tables and notification kind, on an empty database and
on one that already holds notifications."""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from alembic.config import Config
from alembic.script import ScriptDirectory
from models.operator_alert import OperatorAlertNotice, OperatorAlertState
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
_USER = uuid.UUID(int=7)
_SEED = f"""
INSERT INTO users (id, email, hashed_password) VALUES ('{_USER}', 'reader@example.com', 'x');
INSERT INTO notifications (user_id, kind, title, body)
VALUES ('{_USER}', 'scan_failed', 'A scan failed', 'It did.')
"""


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _revisions() -> tuple[str, str]:
    """This migration and the one before it, whatever they are numbered."""
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    for script in ScriptDirectory.from_config(config).walk_revisions():
        if script.path.endswith("_operator_alerts.py"):
            assert isinstance(script.down_revision, str)
            return script.revision, script.down_revision
    raise AssertionError("the migration is gone")


@pytest.fixture(params=["empty", "previous"])
def upgraded(request: pytest.FixtureRequest) -> Iterator[tuple[sa.Engine, bool]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_opalert_{uuid.uuid4().hex[:10]}"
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

    revision, previous = _revisions()
    engine = sa.create_engine(target)
    seeded = request.param == "previous"
    try:
        if seeded:
            upgrade(previous)
            with engine.begin() as conn:
                conn.execute(sa.text(_SEED))
        upgrade(revision)
        yield engine, seeded
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def test_the_tables_and_the_kind_can_be_used(upgraded: tuple[sa.Engine, bool]) -> None:
    engine, seeded = upgraded
    now = datetime.now(UTC)
    with engine.begin() as conn:
        if not seeded:
            conn.execute(sa.text(_SEED))
        conn.execute(
            sa.text(
                "INSERT INTO notifications (user_id, kind, title, body)"
                f" VALUES ('{_USER}', 'operator_alert', 't', 'b')"
            )
        )
        kinds = conn.scalars(sa.text("SELECT kind::text FROM notifications")).all()
        assert sorted(kinds) == ["operator_alert", "scan_failed"]
        conn.execute(
            sa.insert(OperatorAlertState).values(
                subject="backup",
                bad_since=now,
                last_checked_at=now,
                restore_checked_at=now,
            )
        )
        conn.execute(
            sa.insert(OperatorAlertNotice).values(
                id=uuid.uuid4(),
                alert_group="backup",
                event="problem",
                severity="warning",
                subjects=["backup"],
                message_key="operator_alert_backup_problem",
                params={},
                opens_ticket=True,
                created_at=now,
            )
        )


@pytest.mark.parametrize(
    "values",
    [
        {"notified_severity": "warning"},
        {"notified_severity": "loud", "notified_at": datetime(2026, 1, 1, tzinfo=UTC)},
    ],
)
def test_a_state_that_makes_no_sense_is_refused(values: dict[str, object]) -> None:
    from core.config import database_url_sync

    engine = sa.create_engine(database_url_sync())
    now = datetime.now(UTC)
    with engine.connect() as conn, pytest.raises(
        sa.exc.IntegrityError, match="ck_operator_alert_states_"
    ):
        conn.execute(
            sa.insert(OperatorAlertState).values(
                subject=f"test:{uuid.uuid4()}",
                last_checked_at=now,
                restore_checked_at=now,
                **values,
            )
        )
    engine.dispose()
