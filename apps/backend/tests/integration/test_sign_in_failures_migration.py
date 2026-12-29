# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The table of failed sign-in counts, on an empty database and on one that
already has accounts, and the rows it refuses."""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from alembic.config import Config
from alembic.script import ScriptDirectory
from models import SignInFailureCount
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
_USER = uuid.UUID(int=8)
_HOUR = datetime(2026, 3, 4, 10, tzinfo=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _revisions() -> tuple[str, str]:
    """This migration and the one before it, whatever they are numbered."""
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    for script in ScriptDirectory.from_config(config).walk_revisions():
        if script.path.endswith("_sign_in_failure_counts.py"):
            assert isinstance(script.down_revision, str)
            return script.revision, script.down_revision
    raise AssertionError("the migration is gone")


@pytest.fixture(params=["empty", "previous"])
def upgraded(request: pytest.FixtureRequest) -> Iterator[sa.Engine]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_signfail_{uuid.uuid4().hex[:10]}"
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
    add_user = sa.text(
        f"INSERT INTO users (id, email, hashed_password) VALUES ('{_USER}', 'a@example.com', 'x')"
    )
    try:
        if request.param == "previous":
            upgrade(previous)
            with engine.begin() as conn:
                conn.execute(add_user)
        upgrade(revision)
        if request.param == "empty":
            with engine.begin() as conn:
                conn.execute(add_user)
        yield engine
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def _row(**values: Any) -> sa.Insert:
    return sa.insert(SignInFailureCount).values(**{"bucket_start": _HOUR, **values})


def test_the_table_takes_one_row_per_hour_and_subject(upgraded: sa.Engine) -> None:
    each: tuple[dict[str, Any], ...] = (
        {"kind": "total"},
        {"kind": "address", "address": "203.0.113.7"},
        {"kind": "address", "address": "2001:db8::/64"},
        {"kind": "user", "user_id": _USER},
    )
    with upgraded.begin() as conn:
        for values in each:
            conn.execute(_row(**values))
    for values in each:
        with upgraded.connect() as conn, pytest.raises(sa.exc.IntegrityError, match="uq_sign_in"):
            conn.execute(_row(**values))
    with upgraded.begin() as conn:
        conn.execute(sa.text("DELETE FROM users"))
        kinds = conn.scalars(sa.text("SELECT kind FROM sign_in_failure_counts ORDER BY kind"))
        assert kinds.all() == ["address", "address", "total"]


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"kind": "other"}, "kind"),
        ({"kind": "total", "address": "203.0.113.7"}, "kind"),
        ({"kind": "address"}, "kind"),
        ({"kind": "user"}, "kind"),
        ({"kind": "address", "address": "203.0.113.7", "unknown_account_count": 1}, "kind"),
        ({"kind": "address", "address": "203.0.113.7", "unresolved_account_count": 1}, "kind"),
        ({"kind": "total", "wrong_code_count": -1}, "not_negative"),
        ({"kind": "total", "bucket_start": _HOUR + timedelta(minutes=30)}, "bucket_hour"),
    ],
)
def test_a_row_that_makes_no_sense_is_refused(values: dict[str, Any], constraint: str) -> None:
    from core.config import database_url_sync

    engine = sa.create_engine(database_url_sync())
    with (
        engine.connect() as conn,
        pytest.raises(sa.exc.IntegrityError, match=f"ck_sign_in_failure_counts_{constraint}"),
    ):
        conn.execute(_row(**values))
    engine.dispose()
