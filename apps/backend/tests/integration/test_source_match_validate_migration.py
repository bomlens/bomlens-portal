# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""0162 validates the CHECKs of 0161 after they are committed."""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
CHECKS = {
    "ck_source_match_items_first_state",
    "ck_security_findings_resolution_context",
    "ck_security_finding_episodes_resolution_context",
}


@pytest.fixture
def database() -> Iterator[tuple[sa.Engine, str]]:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_mig0162_{uuid.uuid4().hex[:10]}"
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    target = url.set(database=name)
    engine = sa.create_engine(target)
    try:
        yield (
            engine,
            target.set(drivername="postgresql+asyncpg").render_as_string(hide_password=False),
        )
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def _upgrade(url: str, to: str) -> None:
    env = {**os.environ, "DATABASE_URL": url}
    env.pop("DATABASE_URL_OWNER", None)
    env.pop("DATABASE_URL_APP", None)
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


def _validated(engine: sa.Engine) -> dict[str, bool]:
    with engine.connect() as conn:
        rows = conn.execute(
            sa.text("SELECT conname, convalidated FROM pg_constraint WHERE conname = ANY(:names)"),
            {"names": sorted(CHECKS)},
        )
        return {name: validated for name, validated in rows}


def test_the_checks_are_validated_while_others_write(database: tuple[sa.Engine, str]) -> None:
    engine, url = database
    _upgrade(url, "0161")
    assert _validated(engine) == dict.fromkeys(CHECKS, False)
    tables = ("source_match_items", "security_findings", "security_finding_episodes")
    with engine.connect() as writer:
        for table in tables:
            # The lock of an INSERT or UPDATE, held until the end.
            writer.execute(sa.text(f"LOCK TABLE {table} IN ROW EXCLUSIVE MODE"))
        _upgrade(url, "0162")
    assert _validated(engine) == dict.fromkeys(CHECKS, True)


def test_two_upgrades_at_once(database: tuple[sa.Engine, str]) -> None:
    """The second one waits for the first to the end, and finds nothing to do."""
    engine, url = database
    _upgrade(url, "0160")
    with ThreadPoolExecutor(2) as pool:
        for done in [pool.submit(_upgrade, url, "head") for _ in range(2)]:
            done.result()
    assert _validated(engine) == dict.fromkeys(CHECKS, True)
    with engine.connect() as conn:
        held = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = "
        own = "(SELECT oid FROM pg_database WHERE datname = current_database())"
        assert conn.scalar(sa.text(held + own)) == 0
