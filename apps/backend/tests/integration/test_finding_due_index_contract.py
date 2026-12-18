# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The due index's closed-status list is a copy, so it is compared (ER28a).

Migration 0117 (stage 2b-17) dropped ``ix_vuln_findings_due`` with the
columns it covered, so only the record in 0081 is still compared, and the
index's absence is asserted; what follows is the history of the copy.

``services.policy_gate._CLOSED_FINDING_STATUSES`` is the vocabulary for "this
finding is finished". Migration 0081 needs the same list inside a partial index
predicate, and DDL cannot import Python. That makes it a copy, and rule 2 says
a copy gets an equality test.

What makes this copy worth the trouble: a partial index whose predicate stops
matching the query is NOT an error. Postgres simply stops using it. Nothing
fails, nothing logs, and the only symptom is a query that got slower. So the
test has to be the thing that notices.

Both directions, because they fail differently:
  - the migration CONSTANT against the Python tuple catches editing one and not
    the other in source;
  - the LIVE index predicate against the Python tuple catches a database whose
    index was built from an older revision, which the constant alone cannot see.

If these fail, do NOT edit 0081
-------------------------------
The obvious repair when the vocabulary changes is to edit the predicate in
migration 0081 until these go green. That is the wrong repair, and it is wrong
in a way that hides itself.

Migrations are forward-only and 0081 has already run everywhere it is going to
run. Editing it changes nothing about an existing database: the index there was
built by the old text and stays built that way. These tests rebuild from
scratch, so they would go green while every deployed database keeps an index
whose predicate no longer matches the query. A partial index that stops
matching is not an error, it is just unused, so nothing would ever report it.

Changing the vocabulary means writing a NEW migration that drops and recreates
``ix_vuln_findings_due`` with the new predicate, and updating the tuple in 0081
only as a record of what that revision created.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from tests._db_required import migrate_to_head

BACKEND_ROOT = Path(__file__).resolve().parent.parent.parent
pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def db_session():  # noqa: ANN201
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        yield session
    await engine.dispose()


def _migration_constant() -> frozenset[str]:
    import importlib.util

    path = (
        BACKEND_ROOT / "alembic" / "versions" / "0081_finding_assignment.py"
    )
    spec = importlib.util.spec_from_file_location("_m0081", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return frozenset(module.CLOSED_STATUSES_IN_DUE_INDEX)


def test_the_migration_constant_matches_the_gate_vocabulary() -> None:
    from services.policy_gate import _CLOSED_FINDING_STATUSES

    assert _migration_constant() == frozenset(_CLOSED_FINDING_STATUSES), (
        "the due index's closed-status list has drifted from the gate's. A "
        "partial index whose predicate no longer matches the query is not an "
        "error: Postgres stops using it and the only symptom is a slower query. "
        "FIX FORWARD: do not edit 0081's predicate to match. It has already run, "
        "so editing it leaves every existing database's index built from the old "
        "text while this test goes green. Add a NEW migration that drops and "
        "recreates ix_vuln_findings_due."
    )








async def test_migration_0117_dropped_the_index_with_its_column(db_session) -> None:  # noqa: ANN001
    """Stage 2b-17: ``vulnerability_findings.due_on`` and ``status`` moved to
    the identity row and migration 0117 dropped them, and the index over them
    with them; the open-due index of the finding layer
    (``ix_security_findings_open_due``) answers that question now. The copy
    in 0081 stays as the record of what that revision built."""
    import importlib.util

    (path,) = (BACKEND_ROOT / "alembic" / "versions").glob("0117_*.py")
    spec = importlib.util.spec_from_file_location("rev_0117", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert "ix_vuln_findings_due" in module.DROPPED_INDEXES
    found = (
        await db_session.execute(
            text("SELECT indexname FROM pg_indexes WHERE indexname = 'ix_vuln_findings_due'")
        )
    ).scalar_one_or_none()
    assert found is None
    assert (
        await db_session.execute(
            text(
                "SELECT indexname FROM pg_indexes "
                "WHERE indexname = 'ix_security_findings_open_due'"
            )
        )
    ).scalar_one_or_none() == "ix_security_findings_open_due"
