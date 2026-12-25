# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The run-time vocabulary check (``tests/_audit_target_guard.py``) sees each way in."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import async_sessionmaker

from models import AuditLog
from tests import _audit_target_guard as guard
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _row(name: str) -> dict[str, Any]:
    return {"id": uuid.uuid4(), "action": "update", "target_table": name, "diff": {}}


async def test_every_sqlalchemy_insert_is_seen(db_factory: async_sessionmaker[Any]) -> None:
    async with db_factory() as s:
        orm = AuditLog(**_row("guard_orm"))
        s.add(orm)
        attribute = AuditLog(**_row("projects"))
        attribute.target_table = "guard_attribute"
        s.add(attribute)
        await s.flush()
        await s.execute(insert(AuditLog), [_row("guard_bulk_a"), _row("guard_bulk_b")])
        await s.execute(insert(AuditLog).values(_row("guard_values")))
        await s.execute(insert(AuditLog).values([_row("guard_multi_a"), _row("guard_multi_b")]))
        await s.execute(insert(AuditLog.__table__), _row("guard_core"))  # type: ignore[arg-type]
        await s.rollback()

    assert guard.take_unknown() == {
        "guard_orm",
        "guard_attribute",
        "guard_bulk_a",
        "guard_bulk_b",
        "guard_values",
        "guard_multi_a",
        "guard_multi_b",
        "guard_core",
    }


async def test_names_in_the_vocabulary_are_not_reported(
    db_factory: async_sessionmaker[Any],
) -> None:
    async with db_factory() as s:
        s.add(AuditLog(**_row("projects")))
        s.add(AuditLog(**_row("teams")))
        await s.flush()
        await s.rollback()

    assert guard.take_unknown() == set()


@pytest.mark.audit_target_outside_vocabulary("guard_marked")
async def test_a_marked_name_passes(db_factory: async_sessionmaker[Any]) -> None:
    async with db_factory() as s:
        s.add(AuditLog(**_row("guard_marked")))
        await s.flush()
        await s.rollback()
