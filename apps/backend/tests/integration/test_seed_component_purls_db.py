# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``seed_e2e_user --component-count``: which purls the components get.

``components.purl`` is unique across the database. The e2e specs seed once per
test and often with one prefix, so two seeds must not ask for the same purl.
The captures pass a fixed suffix and print the purl, so there it stays plain.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _script_imports(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))


async def _seed(prefix: str, **extra: Any) -> None:
    from scripts import seed_e2e_user

    await seed_e2e_user._seed(
        project_names=[f"purl-{uuid.uuid4().hex[:8]}"],
        email=None,
        password=None,
        with_scan=True,
        component_count=2,
        component_prefix=prefix,
        **extra,
    )


async def _purls(db_factory: async_sessionmaker[Any], prefix: str) -> list[str]:
    from models import Component

    async with db_factory() as session:
        rows = await session.execute(
            select(Component.purl).where(Component.name.startswith(prefix))
        )
        return sorted(rows.scalars())


async def test_two_seeds_with_one_prefix_both_succeed(
    db_factory: async_sessionmaker[Any],
) -> None:
    prefix = f"twice{uuid.uuid4().hex[:8]}"
    await _seed(prefix)
    await _seed(prefix)

    purls = await _purls(db_factory, prefix)
    assert len(set(purls)) == 4
    assert all(p.endswith(("-00000", "-00001")) for p in purls)


async def test_a_fixed_suffix_keeps_the_plain_purl(
    db_factory: async_sessionmaker[Any],
) -> None:
    tag = uuid.uuid4().hex[:8]
    await _seed(f"plain{tag}", stable_suffix=tag)

    assert await _purls(db_factory, f"plain{tag}") == [
        f"pkg:npm/plain{tag}-00000",
        f"pkg:npm/plain{tag}-00001",
    ]
