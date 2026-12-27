# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``seed_e2e_user --real-licenses``: license ids the verdict rules know.

The made-up ids are all judged ``unknown``, so a verdict filter could not be
shown to keep some rows and drop others. The real rows are shared by every
seed that asks for them.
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


async def _seed(**extra: Any) -> uuid.UUID:
    from scripts import seed_e2e_user

    tag = uuid.uuid4().hex[:8]
    summary = await seed_e2e_user._seed(
        project_names=[f"real-{tag}"],
        email=None,
        password=None,
        with_scan=True,
        component_count=4,
        component_prefix=f"real-{tag}",
        real_licenses=True,
        **extra,
    )
    return uuid.UUID(summary["project_ids"][0])  # type: ignore[index]


async def test_each_seed_gets_one_license_of_every_verdict(
    db_factory: async_sessionmaker[Any],
) -> None:
    from models import License, LicenseFinding, Scan
    from services.license_conflict import expression_verdict

    # Twice: the second seed finds the rows of the first.
    for project_id in (await _seed(), await _seed()):
        async with db_factory() as session:
            ids = set(
                (
                    await session.execute(
                        select(License.spdx_id)
                        .join(LicenseFinding, LicenseFinding.license_id == License.id)
                        .join(Scan, Scan.id == LicenseFinding.scan_id)
                        .where(Scan.project_id == project_id)
                    )
                ).scalars()
            )
        verdicts = [expression_verdict(spdx_id, "MIT") for spdx_id in ids]
        assert sorted(v.verdict for v in verdicts if v is not None) == [
            "compatible",
            "conditional",
            "incompatible",
            "unknown",
        ]


async def test_shared_licenses_are_not_given_obligations() -> None:
    with pytest.raises(ValueError, match="--with-obligations"):
        await _seed(with_obligations=True)
