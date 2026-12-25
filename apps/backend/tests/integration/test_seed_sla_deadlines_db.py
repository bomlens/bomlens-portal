# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``seed_e2e_user --with-sla-deadlines``: the SLA column of the seeded findings.

The visual and documentation captures photograph a seeded project's
vulnerability list. Without a deadline on the identity rows the SLA cell is
empty for every finding.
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


@pytest.mark.parametrize("with_sla_deadlines", [True, False])
async def test_the_flag_gives_the_findings_their_deadline(
    db_factory: async_sessionmaker[Any], with_sla_deadlines: bool
) -> None:
    from models import SecurityFinding
    from scripts import seed_e2e_user

    tag = uuid.uuid4().hex[:8]
    summary = await seed_e2e_user._seed(
        project_names=[f"sla-{tag}"],
        email=None,
        password=None,
        with_scan=True,
        component_count=10,
        component_prefix=f"sla-{tag}",
        vulnerability_count=20,
        with_sla_deadlines=with_sla_deadlines,
    )

    project_id = uuid.UUID(summary["project_ids"][0])  # type: ignore[index]
    async with db_factory() as session:
        rows = (
            await session.execute(
                select(SecurityFinding).where(SecurityFinding.project_id == project_id)
            )
        ).scalars().all()
    assert rows

    if not with_sla_deadlines:
        assert {(r.status, r.due_on) for r in rows} == {(None, None)}
        return

    # The state is the seeded verdict, so no status on screen changes.
    assert all(r.status == (r.verdict_status or "new") for r in rows)
    assert len({r.status for r in rows}) > 1
    # Every severity with a remediation window has a deadline, no other has.
    with_window = {"critical", "high", "medium", "low"}
    assert {r.severity for r in rows} & with_window
    assert all((r.due_on is not None) == (r.severity in with_window) for r in rows)


async def test_a_finding_that_already_has_a_state_keeps_it(
    db_factory: async_sessionmaker[Any],
) -> None:
    from models import Scan, SecurityFinding
    from scripts import seed_e2e_user
    from services.sca_verdict_seed import seed_sla_deadlines

    tag = uuid.uuid4().hex[:8]
    summary = await seed_e2e_user._seed(
        project_names=[f"sla-keep-{tag}"],
        email=None,
        password=None,
        with_scan=True,
        component_count=10,
        component_prefix=f"sla-keep-{tag}",
        vulnerability_count=4,
        with_sla_deadlines=True,
    )
    project_id = uuid.UUID(summary["project_ids"][0])  # type: ignore[index]

    async with db_factory() as session:
        row = (
            await session.execute(
                select(SecurityFinding)
                .where(SecurityFinding.project_id == project_id)
                .limit(1)
            )
        ).scalar_one()
        row.status = "analyzing"
        row.verdict_status = "exploitable"
        await session.commit()
        row_id = row.id
        scan_ids = list(
            (
                await session.execute(select(Scan.id).where(Scan.project_id == project_id))
            ).scalars()
        )
        await session.run_sync(lambda sync: seed_sla_deadlines(sync, scan_ids))
        await session.commit()
        kept = await session.get(SecurityFinding, row_id, populate_existing=True)

    assert kept is not None and kept.status == "analyzing"
