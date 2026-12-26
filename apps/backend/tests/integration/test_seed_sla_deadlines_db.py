# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``seed_e2e_user --with-sla-deadlines``: the SLA column of the seeded findings.

The visual and documentation captures photograph a seeded project's
vulnerability list. Without a deadline on the identity rows the SLA cell is
empty for every finding.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta, timezone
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


@pytest.mark.parametrize("history_on", [True, False])
async def test_the_state_it_writes_is_recorded_once(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch, history_on: bool
) -> None:
    from models import Scan, SecurityFinding
    from models.security_finding_episode import SecurityFindingEpisode
    from scripts import seed_e2e_user
    from services.sca_verdict_seed import seed_sla_deadlines
    from services.security_finding_sla import is_open

    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true" if history_on else "false")
    tag = uuid.uuid4().hex[:8]
    seed: dict[str, Any] = {
        "project_names": [f"sla-history-{tag}"],
        "email": None,
        "password": None,
        "with_scan": True,
        "component_count": 10,
        "component_prefix": f"sla-history-{tag}",
        "vulnerability_count": 20,
        "with_sla_deadlines": True,
    }
    summary = await seed_e2e_user._seed(**seed)
    project_id = uuid.UUID(summary["project_ids"][0])  # type: ignore[index]

    async def state() -> tuple[set[tuple[Any, ...]], set[tuple[Any, ...]]]:
        async with db_factory() as session:
            findings = (
                await session.execute(
                    select(SecurityFinding).where(SecurityFinding.project_id == project_id)
                )
            ).scalars()
            episodes = (
                await session.execute(
                    select(SecurityFindingEpisode).where(
                        SecurityFindingEpisode.project_id == project_id
                    )
                )
            ).scalars()
            return (
                {
                    (f.id, f.check_type, f.status, f.sla_started_at, f.due_on, f.resolved_at)
                    for f in findings
                },
                {(e.finding_id, e.episode_no, e.opened_at, e.resolved_at) for e in episodes},
            )

    findings, episodes = await state()
    opened = {
        (finding_id, 1, started, None)
        for finding_id, check_type, status, started, _, resolved in findings
        if is_open(check_type, status, resolved)
    }
    assert opened
    assert episodes == (opened if history_on else set())

    async with db_factory() as session:
        scan_ids = list(
            (
                await session.execute(select(Scan.id).where(Scan.project_id == project_id))
            ).scalars()
        )
        again = await session.run_sync(lambda sync: seed_sla_deadlines(sync, scan_ids))
        await session.commit()
    assert again == 0
    assert await state() == (findings, episodes)


@pytest.mark.parametrize(
    ("detected_at", "first_seen_at", "start", "due"),
    [
        # The first detection, read as a UTC day: 00:30 on the 5th at +09:00 is
        # still the 4th.
        (
            datetime(2026, 1, 5, 0, 30, tzinfo=timezone(timedelta(hours=9))),
            datetime(2026, 2, 1, 12, tzinfo=UTC),
            datetime(2026, 1, 4, 15, 30, tzinfo=UTC),
            {
                "critical": date(2026, 1, 11),
                "high": date(2026, 2, 3),
                "medium": date(2026, 4, 4),
                "low": date(2026, 7, 3),
            },
        ),
        # No first detection: the first sighting.
        (
            None,
            datetime(2026, 3, 1, 23, tzinfo=UTC),
            datetime(2026, 3, 1, 23, tzinfo=UTC),
            {
                "critical": date(2026, 3, 8),
                "high": date(2026, 3, 31),
                "medium": date(2026, 5, 30),
                "low": date(2026, 8, 28),
            },
        ),
    ],
)
async def test_the_deadline_counts_from_the_first_observation(
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    detected_at: datetime | None,
    first_seen_at: datetime,
    start: datetime,
    due: dict[str, date],
) -> None:
    from models import Scan, SecurityFinding
    from scripts import seed_e2e_user
    from services.sca_verdict_seed import seed_sla_deadlines

    # The default windows: 7, 30, 90 and 180 days.
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        monkeypatch.delenv(f"VULN_SLA_DAYS_{severity}", raising=False)
        monkeypatch.delenv(f"SECURITY_FINDING_SLA_DAYS_SCA_{severity}", raising=False)
    tag = uuid.uuid4().hex[:8]
    summary = await seed_e2e_user._seed(
        project_names=[f"sla-due-{tag}"],
        email=None,
        password=None,
        with_scan=True,
        component_count=10,
        component_prefix=f"sla-due-{tag}",
        vulnerability_count=20,
    )
    project_id = uuid.UUID(summary["project_ids"][0])  # type: ignore[index]

    async with db_factory() as session:
        query = select(SecurityFinding).where(SecurityFinding.project_id == project_id)
        for row in (await session.execute(query)).scalars():
            row.first_detected_at = detected_at
            row.first_seen_at = first_seen_at
        await session.commit()
        scan_ids = list(
            (
                await session.execute(select(Scan.id).where(Scan.project_id == project_id))
            ).scalars()
        )
        await session.run_sync(lambda sync: seed_sla_deadlines(sync, scan_ids))
        await session.commit()
        rows = (
            await session.execute(query.execution_options(populate_existing=True))
        ).scalars().all()

    assert {r.severity for r in rows} >= set(due)
    assert {r.sla_started_at for r in rows} == {start}
    assert all(r.due_on == due.get(r.severity) for r in rows)


async def test_a_fixed_verdict_is_refused_and_nothing_is_written(
    db_factory: async_sessionmaker[Any],
) -> None:
    from models import Scan, SecurityFinding
    from scripts import seed_e2e_user
    from services.sca_verdict_seed import seed_sla_deadlines

    tag = uuid.uuid4().hex[:8]
    summary = await seed_e2e_user._seed(
        project_names=[f"sla-fixed-{tag}"],
        email=None,
        password=None,
        with_scan=True,
        component_count=10,
        component_prefix=f"sla-fixed-{tag}",
        vulnerability_count=4,
    )
    project_id = uuid.UUID(summary["project_ids"][0])  # type: ignore[index]

    async with db_factory() as session:
        query = select(SecurityFinding).where(SecurityFinding.project_id == project_id)
        row = (await session.execute(query.limit(1))).scalar_one()
        row.verdict_status = "fixed"
        await session.commit()
        scan_ids = list(
            (
                await session.execute(select(Scan.id).where(Scan.project_id == project_id))
            ).scalars()
        )
        with pytest.raises(ValueError, match="fixed verdict"):
            await session.run_sync(lambda sync: seed_sla_deadlines(sync, scan_ids))
        await session.commit()
        rows = (
            await session.execute(query.execution_options(populate_existing=True))
        ).scalars().all()
    assert {(r.status, r.due_on) for r in rows} == {(None, None)}
