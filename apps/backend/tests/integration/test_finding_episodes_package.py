# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The finding episode record on the package gates (stage 5, unit 5-01a).

A person's verdict on a package finding moves its lifecycle through the
verdict accessor (:meth:`services.sca_verdict.LockedPair._write_findings`),
the third writer of a finding's status. The rows come from captured Trivy
output persisted through the real persist path (``_sca_verdict_world``,
hardening rule 3); the verdict goes through the SCA service the routes call
(rule 6). What only the package gates have:

* no episode without ``sla_started_at`` (a row a pull request scan alone saw);
* ``suppressed`` stays open while unresolved, so suppressing changes nothing.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from models import Membership, User
from models.security_finding_episode import SecurityFindingEpisode
from services.finding_episodes import seed_open_findings
from services.vulnerability_service import update_vulnerability_status
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests.integration._sca_verdict_world import AXIOS, World, keys_of

pytestmark = pytest.mark.integration

E = SecurityFindingEpisode
REASON = "A reviewer can follow this reasoning."
STARTED = datetime(2026, 11, 2, 8, tzinfo=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def session(db_factory: async_sessionmaker[Any]) -> AsyncIterator[AsyncSession]:
    async with db_factory() as s:
        yield s


class Pair:
    """A cut-over scan of the world's project: ``tracked`` has a lifecycle
    and an SLA start, ``pr_only`` a lifecycle and no start."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.scan_id = world.scan(ref="main")
        self.rows = world.persist(self.scan_id)
        self.identities = world.link(self.rows)
        axios = keys_of(self.rows, AXIOS)
        self.tracked, self.pr_only = axios[0], axios[1]
        world.cut_over()
        world.set_finding(self.identities[self.tracked], status="new", sla_started_at=STARTED)
        world.set_finding(self.identities[self.pr_only], status="new", sla_started_at=None)

    def episodes(self, key: Any) -> list[Any]:
        self.world.s.expire_all()
        return list(
            self.world.s.execute(
                select(E).where(E.finding_id == self.identities[key]).order_by(E.episode_no)
            ).scalars()
        )


def _admin(world: World) -> Any:
    admin = User(
        email=f"admin-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name="Admin"
    )
    world.s.add(admin)
    world.s.flush()
    world.s.add(Membership(user_id=admin.id, team_id=world.group.id, role="group_admin"))
    world.s.commit()
    return principal_for(admin, team_ids=[world.group.id], role="group_admin")


async def _verdict(session: AsyncSession, world: World, pair: Pair, key: Any, target: str) -> None:
    await update_vulnerability_status(
        session,
        finding_id=pair.rows[key],
        actor=_admin(world),
        target_status=target,
        justification=REASON,
    )


async def test_a_package_verdict_closes_reverses_and_reopens(
    world: World, session: AsyncSession
) -> None:
    pair = Pair(world)
    seed_open_findings(world.s)
    [seeded] = pair.episodes(pair.tracked)
    assert (seeded.open_cause, seeded.measured_from) == ("seeded", STARTED)
    # No start, no episode: the seeding left the pull-request-only row out.
    assert pair.episodes(pair.pr_only) == []

    await _verdict(session, world, pair, pair.tracked, "analyzing")
    await _verdict(session, world, pair, pair.tracked, "suppressed")
    [still] = pair.episodes(pair.tracked)
    assert still.recorded_at is None  # suppressed stays open on a package gate

    await _verdict(session, world, pair, pair.tracked, "analyzing")
    await _verdict(session, world, pair, pair.tracked, "fixed")
    [closed] = pair.episodes(pair.tracked)
    assert closed.close_kind == "fixed_by_person"
    assert closed.resolved_at is not None and closed.recorded_at is not None

    await _verdict(session, world, pair, pair.tracked, "analyzing")
    one, two = pair.episodes(pair.tracked)
    assert one.reversed_at is not None
    assert (two.open_cause, two.measured_from) == ("reversed_by_person", STARTED)


async def test_a_package_finding_without_a_start_gets_no_episode(
    world: World, session: AsyncSession
) -> None:
    pair = Pair(world)
    await _verdict(session, world, pair, pair.pr_only, "analyzing")
    await _verdict(session, world, pair, pair.pr_only, "fixed")
    await _verdict(session, world, pair, pair.pr_only, "analyzing")
    assert pair.episodes(pair.pr_only) == []
