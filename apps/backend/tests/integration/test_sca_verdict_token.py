# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-10e: the SCA ``If-Match`` token moves only on a person's change.

On a cut-over pair the token is the identity row's ``verdict_changed_at``,
not its ``updated_at``, which every scan save and ticket check moves. So:

* a scan save or a ticket check between a drawer's read and its save is not
  a conflict, on both pair states (before the cutover the snapshot row's
  ``updated_at`` was never moved by either, and still is not);
* a person's verdict or ownership change still is, on both pair states;
* every write path that changes a person's verdict or ownership of an
  identity row moves the token, and the ticket checks do not. Each test runs
  the path through its service entry point and reads the token back on its
  own connection, so a write that was not committed fails (hardening rule
  6). The VEX import, the approval and the cutover paths are asserted in
  their own suites (``test_sca_verdict_vex_import``,
  ``test_sca_verdict_approvals``, ``test_sca_verdict_cutover``).

The rows come from captured Trivy output persisted through the real persist
path (``_sca_verdict_world``, hardening rule 3).
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from services import sca_verdict, ticket_status_service
from services import security_finding_write_service as writes
from services.ticket_status_service import TicketCheck
from services.vulnerability_service import (
    VulnerabilityConflict,
    bulk_transition_status,
    get_vulnerability_detail,
    update_finding_assignment,
    update_vulnerability_status,
)
from tests._db_required import migrate_to_head
from tests.integration._sca_verdict_world import LODASH, World, keys_of
from tests.integration.test_sca_verdict_writes import Pair, UploadPair

pytestmark = pytest.mark.integration

REASON = "A reviewer can follow this reasoning."
TICKET_URL = "https://tracker.example.com/browse/SEC-1"
OTHER_TICKET_URL = "https://tracker.example.com/browse/SEC-2"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def session(db_factory: async_sessionmaker[Any]) -> AsyncIterator[AsyncSession]:
    async with db_factory() as s:
        yield s


@pytest.fixture
def states_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


def _answer_tickets(monkeypatch: pytest.MonkeyPatch, answer: TicketCheck) -> list[str]:
    """Both ticket checks (the SCA one and the stage 2a one) ask this fake."""
    asked: list[str] = []

    async def fake_check_ticket(_session: Any, **kwargs: Any) -> TicketCheck:
        asked.append(kwargs["ticket_url"])
        return answer

    monkeypatch.setattr(ticket_status_service, "check_ticket", fake_check_ticket)
    monkeypatch.setattr(writes, "check_ticket", fake_check_ticket)
    return asked


def _token(pair: Pair, key: Any) -> datetime:
    """The token of the row holding the verdict, read on another connection."""
    if pair.cut:
        return pair.identity(key).verdict_changed_at  # type: ignore[no-any-return]
    return pair.snapshot(key).updated_at  # type: ignore[no-any-return]


async def _read(session: AsyncSession, world: World, vid: uuid.UUID) -> datetime:
    """The token a drawer holds: the detail's ``updated_at``."""
    detail = await get_vulnerability_detail(session, finding_id=vid, actor=world.actor)
    token = detail["updated_at"]
    assert isinstance(token, datetime)
    return token


async def _save(session: AsyncSession, world: World, vid: uuid.UUID, token: datetime) -> Any:
    return await update_vulnerability_status(
        session,
        finding_id=vid,
        actor=world.actor,
        target_status="analyzing",
        justification=REASON,
        if_match=token,
    )


# ---------------------------------------------------------------------------
# What does not make a read stale
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
async def test_a_scan_save_between_read_and_save_is_not_a_conflict(
    world: World, session: AsyncSession, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    vid = pair.vid(pair.tracked)
    token = await _read(session, world, vid)
    identity_before = pair.identity(pair.tracked).updated_at

    # A teammate's rescan and its rematch: the same persist path.
    rescan = world.scan(ref="main")
    world.persist(rescan)
    world.persist(rescan)

    if cut:
        # The save reached the identity row: under the old token (its
        # updated_at) this read would now be stale.
        assert pair.identity(pair.tracked).updated_at > identity_before
    payload = await _save(session, world, vid, token)
    assert payload["status"] == "analyzing"
    row = pair.layer_row(pair.tracked)
    assert (row.verdict_status if cut else row.status) == "analyzing"


@pytest.mark.parametrize("cut", [False, True])
async def test_a_ticket_check_between_read_and_save_is_not_a_conflict(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    vid = pair.vid(pair.tracked)
    await update_finding_assignment(
        session, finding_id=vid, actor=world.actor, changes={"ticket_url": TICKET_URL}
    )
    token = await _read(session, world, vid)
    updated_before = pair.layer_row(pair.tracked).updated_at

    asked = _answer_tickets(monkeypatch, TicketCheck("Done", True, None))
    await ticket_status_service.refresh_ticket_status(session, finding_id=vid, actor=world.actor)

    row = pair.layer_row(pair.tracked)
    assert asked == [TICKET_URL]
    assert row.ticket_status == "Done"  # the check was recorded
    if cut:
        assert row.updated_at > updated_before
    payload = await _save(session, world, vid, token)
    assert payload["status"] == "analyzing"


# ---------------------------------------------------------------------------
# What does
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
@pytest.mark.parametrize("change", ["status", "assignment"])
async def test_a_persons_change_makes_a_read_stale(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any], cut: bool, change: str
) -> None:
    pair = Pair(world, cut=cut)
    vid = pair.vid(pair.tracked)
    token = await _read(session, world, vid)

    async with db_factory() as teammate:
        if change == "status":
            await update_vulnerability_status(
                teammate, finding_id=vid, actor=world.actor, target_status="analyzing"
            )
        else:
            await update_finding_assignment(
                teammate,
                finding_id=vid,
                actor=world.actor,
                changes={"assignee_user_id": world.member.id},
            )

    with pytest.raises(VulnerabilityConflict):
        await _save(session, world, vid, token)
    await session.rollback()
    row = pair.layer_row(pair.tracked)
    assert (row.verdict_status if cut else row.status) == (
        "analyzing" if change == "status" else (None if cut else "new")
    )


async def test_a_2a_assignment_makes_a_read_stale(
    world: World, session: AsyncSession, states_enabled: None
) -> None:
    pair = UploadPair(world, cut=True)
    vid = pair.vid(pair.tracked)
    token = await _read(session, world, vid)
    await writes.update_assignment(
        session,
        world.actor,
        world.project.id,
        pair.fid(pair.tracked),
        changes={"assignee_user_id": world.member.id},
    )
    with pytest.raises(VulnerabilityConflict):
        await _save(session, world, vid, token)
    await session.rollback()
    assert pair.identity(pair.tracked).verdict_status is None


# ---------------------------------------------------------------------------
# Every write path, on a cut-over pair
# ---------------------------------------------------------------------------


async def test_the_detail_token_is_verdict_changed_at(world: World, session: AsyncSession) -> None:
    pair = Pair(world, cut=True)
    world.set_finding(pair.fid(pair.tracked), updated_at=datetime(2026, 1, 1, tzinfo=UTC))
    identity = pair.identity(pair.tracked)
    assert identity.verdict_changed_at != identity.updated_at
    assert await _read(session, world, pair.vid(pair.tracked)) == identity.verdict_changed_at


async def test_a_status_change_moves_the_token(world: World, session: AsyncSession) -> None:
    pair = Pair(world, cut=True)
    before = _token(pair, pair.tracked)
    payload = await update_vulnerability_status(
        session, finding_id=pair.vid(pair.tracked), actor=world.actor, target_status="analyzing"
    )
    after = _token(pair, pair.tracked)
    assert after > before
    assert payload["updated_at"] == after
    # A no-op is not a change: the token stays.
    await update_vulnerability_status(
        session, finding_id=pair.vid(pair.tracked), actor=world.actor, target_status="analyzing"
    )
    assert _token(pair, pair.tracked) == after


async def test_a_bulk_transition_moves_the_token_of_the_rows_it_moves(
    world: World, session: AsyncSession
) -> None:
    pair = Pair(world, cut=True)
    moved, kept = keys_of(pair.rows, LODASH)[:2]
    world.set_finding(pair.fid(kept), verdict_status="analyzing")
    before = {key: _token(pair, key) for key in (moved, kept)}
    await bulk_transition_status(
        session,
        project_id=world.project.id,
        actor=world.actor,
        finding_ids=[pair.vid(moved), pair.vid(kept)],
        target_status="analyzing",
        justification=REASON,
    )
    assert _token(pair, moved) > before[moved]
    assert _token(pair, kept) == before[kept]


async def test_an_assignment_moves_the_token_only_when_it_changes(
    world: World, session: AsyncSession
) -> None:
    pair = Pair(world, cut=True)
    vid = pair.vid(pair.tracked)
    before = _token(pair, pair.tracked)
    await update_finding_assignment(
        session, finding_id=vid, actor=world.actor, changes={"ticket_url": TICKET_URL}
    )
    after = _token(pair, pair.tracked)
    assert after > before
    # The same values again change nothing, and the token stays.
    await update_finding_assignment(
        session, finding_id=vid, actor=world.actor, changes={"ticket_url": TICKET_URL}
    )
    assert _token(pair, pair.tracked) == after


async def test_an_ownership_write_of_several_rows_moves_only_the_changed_ones(
    world: World, session: AsyncSession
) -> None:
    """The accessor's own contract: the routes write one row at a time, so
    only a direct call can tell a row that changed from one already there."""
    pair = Pair(world, cut=True)
    changed, already = keys_of(pair.rows, LODASH)[:2]
    world.set_finding(pair.fid(already), assignee_user_id=world.member.id)
    before = {key: _token(pair, key) for key in (changed, already)}
    async with sca_verdict.locked_pair(
        session, project_id=world.project.id, check_type="sca"
    ) as locked:
        rows = await locked.load([pair.vid(changed), pair.vid(already)])
        written = await locked.write_ownership(
            list(rows.values()),
            {"assignee_user_id": world.member.id},
            actor_id=world.member.id,
            reason="assignment",
        )
    await session.commit()
    assert written == [pair.fid(changed)]
    assert pair.identity(changed).assignee_user_id == world.member.id
    assert _token(pair, changed) > before[changed]
    assert _token(pair, already) == before[already]


async def test_the_sca_ticket_check_leaves_the_token(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = Pair(world, cut=True)
    vid = pair.vid(pair.tracked)
    await update_finding_assignment(
        session, finding_id=vid, actor=world.actor, changes={"ticket_url": TICKET_URL}
    )
    before = _token(pair, pair.tracked)
    _answer_tickets(monkeypatch, TicketCheck("Done", True, None))
    await ticket_status_service.refresh_ticket_status(session, finding_id=vid, actor=world.actor)
    identity = pair.identity(pair.tracked)
    assert identity.ticket_status == "Done"
    assert identity.verdict_changed_at == before


async def test_a_2a_transition_moves_the_token(
    world: World, session: AsyncSession, states_enabled: None
) -> None:
    """``write_held_verdicts``: the stage 2a write of a package finding."""
    pair = UploadPair(world, cut=True)
    before = _token(pair, pair.tracked)
    await writes.transition_finding(
        session,
        world.actor,
        world.project.id,
        pair.fid(pair.tracked),
        target="analyzing",
        justification=REASON,
        expected_status="new",
        revocation_confirmed=False,
    )
    assert pair.identity(pair.tracked).verdict_status == "analyzing"
    assert _token(pair, pair.tracked) > before


async def test_a_2a_assignment_moves_the_token_and_its_ticket_check_does_not(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch, states_enabled: None
) -> None:
    pair = UploadPair(world, cut=True)
    fid = pair.fid(pair.tracked)
    before = _token(pair, pair.tracked)
    await writes.update_assignment(
        session, world.actor, world.project.id, fid, changes={"ticket_url": OTHER_TICKET_URL}
    )
    after = _token(pair, pair.tracked)
    assert pair.identity(pair.tracked).ticket_url == OTHER_TICKET_URL
    assert after > before

    _answer_tickets(monkeypatch, TicketCheck("Open", False, None))
    await writes.refresh_ticket(session, world.actor, world.project.id, fid)
    identity = pair.identity(pair.tracked)
    assert identity.ticket_status == "Open"
    assert identity.verdict_changed_at == after


async def test_the_token_moves_forward_past_a_clock_behind_it(
    world: World, session: AsyncSession
) -> None:
    """A writer whose clock reads earlier than the last token (another app
    server, or a stored token from the future) still moves it."""
    pair = Pair(world, cut=True)
    ahead = datetime.now(tz=UTC) + timedelta(days=1)
    world.set_finding(pair.fid(pair.tracked), verdict_changed_at=ahead)
    await update_vulnerability_status(
        session, finding_id=pair.vid(pair.tracked), actor=world.actor, target_status="analyzing"
    )
    assert _token(pair, pair.tracked) == ahead + timedelta(microseconds=1)
