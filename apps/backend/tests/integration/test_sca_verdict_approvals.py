# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-08c: two-person approvals of SCA findings read and write the
verdict through the accessor.

On a pair not cut over a request names the scan row, is checked from its
status and its approval writes the scan row, as before. On a cut-over pair
the request names the identity row (the ``security_finding`` kind), is
checked from the person's verdict (``coalesce(verdict_status, 'new')``) read
under the pair's judgment lock, and its approval writes the identity row
through the accessor: the person's verdict always, the lifecycle only on a
tracked row that is not resolved automatically.

Every write is read back on another connection (hardening rule 6). The rows
come from captured Trivy output persisted through the real persist path
(``_sca_verdict_world``, rule 3); the cutover is a timestamp on the pair's
judgment state, as unit 2b-10a will set it.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.security import CurrentUser, create_access_token
from models import (
    AuditLog,
    GatePolicy,
    Membership,
    Project,
    SecurityFinding,
    Team,
    TransitionApproval,
    User,
    VulnerabilityFinding,
)
from services import sca_verdict, transition_approval_service
from services.finding_approval_service import (
    ApprovalSecondarySource,
    ApprovalSubjectState,
    decide_approval,
    list_pending,
    request_approval,
)
from services.security_finding_transition import TransitionRefused
from services.transition_approval_service import (
    ApprovalAlreadyDecided,
    ApprovalAlreadyOpen,
    ApprovalForbidden,
    ApprovalSelfDecision,
)
from services.vulnerability_service import (
    VulnerabilityInvalidTransition,
    get_vulnerability_detail,
    update_vulnerability_status,
)
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests.integration._sca_verdict_world import AXIOS, World, cutover_held_aside, keys_of

pytestmark = pytest.mark.integration

VF = VulnerabilityFinding
F = SecurityFinding
TA = TransitionApproval

REASON = "The vulnerable path is never reached here."
TARGET = "not_affected"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _clear_rate_limits_after() -> Iterator[None]:
    """The approval routes count against the per-user write budget in the
    shared Redis; leave nothing behind for the next run's leak guard."""
    yield
    from core.ratelimit import limiter

    limiter.reset()


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def session(db_factory: async_sessionmaker[Any]) -> AsyncIterator[AsyncSession]:
    async with db_factory() as s:
        yield s


class Scene:
    """One scan of the world's project, linked, optionally cut over, with a
    policy that gives ``not_affected`` and ``suppressed`` to two people, and
    a Team Admin besides the world's developer. ``tracked``, ``pr_only`` and
    ``auto`` are axios findings whose identity rows, on a cut-over pair, are
    tracked (``new``), outside the workflow and resolved automatically."""

    def __init__(self, world: World, *, cut: bool) -> None:
        self.world = world
        self.cut = cut
        self.scan_id = world.scan(ref="main")
        self.rows = world.persist(self.scan_id)
        self.identities = world.link(self.rows)
        axios = keys_of(self.rows, AXIOS)
        self.tracked, self.pr_only, self.auto = axios[0], axios[1], axios[2]
        # Every snapshot row starts at analyzing, from which not_affected is
        # legal; the identity rows start without a person's verdict (new),
        # from which it is not. A check reading the wrong layer shows.
        for vid in self.rows.values():
            world.set_snapshot(vid, status="analyzing", analysis_state="analyzing")
        if cut:
            world.cut_over()
            world.set_finding(self.fid(self.tracked), status="new", verdict_status="analyzing")
            world.set_finding(self.fid(self.pr_only), status=None, verdict_status="analyzing")
            world.set_finding(
                self.fid(self.auto),
                status="fixed",
                verdict_status="analyzing",
                resolved_at=sa.func.now(),
                resolution_context="general",
            )
        world.s.add(
            GatePolicy(
                organization_id=world.group.organization_id,
                team_id=None,
                approval_required_statuses=[TARGET, "suppressed"],
            )
        )
        world.s.commit()
        self.admin_user = member(world, "group_admin")
        self.admin = principal_for(self.admin_user, team_ids=[world.group.id], role="group_admin")

    def vid(self, key: Any) -> uuid.UUID:
        return self.rows[key]

    def fid(self, key: Any) -> uuid.UUID:
        return self.identities[key]

    def snapshot(self, key: Any) -> Any:
        self.world.s.expire_all()
        return self.world.s.execute(select(VF).where(VF.id == self.vid(key))).scalar_one()

    def identity(self, key: Any) -> Any:
        self.world.s.expire_all()
        return self.world.s.execute(select(F).where(F.id == self.fid(key))).scalar_one()

    def verdict(self, key: Any) -> str | None:
        """The person's verdict on the layer the pair names."""
        value = self.identity(key).verdict_status if self.cut else self.snapshot(key).status
        return None if value is None else str(value)

    def approval(self, approval_id: uuid.UUID) -> Any:
        self.world.s.expire_all()
        return self.world.s.execute(select(TA).where(TA.id == approval_id)).scalar_one()


def member(world: World, role: str, team_id: uuid.UUID | None = None) -> User:
    user = User(
        email=f"{role}-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name=role
    )
    world.s.add(user)
    world.s.flush()
    world.s.add(Membership(user_id=user.id, team_id=team_id or world.group.id, role=role))
    world.s.commit()
    return user


async def ask(
    session: AsyncSession, actor: CurrentUser, vid: uuid.UUID, target: str = TARGET
) -> Any:
    return await request_approval(
        session,
        actor,
        kind="sca_finding",
        subject_id=vid,
        target_status=target,
        justification=REASON,
    )


async def answer(
    db_factory: async_sessionmaker[Any], actor: CurrentUser, approval_id: uuid.UUID, approve: bool
) -> Any:
    async with db_factory() as s:
        return await decide_approval(s, actor, approval_id=approval_id, approve=approve, note=None)


def _verdict_audit(scene: Scene, key: Any, approval_id: uuid.UUID) -> list[AuditLog]:
    scene.world.s.expire_all()
    return list(
        scene.world.s.execute(
            select(AuditLog).where(
                AuditLog.target_id.in_([str(scene.vid(key)), str(scene.fid(key))]),
                AuditLog.diff["reason"].astext == sca_verdict.AUDIT_REASON,
                AuditLog.diff["approval_id"].astext == str(approval_id),
            )
        ).scalars()
    )


# ---------------------------------------------------------------------------
# Request and decision on each layer
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
async def test_a_request_names_the_layer_the_pair_names(
    world: World, session: AsyncSession, cut: bool
) -> None:
    scene = Scene(world, cut=cut)
    view = await ask(session, world.actor, scene.vid(scene.tracked))
    row = scene.approval(view.row.id)  # committed: read on another connection
    assert row.state == "pending"
    if cut:
        assert view.kind == "security_finding"
        assert (row.finding_id, row.security_finding_id) == (None, scene.fid(scene.tracked))
    else:
        assert view.kind == "sca_finding"
        assert (row.finding_id, row.security_finding_id) == (scene.vid(scene.tracked), None)
    assert view.project_id == world.project.id and view.group_id == world.group.id
    # Asking moves nothing.
    assert scene.snapshot(scene.tracked).status == "analyzing"
    assert scene.identity(scene.tracked).verdict_status == ("analyzing" if cut else None)


@pytest.mark.parametrize("cut", [False, True])
async def test_an_approval_writes_the_layer_the_pair_names(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    scene = Scene(world, cut=cut)
    view = await ask(session, world.actor, scene.vid(scene.tracked))
    token_before = scene.identity(scene.tracked).verdict_changed_at
    decided = await answer(db_factory, scene.admin, view.row.id, True)
    assert decided.row.state == "approved"
    # The SCA ``If-Match`` token of a cut-over pair moves with the verdict
    # (unit 2b-10e); before the cutover the identity row is not the layer.
    token_after = scene.identity(scene.tracked).verdict_changed_at
    assert (token_after > token_before) if cut else (token_after == token_before)

    row = scene.approval(view.row.id)
    assert (row.state, row.decided_by_user_id) == ("approved", scene.admin_user.id)
    assert row.applied_at is not None
    snapshot, identity = scene.snapshot(scene.tracked), scene.identity(scene.tracked)
    if cut:
        assert (identity.verdict_status, identity.status) == (TARGET, TARGET)
        assert identity.analysis_justification == REASON
        assert snapshot.status == "analyzing"
        [audit] = _verdict_audit(scene, scene.tracked, view.row.id)
        assert audit.target_table == "security_findings"
        assert audit.actor_user_id == scene.admin_user.id
    else:
        assert (snapshot.status, snapshot.analysis_state) == (TARGET, TARGET)
        assert identity.verdict_status is None and identity.status is None
        [audit] = _verdict_audit(scene, scene.tracked, view.row.id)
        assert audit.target_table == "vulnerability_findings"


@pytest.mark.parametrize("cut", [False, True])
async def test_a_rejection_moves_nothing(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    scene = Scene(world, cut=cut)
    view = await ask(session, world.actor, scene.vid(scene.tracked))
    await answer(db_factory, scene.admin, view.row.id, False)
    row = scene.approval(view.row.id)
    assert (row.state, row.applied_at) == ("rejected", None)
    assert scene.verdict(scene.tracked) == "analyzing"
    assert _verdict_audit(scene, scene.tracked, view.row.id) == []


async def test_pull_request_only_and_automatically_resolved_findings_take_an_approval(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any]
) -> None:
    """D2b-23 for approvals: neither is refused for its lifecycle (NULL or an
    automatic ``fixed``), and the automatic resolution stays."""
    scene = Scene(world, cut=True)
    resolved_at = scene.identity(scene.auto).resolved_at
    for key in (scene.pr_only, scene.auto):
        async with db_factory() as s:
            view = await ask(s, world.actor, scene.vid(key))
        await answer(db_factory, scene.admin, view.row.id, True)
    pr_only, auto = scene.identity(scene.pr_only), scene.identity(scene.auto)
    assert (pr_only.verdict_status, pr_only.status) == (TARGET, None)
    assert (auto.verdict_status, auto.status, auto.resolved_at) == (TARGET, "fixed", resolved_at)


@pytest.mark.parametrize("cut", [False, True])
async def test_a_request_is_checked_from_the_verdict_the_pair_names(
    world: World, session: AsyncSession, cut: bool
) -> None:
    """The scan row says analyzing (not_affected is legal from it); on a
    cut-over pair the person's verdict says new (it is not)."""
    scene = Scene(world, cut=cut)
    if cut:
        world.set_finding(scene.fid(scene.tracked), verdict_status=None)
        with pytest.raises(VulnerabilityInvalidTransition):
            await ask(session, world.actor, scene.vid(scene.tracked))
        assert (
            world.s.execute(
                select(sa.func.count())
                .select_from(TA)
                .where(TA.security_finding_id == scene.fid(scene.tracked))
            ).scalar_one()
            == 0
        )
    else:
        world.set_finding(scene.fid(scene.tracked), verdict_status=None, status="new")
        view = await ask(session, world.actor, scene.vid(scene.tracked))
        assert scene.approval(view.row.id).state == "pending"


@pytest.mark.parametrize("cut", [False, True])
async def test_a_decision_is_checked_from_the_verdict_read_under_the_lock(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    """The verdict moved while the request waited, to one from which the
    target is not legal: the approval is refused (422) and stays pending."""
    scene = Scene(world, cut=cut)
    view = await ask(session, world.actor, scene.vid(scene.tracked))
    async with db_factory() as s:
        await update_vulnerability_status(
            s,
            finding_id=scene.vid(scene.tracked),
            actor=world.actor,
            target_status="exploitable",
            justification=REASON,
        )
    # The stage 2a decision path answers the matrix with its own refusal.
    refusal = TransitionRefused if cut else VulnerabilityInvalidTransition
    with pytest.raises(refusal):
        await answer(db_factory, scene.admin, view.row.id, True)
    assert scene.approval(view.row.id).state == "pending"
    assert scene.verdict(scene.tracked) == "exploitable"


@pytest.mark.parametrize("cut", [False, True])
async def test_an_approval_already_reached_is_spent_on_nothing(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    """The verdict reached the target meanwhile (another approval): approving
    records the agreement and writes no verdict row."""
    scene = Scene(world, cut=cut)
    first = await ask(session, world.actor, scene.vid(scene.tracked))
    await answer(db_factory, scene.admin, first.row.id, True)
    # Reopen the slot without moving the verdict back: a second request on a
    # row of another scan of the same finding is the realistic way; here the
    # verdict is set back on the layer and moved forward by hand.
    if cut:
        world.set_finding(scene.fid(scene.tracked), verdict_status="analyzing", status="analyzing")
    else:
        world.set_snapshot(scene.vid(scene.tracked), status="analyzing")
    async with db_factory() as s:
        second = await ask(s, world.actor, scene.vid(scene.tracked))
    if cut:
        # The person's verdict only: the lifecycle stays analyzing, so a
        # check that read the lifecycle would write.
        world.set_finding(scene.fid(scene.tracked), verdict_status=TARGET)
    else:
        world.set_snapshot(scene.vid(scene.tracked), status=TARGET)
    await answer(db_factory, scene.admin, second.row.id, True)
    assert scene.approval(second.row.id).state == "approved"
    assert _verdict_audit(scene, scene.tracked, second.row.id) == []
    if cut:
        assert scene.identity(scene.tracked).status == "analyzing"


# ---------------------------------------------------------------------------
# Who may decide
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
async def test_the_requester_cannot_decide_even_as_an_administrator(
    world: World, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    scene = Scene(world, cut=cut)
    async with db_factory() as s:
        view = await ask(s, scene.admin, scene.vid(scene.tracked))
    with pytest.raises(ApprovalSelfDecision):
        await answer(db_factory, scene.admin, view.row.id, True)
    assert scene.approval(view.row.id).state == "pending"
    assert scene.verdict(scene.tracked) == "analyzing"


@pytest.mark.parametrize("cut", [False, True])
@pytest.mark.parametrize("who", ["developer", "viewer", "claims_admin"])
async def test_a_developer_or_viewer_of_the_group_cannot_decide(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any], cut: bool, who: str
) -> None:
    """The role on the finding's group decides, not the principal's map:
    ``claims_admin`` is a developer there whose map says group_admin."""
    scene = Scene(world, cut=cut)
    view = await ask(session, world.actor, scene.vid(scene.tracked))
    user = member(world, "viewer" if who == "viewer" else "developer")
    actor = principal_for(
        user,
        team_ids=[world.group.id],
        role="group_admin"
        if who == "claims_admin"
        else ("viewer" if who == "viewer" else "developer"),
    )
    with pytest.raises(ApprovalForbidden) as caught:
        await answer(db_factory, actor, view.row.id, True)
    assert not isinstance(caught.value, ApprovalSelfDecision)
    assert scene.approval(view.row.id).state == "pending"
    assert scene.verdict(scene.tracked) == "analyzing"


@pytest.mark.parametrize("cut", [False, True])
async def test_an_administrator_of_the_parent_group_decides(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    """Cascade-aware: a Team Admin of the parent group, with no membership in
    the finding's own group, is its administrator."""
    scene = Scene(world, cut=cut)
    parent = Team(
        organization_id=world.group.organization_id,
        name=f"Parent {uuid.uuid4().hex[:6]}",
        slug=f"parent-{uuid.uuid4().hex[:6]}",
    )
    world.s.add(parent)
    world.s.flush()
    world.s.execute(
        sa.update(Team).where(Team.id == world.group.id).values(parent_group_id=parent.id)
    )
    world.s.commit()
    admin = member(world, "group_admin", team_id=parent.id)
    view = await ask(session, world.actor, scene.vid(scene.tracked))
    await answer(
        db_factory,
        principal_for(admin, team_ids=[parent.id], role="group_admin"),
        view.row.id,
        True,
    )
    assert scene.approval(view.row.id).state == "approved"
    assert scene.verdict(scene.tracked) == TARGET


@pytest.mark.parametrize("cut", [False, True])
@pytest.mark.parametrize("second_approves", [False, True])
async def test_two_decisions_at_once_leave_one_answer(
    world: World,
    session: AsyncSession,
    db_factory: async_sessionmaker[Any],
    cut: bool,
    second_approves: bool,
) -> None:
    """Two administrators answer together, and the requester (an
    administrator too) tries to as well: one decision wins, the other hears it
    was decided, the requester is refused, and the verdict is the winner's."""
    scene = Scene(world, cut=cut)
    other_user = member(world, "group_admin")
    other = principal_for(other_user, team_ids=[world.group.id], role="group_admin")
    asker_user = member(world, "group_admin")
    asker = principal_for(asker_user, team_ids=[world.group.id], role="group_admin")
    view = await ask(session, asker, scene.vid(scene.tracked))
    results = await asyncio.gather(
        answer(db_factory, scene.admin, view.row.id, True),
        answer(db_factory, other, view.row.id, second_approves),
        answer(db_factory, asker, view.row.id, True),
        return_exceptions=True,
    )
    first, second, requester = results
    assert isinstance(requester, ApprovalSelfDecision)
    outcomes = [r for r in (first, second) if not isinstance(r, BaseException)]
    refused = [r for r in (first, second) if isinstance(r, BaseException)]
    assert len(outcomes) == 1 and len(refused) == 1, results
    assert isinstance(refused[0], ApprovalAlreadyDecided)
    row = scene.approval(view.row.id)
    assert row.state == outcomes[0].row.state
    assert row.decided_by_user_id in {scene.admin_user.id, other_user.id}
    assert scene.verdict(scene.tracked) == (TARGET if row.state == "approved" else "analyzing")


# ---------------------------------------------------------------------------
# Lifecycle sequences
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
async def test_request_rescan_rematch_decide(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    """Before the cutover the request is about one scan's row: deciding it
    after a rescan changes that row only. After the cutover it is about the
    finding: every scan's row reads the decided verdict."""
    scene = Scene(world, cut=cut)
    key = scene.tracked
    view = await ask(session, world.actor, scene.vid(key))
    rescan = world.scan(ref="main")
    world.persist(rescan)
    world.persist(rescan)  # the rematch: the same scan through the same path
    rows2 = world.rows(rescan)
    assert scene.approval(view.row.id).state == "pending"  # survived both
    await answer(db_factory, scene.admin, view.row.id, True)
    async with db_factory() as s:
        first = await get_vulnerability_detail(s, finding_id=scene.vid(key), actor=world.actor)
        second = await get_vulnerability_detail(s, finding_id=rows2[key], actor=world.actor)
    assert first["status"] == TARGET
    assert second["status"] == (TARGET if cut else "analyzing")
    if cut:
        assert world.s.execute(
            select(VF.security_finding_id).where(VF.id == rows2[key])
        ).scalar_one() == scene.fid(key)


async def test_request_before_the_cutover_then_cutover_then_decide(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any]
) -> None:
    """A request opened on a scan row before the cutover is decided after it
    (unit 2b-10b will move such requests to the identity row). Decision: it
    stays decidable here, checked from the person's verdict under the lock
    and applied to the identity row; the scan row does not move. While it is
    open, no second request is opened on the finding."""
    scene = Scene(world, cut=False)
    view = await ask(session, world.actor, scene.vid(scene.tracked))
    assert view.kind == "sca_finding"
    world.cut_over()
    world.set_finding(scene.fid(scene.tracked), status="new", verdict_status="analyzing")

    # One open request per finding: the old kind counts.
    async with db_factory() as s:
        with pytest.raises(ApprovalAlreadyOpen):
            await ask(s, world.actor, scene.vid(scene.tracked))
    async with db_factory() as s:
        with pytest.raises(ApprovalAlreadyOpen):
            await request_approval(
                s,
                world.actor,
                kind="security_finding",
                subject_id=scene.fid(scene.tracked),
                target_status=TARGET,
                justification=REASON,
            )

    await answer(db_factory, scene.admin, view.row.id, True)
    row = scene.approval(view.row.id)
    assert (row.state, row.finding_id) == ("approved", scene.vid(scene.tracked))
    identity, snapshot = scene.identity(scene.tracked), scene.snapshot(scene.tracked)
    assert (identity.verdict_status, identity.status) == (TARGET, TARGET)
    assert snapshot.status == "analyzing"
    [audit] = _verdict_audit(scene, scene.tracked, view.row.id)
    assert audit.target_table == "security_findings"


async def test_an_old_request_is_checked_from_the_persons_verdict_after_the_cutover(
    world: World,
    session: AsyncSession,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The scan row still says analyzing; the identity row's verdict is new,
    from which the target is not legal: refused (422), still pending."""
    scene = Scene(world, cut=False)
    view = await ask(session, world.actor, scene.vid(scene.tracked))
    world.cut_over()
    world.set_finding(scene.fid(scene.tracked), status="new", verdict_status=None)
    # Refused before the decision is recorded (the apply would refuse too,
    # under the same lock, and roll the decision back: this pins the check
    # before it on its own).
    decisions: list[Any] = []
    real_decide = transition_approval_service.decide

    async def counting(*args: Any, **kwargs: Any) -> Any:
        decisions.append(kwargs)
        return await real_decide(*args, **kwargs)

    monkeypatch.setattr(transition_approval_service, "decide", counting)
    with pytest.raises(VulnerabilityInvalidTransition):
        await answer(db_factory, scene.admin, view.row.id, True)
    assert decisions == []
    assert scene.approval(view.row.id).state == "pending"
    assert scene.identity(scene.tracked).verdict_status is None


@pytest.mark.parametrize("approve", [True, False])
async def test_an_old_request_of_an_archived_cut_over_project_is_only_rejected(
    world: World, session: AsyncSession, db_factory: async_sessionmaker[Any], approve: bool
) -> None:
    scene = Scene(world, cut=False)
    view = await ask(session, world.actor, scene.vid(scene.tracked))
    world.cut_over()
    world.s.execute(
        sa.update(Project).where(Project.id == world.project.id).values(archived_at=sa.func.now())
    )
    world.s.commit()
    if approve:
        with pytest.raises(ApprovalSubjectState):
            await answer(db_factory, scene.admin, view.row.id, True)
        assert scene.approval(view.row.id).state == "pending"
    else:
        await answer(db_factory, scene.admin, view.row.id, False)
        assert scene.approval(view.row.id).state == "rejected"
    # Nothing written on either layer.
    assert scene.identity(scene.tracked).verdict_status is None
    assert scene.snapshot(scene.tracked).status == "analyzing"


async def test_request_reject_request_again_on_a_cut_over_pair(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    scene = Scene(world, cut=True)
    async with db_factory() as s:
        first = await ask(s, world.actor, scene.vid(scene.tracked))
    async with db_factory() as s:
        with pytest.raises(ApprovalAlreadyOpen):
            await ask(s, world.actor, scene.vid(scene.tracked))
    await answer(db_factory, scene.admin, first.row.id, False)
    async with db_factory() as s:
        second = await ask(s, world.actor, scene.vid(scene.tracked))
    await answer(db_factory, scene.admin, second.row.id, True)
    assert scene.identity(scene.tracked).verdict_status == TARGET


# ---------------------------------------------------------------------------
# The findings workflow switch, the secondary source
# ---------------------------------------------------------------------------


async def test_a_cut_over_pair_keeps_its_approvals_with_the_findings_workflow_off(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The SCA API writes a cut-over pair's verdict with the flag off; its
    two-person requests stay reachable and listed, or a policy-named status
    could not be reached at all."""
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    scene = Scene(world, cut=True)
    async with db_factory() as s:
        view = await ask(s, world.actor, scene.vid(scene.tracked))
    async with db_factory() as s:
        queued = {v.row.id for v in await list_pending(s, scene.admin)}
    assert view.row.id in queued
    await answer(db_factory, scene.admin, view.row.id, True)
    assert scene.identity(scene.tracked).verdict_status == TARGET


async def test_an_uploads_row_of_a_pair_the_portal_judges_takes_no_request(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The row level secondary rule: on a cut-over pair whose source is the
    portal's own scan, a row only an upload has seen is the secondary
    source's (409), while the portal's own row takes the request."""
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    scene = Scene(world, cut=True)
    lodash = [k for k in scene.rows if k[1] != AXIOS][0]
    world.set_finding(scene.fid(lodash), observed_by=["sarif"], status="new")

    async def by_identity(fid: uuid.UUID) -> Any:
        async with db_factory() as s:
            return await request_approval(
                s,
                world.actor,
                kind="security_finding",
                subject_id=fid,
                target_status=TARGET,
                justification=REASON,
            )

    with pytest.raises(ApprovalSecondarySource):
        await by_identity(scene.fid(lodash))
    view = await by_identity(scene.fid(scene.tracked))
    assert scene.approval(view.row.id).security_finding_id == scene.fid(scene.tracked)


async def test_a_portal_row_of_a_pair_an_upload_judges_is_still_reachable(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The source in effect is the uploads, so the portal row is an
    observation for stage 2a lists; its verdict is still the SCA finding's,
    and its request is opened and decided."""
    from datetime import UTC, datetime

    from models import ProjectSecurityCheckSetting

    scene = Scene(world, cut=True)
    world.s.add(
        ProjectSecurityCheckSetting(
            project_id=world.project.id,
            check_type="sca",
            baseline_source="sarif_upload",
            baseline_source_origin="automatic",
            baseline_source_changed_at=datetime.now(tz=UTC),
        )
    )
    world.s.commit()
    async with db_factory() as s:
        view = await ask(s, world.actor, scene.vid(scene.tracked))
    await answer(db_factory, scene.admin, view.row.id, True)
    assert scene.identity(scene.tracked).verdict_status == TARGET


# ---------------------------------------------------------------------------
# An archived cut-over project, before and under the lock
# ---------------------------------------------------------------------------


def _archive(world: World) -> None:
    world.s.execute(
        sa.update(Project).where(Project.id == world.project.id).values(archived_at=sa.func.now())
    )
    world.s.commit()


async def test_an_archived_cut_over_project_is_refused_without_waiting_for_the_lock(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The archive is answered from the read before the lock: a request on an
    archived cut-over project hears 409 even while a scan holds the pair."""
    scene = Scene(world, cut=True)
    _archive(world)
    monkeypatch.setattr(sca_verdict, "security_finding_api_lock_timeout_seconds", lambda: 1)
    conn, tx = _hold_lock(world)
    try:
        with pytest.raises(ApprovalSubjectState):
            await ask(session, world.actor, scene.vid(scene.tracked))
    finally:
        tx.rollback()
        conn.close()


async def test_a_project_archived_while_the_request_waits_is_refused(
    world: World, session: AsyncSession
) -> None:
    """The archive lands while the request waits for the lock: the project
    row read under the lock says so (409), and no request is written."""
    import threading

    scene = Scene(world, cut=True)
    conn, tx = _hold_lock(world)
    conn.execute(
        sa.update(Project).where(Project.id == world.project.id).values(archived_at=sa.func.now())
    )
    timer = threading.Timer(0.5, tx.commit)
    timer.start()
    try:
        with pytest.raises(ApprovalSubjectState):
            await ask(session, world.actor, scene.vid(scene.tracked))
    finally:
        timer.join()
        conn.close()
    assert (
        world.s.execute(
            select(sa.func.count())
            .select_from(TA)
            .where(TA.security_finding_id == scene.fid(scene.tracked))
        ).scalar_one()
        == 0
    )


async def test_a_pair_cut_over_while_the_request_waits_names_the_identity_row(
    world: World, session: AsyncSession
) -> None:
    """The cutover lands while the request waits for the pair's lock: the
    state read under the lock decides, so the request names the identity row
    and is checked from the person's verdict."""
    import threading

    scene = Scene(world, cut=False)
    world.set_finding(scene.fid(scene.tracked), status="new", verdict_status="analyzing")
    conn, tx = _hold_lock(world)
    conn.execute(
        sa.text(
            "INSERT INTO security_check_judgment_states (project_id, check_type, "
            "sca_verdict_cutover_at) VALUES (:p, 'sca', now()) "
            "ON CONFLICT (project_id, check_type) DO UPDATE SET sca_verdict_cutover_at = now()"
        ),
        {"p": world.project.id},
    )
    timer = threading.Timer(0.5, tx.commit)
    timer.start()
    try:
        view = await ask(session, world.actor, scene.vid(scene.tracked))
    finally:
        timer.join()
        conn.close()
    row = scene.approval(view.row.id)
    assert (row.finding_id, row.security_finding_id) == (None, scene.fid(scene.tracked))


# ---------------------------------------------------------------------------
# A held lock and a deadlock, through HTTP
# ---------------------------------------------------------------------------


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


def _hold_lock(world: World) -> tuple[Any, Any]:
    from services.security_check_ingest_service import ADVISORY_LOCK_CLASS

    conn = world.s.get_bind().connect()  # type: ignore[union-attr]
    tx = conn.begin()
    conn.execute(
        sa.text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
        {"c": ADVISORY_LOCK_CLASS, "k": f"{world.project.id}:sca"},
    )
    return conn, tx


class _Deadlock(Exception):
    sqlstate = "40P01"


@pytest.mark.parametrize("cut", [False, True])
@pytest.mark.parametrize("step", ["request", "decision"])
@pytest.mark.parametrize("how", ["lock_held", "deadlock"])
async def test_a_busy_pair_answers_503_with_retry_after(
    world: World,
    db_factory: async_sessionmaker[Any],
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    cut: bool,
    step: str,
    how: str,
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    scene = Scene(world, cut=cut)
    approval_id = None
    if step == "decision":
        async with db_factory() as s:
            approval_id = (await ask(s, world.actor, scene.vid(scene.tracked))).row.id
    if step == "request":
        call = client.post(
            "/v1/transition-approvals",
            headers=_auth(world.member),
            json={
                "finding_id": str(scene.vid(scene.tracked)),
                "target_status": TARGET,
                "justification": REASON,
            },
        )
    else:
        call = client.post(
            f"/v1/transition-approvals/{approval_id}/decision",
            headers=_auth(scene.admin_user),
            json={"approve": True, "note": None},
        )
    conn = tx = None
    if how == "lock_held":
        from services import finding_approval_service

        monkeypatch.setattr(sca_verdict, "security_finding_api_lock_timeout_seconds", lambda: 1)
        monkeypatch.setattr(
            finding_approval_service, "security_finding_api_lock_timeout_seconds", lambda: 1
        )
        conn, tx = _hold_lock(world)
    else:
        from services import security_check_ingest_service

        async def deadlocked(*_args: Any, **_kwargs: Any) -> None:
            raise DBAPIError("SELECT pg_advisory_xact_lock(...)", {}, _Deadlock())

        monkeypatch.setattr(
            security_check_ingest_service, "acquire_judgment_lock_async", deadlocked
        )
        from services import finding_approval_service

        monkeypatch.setattr(finding_approval_service, "acquire_judgment_lock_async", deadlocked)
    try:
        response = await call
    finally:
        if tx is not None and conn is not None:
            tx.rollback()
            conn.close()
    assert response.status_code == 503, response.text
    assert response.headers["Retry-After"] == "5"
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["reason"] == "subject_busy"
    assert "55P03" not in response.text and "40P01" not in response.text
    assert scene.verdict(scene.tracked) == "analyzing"
    if approval_id is not None:
        assert scene.approval(approval_id).state == "pending"
    else:
        assert (
            world.s.execute(
                select(sa.func.count())
                .select_from(TA)
                .where(
                    sa.or_(
                        TA.finding_id == scene.vid(scene.tracked),
                        TA.security_finding_id == scene.fid(scene.tracked),
                    )
                )
            ).scalar_one()
            == 0
        )


# ---------------------------------------------------------------------------
# The queue names the finding the same way on either layer (unit 2b-15)
# ---------------------------------------------------------------------------


async def _queued(client: AsyncClient, user: User, approval_id: uuid.UUID) -> dict[str, Any]:
    response = await client.get("/v1/transition-approvals", headers=_auth(user))
    assert response.status_code == 200, response.text
    [item] = [i for i in response.json()["items"] if i["id"] == str(approval_id)]
    return dict(item)


@pytest.mark.parametrize("cut", [False, True])
async def test_the_queue_names_an_sca_request_the_same_on_either_layer(
    world: World, db_factory: async_sessionmaker[Any], client: AsyncClient, cut: bool
) -> None:
    """A request on the scan row (before the cutover) and one on the identity
    row (after it) read as the same finding: the check, the scan row the
    Vulnerabilities tab opens, the advisory, the package and the severity."""
    scene = Scene(world, cut=cut)
    # Severities that differ per layer, so a read of the wrong one shows.
    cve, purl = scene.tracked
    world.set_vulnerability(cve, severity="medium")
    world.set_finding(scene.fid(scene.tracked), severity="critical")
    async with db_factory() as s:
        view = await ask(s, world.actor, scene.vid(scene.tracked))
    item = await _queued(client, scene.admin_user, view.row.id)
    assert item["subject_kind"] == ("security_finding" if cut else "sca_finding")
    assert item["check_type"] == "sca"
    assert item["vulnerability_finding_id"] == str(scene.vid(scene.tracked))
    assert item["subject_ref"] == cve
    assert item["subject_package_purl"] == purl
    assert item["subject_location"] is None
    assert item["severity"] == ("critical" if cut else "medium")
    assert item["project_id"] == str(world.project.id)


async def test_the_queue_names_the_container_gate_of_a_container_scan_row(
    world: World, db_factory: async_sessionmaker[Any], client: AsyncClient
) -> None:
    """The check of a scan row is its scan's gate, not a fixed ``sca``."""
    scan_id = world.scan(ref="main", kind="container")
    rows = world.persist(scan_id)
    world.s.add(
        GatePolicy(
            organization_id=world.group.organization_id,
            team_id=None,
            approval_required_statuses=[TARGET],
        )
    )
    world.s.commit()
    key = keys_of(rows, AXIOS)[0]
    world.set_snapshot(rows[key], status="analyzing", analysis_state="analyzing")
    admin = member(world, "group_admin")
    async with db_factory() as s:
        view = await ask(s, world.actor, rows[key])
    item = await _queued(client, admin, view.row.id)
    assert (item["subject_kind"], item["check_type"]) == ("sca_finding", "container")


async def test_the_queue_opens_the_identity_rows_latest_scan_row(
    world: World, db_factory: async_sessionmaker[Any], client: AsyncClient
) -> None:
    """After a later scan sees the finding again, the link opens that scan's
    row, not the one the request was asked from."""
    scene = Scene(world, cut=True)
    async with db_factory() as s:
        view = await ask(s, world.actor, scene.vid(scene.tracked))
    with cutover_held_aside(world.s, world.project.id):
        later = world.scan(ref="main")
        later_rows = world.persist(later)
        world.link(later_rows)
    assert later_rows[scene.tracked] != scene.vid(scene.tracked)
    item = await _queued(client, scene.admin_user, view.row.id)
    assert item["vulnerability_finding_id"] == str(later_rows[scene.tracked])


async def test_the_queue_names_a_code_finding_by_its_rule_and_place(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A finding no scan row stands behind opens no Vulnerabilities tab row."""
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    admin = member(world, "group_admin")
    table = F.__table__
    fid = world.s.execute(
        sa.insert(table)
        .values(
            project_id=world.project.id,
            check_type="sast",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            rule_id="py/sql-injection",
            location_uri="app/db.py",
            fingerprint_basis="line",
            tool_family="CodeQL",
            severity="high",
            status="new",
            first_seen_at=sa.func.now(),
            last_seen_at=sa.func.now(),
        )
        .returning(table.c.id)
    ).scalar_one()
    approval = TA(
        security_finding_id=fid,
        team_id=world.group.id,
        target_status=TARGET,
        justification=REASON,
        requested_by_user_id=world.member.id,
    )
    world.s.add(approval)
    world.s.commit()
    item = await _queued(client, admin, approval.id)
    assert item["subject_kind"] == "security_finding"
    assert item["check_type"] == "sast"
    assert item["vulnerability_finding_id"] is None
    assert (item["subject_ref"], item["subject_location"]) == ("py/sql-injection", "app/db.py")
    assert item["subject_package_purl"] is None
    assert item["severity"] == "high"
