# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-10b: the cutover moves the two-person requests to the finding layer.

A request opened on a pair not cut over names a scan row (``finding_id``).
The cutover moves every such request still waiting to the identity row the
scan row links to (``security_finding_id``), in its own transaction, and keeps
one open request per finding: the most recent stays, the others close as
``rejected`` with nobody as the decider and a note, each with an audit row.

On real PostgreSQL, the snapshot rows persisted from captured Trivy output
through the real persist path (``_sca_verdict_world``, hardening rule 3).
Every cutover runs in its own session and is read back on another
connection, so one that did not commit fails (rule 6). Requests are opened and
decided through the services and the HTTP routes, not inserted, except a
request already on an identity row before the cutover, which no route of a
pair not cut over can open.

What this pins: one request and duplicates across scans (and one already on
the identity row); a request on an unlinked row (linked first, or nothing
moves when the link is refused); decided requests untouched; deciding a
moved request through the API (the requester cannot, the decider needs Team
Admin on the group); the hold release leaving a finding with an open request
(of either kind) in the hold; a decision waiting on the lock while the
cutover moves its request ends in 404 and writes nothing; the dry run and a
second run move nothing; the refusal of a second request names the id the
caller sent.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from core.security import CurrentUser, create_access_token
from models import (
    AuditLog,
    GatePolicy,
    Membership,
    Scan,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    Team,
    TransitionApproval,
    User,
    VulnerabilityFinding,
)
from services import sca_verdict_cutover as cutover
from services import transition_approval_service
from services.finding_approval_service import decide_approval, request_approval
from services.transition_approval_service import ApprovalAlreadyOpen, ApprovalNotFound
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests.integration._sca_verdict_world import AXIOS, LODASH, World, keys_of

pytestmark = pytest.mark.integration

VF = VulnerabilityFinding
F = SecurityFinding
TA = TransitionApproval

REASON = "The vulnerable path is never reached here."
TARGET = "not_affected"
T0 = datetime(2026, 10, 1, 8, tzinfo=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "1000/minute")


@pytest.fixture(autouse=True)
def _clear_rate_limits_after() -> Iterator[None]:
    yield
    from core.ratelimit import limiter

    limiter.reset()


@pytest.fixture(autouse=True)
def _no_broker(monkeypatch: pytest.MonkeyPatch) -> None:
    """The link task a scan success may ask for, never sent to a broker."""
    from tasks import sca_identity_link as task_mod

    monkeypatch.setattr(task_mod, "enqueue_link", lambda _scan_id: None)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def session(db_factory: async_sessionmaker[Any]) -> AsyncIterator[AsyncSession]:
    async with db_factory() as s:
        yield s


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


# ---------------------------------------------------------------------------
# Scene
# ---------------------------------------------------------------------------


def member(world: World, role: str, team_id: uuid.UUID | None = None) -> User:
    user = User(
        email=f"{role}-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name=role
    )
    world.s.add(user)
    world.s.flush()
    world.s.add(Membership(user_id=user.id, team_id=team_id or world.group.id, role=role))
    world.s.commit()
    return user


class Scene:
    """A baseline scan and a newer pull request scan of the captured report
    on a pair not cut over, every row linked by the persist path and at
    ``analyzing`` (from which ``not_affected`` is legal), a policy giving
    ``not_affected`` to two people, and two Team Admins of the group."""

    def __init__(self, world: World) -> None:
        self.world = world
        now = datetime.now(tz=UTC)
        self.base = world.scan(ref=None, created_at=now - timedelta(days=2))
        self.base_rows = world.persist(self.base)
        self.pr = world.scan(ref="feature/x", created_at=now - timedelta(days=1))
        self.pr_rows = world.persist(self.pr)
        for vid in (*self.base_rows.values(), *self.pr_rows.values()):
            world.set_snapshot(vid, status="analyzing", analysis_state="analyzing")
        self.axios = keys_of(self.base_rows, AXIOS)
        self.lodash = keys_of(self.base_rows, LODASH)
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
        self.other_admin_user = member(world, "group_admin")

    def fid(self, key: Any) -> uuid.UUID:
        self.world.s.expire_all()
        fid = self.world.s.execute(
            select(VF.security_finding_id).where(VF.id == self.base_rows[key])
        ).scalar_one()
        assert fid is not None
        return fid

    def approval(self, approval_id: uuid.UUID) -> Any:
        self.world.s.expire_all()
        return self.world.s.execute(select(TA).where(TA.id == approval_id)).scalar_one()

    def identity(self, key: Any) -> Any:
        self.world.s.expire_all()
        return self.world.s.execute(select(F).where(F.id == self.fid(key))).scalar_one()


async def ask(
    db_factory: async_sessionmaker[Any],
    actor: CurrentUser,
    vid: uuid.UUID,
    *,
    created_at: datetime | None = None,
    world: World | None = None,
) -> uuid.UUID:
    """Open a request on a scan row through the service; ``created_at``
    backdates it (the order the cutover keeps by)."""
    async with db_factory() as s:
        view = await request_approval(
            s,
            actor,
            kind="sca_finding",
            subject_id=vid,
            target_status=TARGET,
            justification=REASON,
        )
    if created_at is not None:
        assert world is not None
        world.s.execute(sa.update(TA).where(TA.id == view.row.id).values(created_at=created_at))
        world.s.commit()
    return view.row.id


def run(world: World, **kwargs: Any) -> cutover.PairCutover:
    with sync_session_scope() as s:
        return cutover.cutover_pair(s, world.project.id, "sca", **kwargs)


def approval_audits(world: World, approval_id: uuid.UUID) -> list[AuditLog]:
    world.s.expire_all()
    return list(
        world.s.execute(
            select(AuditLog).where(
                AuditLog.target_table == "transition_approvals",
                AuditLog.target_id == str(approval_id),
                AuditLog.diff["reason"].astext == cutover.AUDIT_REASON,
            )
        ).scalars()
    )


def _diff(audit: AuditLog) -> dict[str, Any]:
    assert audit.diff is not None
    return audit.diff


def summary_audit(world: World) -> AuditLog:
    world.s.expire_all()
    (row,) = world.s.execute(
        select(AuditLog).where(
            AuditLog.target_table == "security_check_judgment_states",
            AuditLog.target_id == f"{world.project.id}:sca",
            AuditLog.diff["reason"].astext == cutover.AUDIT_REASON,
        )
    ).scalars()
    return row


def pair_approvals(world: World) -> tuple[tuple[Any, ...], ...]:
    """Every request of the world's project, every column, and the count of
    audit rows: what a run that moves nothing leaves the same."""
    world.s.expire_all()
    rows = world.s.execute(
        sa.text(
            "SELECT ta.id, ta.finding_id, ta.security_finding_id, ta.state, "
            "ta.decided_by_user_id, ta.decision_note, ta.decided_at, ta.applied_at "
            "FROM transition_approvals ta WHERE ta.team_id = :g ORDER BY ta.id"
        ),
        {"g": world.group.id},
    ).all()
    audits = world.s.execute(select(func.count()).select_from(AuditLog)).scalar_one()
    return (*(tuple(r) for r in rows), (audits,))


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


# ---------------------------------------------------------------------------
# The move
# ---------------------------------------------------------------------------


async def test_a_waiting_request_moves_to_the_identity_row(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    scene = Scene(world)
    key = scene.axios[0]
    approval_id = await ask(db_factory, world.actor, scene.base_rows[key])
    assert scene.approval(approval_id).finding_id == scene.base_rows[key]

    outcome = run(world)

    assert outcome.outcome == "cut_over"
    assert (outcome.approvals_moved, outcome.approvals_rejected) == (1, 0)
    row = scene.approval(approval_id)  # committed: read on another connection
    assert (row.finding_id, row.security_finding_id, row.state) == (None, scene.fid(key), "pending")
    assert (row.decided_by_user_id, row.decided_at, row.decision_note) == (None, None, None)
    assert row.requested_by_user_id == world.member.id and row.justification == REASON
    [audit] = approval_audits(world, approval_id)
    assert audit.actor_user_id is None and audit.action == "update"
    assert audit.diff == {
        "event": "approval_moved",
        "security_finding_id": str(scene.fid(key)),
        "previous_finding_id": str(scene.base_rows[key]),
        "finding_id": None,
        "reason": cutover.AUDIT_REASON,
        "project_id": str(world.project.id),
        "check_type": "sca",
        "invoked_by": "script",
        "system_action": True,
    }
    summary = _diff(summary_audit(world))
    assert (summary["approvals_moved"], summary["approvals_rejected"]) == (1, 0)


@pytest.mark.parametrize("on_identity", [None, "oldest", "newest"])
async def test_duplicates_across_scans_keep_the_most_recent(
    world: World, db_factory: async_sessionmaker[Any], on_identity: str | None
) -> None:
    """One request on the baseline scan's row and a newer one on the pull
    request scan's row of the same finding (each scan row takes its own
    request before the cutover), and optionally one already on the identity
    row (a finding a SARIF upload shares, 2a). Another finding has one."""
    scene = Scene(world)
    key, single = scene.axios[0], scene.lodash[0]
    older = await ask(db_factory, world.actor, scene.base_rows[key], created_at=T0, world=world)
    newer = await ask(
        db_factory,
        scene.admin,
        scene.pr_rows[key],
        created_at=T0 + timedelta(days=2),
        world=world,
    )
    alone = await ask(db_factory, world.actor, scene.base_rows[single])
    fid = scene.fid(key)
    requests = {"older": older, "newer": newer}
    if on_identity is not None:
        existing = TA(
            security_finding_id=fid,
            team_id=world.group.id,
            target_status=TARGET,
            justification=REASON,
            requested_by_user_id=scene.other_admin_user.id,
            state="pending",
            created_at=T0 - timedelta(days=1)
            if on_identity == "oldest"
            else T0 + timedelta(days=3),
        )
        world.s.add(existing)
        world.s.commit()
        requests["identity"] = existing.id
    kept = requests["identity"] if on_identity == "newest" else newer
    closed = [approval_id for approval_id in requests.values() if approval_id != kept]

    outcome = run(world)

    assert outcome.outcome == "cut_over"
    assert outcome.approvals_moved == 3  # older, newer, alone
    assert outcome.approvals_rejected == len(closed)
    world.s.expire_all()
    pending = world.s.execute(
        select(TA.id).where(TA.security_finding_id == fid, TA.state == "pending")
    ).all()
    assert [row[0] for row in pending] == [kept]
    assert scene.approval(alone).state == "pending"
    assert scene.approval(alone).security_finding_id == scene.fid(single)
    for approval_id in closed:
        row = scene.approval(approval_id)
        assert (row.state, row.decided_by_user_id) == ("rejected", None)
        assert row.decision_note == cutover.DUPLICATE_REQUEST_NOTE
        assert row.decided_at is not None and row.applied_at is None
        # Moved too: no request names a scan row of the cut-over pair.
        assert (row.finding_id, row.security_finding_id) == (None, fid)
        [audit] = approval_audits(world, approval_id)
        assert _diff(audit)["event"] == "approval_closed_as_duplicate"
        assert _diff(audit)["kept_approval_id"] == str(kept)
        assert (_diff(audit)["previous_state"], _diff(audit)["state"]) == ("pending", "rejected")
        assert _diff(audit)["system_action"] is True
    kept_audits = approval_audits(world, kept)
    if kept == newer:
        assert [_diff(a)["event"] for a in kept_audits] == ["approval_moved"]
    else:
        assert kept_audits == []  # already on the identity row: nothing changed
    summary = _diff(summary_audit(world))
    assert (summary["approvals_moved"], summary["approvals_rejected"]) == (3, len(closed))


async def test_a_request_on_an_unlinked_row_moves_once_the_cutover_links_it(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    scene = Scene(world)
    key = scene.axios[0]
    approval_id = await ask(db_factory, world.actor, scene.base_rows[key])
    world.s.execute(sa.update(VF).where(VF.scan_id == scene.base).values(security_finding_id=None))
    world.s.commit()

    outcome = run(world)

    assert outcome.outcome == "cut_over" and outcome.scans_linked == 1
    assert outcome.approvals_moved == 1
    row = scene.approval(approval_id)
    assert (row.finding_id, row.security_finding_id) == (None, scene.fid(key))


async def test_a_refused_link_moves_no_request(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = Scene(world)
    key = scene.axios[0]
    approval_id = await ask(db_factory, world.actor, scene.base_rows[key])
    world.s.execute(sa.update(VF).where(VF.scan_id == scene.base).values(security_finding_id=None))
    world.s.commit()
    monkeypatch.setattr(cutover, "LINK_SCAN_CAP", 0)

    outcome = run(world)

    assert (outcome.outcome, outcome.reason) == ("skipped", "unlinked_rows")
    row = scene.approval(approval_id)
    assert (row.finding_id, row.security_finding_id, row.state) == (
        scene.base_rows[key],
        None,
        "pending",
    )
    assert approval_audits(world, approval_id) == []


async def test_decided_requests_move_with_their_decision(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """A rejected and an approved request move to the identity row with
    their decision unchanged (stage 2b-16b: on the scan row the scan's
    retention removed them, and the contract drops ``finding_id``). A
    decided request newer than a waiting one on the same finding does not
    compete with it: the waiting one moves and stays open."""
    scene = Scene(world)
    key, other = scene.axios[0], scene.axios[1]
    waiting = await ask(db_factory, world.actor, scene.base_rows[key], created_at=T0, world=world)
    rejected = await ask(db_factory, world.actor, scene.pr_rows[key])
    async with db_factory() as s:
        await decide_approval(s, scene.admin, approval_id=rejected, approve=False, note="no")
    approved = await ask(db_factory, world.actor, scene.base_rows[other])
    async with db_factory() as s:
        await decide_approval(s, scene.admin, approval_id=approved, approve=True, note=None)
    world.s.expire_all()
    columns = (
        "SELECT finding_id, security_finding_id, state, decided_by_user_id, "
        "decision_note, decided_at, applied_at FROM transition_approvals WHERE id = :i"
    )
    before = {
        approval_id: tuple(world.s.execute(sa.text(columns), {"i": approval_id}).one())
        for approval_id in (rejected, approved)
    }
    assert before[rejected][2] == "rejected" and before[approved][2] == "approved"
    snapshot = {rejected: scene.pr_rows[key], approved: scene.base_rows[other]}
    identity = {rejected: scene.fid(key), approved: scene.fid(other)}

    outcome = run(world)

    assert (outcome.approvals_moved, outcome.approvals_rejected) == (1, 0)
    assert outcome.approvals_decided_moved == 2
    world.s.expire_all()
    for approval_id, was in before.items():
        after = tuple(world.s.execute(sa.text(columns), {"i": approval_id}).one())
        assert was[:2] == (snapshot[approval_id], None)
        assert after[:2] == (None, identity[approval_id])
        # The decision is the record: none of it changes.
        assert after[2:] == was[2:]
        (audit,) = approval_audits(world, approval_id)
        diff = _diff(audit)
        assert diff["event"] == "approval_moved" and diff["system_action"] is True
        assert diff["previous_finding_id"] == str(snapshot[approval_id])
        assert diff["security_finding_id"] == str(identity[approval_id])
        assert diff["state"] == was[2]
    assert _diff(summary_audit(world))["approvals_decided_moved"] == 2
    row = scene.approval(waiting)
    assert (row.state, row.security_finding_id) == ("pending", scene.fid(key))
    with sync_session_scope() as s:
        assert cutover.old_kind_approvals(s, [world.project.id]) == 0


# ---------------------------------------------------------------------------
# After the move: the stage 2b-08c path, the hold release
# ---------------------------------------------------------------------------


async def test_a_moved_request_is_decided_on_the_identity_row(
    world: World, db_factory: async_sessionmaker[Any], client: AsyncClient
) -> None:
    """Through the route: the requester cannot decide (even as a Team Admin),
    a developer of the group or an administrator of another group cannot,
    a Team Admin of the group does, and the identity row takes the verdict."""
    scene = Scene(world)
    key = scene.axios[0]
    approval_id = await ask(db_factory, scene.admin, scene.base_rows[key])
    assert run(world).approvals_moved == 1
    url = f"/v1/transition-approvals/{approval_id}/decision"
    body = {"approve": True, "note": None}

    own = await client.post(url, headers=_auth(scene.admin_user), json=body)
    assert (own.status_code, own.json()["reason"]) == (403, "self_decision")
    developer = await client.post(url, headers=_auth(world.member), json=body)
    assert (developer.status_code, developer.json()["reason"]) == (403, "not_team_admin")
    elsewhere = Team(
        organization_id=world.group.organization_id,
        name=f"Other {uuid.uuid4().hex[:6]}",
        slug=f"other-{uuid.uuid4().hex[:6]}",
    )
    world.s.add(elsewhere)
    world.s.commit()
    outsider = member(world, "group_admin", team_id=elsewhere.id)
    hidden = await client.post(url, headers=_auth(outsider), json=body)
    assert hidden.status_code == 404
    assert scene.approval(approval_id).state == "pending"
    assert scene.identity(key).verdict_status == "analyzing"

    decided = await client.post(url, headers=_auth(scene.other_admin_user), json=body)

    assert decided.status_code == 200, decided.text
    assert decided.json()["subject_kind"] == "security_finding"
    row = scene.approval(approval_id)
    assert (row.state, row.decided_by_user_id) == ("approved", scene.other_admin_user.id)
    assert row.applied_at is not None
    identity = scene.identity(key)
    assert (identity.verdict_status, identity.analysis_justification) == (TARGET, REASON)
    world.s.expire_all()
    assert (
        world.s.execute(select(VF.status).where(VF.id == scene.base_rows[key])).scalar_one()
        == "analyzing"
    )


async def test_the_hold_check_counts_a_request_of_either_kind(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """``open_approval_finding_ids`` before the cutover (a request on a scan
    row linked to the finding) and after it (the request moved to the
    finding); a decided request counts in neither."""
    from services.security_finding_holds import open_approval_finding_ids

    scene = Scene(world)
    key, decided_key = scene.axios[0], scene.axios[1]
    await ask(db_factory, world.actor, scene.pr_rows[key])
    decided = await ask(db_factory, world.actor, scene.base_rows[decided_key])
    async with db_factory() as s:
        await decide_approval(s, scene.admin, approval_id=decided, approve=False, note="no")
    fids = [scene.fid(key), scene.fid(decided_key)]

    with sync_session_scope() as s:
        assert open_approval_finding_ids(s, fids) == {fids[0]}
    run(world)
    with sync_session_scope() as s:
        assert open_approval_finding_ids(s, fids) == {fids[0]}


async def test_a_hold_release_leaves_a_finding_with_a_moved_request_in_the_hold(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The portal judges the pair once it is cut over: a baseline scan opens
    its findings, and an emptied rematch of it holds them (2a D2-11). The
    release resolves every held finding but the one whose request the
    cutover moved (R7)."""
    from services import security_finding_holds as holds
    from services.security_check_ingest_service import acquire_judgment_lock
    from services.security_finding_ingest import AuditBatch
    from services.vulnerability_matching import persist_trivy_findings
    from tasks import _scan_pipeline as pipeline

    scene = Scene(world)
    key = scene.axios[0]
    await ask(db_factory, world.actor, scene.base_rows[key])
    assert run(world).approvals_moved == 1
    fid = scene.fid(key)

    scan_id = world.scan(ref=None)
    world.s.execute(sa.update(Scan).where(Scan.id == scan_id).values(status="running"))
    world.s.commit()
    world.persist(scan_id)
    scan = world.s.get(Scan, scan_id)
    assert scan is not None and pipeline.claim_success(world.s, scan)
    world.s.commit()
    emptied = {**world.report, "Results": []}
    persist_trivy_findings(world.s, scan_uuid=scan_id, trivy_report=emptied)
    world.s.commit()
    world.s.expire_all()
    hold_id, held = world.s.execute(
        select(SecurityFindingHold.id, SecurityFindingHold.finding_count).where(
            SecurityFindingHold.project_id == world.project.id
        )
    ).one()
    assert held == 34

    with sync_session_scope() as s:
        acquire_judgment_lock(s, world.project.id, "sca")
        result = holds.release_hold(
            s,
            hold_id,
            actor_id=scene.admin_user.id,
            justification=REASON,
            audit=AuditBatch(world.group.id),
        )
        s.commit()

    assert result.skipped == [fid]
    assert result.released == 33 and result.hold_status == "open"
    world.s.expire_all()
    states: dict[Any, Any] = dict(
        world.s.execute(
            select(SecurityFindingTarget.finding_id, SecurityFindingTarget.state).where(
                SecurityFindingTarget.project_id == world.project.id
            )
        ).all()
    )
    assert states.pop(fid) == "held"
    assert set(states.values()) == {"absent"}


# ---------------------------------------------------------------------------
# A decision waiting on the lock while the cutover moves its request
# ---------------------------------------------------------------------------


def _wait_for_lock_waiter(world: World, *, seconds: float = 15.0) -> None:
    deadline = datetime.now(tz=UTC) + timedelta(seconds=seconds)
    while datetime.now(tz=UTC) < deadline:
        waiting = world.s.execute(
            sa.text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")
        ).scalar_one()
        world.s.rollback()
        if waiting:
            return
        threading.Event().wait(0.05)
    raise AssertionError("the decision never waited for the pair's lock")


@pytest.mark.parametrize("verdict_moved", ["analyzing", "fixed"])
async def test_a_decision_waiting_while_the_cutover_moves_its_request_is_404(
    world: World,
    db_factory: async_sessionmaker[Any],
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    verdict_moved: str,
) -> None:
    """The decision loads the request (still on its scan row) and waits for
    the pair's lock, which the cutover holds; the cutover moves the request
    and commits. The decision then answers 404 and writes nothing, whatever
    the finding's state: with ``fixed`` moved to the identity row the
    transition check would refuse the approval (422), so the 404 comes first
    (hardening rule 1). Asked again, the request is decided as the identity
    row's."""
    scene = Scene(world)
    key = scene.axios[0]
    approval_id = await ask(db_factory, world.actor, scene.base_rows[key])
    if verdict_moved == "fixed":
        # A person fixed it on both scans' rows after the request was opened.
        for rows in (scene.base_rows, scene.pr_rows):
            world.set_snapshot(rows[key], status="fixed", analysis_state="resolved")
        # And the default branch no longer has it: the first resolution
        # (2b-10c) keeps the person's fixed (a current baseline scan that
        # still showed it would reopen it).
        world.persist(world.scan(ref=None), drop={AXIOS})
        # Dropping axios is a sudden drop; a pair whose every unit is held is
        # not cut over (2b-12b). This test is about the request.
        monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "100000")
    paused, go = threading.Event(), threading.Event()
    real = cutover._transfer_approvals

    def pausing(*args: Any, **kwargs: Any) -> Any:
        paused.set()
        assert go.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(cutover, "_transfer_approvals", pausing)
    outcomes: list[cutover.PairCutover] = []
    thread = threading.Thread(target=lambda: outcomes.append(run(world)))
    thread.start()
    try:
        assert await asyncio.to_thread(paused.wait, 30)
        decision = asyncio.create_task(
            client.post(
                f"/v1/transition-approvals/{approval_id}/decision",
                headers=_auth(scene.admin_user),
                json={"approve": True, "note": None},
            )
        )
        await asyncio.to_thread(_wait_for_lock_waiter, world)
        go.set()
        response = await decision
    finally:
        go.set()
        await asyncio.to_thread(thread.join, 60)

    assert outcomes and outcomes[0].outcome == "cut_over"
    assert response.status_code == 404, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["reason"] == "not_found"
    row = scene.approval(approval_id)
    assert (row.state, row.decided_by_user_id, row.decided_at, row.applied_at) == (
        "pending",
        None,
        None,
        None,
    )
    assert (row.finding_id, row.security_finding_id) == (None, scene.fid(key))
    assert scene.identity(key).verdict_status == verdict_moved
    world.s.expire_all()
    assert (
        world.s.execute(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.diff["approval_id"].astext == str(approval_id))
        ).scalar_one()
        == 0
    )

    again = await client.post(
        f"/v1/transition-approvals/{approval_id}/decision",
        headers=_auth(scene.admin_user),
        json={"approve": True, "note": None},
    )
    if verdict_moved == "analyzing":
        assert again.status_code == 200, again.text
        assert scene.identity(key).verdict_status == TARGET
    else:
        assert again.status_code == 422, again.text
        assert scene.approval(approval_id).state == "pending"


async def test_the_old_kind_decision_refuses_a_moved_request(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The second layer on its own: ``decide`` of the old kind, called on a
    request the cutover moved, answers 404 and records nothing."""
    scene = Scene(world)
    key = scene.axios[0]
    approval_id = await ask(db_factory, world.actor, scene.base_rows[key])
    run(world)
    async with db_factory() as s:
        with pytest.raises(ApprovalNotFound):
            await transition_approval_service.decide(
                s, scene.admin, approval_id=approval_id, approve=True, note=None
            )
        await s.commit()
    assert scene.approval(approval_id).state == "pending"


# ---------------------------------------------------------------------------
# Dry run, second run, the refusal of a second request
# ---------------------------------------------------------------------------


async def test_a_dry_run_moves_nothing_and_counts_what_a_run_moves(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    scene = Scene(world)
    key = scene.axios[0]
    await ask(db_factory, world.actor, scene.base_rows[key], created_at=T0, world=world)
    await ask(db_factory, world.actor, scene.pr_rows[key])
    await ask(db_factory, world.actor, scene.base_rows[scene.lodash[0]])
    before = pair_approvals(world)

    preview = run(world, dry_run=True)

    assert preview.outcome == "cut_over" and preview.dry_run
    assert (preview.approvals_moved, preview.approvals_rejected) == (3, 1)
    assert pair_approvals(world) == before
    real = run(world)
    assert (real.approvals_moved, real.approvals_rejected) == (3, 1)
    assert preview.audit_rows == real.audit_rows


async def test_a_second_run_moves_nothing(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The first pass (the script's) counts the move; the second finds the
    pair cut over and moves nothing."""
    scene = Scene(world)
    key = scene.axios[0]
    await ask(db_factory, world.actor, scene.base_rows[key], created_at=T0, world=world)
    await ask(db_factory, world.actor, scene.pr_rows[key])
    first = cutover.run_cutover(project_ids=[world.project.id])
    assert first.pairs_cut_over == 1
    assert (first.approvals_moved, first.approvals_rejected) == (2, 1)
    assert first.as_dict()["approvals_moved"] == 2
    before = pair_approvals(world)

    second = run(world)
    summary = cutover.run_cutover(project_ids=[world.project.id])

    assert second.outcome == "already" and second.approvals_moved == 0
    assert (summary.approvals_moved, summary.approvals_rejected) == (0, 0)
    assert pair_approvals(world) == before


async def test_a_second_request_names_the_id_the_caller_sent(
    world: World, db_factory: async_sessionmaker[Any], client: AsyncClient
) -> None:
    """After the move the finding's open request is on its identity row. A
    second request through a scan row's id is refused naming that scan row,
    and through the identity row's id naming the identity row, in the same
    sentence."""
    scene = Scene(world)
    key = scene.axios[0]
    await ask(db_factory, world.actor, scene.base_rows[key])
    run(world)
    fid = scene.fid(key)

    by_scan_row = await client.post(
        "/v1/transition-approvals",
        headers=_auth(world.member),
        json={
            "finding_id": str(scene.pr_rows[key]),
            "target_status": TARGET,
            "justification": REASON,
        },
    )
    by_identity = await client.post(
        "/v1/transition-approvals",
        headers=_auth(world.member),
        json={"security_finding_id": str(fid), "target_status": TARGET, "justification": REASON},
    )

    assert (by_scan_row.status_code, by_scan_row.json()["reason"]) == (409, "already_open")
    assert by_scan_row.json()["detail"] == (
        f"finding {scene.pr_rows[key]} already has a request waiting for a decision"
    )
    assert (by_identity.status_code, by_identity.json()["reason"]) == (409, "already_open")
    assert by_identity.json()["detail"] == (
        f"security finding {fid} already has a request waiting for a decision"
    )


async def test_the_old_kind_guard_names_the_id_the_caller_sent(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The guard for a request of the old kind on a cut-over pair (a pair
    whose cutover time is set without the move) says the same sentence."""
    scene = Scene(world)
    key = scene.axios[0]
    await ask(db_factory, world.actor, scene.base_rows[key])
    world.cut_over()
    with pytest.raises(ApprovalAlreadyOpen) as caught:
        await ask(db_factory, world.actor, scene.pr_rows[key])
    assert str(caught.value) == (
        f"finding {scene.pr_rows[key]} already has a request waiting for a decision"
    )
    with pytest.raises(ApprovalAlreadyOpen) as on_identity:
        async with db_factory() as s:
            await request_approval(
                s,
                world.actor,
                kind="security_finding",
                subject_id=scene.fid(key),
                target_status=TARGET,
                justification=REASON,
            )
    assert str(on_identity.value) == (
        f"security finding {scene.fid(key)} already has a request waiting for a decision"
    )
