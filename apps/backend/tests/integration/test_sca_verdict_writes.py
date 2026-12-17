# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-08a: the SCA API and the stage 2a writes of package findings write
the verdict through the accessor.

Every write path runs here against both pair states, through its service
entry point (and, for the answers a route shapes, through HTTP), and every
test reads the result back on its own connection, so a write that was not
committed fails (hardening rule 6):

* a pair not cut over writes the snapshot row as before, and the identity
  row is untouched;
* a cut-over pair writes the identity row only (the person's verdict always,
  the lifecycle only on a tracked row that is not automatically resolved),
  and the snapshot row is untouched.

The rows come from captured Trivy output persisted through the real persist
path, which links them to their identity rows (``_sca_verdict_world``,
hardening rule 3). The cutover is a timestamp on the pair's judgment state,
as unit 2b-10a will set it.

The rematch step of the lifecycle test re-persists the same scan through the
same persist path, which is what ``tasks.vulnerability_rematch`` does after
asking Trivy again.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import threading
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, date, datetime
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.security import create_access_token
from models import (
    AuditLog,
    Membership,
    Project,
    ProjectSecurityCheckSetting,
    SecurityFinding,
    User,
    VulnerabilityFinding,
)
from services import sca_verdict, ticket_status_service, vulnerability_service
from services import security_finding_write_service as writes
from services.action_queue_service import _kev_sla
from services.security_check_ingest_service import ADVISORY_LOCK_CLASS
from services.security_check_project_errors import FindingOutsideWorkflow, FindingStatusChanged
from services.table_export_service import stream_vulnerabilities_csv
from services.ticket_status_service import TicketChanged, TicketCheck, TicketProjectArchived
from services.vulnerability_matching import persist_trivy_findings
from services.vulnerability_service import (
    VulnerabilityAssignmentInvalid,
    VulnerabilityConflict,
    VulnerabilityForbidden,
    VulnerabilityProjectArchived,
    bulk_transition_status,
    get_vulnerability_detail,
    list_project_vulnerabilities,
    update_finding_assignment,
    update_vulnerability_status,
)
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests.integration._sca_verdict_world import (
    AXIOS,
    LODASH,
    State,
    World,
    after_cutover,
    before_cutover,
    keys_of,
    pin_mode,
)

pytestmark = pytest.mark.integration

VF = VulnerabilityFinding
F = SecurityFinding

REASON = "A reviewer can follow this reasoning."
CREDENTIAL_URL = "https://alice:tok3n-secret@tracker.example.com/browse/SEC-7"
TICKET_URL = "https://tracker.example.com/browse/SEC-1"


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


# ---------------------------------------------------------------------------
# Building the two states
# ---------------------------------------------------------------------------


class Pair:
    """One scan of the world's project, persisted and linked, optionally cut
    over. ``tracked``, ``pr_only`` and ``auto`` are three axios findings
    whose identity rows, on a cut-over pair, are tracked (``new``), outside
    the workflow (a pull-request-only finding) and resolved automatically."""

    def __init__(self, world: World, *, cut: bool) -> None:
        self.world = world
        self.cut = cut
        self.scan_id = world.scan(ref="main")
        self.rows = world.persist(self.scan_id)
        self.identities = world.link(self.rows)
        axios = keys_of(self.rows, AXIOS)
        self.tracked, self.pr_only, self.auto = axios[0], axios[1], axios[2]
        self.resolved_at = datetime(2026, 12, 1, 9, tzinfo=UTC)
        if cut:
            world.cut_over()
            world.set_finding(self.identities[self.tracked], status="new")
            world.set_finding(self.identities[self.pr_only], status=None)
            world.set_finding(
                self.identities[self.auto],
                status="fixed",
                resolved_at=self.resolved_at,
                resolution_context="general",
            )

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

    def layer_row(self, key: Any) -> Any:
        """The row the verdict lives on in this state."""
        return self.identity(key) if self.cut else self.snapshot(key)

    def audit(self, key: Any) -> list[AuditLog]:
        """Explicit audit rows of the accessor for ``key``, on both layers."""
        self.world.s.expire_all()
        targets = [str(self.vid(key)), str(self.fid(key))]
        return list(
            self.world.s.execute(
                select(AuditLog)
                .where(
                    AuditLog.target_id.in_(targets),
                    AuditLog.diff["reason"].astext == sca_verdict.AUDIT_REASON,
                )
                .order_by(AuditLog.created_at, AuditLog.id)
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


def _archive(world: World) -> None:
    world.s.execute(
        sa.update(Project).where(Project.id == world.project.id).values(archived_at=sa.func.now())
    )
    world.s.commit()


# ---------------------------------------------------------------------------
# Status: single
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
async def test_a_status_change_writes_the_layer_the_pair_names(
    world: World, session: AsyncSession, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    snapshot_before = pair.snapshot(pair.tracked).status
    payload = await update_vulnerability_status(
        session,
        finding_id=pair.vid(pair.tracked),
        actor=world.actor,
        target_status="analyzing",
        justification=REASON,
    )
    assert payload["status"] == "analyzing"
    assert payload["analysis_justification"] == REASON
    assert payload["status_history"][-1]["new_status"] == "analyzing"

    # Read back on another connection: committed.
    snapshot, identity = pair.snapshot(pair.tracked), pair.identity(pair.tracked)
    if cut:
        assert (identity.verdict_status, identity.status) == ("analyzing", "analyzing")
        assert identity.analysis_justification == REASON
        assert identity.analyst_user_id == world.member.id
        assert snapshot.status == snapshot_before == "new"
    else:
        assert (snapshot.status, snapshot.analysis_state) == ("analyzing", "analyzing")
        assert snapshot.analyst_user_id == world.member.id
        assert (identity.verdict_status, identity.status) == (None, None)
    [audit] = pair.audit(pair.tracked)
    assert audit.target_table == ("security_findings" if cut else "vulnerability_findings")
    assert audit.actor_user_id == world.member.id


async def test_a_pull_request_only_and_an_automatically_resolved_row_take_a_verdict(
    world: World, session: AsyncSession
) -> None:
    """D2b-23 through the SCA API: neither row is refused, the automatically
    resolved one keeps its lifecycle and resolution time."""
    pair = Pair(world, cut=True)
    for key in (pair.pr_only, pair.auto):
        payload = await update_vulnerability_status(
            session, finding_id=pair.vid(key), actor=world.actor, target_status="analyzing"
        )
        # The drawer reads ``current``: the lifecycle where there is one.
        assert payload["status"] == ("fixed" if key == pair.auto else "analyzing")
        assert payload["analysis_state"] == "analyzing"
    pr_only, auto = pair.identity(pair.pr_only), pair.identity(pair.auto)
    assert (pr_only.verdict_status, pr_only.status) == ("analyzing", None)
    assert (auto.verdict_status, auto.status, auto.resolved_at) == (
        "analyzing",
        "fixed",
        pair.resolved_at,
    )
    # "Already there" is the person's verdict, not the lifecycle: analyzing
    # is a no-op on the automatically resolved row.
    again = await update_vulnerability_status(
        session, finding_id=pair.vid(pair.auto), actor=world.actor, target_status="analyzing"
    )
    assert again["status"] == "fixed"
    assert len(pair.audit(pair.auto)) == 1


async def test_the_matrix_is_read_from_the_persons_verdict_not_the_lifecycle(
    world: World, session: AsyncSession
) -> None:
    """``suppressed`` is reachable from ``new`` and not from ``fixed``: the
    automatically resolved row nobody decided on takes it."""
    pair = Pair(world, cut=True)
    payload = await update_vulnerability_status(
        session, finding_id=pair.vid(pair.auto), actor=_admin(world), target_status="suppressed"
    )
    assert payload["status"] == "fixed"
    auto = pair.identity(pair.auto)
    assert (auto.verdict_status, auto.status) == ("suppressed", "fixed")


@pytest.mark.parametrize("cut", [False, True])
async def test_if_match_is_the_token_of_the_row_holding_the_verdict(
    world: World, session: AsyncSession, cut: bool
) -> None:
    """The snapshot row's ``updated_at``, or the identity row's
    ``verdict_changed_at`` (unit 2b-10e, ``test_sca_verdict_token``)."""
    pair = Pair(world, cut=cut)
    vid = pair.vid(pair.tracked)

    def token() -> Any:
        row = pair.layer_row(pair.tracked)
        return row.verdict_changed_at if cut else row.updated_at

    detail = await get_vulnerability_detail(session, finding_id=vid, actor=world.actor)
    assert detail["updated_at"] == token()
    moved = await update_vulnerability_status(
        session,
        finding_id=vid,
        actor=world.actor,
        target_status="analyzing",
        if_match=detail["updated_at"],
    )
    assert moved["updated_at"] == token()
    assert moved["updated_at"] != detail["updated_at"]
    with pytest.raises(VulnerabilityConflict):
        await update_vulnerability_status(
            session,
            finding_id=vid,
            actor=world.actor,
            target_status="exploitable",
            justification=REASON,
            if_match=detail["updated_at"],
        )
    assert pair.layer_row(pair.tracked).status == "analyzing"


# ---------------------------------------------------------------------------
# Archived project
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
@pytest.mark.parametrize("write", ["status", "assignment", "bulk", "ticket"])
async def test_an_archived_project_refuses_once_the_pair_is_cut_over(
    world: World,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    cut: bool,
    write: str,
) -> None:
    """The stage 2a rule on a cut-over pair; a pair not cut over keeps the SCA
    API's behaviour, which never refused an archived project."""
    pair = Pair(world, cut=cut)
    vid = pair.vid(pair.tracked)
    await update_finding_assignment(
        session, finding_id=vid, actor=world.actor, changes={"ticket_url": TICKET_URL}
    )
    _archive(world)
    _fake_tracker(monkeypatch, TicketCheck("Done", True, None))
    before = pair.layer_row(pair.tracked)

    async def attempt() -> Any:
        if write == "status":
            return await update_vulnerability_status(
                session, finding_id=vid, actor=world.actor, target_status="analyzing"
            )
        if write == "assignment":
            return await update_finding_assignment(
                session, finding_id=vid, actor=world.actor, changes={"ticket_key": "SEC-9"}
            )
        if write == "bulk":
            return await bulk_transition_status(
                session,
                project_id=world.project.id,
                actor=world.actor,
                finding_ids=[vid],
                target_status="analyzing",
            )
        return await ticket_status_service.refresh_ticket_status(
            session, finding_id=vid, actor=world.actor
        )

    if cut:
        refusal = TicketProjectArchived if write == "ticket" else VulnerabilityProjectArchived
        with pytest.raises(refusal):
            await attempt()
        after = pair.layer_row(pair.tracked)
        assert (after.status, after.ticket_key, after.ticket_status) == (
            before.status,
            before.ticket_key,
            before.ticket_status,
        )
    else:
        await attempt()
        after = pair.layer_row(pair.tracked)
        changed = {
            "status": after.status == "analyzing",
            "bulk": after.status == "analyzing",
            "assignment": after.ticket_key == "SEC-9",
            "ticket": after.ticket_status == "Done",
        }
        assert changed[write]


# ---------------------------------------------------------------------------
# Assignment and ticket
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
async def test_an_assignment_writes_the_layer_the_pair_names(
    world: World, session: AsyncSession, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    vid = pair.vid(pair.tracked)
    if cut:
        world.set_finding(pair.fid(pair.tracked), ticket_status="Open", ticket_resolved=False)
    else:
        world.set_snapshot(vid, ticket_status="Open", ticket_resolved=False)
    due = date(2027, 1, 15)
    payload = await update_finding_assignment(
        session,
        finding_id=vid,
        actor=world.actor,
        changes={
            "assignee_user_id": world.member.id,
            "due_on": due,
            "ticket_url": TICKET_URL,
            "ticket_key": "SEC-1",
        },
    )
    assert (payload["assignee_user_id"], payload["due_on"]) == (world.member.id, due)
    assert payload["ticket_url"] == TICKET_URL
    snapshot, identity = pair.snapshot(pair.tracked), pair.identity(pair.tracked)
    if cut:
        assert (identity.assignee_user_id, identity.committed_due_on) == (world.member.id, due)
        assert (identity.ticket_url, identity.ticket_key) == (TICKET_URL, "SEC-1")
        # A new ticket clears the check of the old one (the stage 2a rule).
        assert (identity.ticket_status, identity.ticket_resolved) == (None, None)
        assert (snapshot.assignee_user_id, snapshot.due_on, snapshot.ticket_url) == (
            None,
            None,
            None,
        )
    else:
        assert (snapshot.assignee_user_id, snapshot.due_on) == (world.member.id, due)
        assert (snapshot.ticket_url, snapshot.ticket_key) == (TICKET_URL, "SEC-1")
        # As before 2b-08a: the SCA assignment leaves the ticket check alone.
        assert snapshot.ticket_status == "Open"
        assert (identity.assignee_user_id, identity.ticket_url) == (None, None)
    rows = _ownership_audit(world, pair, "assignment")
    assert len(rows) == 1
    assert rows[0].target_table == ("security_findings" if cut else "vulnerability_findings")


def _ownership_audit(world: World, pair: Pair, reason: str) -> list[AuditLog]:
    world.s.expire_all()
    return list(
        world.s.execute(
            select(AuditLog)
            .where(
                AuditLog.target_id.in_(
                    [str(pair.vid(pair.tracked)), str(pair.fid(pair.tracked))]
                ),
                AuditLog.diff["ownership"].astext == reason,
            )
            .order_by(AuditLog.created_at)
        ).scalars()
    )


def _fake_tracker(
    monkeypatch: pytest.MonkeyPatch, answer: TicketCheck, before: Any = None
) -> list[str]:
    asked: list[str] = []

    async def fake_check_ticket(_session: Any, **kwargs: Any) -> TicketCheck:
        asked.append(kwargs["ticket_url"])
        if before is not None:
            before()
        return answer

    monkeypatch.setattr(ticket_status_service, "check_ticket", fake_check_ticket)
    return asked


@pytest.mark.parametrize("cut", [False, True])
async def test_a_ticket_check_is_recorded_on_the_layer_the_pair_names(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    vid = pair.vid(pair.tracked)
    await update_finding_assignment(
        session, finding_id=vid, actor=world.actor, changes={"ticket_url": TICKET_URL}
    )
    asked = _fake_tracker(monkeypatch, TicketCheck("Done", True, None))
    result = await ticket_status_service.refresh_ticket_status(
        session, finding_id=vid, actor=world.actor
    )
    assert asked == [TICKET_URL]
    assert (result.ticket_status, result.ticket_resolved, result.ticket_check_error) == (
        "Done",
        True,
        None,
    )
    row = pair.layer_row(pair.tracked)
    assert (row.ticket_status, row.ticket_resolved) == ("Done", True)
    assert row.ticket_checked_at == result.ticket_checked_at
    other = pair.snapshot(pair.tracked) if cut else pair.identity(pair.tracked)
    assert other.ticket_status is None
    assert len(_ownership_audit(world, pair, "ticket_check")) == 1

    # A failed check is an answer; the known status stays.
    _fake_tracker(monkeypatch, TicketCheck(None, None, "the tracker did not answer"))
    failed = await ticket_status_service.refresh_ticket_status(
        session, finding_id=vid, actor=world.actor
    )
    assert (failed.ticket_status, failed.ticket_check_error) == (
        "Done",
        "the tracker did not answer",
    )
    assert pair.layer_row(pair.tracked).ticket_status == "Done"


@pytest.mark.parametrize("cut", [False, True])
async def test_a_ticket_changed_during_the_check_is_not_recorded(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    vid = pair.vid(pair.tracked)
    await update_finding_assignment(
        session, finding_id=vid, actor=world.actor, changes={"ticket_url": TICKET_URL}
    )
    other_ticket = "https://tracker.example.com/browse/SEC-2"

    def someone_changes_the_ticket() -> None:
        if cut:
            world.set_finding(pair.fid(pair.tracked), ticket_url=other_ticket)
        else:
            world.set_snapshot(vid, ticket_url=other_ticket)

    _fake_tracker(monkeypatch, TicketCheck("Done", True, None), before=someone_changes_the_ticket)
    with pytest.raises(TicketChanged):
        await ticket_status_service.refresh_ticket_status(
            session, finding_id=vid, actor=world.actor
        )
    row = pair.layer_row(pair.tracked)
    assert (row.ticket_url, row.ticket_status, row.ticket_checked_at) == (
        other_ticket,
        None,
        None,
    )


@pytest.mark.parametrize("cut", [False, True])
async def test_a_ticket_url_with_a_credential_is_never_stored_or_echoed(
    world: World, session: AsyncSession, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    vid = pair.vid(pair.tracked)
    with pytest.raises(VulnerabilityAssignmentInvalid) as refused:
        await update_finding_assignment(
            session, finding_id=vid, actor=world.actor, changes={"ticket_url": CREDENTIAL_URL}
        )
    assert "tok3n" not in str(refused.value)
    await session.rollback()
    assert pair.layer_row(pair.tracked).ticket_url is None

    # A row written before the input check (or by a path that skips it).
    if cut:
        world.set_finding(pair.fid(pair.tracked), ticket_url=CREDENTIAL_URL)
    else:
        world.set_snapshot(vid, ticket_url=CREDENTIAL_URL)
    detail = await get_vulnerability_detail(session, finding_id=vid, actor=world.actor)
    items, _total, _dist = await list_project_vulnerabilities(
        session, project_id=world.project.id, actor=world.actor, limit=500
    )
    [item] = [i for i in items if i["id"] == vid]
    for echoed in (detail["ticket_url"], item["ticket_url"]):
        assert echoed is not None
        assert "tok3n" not in echoed and "alice" not in echoed
        assert echoed.endswith("@tracker.example.com/browse/SEC-7")
    # Replacing it records the old value in the audit row, masked.
    await update_finding_assignment(
        session, finding_id=vid, actor=world.actor, changes={"ticket_url": TICKET_URL}
    )
    [audit] = _ownership_audit(world, pair, "assignment")
    assert "tok3n" not in json.dumps(audit.diff)
    assert audit.diff is not None
    assert audit.diff["previous"]["ticket_url"].endswith("@tracker.example.com/browse/SEC-7")


# ---------------------------------------------------------------------------
# Bulk
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
async def test_a_bulk_transition_writes_the_layer_the_pair_names(
    world: World, session: AsyncSession, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    lodash = keys_of(pair.rows, LODASH)
    done = lodash[0]
    if cut:
        world.set_finding(pair.fid(done), verdict_status="analyzing")
    else:
        world.set_snapshot(pair.vid(done), status="analyzing")
    foreign = uuid.uuid4()
    ids = [pair.vid(pair.tracked), pair.vid(done), foreign, pair.vid(lodash[1])]
    _project, results = await bulk_transition_status(
        session,
        project_id=world.project.id,
        actor=world.actor,
        finding_ids=ids,
        target_status="analyzing",
        justification=REASON,
    )
    by_id = {r.finding_id: (r.success, r.status_code, r.error) for r in results}
    assert [r.finding_id for r in results] == ids
    assert by_id[pair.vid(done)] == (True, 200, "already_at_target")
    assert by_id[foreign] == (False, 404, "not_found")
    assert by_id[pair.vid(pair.tracked)] == (True, 200, None)
    for key in (pair.tracked, lodash[1]):
        snapshot, identity = pair.snapshot(key), pair.identity(key)
        if cut:
            assert identity.verdict_status == "analyzing"
            assert snapshot.status == "new"
        else:
            assert snapshot.status == "analyzing"
            assert identity.verdict_status is None
    assert len(pair.audit(pair.tracked)) == 1


async def test_a_bulk_on_a_cut_over_pair_answers_the_grade_before_the_state(
    world: World, session: AsyncSession
) -> None:
    """The stage 2a order per row: a developer asking for ``suppressed`` is
    403 even on a row already there; a pair not cut over keeps the SCA
    order (already at the target first)."""
    for cut in (False, True):
        pair = Pair(World(world.s), cut=cut)
        actor = pair.world.actor
        if cut:
            pair.world.set_finding(pair.fid(pair.tracked), verdict_status="suppressed")
        else:
            pair.world.set_snapshot(pair.vid(pair.tracked), status="suppressed")
        _project, [result] = await bulk_transition_status(
            session,
            project_id=pair.world.project.id,
            actor=actor,
            finding_ids=[pair.vid(pair.tracked)],
            target_status="suppressed",
        )
        expected = (False, 403, "forbidden") if cut else (True, 200, "already_at_target")
        assert (result.success, result.status_code, result.error) == expected


async def test_a_bulk_spanning_scans_writes_one_verdict_per_identity(
    world: World, session: AsyncSession
) -> None:
    """Two scans' rows of one finding are one verdict on a cut-over pair."""
    pair = Pair(world, cut=True)
    second = world.scan(ref="feature/x")
    rows2 = world.persist(second)
    world.link(rows2)
    ids = [pair.vid(pair.tracked), rows2[pair.tracked]]
    _project, results = await bulk_transition_status(
        session,
        project_id=world.project.id,
        actor=world.actor,
        finding_ids=ids,
        target_status="analyzing",
    )
    assert [r.status_code for r in results] == [200, 200]
    [audit] = pair.audit(pair.tracked)
    assert audit.diff is not None
    assert sorted(audit.diff["snapshot_ids"]) == sorted(str(i) for i in ids)
    for vid in ids:
        detail = await get_vulnerability_detail(session, finding_id=vid, actor=world.actor)
        assert detail["status"] == "analyzing"


# ---------------------------------------------------------------------------
# Lock wait, deadlock, a broken invariant: through HTTP
# ---------------------------------------------------------------------------


@pytest.fixture
def app() -> Any:
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app: Any) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


def _request(pair: Pair, write: str) -> tuple[str, str, dict[str, Any] | None]:
    vid = pair.vid(pair.tracked)
    if write == "status":
        return "PATCH", f"/v1/vulnerability_findings/{vid}/status", {"status": "analyzing"}
    if write == "assignment":
        return "PATCH", f"/v1/vulnerability_findings/{vid}/assignment", {"ticket_key": "S-1"}
    if write == "bulk":
        return (
            "POST",
            f"/v1/projects/{pair.world.project.id}/vulnerabilities:bulk-transition",
            {"finding_ids": [str(vid)], "target_status": "analyzing"},
        )
    return "POST", f"/v1/vulnerability_findings/{vid}/ticket-status/refresh", None


def _hold_lock(world: World) -> tuple[Any, Any]:
    conn = world.s.get_bind().connect()  # type: ignore[union-attr]
    tx = conn.begin()
    conn.execute(
        sa.text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
        {"c": ADVISORY_LOCK_CLASS, "k": f"{world.project.id}:sca"},
    )
    return conn, tx


@pytest.mark.parametrize("cut", [False, True])
@pytest.mark.parametrize("write", ["status", "assignment", "bulk", "ticket"])
async def test_a_held_judgment_lock_answers_503_with_retry_after(
    world: World,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    cut: bool,
    write: str,
) -> None:
    pair = Pair(world, cut=cut)
    if cut:
        world.set_finding(pair.fid(pair.tracked), ticket_url=TICKET_URL)
    else:
        world.set_snapshot(pair.vid(pair.tracked), ticket_url=TICKET_URL)
    _fake_tracker(monkeypatch, TicketCheck("Done", True, None))
    monkeypatch.setattr(sca_verdict, "security_finding_api_lock_timeout_seconds", lambda: 1)
    before = pair.layer_row(pair.tracked)
    method, url, body = _request(pair, write)
    conn, tx = _hold_lock(world)
    try:
        response = await client.request(method, url, json=body, headers=_auth(world.member))
    finally:
        tx.rollback()
        conn.close()
    assert response.status_code == 503, response.text
    assert response.headers["Retry-After"] == "5"
    assert response.headers["content-type"].startswith("application/problem+json")
    problem = response.json()
    assert problem["status"] == 503
    assert "lock" not in problem["detail"] and "55P03" not in response.text
    after = pair.layer_row(pair.tracked)
    assert (after.status, after.ticket_key, after.ticket_status) == (
        before.status,
        before.ticket_key,
        before.ticket_status,
    )


class _Deadlock(Exception):
    sqlstate = "40P01"


@pytest.mark.parametrize("cut", [False, True])
async def test_a_deadlock_answers_503_too(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, cut: bool
) -> None:
    from services import security_check_ingest_service

    pair = Pair(world, cut=cut)

    async def deadlocked(*_args: Any, **_kwargs: Any) -> None:
        raise DBAPIError("SELECT pg_advisory_xact_lock(...)", {}, _Deadlock())

    monkeypatch.setattr(security_check_ingest_service, "acquire_judgment_lock_async", deadlocked)
    method, url, body = _request(pair, "status")
    response = await client.request(method, url, json=body, headers=_auth(world.member))
    assert response.status_code == 503, response.text
    assert response.headers["Retry-After"] == "5"
    assert "40P01" not in response.text and "advisory" not in response.text
    assert pair.layer_row(pair.tracked).status == "new"


@pytest.mark.parametrize("cut", [False, True])
async def test_a_row_changed_under_the_lock_answers_a_fixed_problem(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, cut: bool
) -> None:
    """The accessor's ``RuntimeError`` names internal state; the route says
    nothing was changed, and nothing was."""
    pair = Pair(world, cut=cut)
    internal = "a locked finding changed under the judgment lock (internal-detail-7f3a)"

    async def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(internal)

    monkeypatch.setattr(sca_verdict.LockedPair, "write", broken)
    method, url, body = _request(pair, "status")
    response = await client.request(method, url, json=body, headers=_auth(world.member))
    assert response.status_code == 500, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["detail"] == "the change could not be applied; nothing was changed"
    assert "internal-detail-7f3a" not in response.text
    assert pair.layer_row(pair.tracked).status == "new"


@pytest.mark.parametrize("cut", [False, True])
async def test_an_unlinked_row_of_a_cut_over_pair_answers_503(
    world: World, client: AsyncClient, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    world.set_snapshot(pair.vid(pair.tracked), security_finding_id=None)
    method, url, body = _request(pair, "status")
    response = await client.request(method, url, json=body, headers=_auth(world.member))
    if cut:
        assert response.status_code == 503, response.text
        assert response.headers["Retry-After"] == "5"
        assert pair.identity(pair.tracked).verdict_status is None
    else:
        # A pair not cut over writes the snapshot row; the link plays no part.
        assert response.status_code == 200, response.text
    assert pair.snapshot(pair.tracked).status == ("new" if cut else "analyzing")


async def test_the_write_routes_draw_on_the_findings_layer_budget(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, app: Any
) -> None:
    """Each write now waits for the judgment lock, so it shares the per-user
    budget of the findings layer's writes."""
    from core.ratelimit import limiter

    pair = Pair(world, cut=False)
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "2/minute")
    monkeypatch.setattr(limiter, "enabled", True)
    limiter.reset()
    codes = []
    for write in ("status", "assignment", "bulk"):
        method, url, body = _request(pair, write)
        response = await client.request(method, url, json=body, headers=_auth(world.member))
        codes.append(response.status_code)
    limiter.reset()
    assert codes == [200, 200, 429], codes


# ---------------------------------------------------------------------------
# Lifecycle and concurrency
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
async def test_transition_rescan_rematch_transition(
    world: World, session: AsyncSession, cut: bool
) -> None:
    """The sequence a finding lives through. Before the cutover each scan's
    row carries the verdict (the rescan inherits it); after it there is one
    verdict per identity, which every scan's row reads."""
    pair = Pair(world, cut=cut)
    key = pair.tracked
    await update_vulnerability_status(
        session, finding_id=pair.vid(key), actor=world.actor, target_status="analyzing"
    )
    rescan = world.scan(ref="main")
    world.persist(rescan)
    world.persist(rescan)  # the rematch: the same scan through the same path
    rows2 = world.rows(rescan)
    assert len(rows2) == len(pair.rows)
    detail = await get_vulnerability_detail(session, finding_id=rows2[key], actor=world.actor)
    assert detail["status"] == "analyzing"
    await update_vulnerability_status(
        session,
        finding_id=rows2[key],
        actor=world.actor,
        target_status="exploitable",
        justification=REASON,
    )
    first = await get_vulnerability_detail(session, finding_id=pair.vid(key), actor=world.actor)
    second = await get_vulnerability_detail(session, finding_id=rows2[key], actor=world.actor)
    assert second["status"] == "exploitable"
    # One verdict per identity after the cutover; one per scan row before.
    assert first["status"] == ("exploitable" if cut else "analyzing")
    history = [h["new_status"] for h in second["status_history"]]
    assert history[-1] == "exploitable"
    if cut:
        assert history == ["new", "analyzing", "exploitable"]
        assert world.s.execute(
            select(VF.status).where(VF.id.in_([pair.vid(key), rows2[key]]))
        ).scalars().all() == ["new", "new"]


@pytest.mark.parametrize("cut", [False, True])
async def test_a_write_waits_for_a_scan_save_of_the_same_pair(
    world: World, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    """A rematch of the scan saves while people triage its findings. The
    save holds the pair's judgment lock from the start of its reconcile; the
    writes wait for it, none fails, and the verdicts land on the layer the
    pair names."""
    pair = Pair(world, cut=cut)
    keys = keys_of(pair.rows, LODASH)[:4]
    bind = world.s.get_bind()
    errors: list[BaseException] = []

    def save() -> None:
        with Session(bind=bind) as other:
            try:
                persist_trivy_findings(other, scan_uuid=pair.scan_id, trivy_report=world.report)
                other.commit()
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

    async def triage(key: Any) -> dict[str, Any]:
        async with db_factory() as s:
            return await update_vulnerability_status(
                s, finding_id=pair.vid(key), actor=world.actor, target_status="analyzing"
            )

    thread = threading.Thread(target=save)
    thread.start()
    results = await asyncio.gather(*(triage(k) for k in keys), return_exceptions=True)
    thread.join()
    assert errors == []
    assert [r for r in results if isinstance(r, BaseException)] == []
    for key in keys:
        row = pair.layer_row(key)
        assert (row.verdict_status if cut else row.status) == "analyzing"
    # The save linked every row of the scan.
    world.s.expire_all()
    unlinked = world.s.execute(
        select(sa.func.count())
        .select_from(VF)
        .where(VF.scan_id == pair.scan_id, VF.security_finding_id.is_(None))
    ).scalar_one()
    assert unlinked == 0


async def test_a_write_queued_behind_a_save_reads_the_state_after_it(
    world: World, session: AsyncSession
) -> None:
    """A write that waits while the pair is cut over under the lock writes
    the identity row (the cutover state is read after the lock)."""
    pair = Pair(world, cut=False)
    world.set_finding(pair.fid(pair.tracked), status="new")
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
    started = time.monotonic()
    timer.start()
    try:
        await update_vulnerability_status(
            session,
            finding_id=pair.vid(pair.tracked),
            actor=world.actor,
            target_status="analyzing",
        )
    finally:
        timer.join()
        conn.close()
    assert time.monotonic() - started >= 0.4
    assert pair.identity(pair.tracked).verdict_status == "analyzing"
    assert pair.snapshot(pair.tracked).status == "new"


# ---------------------------------------------------------------------------
# The grade on a cut-over pair comes before the state
# ---------------------------------------------------------------------------


async def test_suppressing_on_a_cut_over_pair_needs_a_team_admin(
    world: World, session: AsyncSession
) -> None:
    pair = Pair(world, cut=True)
    with pytest.raises(VulnerabilityForbidden):
        await update_vulnerability_status(
            session,
            finding_id=pair.vid(pair.tracked),
            actor=world.actor,
            target_status="suppressed",
        )
    await session.rollback()
    admin = _admin(world)
    payload = await update_vulnerability_status(
        session, finding_id=pair.vid(pair.tracked), actor=admin, target_status="suppressed"
    )
    assert payload["status"] == "suppressed"
    assert pair.identity(pair.tracked).verdict_status == "suppressed"


# ---------------------------------------------------------------------------
# Reads: the list, the CSV and the KEV deadline filter
# ---------------------------------------------------------------------------


def _statuses(state: State, items: list[dict[str, Any]]) -> dict[Any, str]:
    by_id = {vid: key for key, vid in state.rows.items()}
    return {by_id[item["id"]]: item["status"] for item in items}


async def test_the_list_reads_the_lifecycle_and_a_pinned_scan_the_persons_verdict(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)
    current, _t, _d = await list_project_vulnerabilities(
        session, project_id=world.project.id, actor=world.actor, limit=500
    )
    pinned, _t, _d = await list_project_vulnerabilities(
        session,
        project_id=world.project.id,
        actor=world.actor,
        limit=500,
        snapshot_scan_id=state.scan_id,
    )
    now, then = _statuses(state, current), _statuses(state, pinned)
    for key in state.axios + state.minimist:
        assert (now[key], then[key]) == ("fixed", "new")
    assert now[state.lodash[0]] == then[state.lodash[0]] == "not_affected"
    # The unlinked row reads new; its snapshot ``not_affected`` is not the truth.
    assert now[state.lodash[1]] == then[state.lodash[1]] == "new"
    # The status filter and sort read the same column.
    fixed, total, _d = await list_project_vulnerabilities(
        session, project_id=world.project.id, actor=world.actor, limit=500, status=["fixed"]
    )
    assert total == len(state.axios) + len(state.minimist) == len(fixed)


@pytest.mark.parametrize("mode", ["scan_pinned", "current"])
async def test_before_the_cutover_the_list_reads_the_snapshot_in_both_modes(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    state = before_cutover(world)
    pin_mode(monkeypatch, vulnerability_service, mode)
    items, _t, _d = await list_project_vulnerabilities(
        session, project_id=world.project.id, actor=world.actor, limit=500
    )
    statuses = _statuses(state, items)
    expected = {key: "new" for key in state.rows}
    expected[state.axios[0]] = "not_affected"
    expected[state.axios[1]] = "suppressed"
    expected[state.axios[2]] = "analyzing"
    expected[state.lodash[0]] = "false_positive"
    assert statuses == expected


async def test_the_csv_of_a_pinned_scan_reads_the_persons_verdict(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)

    async def export(pinned: bool) -> dict[str, str]:
        chunks = [
            chunk
            async for chunk in stream_vulnerabilities_csv(
                session,
                project_id=world.project.id,
                actor=world.actor,
                filters={"snapshot_scan_id": state.scan_id if pinned else None},
            )
        ]
        text = "".join(chunks)
        rows = list(csv.DictReader(io.StringIO(text.lstrip("﻿"))))
        cve_column = next(c for c in rows[0] if "cve" in c.lower())
        status_column = next(c for c in rows[0] if c.lower() == "status")
        return {row[cve_column]: row[status_column] for row in rows}

    now, then = await export(False), await export(True)
    axios_cve = state.axios[0][0]
    assert (now[axios_cve], then[axios_cve]) == ("fixed", "new")


@pytest.mark.parametrize("cut", [False, True])
async def test_the_kev_due_filter_opens_the_rows_the_queue_counts(
    world: World, session: AsyncSession, cut: bool
) -> None:
    state = after_cutover(world) if cut else before_cutover(world)
    _items, total, _dist = await list_project_vulnerabilities(
        session, project_id=world.project.id, actor=world.actor, limit=500, kev_due=True
    )
    counts = await _kev_sla(
        session, scan_ids=[state.scan_id], today=datetime.now(tz=UTC).date()
    )
    assert total == counts.overdue + counts.due_soon
    # Before: axios 4 and lodash 3 (lodash 0 is a person's false_positive).
    # After: lodash 3 only (axios resolved on the default branch, lodash 0 a
    # person's not_affected).
    assert total == (1 if cut else 2)


# ---------------------------------------------------------------------------
# Stage 2a writes of package findings (D2b-23)
# ---------------------------------------------------------------------------


def _uploads_are_the_baseline(world: World) -> None:
    """The SCA gate takes its baseline from SARIF uploads, so its findings are
    the stage 2a API's (not the secondary source's)."""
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


class UploadPair(Pair):
    """A pair whose three identity rows a SARIF upload has seen too."""

    def __init__(self, world: World, *, cut: bool) -> None:
        super().__init__(world, cut=cut)
        _uploads_are_the_baseline(world)
        for key in (self.tracked, self.pr_only, self.auto):
            world.set_finding(self.fid(key), observed_by=["sarif", "portal"])
        if not cut:
            world.set_finding(self.fid(self.tracked), status="new")
            world.set_finding(self.fid(self.pr_only), status=None)
            world.set_finding(
                self.fid(self.auto),
                status="fixed",
                resolved_at=self.resolved_at,
                resolution_context="general",
            )


@pytest.fixture
def states_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


async def _transition(
    session: AsyncSession,
    world: World,
    fid: uuid.UUID,
    target: str,
    expected: str | None = None,
) -> Any:
    return await writes.transition_finding(
        session,
        world.actor,
        world.project.id,
        fid,
        target=target,
        justification=REASON,
        expected_status=expected,
        revocation_confirmed=False,
    )


@pytest.mark.parametrize("cut", [False, True])
async def test_the_2a_transition_of_a_package_finding(
    world: World, session: AsyncSession, states_enabled: None, cut: bool
) -> None:
    pair = UploadPair(world, cut=cut)
    await _transition(session, world, pair.fid(pair.tracked), "analyzing", expected="new")
    tracked = pair.identity(pair.tracked)
    if cut:
        assert (tracked.verdict_status, tracked.status) == ("analyzing", "analyzing")
        [audit] = pair.audit(pair.tracked)
        assert audit.target_table == "security_findings"
    else:
        # As before 2b-08a: the lifecycle only, no person's verdict.
        assert (tracked.verdict_status, tracked.status) == (None, "analyzing")
        assert pair.audit(pair.tracked) == []
    assert pair.snapshot(pair.tracked).status == "new"

    if cut:
        # A pull-request-only finding takes a verdict; checked from ``new``.
        await _transition(session, world, pair.fid(pair.pr_only), "analyzing", expected="new")
        pr_only = pair.identity(pair.pr_only)
        assert (pr_only.verdict_status, pr_only.status) == ("analyzing", None)
        # So does an automatically resolved one; its resolution stays.
        await _transition(session, world, pair.fid(pair.auto), "analyzing", expected="new")
        auto = pair.identity(pair.auto)
        assert (auto.verdict_status, auto.status, auto.resolved_at) == (
            "analyzing",
            "fixed",
            pair.resolved_at,
        )
    else:
        with pytest.raises(FindingOutsideWorkflow):
            await _transition(session, world, pair.fid(pair.pr_only), "analyzing")
        await session.rollback()
        assert pair.identity(pair.pr_only).status is None


async def test_the_2a_expected_status_is_the_persons_verdict_on_a_cut_over_pair(
    world: World, session: AsyncSession, states_enabled: None
) -> None:
    pair = UploadPair(world, cut=True)
    with pytest.raises(FindingStatusChanged):
        # The lifecycle says fixed; the person's verdict is new.
        await _transition(session, world, pair.fid(pair.auto), "analyzing", expected="fixed")
    await session.rollback()
    assert pair.identity(pair.auto).verdict_status is None


@pytest.mark.parametrize("cut", [False, True])
async def test_the_2a_bulk_transition_of_package_findings(
    world: World, session: AsyncSession, states_enabled: None, cut: bool
) -> None:
    pair = UploadPair(world, cut=cut)
    keys = (pair.tracked, pair.pr_only, pair.auto)
    results = await writes.bulk_transition(
        session,
        world.actor,
        world.project.id,
        finding_ids=[pair.fid(k) for k in keys],
        secret=None,
        target="analyzing",
        justification=REASON,
        revocation_confirmed=False,
    )
    by_key = {k: (r.status_code, r.error) for k, r in zip(keys, results, strict=True)}
    if cut:
        assert by_key == {k: (200, None) for k in keys}
        got = {k: (pair.identity(k).verdict_status, pair.identity(k).status) for k in keys}
        assert got == {
            pair.tracked: ("analyzing", "analyzing"),
            pair.pr_only: ("analyzing", None),
            pair.auto: ("analyzing", "fixed"),
        }
        assert all(len(pair.audit(k)) == 1 for k in keys)
    else:
        assert by_key[pair.pr_only] == (409, "no_status")
        # fixed -> analyzing is a reopening the matrix allows.
        assert by_key[pair.tracked] == by_key[pair.auto] == (200, None)
        got = {k: (pair.identity(k).verdict_status, pair.identity(k).status) for k in keys}
        assert got == {
            pair.tracked: (None, "analyzing"),
            pair.pr_only: (None, None),
            pair.auto: (None, "analyzing"),
        }


# ---------------------------------------------------------------------------
# Each refusal layer on its own (hardening rule 8)
# ---------------------------------------------------------------------------
#
# The archive and the grade are checked before the lock (an answer that does
# not depend on it is given without waiting) and again under it (the state
# may change while the request waits). With both in place either one hides
# the other, so each is reached here where the other cannot answer.


def _release_after(tx: Any, seconds: float = 0.5) -> threading.Timer:
    timer = threading.Timer(seconds, tx.commit)
    timer.start()
    return timer


async def _write_as(
    session: AsyncSession, pair: Pair, write: str, target: str = "analyzing"
) -> Any:
    vid = pair.vid(pair.tracked)
    actor = pair.world.actor
    if write == "status":
        return await update_vulnerability_status(
            session, finding_id=vid, actor=actor, target_status=target
        )
    if write == "assignment":
        return await update_finding_assignment(
            session, finding_id=vid, actor=actor, changes={"ticket_key": "SEC-9"}
        )
    return await bulk_transition_status(
        session,
        project_id=pair.world.project.id,
        actor=actor,
        finding_ids=[vid],
        target_status=target,
    )


@pytest.mark.parametrize("write", ["status", "assignment", "bulk"])
async def test_an_archived_cut_over_project_is_refused_without_waiting_for_the_lock(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch, write: str
) -> None:
    pair = Pair(world, cut=True)
    _archive(world)
    monkeypatch.setattr(sca_verdict, "security_finding_api_lock_timeout_seconds", lambda: 1)
    conn, tx = _hold_lock(world)
    try:
        with pytest.raises(VulnerabilityProjectArchived):
            await _write_as(session, pair, write)
        if write == "status":
            with pytest.raises(VulnerabilityForbidden):
                await _write_as(session, pair, write, target="suppressed")
    finally:
        tx.rollback()
        conn.close()


@pytest.mark.parametrize("write", ["status", "assignment", "bulk"])
async def test_a_project_archived_while_the_write_waits_is_refused(
    world: World, session: AsyncSession, write: str
) -> None:
    pair = Pair(world, cut=True)
    conn, tx = _hold_lock(world)
    conn.execute(
        sa.update(Project).where(Project.id == world.project.id).values(archived_at=sa.func.now())
    )
    timer = _release_after(tx)
    try:
        with pytest.raises(VulnerabilityProjectArchived):
            await _write_as(session, pair, write)
    finally:
        timer.join()
        conn.close()
    identity = pair.identity(pair.tracked)
    assert (identity.verdict_status, identity.ticket_key) == (None, None)


async def test_a_ticket_check_of_an_archived_cut_over_project_asks_no_tracker(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = Pair(world, cut=True)
    world.set_finding(pair.fid(pair.tracked), ticket_url=TICKET_URL)
    _archive(world)
    asked = _fake_tracker(monkeypatch, TicketCheck("Done", True, None))
    with pytest.raises(TicketProjectArchived):
        await ticket_status_service.refresh_ticket_status(
            session, finding_id=pair.vid(pair.tracked), actor=world.actor
        )
    assert asked == []


async def test_a_project_archived_during_the_ticket_check_takes_no_answer(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = Pair(world, cut=True)
    world.set_finding(pair.fid(pair.tracked), ticket_url=TICKET_URL)
    asked = _fake_tracker(
        monkeypatch, TicketCheck("Done", True, None), before=lambda: _archive(world)
    )
    with pytest.raises(TicketProjectArchived):
        await ticket_status_service.refresh_ticket_status(
            session, finding_id=pair.vid(pair.tracked), actor=world.actor
        )
    assert asked == [TICKET_URL]
    assert pair.identity(pair.tracked).ticket_status is None


async def test_a_pair_cut_over_while_the_write_waits_answers_the_grade(
    world: World, session: AsyncSession
) -> None:
    """Before the cutover a developer's suppressed on a row already there is
    a no-op; once the pair is cut over (while the request waited) the stage
    2a grade answers first, read under the lock."""
    pair = Pair(world, cut=False)
    world.set_finding(pair.fid(pair.tracked), verdict_status="suppressed")
    conn, tx = _hold_lock(world)
    conn.execute(
        sa.text(
            "INSERT INTO security_check_judgment_states (project_id, check_type, "
            "sca_verdict_cutover_at) VALUES (:p, 'sca', now()) "
            "ON CONFLICT (project_id, check_type) DO UPDATE SET sca_verdict_cutover_at = now()"
        ),
        {"p": world.project.id},
    )
    timer = _release_after(tx)
    try:
        with pytest.raises(VulnerabilityForbidden):
            await update_vulnerability_status(
                session,
                finding_id=pair.vid(pair.tracked),
                actor=world.actor,
                target_status="suppressed",
            )
    finally:
        timer.join()
        conn.close()


async def test_a_project_moved_away_while_the_write_waits_is_hidden(
    world: World, session: AsyncSession
) -> None:
    from models import Team

    pair = Pair(world, cut=True)
    elsewhere = Team(
        organization_id=world.group.organization_id,
        name=f"Elsewhere {uuid.uuid4().hex[:6]}",
        slug=f"elsewhere-{uuid.uuid4().hex[:6]}",
    )
    world.s.add(elsewhere)
    world.s.commit()
    conn, tx = _hold_lock(world)
    conn.execute(
        sa.update(Project).where(Project.id == world.project.id).values(team_id=elsewhere.id)
    )
    timer = _release_after(tx)
    try:
        with pytest.raises(vulnerability_service.VulnerabilityNotFound):
            await update_vulnerability_status(
                session,
                finding_id=pair.vid(pair.tracked),
                actor=world.actor,
                target_status="analyzing",
            )
    finally:
        timer.join()
        conn.close()
    assert pair.identity(pair.tracked).verdict_status is None


async def test_the_overdue_count_reads_the_work_owed_now(
    world: World, session: AsyncSession
) -> None:
    """The boot-time overdue count reads ``current``: findings the default
    branch resolved are not overdue, however old. On a cut-over pair the
    deadline is the identity row's ``due_on`` (unit 2b-14, D2b-19)."""
    state = after_cutover(world)
    before = await vulnerability_service.overdue_counts_by_severity(session)
    long_ago = datetime(2020, 1, 1, tzinfo=UTC)
    past_due = date(2020, 1, 8)
    for key in state.axios:
        world.set_finding(state.identities[key], first_detected_at=long_ago, due_on=past_due)
    after = await vulnerability_service.overdue_counts_by_severity(session)
    assert after == before
    # The control: an open finding of the same pair made as old counts.
    world.set_finding(
        state.identities[state.lodash[2]], first_detected_at=long_ago, due_on=past_due
    )
    grown = await vulnerability_service.overdue_counts_by_severity(session)
    assert sum(grown.values()) == sum(before.values()) + 1


async def test_a_container_scans_finding_writes_the_container_pair(
    world: World, session: AsyncSession
) -> None:
    """The gate of a write is the scan kind's: a container scan's finding is
    written under the ``container`` pair, whose cutover is its own."""
    scan_id = world.scan(ref="main", kind="container")
    rows = world.persist(scan_id)
    identities = world.link(rows, gate="container")
    key = keys_of(rows, AXIOS)[0]
    # The sca pair is cut over, the container pair is not: the snapshot row.
    world.cut_over("sca")
    await update_vulnerability_status(
        session, finding_id=rows[key], actor=world.actor, target_status="analyzing"
    )
    world.s.expire_all()
    assert world.s.execute(select(VF.status).where(VF.id == rows[key])).scalar_one() == (
        "analyzing"
    )
    # Now the container pair: the identity row, whose verdict starts at new
    # (moving the snapshot's verdict is the cutover's work, unit 2b-10a).
    world.cut_over("container")
    await update_vulnerability_status(
        session, finding_id=rows[key], actor=world.actor, target_status="analyzing"
    )
    world.s.expire_all()
    identity = world.s.execute(select(F).where(F.id == identities[key])).scalar_one()
    assert (identity.check_type, identity.verdict_status) == ("container", "analyzing")
    assert world.s.execute(select(VF.status).where(VF.id == rows[key])).scalar_one() == (
        "analyzing"
    )


# ---------------------------------------------------------------------------
# The two-person policy under the lock, and one transaction for a bulk
# ---------------------------------------------------------------------------


def _policy_added_while_waiting(world: World, statuses: list[str]) -> tuple[Any, Any]:
    """Hold the sca pair's lock and, in the same transaction, give
    ``statuses`` to two people; committed when the caller releases it."""
    from models import GatePolicy

    conn, tx = _hold_lock(world)
    conn.execute(
        sa.insert(GatePolicy.__table__).values(
            organization_id=world.group.organization_id,
            group_id=None,
            approval_required_statuses=statuses,
        )
    )
    return conn, tx


@pytest.mark.parametrize("cut", [False, True])
async def test_a_policy_added_while_the_bulk_waits_refuses_it(
    world: World, session: AsyncSession, cut: bool
) -> None:
    pair = Pair(world, cut=cut)
    conn, tx = _policy_added_while_waiting(world, ["analyzing"])
    timer = _release_after(tx)
    try:
        with pytest.raises(vulnerability_service.VulnerabilityApprovalRequired):
            await bulk_transition_status(
                session,
                project_id=world.project.id,
                actor=world.actor,
                finding_ids=[pair.vid(pair.tracked)],
                target_status="analyzing",
            )
    finally:
        timer.join()
        conn.close()
    row = pair.layer_row(pair.tracked)
    # Not cut over: the snapshot's status; cut over: the person's verdict.
    assert (row.verdict_status if cut else row.status) == (None if cut else "new")


async def test_a_bulk_refused_in_its_second_gate_keeps_the_first_gates_rows(
    world: World, session: AsyncSession
) -> None:
    """Gates are written in order (``container``, then ``sca``). The first
    gate's rows are written in the bulk's transaction; a refusal in the
    second rolls them back, even for a caller that commits afterwards."""
    pair = Pair(world, cut=False)
    container_scan = world.scan(ref="main", kind="container")
    container_rows = world.persist(container_scan)
    container_vid = container_rows[keys_of(container_rows, AXIOS)[0]]
    conn, tx = _policy_added_while_waiting(world, ["analyzing"])
    timer = _release_after(tx)
    try:
        with pytest.raises(vulnerability_service.VulnerabilityApprovalRequired):
            await bulk_transition_status(
                session,
                project_id=world.project.id,
                actor=world.actor,
                finding_ids=[container_vid, pair.vid(pair.tracked)],
                target_status="analyzing",
            )
        await session.commit()
    finally:
        timer.join()
        conn.close()
    world.s.expire_all()
    statuses = world.s.execute(
        select(VF.status).where(VF.id.in_([container_vid, pair.vid(pair.tracked)]))
    ).scalars().all()
    assert statuses == ["new", "new"]
    world.s.expire_all()
    assert world.s.execute(
        select(sa.func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.target_id == str(container_vid),
            AuditLog.diff["reason"].astext == sca_verdict.AUDIT_REASON,
        )
    ).scalar_one() == 0


# ---------------------------------------------------------------------------
# The role on the finding's own group (2b-08a security review)
# ---------------------------------------------------------------------------


def _member(world: World, role: str, team_id: uuid.UUID | None = None) -> User:
    user = User(
        email=f"{role}-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name=role
    )
    world.s.add(user)
    world.s.flush()
    world.s.add(Membership(user_id=user.id, team_id=team_id or world.group.id, role=role))
    world.s.commit()
    return user


@pytest.mark.parametrize("cut", [False, True])
async def test_the_grade_is_the_role_on_the_group_not_the_principals_claim(
    world: World, session: AsyncSession, cut: bool
) -> None:
    """A principal whose map says group_admin while the group's membership
    says developer cannot suppress: the role is read from the group."""
    pair = Pair(world, cut=cut)
    developer = _member(world, "developer")
    claims_admin = principal_for(
        developer, team_ids=[world.group.id], role="group_admin"
    )
    if not cut:
        await update_vulnerability_status(
            session,
            finding_id=pair.vid(pair.tracked),
            actor=world.actor,
            target_status="analyzing",
        )
    with pytest.raises(VulnerabilityForbidden):
        await update_vulnerability_status(
            session,
            finding_id=pair.vid(pair.tracked),
            actor=claims_admin,
            target_status="suppressed",
        )
    _project, [result] = await bulk_transition_status(
        session,
        project_id=world.project.id,
        actor=claims_admin,
        finding_ids=[pair.vid(pair.tracked)],
        target_status="suppressed",
    )
    assert (result.status_code, result.error) == (403, "forbidden")
    assert pair.layer_row(pair.tracked).status != "suppressed"


@pytest.mark.parametrize("write", ["status", "ticket"])
async def test_a_project_moved_to_a_group_the_caller_only_views_is_refused(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch, write: str
) -> None:
    """While the write waited the project moved to a group where the caller
    is a viewer: the role there is checked under the lock (403)."""
    from models import Team

    pair = Pair(world, cut=True)
    world.set_finding(pair.fid(pair.tracked), ticket_url=TICKET_URL)
    elsewhere = Team(
        organization_id=world.group.organization_id,
        name=f"Elsewhere {uuid.uuid4().hex[:6]}",
        slug=f"elsewhere-{uuid.uuid4().hex[:6]}",
    )
    world.s.add(elsewhere)
    world.s.flush()
    world.s.add(Membership(user_id=world.member.id, team_id=elsewhere.id, role="viewer"))
    world.s.commit()
    actor = principal_for(
        world.member,
        team_ids=[world.group.id, elsewhere.id],
        team_roles={world.group.id: "developer", elsewhere.id: "viewer"},
    )
    _fake_tracker(monkeypatch, TicketCheck("Done", True, None))
    conn, tx = _hold_lock(world)
    conn.execute(
        sa.update(Project).where(Project.id == world.project.id).values(team_id=elsewhere.id)
    )
    timer = _release_after(tx)
    try:
        if write == "status":
            with pytest.raises(VulnerabilityForbidden):
                await update_vulnerability_status(
                    session,
                    finding_id=pair.vid(pair.tracked),
                    actor=actor,
                    target_status="analyzing",
                )
        else:
            with pytest.raises(ticket_status_service.TicketForbidden):
                await ticket_status_service.refresh_ticket_status(
                    session, finding_id=pair.vid(pair.tracked), actor=actor
                )
    finally:
        timer.join()
        conn.close()
    identity = pair.identity(pair.tracked)
    assert (identity.verdict_status, identity.ticket_status) == (None, None)
