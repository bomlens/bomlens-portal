# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which scan gives a stored priority its reachability and fixed version.

The default branch's findings are judged by what the default branch holds, so a
later scan of another branch, or of an older commit, must not change them.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import Component, ComponentVersion, Project, Scan
from models import SecurityFinding as F
from models import VulnerabilityFinding as VF
from services import finding_priority_store as store
from services import priority_debt
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests.integration.test_finding_priority_store import (
    _catalogue,
    _cve,
    _finding,
    _project,
    _recompute,
    _settle,
    _stored,
)

pytestmark = pytest.mark.integration

A, B = "a" * 40, "b" * 40


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    import tasks.finding_priority as task

    calls: list[dict[str, Any]] = []
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    monkeypatch.setattr(task, "enqueue_recompute", lambda **kwargs: calls.append(kwargs))
    return calls


class World:
    def __init__(self, check_type: str = "sca") -> None:
        self.check_type = check_type
        self.project_id, self.group_id, self.admin = _project()
        cve = _cve()
        self.vulnerability = _catalogue(cve, score=None, percentile=None)
        self.finding = _finding(self.project_id, check_type=check_type, ref=cve)
        self.age = timedelta(hours=9)

    def scan(
        self,
        ref: str | None,
        *,
        reachable: bool | None = None,
        fixed: str | None = None,
        sees_it: bool = True,
        pin: tuple[str, str] | None = None,
        source_type: str = "git",
        kind: str = "source",
        status: str = "succeeded",
        saved: bool = True,
    ) -> uuid.UUID:
        """The project's next scan. It sees the finding, or another one, unless
        it has not ``saved`` its rows yet."""
        self.age -= timedelta(hours=1)
        finding = self.finding if sees_it else _finding(self.project_id, ref=_cve())
        with sync_session_scope() as s:
            scan = Scan(
                project_id=self.project_id,
                kind=kind,
                status=status,
                progress_percent=100,
                ref=ref,
                scan_metadata={"source_type": source_type, **({"ref": ref} if ref else {})},
                created_at=datetime.now(UTC) - self.age,
            )
            if pin is not None:
                scan.requested_sha = scan.scanned_sha = pin[0]
                scan.sha_source, scan.ref_tip_sha = "pinned", pin[1]
            s.add(scan)
            s.flush()
            if saved:
                self.save(s, scan.id, finding, reachable=reachable, fixed=fixed)
            s.commit()
            return scan.id

    def save(
        self,
        s: Session,
        scan_id: uuid.UUID,
        finding: uuid.UUID,
        *,
        reachable: bool | None,
        fixed: str | None = None,
    ) -> None:
        name = uuid.uuid4().hex[:10]
        component = Component(purl=f"pkg:golang/x/{name}", package_type="golang", name=name)
        s.add(component)
        s.flush()
        version = ComponentVersion(
            component_id=component.id,
            version="1.0.0",
            purl_with_version=f"{component.purl}@1.0.0",
        )
        s.add(version)
        s.flush()
        s.add(
            VF(
                scan_id=scan_id,
                component_version_id=version.id,
                vulnerability_id=self.vulnerability,
                security_finding_id=finding,
                reachable=reachable,
                fixed_version=fixed,
            )
        )
        s.execute(
            sa.update(F)
            .where(F.id == finding)
            .values(
                observed_by=["portal"],
                portal_last_seen_at=datetime.now(tz=UTC),
                portal_last_seen_scan_id=scan_id,
            )
        )

    def facts(self) -> set[str]:
        """The two facts' reason codes, computed for the pair and for the
        finding alone."""
        _recompute(self.project_id, self.check_type)
        whole = set(_stored(self.finding)[2])
        with sync_session_scope() as s:
            one = store._snapshot_facts(s, self.project_id, self.check_type, [self.finding])
            every = store._snapshot_facts(s, self.project_id, self.check_type, None)
        assert one[self.finding] == every[self.finding]
        return whole & {
            "reachable",
            "unreachable",
            "reachability_unknown",
            "fix_available",
            "fix_unknown",
        }

    def pairs(self, *scans: uuid.UUID) -> list[priority_debt.Pair]:
        with sync_session_scope() as s:
            return priority_debt.pairs_read_from(s, scans)


@pytest.mark.parametrize("main", ["main", None])
@pytest.mark.parametrize("later", ["branch", "older commit", "upload"])
def test_a_later_scan_of_something_else_does_not_change_the_facts(
    main: str | None, later: str
) -> None:
    world = World()
    world.scan(main, reachable=False)
    world.scan(main, reachable=True, fixed="2.0.0")
    if later == "branch":
        world.scan("feature/x", reachable=False)
    elif later == "older commit":
        world.scan("main", reachable=False, pin=(A, B))
    else:
        world.scan(None, reachable=False, source_type="upload")

    assert world.facts() == {"reachable", "fix_available"}


def test_a_finding_the_default_branch_no_longer_has_keeps_its_last_facts() -> None:
    """The newest baseline scan did not see it, an earlier one did."""
    world = World()
    world.scan("main", reachable=False)
    world.scan("main", reachable=True, fixed="2.0.0")
    world.scan("main", sees_it=False)
    assert world.facts() == {"reachable", "fix_available"}

    world.scan("feature/x", reachable=False)
    assert world.facts() == {"reachable", "fix_available"}


def test_a_finding_only_another_branch_has_takes_that_scans_facts() -> None:
    world = World()
    world.scan("main", sees_it=False)
    world.scan("feature/x", reachable=False)
    world.scan("feature/y", reachable=True, fixed="2.0.0")

    assert world.facts() == {"reachable", "fix_available"}


def test_a_newer_baseline_scan_replaces_the_facts() -> None:
    world = World()
    world.scan("main", reachable=True, fixed="2.0.0")
    world.scan("main", pin=(A, A), reachable=False, fixed="2.0.0")

    assert world.facts() == {"unreachable", "fix_available"}


@pytest.mark.parametrize(("status", "counts"), [("running", True), ("failed", False)])
def test_a_scan_being_saved_counts_and_a_failed_one_does_not(status: str, counts: bool) -> None:
    world = World()
    world.scan("main", reachable=False)
    world.scan("main", reachable=True, status=status)
    world.scan("feature/x")

    assert ("reachable" in world.facts()) is counts


def test_a_container_finding_reads_its_own_gates_scans() -> None:
    world = World("container")
    world.scan(None, kind="container", reachable=True, fixed="2.0.0")
    world.scan("main", sees_it=False)
    world.scan("feature/x", kind="container", reachable=False)

    assert world.facts() == {"reachable", "fix_available"}


def test_the_facts_stay_when_the_last_scan_that_saw_the_finding_is_gone() -> None:
    """A deleted scan empties the finding's reference to it."""
    world = World()
    world.scan("main", reachable=True, fixed="2.0.0")
    world.scan("main", sees_it=False)
    branch = world.scan("feature/x", reachable=False)
    with sync_session_scope() as s:
        s.execute(sa.delete(Scan).where(Scan.id == branch))
        s.commit()

    assert world.facts() == {"reachable", "fix_available"}


def test_the_pairs_a_scan_gives_facts_to() -> None:
    """What a delete marks: the scan the facts come from, and no other, so a
    gate with a priority threshold does not wait for a value that stays."""
    world = World()
    oldest = world.scan("main", reachable=False)
    current = world.scan("main", reachable=True)
    world.scan("main", sees_it=False)
    world.scan("main", status="failed")
    branch = world.scan("feature/x")
    pair = [(world.project_id, "sca")]

    assert world.pairs(current) == pair
    assert world.pairs(oldest, current, branch) == pair
    assert world.pairs(oldest) == []
    assert world.pairs(branch) == []
    assert world.pairs(oldest, branch) == []
    assert world.pairs() == []


def test_a_finding_no_baseline_scan_saw_reads_its_last_scan() -> None:
    world = World()
    world.scan("main", sees_it=False)
    earlier = world.scan("feature/x")
    last = world.scan("feature/x")

    assert world.pairs(earlier) == []
    assert world.pairs(last) == [(world.project_id, "sca")]


def test_while_stored_priorities_are_off_no_finding_is_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only a settled pair is named, so that turning the setting on again does
    not read its old tiers as current."""
    world = World()
    scan = world.scan("feature/x", reachable=True)
    world.scan("main", reachable=True)
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    assert world.pairs(scan) == []
    _settle(world.project_id, "sca")

    statements: list[str] = []
    with sync_session_scope() as s:
        sa.event.listen(
            s.get_bind(),
            "before_cursor_execute",
            lambda _c, _cur, statement, *_: statements.append(statement),
        )
        assert priority_debt.pairs_read_from(s, [scan]) == [(world.project_id, "sca")]
    assert statements
    assert not [q for q in statements if "vulnerability_findings" in q or "security_findings" in q]


@pytest.mark.parametrize("ending", ["failed", "cancelled"])
@pytest.mark.parametrize(("ref", "marks"), [("main", True), ("feature/x", False)])
async def test_a_scan_that_ends_after_it_gave_facts_asks_for_the_pair_again(
    sent: list[dict[str, Any]],
    db_factory: async_sessionmaker[AsyncSession],
    ending: str,
    ref: str,
    marks: bool,
) -> None:
    from services.admin_scan_service import cancel_scan
    from tasks._scan_pipeline import mark_failed

    world = World()
    world.scan("main", reachable=False)
    running = world.scan(ref, reachable=True, status="running")
    assert ("reachable" in world.facts()) is marks
    _settle(world.project_id, "sca")

    if ending == "failed":
        with sync_session_scope() as s:
            scan = s.get(Scan, running)
            assert scan is not None
            assert mark_failed(s, scan, "stopped")
    else:
        async with db_factory() as session:
            actor = principal_for(world.admin, team_ids=[], role="super_admin")
            await cancel_scan(session, scan_id=running, actor=actor)

    with sync_session_scope() as s:
        assert priority_debt.read(s, world.project_id, "sca").settled is not marks
    assert [c["cause"] for c in sent] == (["scan_ended"] if marks else [])
    assert "unreachable" in world.facts()


@pytest.mark.parametrize("ending", ["failed", "cancelled"])
async def test_an_ending_waits_for_an_open_save_and_then_sees_its_rows(
    sent: list[dict[str, Any]], db_factory: async_sessionmaker[AsyncSession], ending: str
) -> None:
    """The save read the scan as running and stored its facts. Were the ending
    written before the save commits, it would miss the rows and the facts of an
    ended scan would stay as computed."""
    from services.admin_scan_service import cancel_scan
    from tasks._scan_pipeline import mark_failed

    world = World()
    world.scan("main", reachable=True)
    running = world.scan("main", status="running", saved=False)

    def fail() -> None:
        with sync_session_scope() as s:
            scan = s.get(Scan, running)
            assert scan is not None
            assert mark_failed(s, scan, "stale")

    async def end() -> None:
        if ending == "failed":
            await asyncio.to_thread(fail)
            return
        async with db_factory() as session:
            actor = principal_for(world.admin, team_ids=[], role="super_admin")
            await cancel_scan(session, scan_id=running, actor=actor)

    with sync_session_scope() as save:
        world.save(save, running, world.finding, reachable=False)
        store.recompute_in_transaction(save, world.project_id, "sca", cause="portal_scan")
        task = asyncio.create_task(end())
        done, _ = await asyncio.wait({task}, timeout=2)
        assert not done
        save.commit()
    await asyncio.wait_for(task, timeout=20)

    assert "unreachable" in _stored(world.finding)[2]
    with sync_session_scope() as s:
        assert not priority_debt.read(s, world.project_id, "sca").settled
    assert [c["cause"] for c in sent] == ["scan_ended"]
    assert "reachable" in world.facts()


@pytest.mark.parametrize("older", [True, False])
def test_a_save_after_the_ending_leaves_nothing_to_compute_again(
    sent: list[dict[str, Any]], older: bool
) -> None:
    """It does not count the ended scan as the branch's, and computing the pair
    again gives the values it stored."""
    from tasks._scan_pipeline import mark_failed, mark_succeeded

    world = World()
    if older:
        world.scan("main", reachable=True)
    running = world.scan("main", status="running", saved=False)
    with sync_session_scope() as save, sync_session_scope() as s:
        loaded = save.get(Scan, running)
        assert loaded is not None and loaded.status == "running"
        scan = s.get(Scan, running)
        assert scan is not None
        assert mark_failed(s, scan, "stale")
        world.save(save, running, world.finding, reachable=False)
        store.recompute_in_transaction(save, world.project_id, "sca", cause="portal_scan")
        save.commit()
    mark_succeeded(running)

    stored = _stored(world.finding)
    assert ("reachable" if older else "unreachable") in stored[2]
    world.facts()
    assert _stored(world.finding) == stored
    assert sent == []


@pytest.mark.parametrize("ending", ["failed", "cancelled"])
async def test_the_ending_and_the_request_are_one_commit(
    db_factory: async_sessionmaker[AsyncSession], ending: str
) -> None:
    """A process that stops right after the ending has asked already."""
    from services.admin_scan_service import cancel_scan
    from tasks._scan_pipeline import mark_failed

    world = World()
    running = world.scan("main", reachable=True, status="running")
    _recompute(world.project_id, "sca")
    _settle(world.project_id, "sca")
    seen: list[tuple[str, bool]] = []

    def look(session: Session) -> None:
        if session.in_nested_transaction():
            return
        with sync_session_scope() as s:
            status = s.execute(select(Scan.status).where(Scan.id == running)).scalar_one()
            seen.append((status, priority_debt.read(s, world.project_id, "sca").settled))

    if ending == "failed":
        with sync_session_scope() as s:
            sa.event.listen(s, "after_commit", look)
            scan = s.get(Scan, running)
            assert scan is not None
            assert mark_failed(s, scan, "stopped")
    else:
        async with db_factory() as session:
            sa.event.listen(session.sync_session, "after_commit", look)
            actor = principal_for(world.admin, team_ids=[], role="super_admin")
            await cancel_scan(session, scan_id=running, actor=actor)
    assert seen[0] == (ending, False)


async def test_deleting_the_scan_that_gave_the_facts_asks_for_the_pair_again(
    sent: list[dict[str, Any]], db_factory: async_sessionmaker[AsyncSession]
) -> None:
    from services.scan_service import delete_scan

    world = World()
    current = world.scan("main", reachable=True, fixed="2.0.0")
    world.scan("feature/x", reachable=False)
    _settle(world.project_id, "sca")

    async with db_factory() as session:
        actor = principal_for(world.admin, team_ids=[world.group_id], role="group_admin")
        await delete_scan(session, scan_id=current, actor=actor)

    with sync_session_scope() as s:
        assert not priority_debt.read(s, world.project_id, "sca").settled
    assert [c["cause"] for c in sent] == ["scan_deleted"]
    assert "unreachable" in world.facts()


@pytest.mark.parametrize(("name", "moves"), [("develop", True), ("main", False), (None, False)])
async def test_another_default_branch_asks_for_the_projects_pairs_again(
    sent: list[dict[str, Any]],
    db_factory: async_sessionmaker[AsyncSession],
    name: str | None,
    moves: bool,
) -> None:
    from schemas.scan import ProjectUpdate
    from services.project_service import update_project

    world = World()
    world.scan("develop", reachable=False)
    world.scan("main", reachable=True)
    assert "reachable" in world.facts()
    _settle(world.project_id, "sca")

    async with db_factory() as session:
        actor = principal_for(world.admin, team_ids=[world.group_id], role="group_admin")
        await update_project(
            session,
            project_id=world.project_id,
            payload=ProjectUpdate(default_branch=name),
            actor=actor,
        )

    with sync_session_scope() as s:
        assert s.execute(
            select(Project.default_branch).where(Project.id == world.project_id)
        ).scalar_one() == name
        assert priority_debt.read(s, world.project_id, "sca").settled is not moves
    assert [c["cause"] for c in sent] == (["default_branch"] if moves else [])
    assert ("unreachable" in world.facts()) is moves
