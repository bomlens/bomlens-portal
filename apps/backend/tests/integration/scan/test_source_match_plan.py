# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a scan does about its source match as the switches move: before it
starts, while it runs, and after its evidence was released."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from threading import Event, Thread
from typing import Any

import pytest
from sqlalchemy import select, update

from core.crypto import encrypt_secret
from core.db import sync_session_scope
from integrations.bomlens.source_match import MatchTarget
from models import Organization, Project, Scan, Team
from models.auth import AuditLog
from models.source_match import WITHDRAWN_REASONS
from models.source_match_registration import SourceMatchProject, SourceMatchRegistration
from services import source_match, source_match_plan
from services.source_match_plan import MatchLeftOut, plan_match, withdrawn_reason
from services.source_match_projects import release_evidence
from services.source_match_switch import follow_switch, lock_project, lock_registration
from tasks._scan_pipeline import mark_succeeded
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_user, principal_for
from tests._source_match_settings import (
    evidence_states,
    one_registration,  # noqa: F401 - a fixture
)
from tests._source_match_world import LODASH, MatchWorld, remove_worlds, unverified, verified

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

KEY = "key-of-the-service"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[MatchWorld]:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    with sync_session_scope() as session:
        yield MatchWorld(session, tmp_path, "main")
        session.rollback()
    remove_worlds()


def _register(generation: int = 1, *, key: str | None = None, **values: Any) -> None:
    with sync_session_scope() as session:
        session.execute(
            update(SourceMatchRegistration)
            .where(SourceMatchRegistration.deleted_at.is_(None))
            .values(
                deleted_at=SourceMatchRegistration.created_at,
                enabled=False,
                api_key_encrypted=None,
            )
        )
        session.add(
            SourceMatchRegistration(
                generation=generation,
                url=f"https://match{generation}.example.com",
                host=f"match{generation}.example.com",
                api_key_encrypted=None if key is None else encrypt_secret(key),
                agreed_at=datetime.now(UTC),
                **values,
            )
        )
        session.commit()


def _switch(world: MatchWorld, state: str, generation: int = 1) -> None:
    with sync_session_scope() as session:
        row = session.scalars(
            select(SourceMatchProject).where(
                SourceMatchProject.project_id == world.project_id,
                SourceMatchProject.generation == generation,
            )
        ).one_or_none()
        if row is None:
            row = SourceMatchProject(project_id=world.project_id, generation=generation)
            session.add(row)
        row.state = state
        row.confirmed_branch = "main"
        session.flush()
        for statement in follow_switch(world.project_id):
            session.execute(statement)
        session.commit()


def _change(**values: Any) -> None:
    with sync_session_scope() as session:
        session.execute(
            update(SourceMatchRegistration)
            .where(SourceMatchRegistration.deleted_at.is_(None))
            .values(**values)
        )
        for statement in follow_switch():
            session.execute(statement)
        session.commit()


def _plan(world: MatchWorld, scan_id: uuid.UUID) -> Any:
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        return plan_match(session, scan)


def test_a_project_that_is_on_gets_the_target_and_its_key_when_asked(world: MatchWorld) -> None:
    _register(key=KEY)
    _switch(world, "enabled")
    target = _plan(world, world.start_scan())
    assert isinstance(target, MatchTarget)
    assert (target.generation, target.host) == (1, "match1.example.com")
    assert target.read_key is not None and target.read_key() == KEY
    assert target.secret_name is None and KEY not in repr(target)
    assert withdrawn_reason(world.project_id, target) is None


def test_a_scan_that_was_waiting_sends_nothing_in_a_demo(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    _register(key=KEY)
    _switch(world, "enabled")
    target = _plan(world, world.start_scan())
    monkeypatch.setenv("DEMO_READ_ONLY", "true")
    assert withdrawn_reason(world.project_id, target) == "registration_disabled"


def test_the_key_is_not_read_after_it_was_removed(world: MatchWorld) -> None:
    _register(key=KEY)
    _switch(world, "enabled")
    target = _plan(world, world.start_scan())
    # Another address: the old row is closed and the new one has a key of its own.
    _register(2, key="another")
    assert target.read_key() == ""
    assert withdrawn_reason(world.project_id, target) == "registration_deleted"


@pytest.mark.parametrize(
    ("before", "after", "reason"),
    [
        ({"key": KEY}, {"revision": 2, "apply_to": "all"}, None),
        ({"key": KEY}, {"revision": 2, "api_key_encrypted": "new"}, "key_changed"),
        ({"key": KEY}, {"revision": 2, "api_key_encrypted": None}, "key_changed"),
        ({}, {"revision": 2, "api_key_encrypted": "new"}, "key_changed"),
        ({"secret_name": "one"}, {"revision": 2, "secret_name": "two"}, "key_changed"),
        ({"secret_name": "one"}, {"revision": 2, "secret_has_key": True}, "key_changed"),
    ],
)
def test_a_scan_does_not_go_on_with_a_key_that_was_replaced(
    world: MatchWorld, before: dict[str, Any], after: dict[str, Any], reason: str | None
) -> None:
    _register(**before)
    _switch(world, "enabled")
    target = _plan(world, world.start_scan())
    assert withdrawn_reason(world.project_id, target) is None
    _change(**after)
    assert withdrawn_reason(world.project_id, target) == reason


@pytest.mark.parametrize(
    "why",
    [
        "nothing registered",
        "paused",
        "project off",
        "nobody decided",
        "in-process",
        "image",
        "demo",
    ],
)
def test_a_scan_that_is_not_matched_reads_no_key(
    world: MatchWorld, why: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    if why != "nothing registered":
        _register(key=KEY)
    if why not in ("nothing registered", "nobody decided"):
        _switch(world, "excluded" if why == "project off" else "enabled")
    if why == "paused":
        _change(enabled=False)
    if why == "in-process":
        monkeypatch.setenv("SCAN_ENGINE", "inprocess")
    if why == "demo":
        monkeypatch.setenv("DEMO_READ_ONLY", "true")

    def no(*_: Any) -> Any:
        raise AssertionError("a key was read")

    monkeypatch.setattr(source_match_plan, "decrypt_secret", no)
    scan_id = world.start_scan()
    if why == "image":
        with sync_session_scope() as session:
            session.execute(update(Scan).where(Scan.id == scan_id).values(kind="container"))
            session.commit()
    assert _plan(world, scan_id) is None


@pytest.mark.parametrize(
    ("event", "reason"),
    [
        ("project off", "project_disabled"),
        ("paused", "registration_disabled"),
        ("deleted", "registration_deleted"),
        ("replaced", "registration_deleted"),
        ("replaced and on again", None),
    ],
)
def test_turned_off_with_evidence_left(world: MatchWorld, event: str, reason: str | None) -> None:
    _register()
    _switch(world, "enabled")
    world.scan(verified(LODASH))
    assert evidence_states(world.project_id) == {"main": "active", None: "active"}
    waiting = world.start_scan(hour=1)
    target = _plan(world, waiting)
    if event == "project off":
        _switch(world, "excluded")
    elif event == "paused":
        _change(enabled=False)
    elif event == "deleted":
        _change(deleted_at=datetime.now(UTC), enabled=False)
    else:
        _register(2)
        _change()
        if reason is None:
            _switch(world, "enabled", 2)
    # A scan that was waiting, with the target it was given, does not send.
    assert withdrawn_reason(world.project_id, target) == (reason or "registration_deleted")
    plan = _plan(world, waiting)
    if reason is None:
        assert isinstance(plan, MatchTarget) and plan.generation == 2
        assert set(evidence_states(world.project_id).values()) == {"active"}
        return
    assert plan == MatchLeftOut(reason=reason, generation=1, host="match1.example.com")
    assert reason in WITHDRAWN_REASONS
    assert set(evidence_states(world.project_id).values()) == {"release_pending"}
    # Judged on what is left until somebody releases it.
    world.save(waiting, unverified(reason, status="withdrawn"))
    mark_succeeded(waiting)
    assert world.judged_on(waiting) == [LODASH]


def test_a_match_that_ends_after_it_was_turned_off_leaves_evidence_to_release(
    world: MatchWorld,
) -> None:
    _register()
    _switch(world, "enabled")
    late = world.start_scan()
    world.save(late, verified(LODASH))
    _switch(world, "excluded")
    mark_succeeded(late)
    assert set(evidence_states(world.project_id).values()) == {"release_pending"}


async def _boss(factory: Any, world: MatchWorld) -> Any:
    async with factory() as session:
        project = await session.get(Project, world.project_id)
        team = await session.get(Team, project.team_id)
        await session.execute(
            update(Organization)
            .where(Organization.id == team.organization_id)
            .values(policy_change_approval="off")
        )
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role="group_admin")
        return principal_for(user, team_ids=[team.id], team_roles={team.id: "group_admin"})


async def test_a_release_also_ends_the_judgment_of_finished_scans(
    world: MatchWorld, db_factory: Any
) -> None:
    _register()
    _switch(world, "enabled")
    world.scan(verified(LODASH))
    other = world.scan(unverified(), "feature", hour=1)
    _switch(world, "excluded")
    last = world.scan(unverified("project_disabled", status="withdrawn"), hour=2)
    running = world.start_scan(hour=3)
    boss = await _boss(db_factory, world)
    async with db_factory() as session:
        done = await release_evidence(session, boss, world.project_id, justification="removed")
    assert done.released == 2
    with sync_session_scope() as session:
        diff = session.scalars(
            select(AuditLog.diff).where(
                AuditLog.action == "source_match.evidence_released",
                AuditLog.target_id == str(world.project_id),
            )
        ).one()
    assert diff["scans_with_a_copy"] == 2
    for scan_id in (other, last):
        result = world.result(scan_id)
        assert result is not None and result.evidence is not None
        assert result.copy_released
        # What it had been judged on is still there to read.
        assert [c["purl"] for c in result.evidence["components"]] == [LODASH]
    assert _plan(world, running) is None


async def test_a_scan_that_is_finishing_and_a_release_wait_for_each_other(
    world: MatchWorld, db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the lock the scan would copy evidence that is gone a moment later,
    and go on being judged on it."""
    _register()
    _switch(world, "enabled")
    world.scan(verified(LODASH))
    _switch(world, "excluded")
    last = world.start_scan(hour=1)
    world.save(last, unverified("project_disabled", status="withdrawn"))
    boss = await _boss(db_factory, world)

    held, let_go = Event(), Event()

    real = source_match.settle_on_success

    def settle(session: Any, scan: Any, **more: Any) -> None:
        real(session, scan, **more)
        held.set()
        let_go.wait(20)

    monkeypatch.setattr(source_match, "settle_on_success", settle)
    thread = Thread(target=mark_succeeded, args=(last,))
    thread.start()
    assert await asyncio.to_thread(held.wait, 20)

    async def release() -> None:
        async with db_factory() as session:
            await release_evidence(session, boss, world.project_id, justification="x")

    task = asyncio.create_task(release())
    await asyncio.sleep(0.5)
    assert not task.done(), "the release did not wait for the scan"
    let_go.set()
    await task
    await asyncio.to_thread(thread.join)
    result = world.result(last)
    assert result is not None and result.evidence is not None
    assert result.copy_released


def test_a_scan_waits_for_a_change_of_the_registration(world: MatchWorld) -> None:
    _register()
    _switch(world, "enabled")
    scan_id = world.start_scan()
    world.save(scan_id, verified(LODASH))
    thread = Thread(target=mark_succeeded, args=(scan_id,))
    with sync_session_scope() as session:
        session.execute(lock_registration(exclusive=True))
        thread.start()
        thread.join(0.5)
        assert thread.is_alive()
        session.execute(update(SourceMatchRegistration).values(enabled=False))
        session.commit()
    thread.join(20)
    assert set(evidence_states(world.project_id).values()) == {"release_pending"}


def test_two_scans_of_a_project_finish_side_by_side(world: MatchWorld) -> None:
    with sync_session_scope() as one, sync_session_scope() as other:
        for session in (one, other):
            session.execute(lock_registration(exclusive=False))
            session.execute(lock_project(world.project_id, exclusive=False))


ENGINE: dict[str, Any] = {"scan_engine_run": {"stage2_seconds": 1}}


def test_a_scan_that_was_not_matched_is_judged_on_what_was_found_meanwhile(
    world: MatchWorld,
) -> None:
    """One was matched while matching was on, the other started after it was turned
    off, when nothing had been found yet."""
    _register()
    _switch(world, "enabled")
    matched = world.start_scan()
    world.save(matched, verified(LODASH))
    _switch(world, "excluded")
    other = world.start_scan("feature", hour=1, **ENGINE)
    assert _plan(world, other) is None
    world.save(other, None)
    with sync_session_scope() as session:
        scan = session.get_one(Scan, matched)
        source_match.settle_on_success(session, scan, current=lambda: True)
        thread = Thread(target=mark_succeeded, args=(other,))
        thread.start()
        thread.join(0.5)
        assert thread.is_alive(), "the scan did not wait for the evidence"
        session.commit()
    thread.join(20)
    result = world.result(other)
    assert result is not None
    assert (result.status, result.reason) == ("withdrawn", "project_disabled")
    assert (result.generation, result.host) == (1, "match1.example.com")
    assert result.copy_count == 1 and result.copy_sha256
    assert world.judged_on(other) == [LODASH]


def test_a_scan_that_ends_before_anything_was_found_has_no_result(world: MatchWorld) -> None:
    _register()
    _switch(world, "enabled")
    matched = world.start_scan()
    world.save(matched, verified(LODASH))
    _switch(world, "excluded")
    first = world.scan(None, "feature", hour=1, **ENGINE)
    mark_succeeded(matched)
    assert world.result(first) is None
    # What was found late counts for the next one.
    left = _plan(world, world.start_scan("feature", hour=2, **ENGINE))
    assert isinstance(left, MatchLeftOut) and left.reason == "project_disabled"


def test_only_a_scan_of_the_engine_is_looked_at_again(world: MatchWorld) -> None:
    _register()
    _switch(world, "enabled")
    world.scan(verified(LODASH))
    assert world.result(world.scan(None, "feature", hour=1)) is None
