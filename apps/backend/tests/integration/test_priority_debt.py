# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A priority threshold does not trust a tier an input moved away from
(stage 4, unit 4-23, ``services.priority_debt``)."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import Scan, SecurityCheckJudgmentState, SecurityFinding
from services import finding_priority_store as store
from services import priority_debt
from tests._helpers import principal_for
from tests.integration._sca_verdict_world import World
from tests.integration.test_block_priority import SWITCH, settled
from tests.integration.test_finding_priority_store import (
    _catalogue,
    _cve,
    _fail_in_sql,
    _finding,
    _portal_observation,
    _project,
    _recompute,
)
from tests.integration.test_gate_checks import (  # fixtures: _env, _migrate_once
    SEMGREP,
    SHA,
    _env,  # noqa: F401
    _migrate_once,  # noqa: F401
    checks,
    counted_sast,
    policy,
    upload,
)

pytestmark = pytest.mark.integration

STORAGE = "PRIORITY_STORAGE_ENABLED"
J = SecurityCheckJudgmentState


@pytest.fixture(autouse=True)
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """The recompute task as asked for; it does not run."""
    import tasks.finding_priority as task

    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(task, "enqueue_recompute", lambda **kw: calls.append(kw))
    return calls


@pytest.fixture
def switch(monkeypatch: pytest.MonkeyPatch) -> Callable[[bool], None]:
    """``BLOCK_PRIORITY_ENABLED``, with stored priorities on."""
    monkeypatch.setenv(STORAGE, "true")

    def set_(on: bool) -> None:
        monkeypatch.setenv(SWITCH, "true" if on else "false")

    return set_


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


def _state(project_id: uuid.UUID, check_type: str = "sca") -> tuple[Any, ...] | None:
    with sync_session_scope() as s:
        row = s.execute(
            sa.select(
                J.priority_inputs_revision, J.priority_settled_revision, J.priority_settled_model
            ).where(J.project_id == project_id, J.check_type == check_type)
        ).one_or_none()
        return tuple(row) if row is not None else None


def _owes(project_id: uuid.UUID, check_type: str = "sca") -> bool:
    with sync_session_scope() as s:
        return not priority_debt.read(s, project_id, check_type).settled


async def _gate(db_factory: Any, world: World) -> Any:
    return (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")


def _low_findings_under_a_high_threshold(world: World) -> None:
    """An upload whose findings are low, with tiers below the threshold: the
    gate passes. The next upload of the same document raises them to high."""
    upload(world, SEMGREP)
    for finding in counted_sast(world):
        world.set_finding(finding.id, severity="low")
    _recompute(world.project.id, "sast")
    policy(world, "sast", block_priority="high", enforcement_mode="block")


def _waits(check: Any) -> bool:
    return (check.state, check.verdict, check.reason) == (
        "processing",
        "pending",
        "priority_pending",
    ) and check.priority_unjudged_count == 3


def _blocks(check: Any) -> bool:
    return (check.state, check.priority_blocking_count) == ("violation", 3)


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


async def test_a_change_made_while_storage_was_off_is_not_judged_by_the_old_tiers(
    world, db_factory, switch, monkeypatch
) -> None:
    """Case A: on, off, on. Nothing runs while the setting is off, so the
    pair's stored row has to say that its tiers are from before."""
    switch(True)
    _low_findings_under_a_high_threshold(world)
    assert (await _gate(db_factory, world)).state == "pass"

    monkeypatch.setenv(STORAGE, "false")
    upload(world, SEMGREP, hours=1)
    monkeypatch.setenv(STORAGE, "true")

    assert _waits(await _gate(db_factory, world))
    _recompute(world.project.id, "sast")
    assert _blocks(await _gate(db_factory, world))


async def test_turning_storage_off_and_on_with_no_change_keeps_the_answer(
    world, db_factory, switch, monkeypatch
) -> None:
    switch(True)
    _low_findings_under_a_high_threshold(world)
    before = _state(world.project.id, "sast")
    monkeypatch.setenv(STORAGE, "false")
    monkeypatch.setenv(STORAGE, "true")
    assert (await _gate(db_factory, world)).state == "pass"
    assert _state(world.project.id, "sast") == before


async def test_a_small_upload_after_the_setting_is_back_asks_for_the_whole_pair(
    world, db_factory, switch, monkeypatch, sent
) -> None:
    """Its own rows are computed with it, which does not say the others are up
    to date: the pair keeps owing and the task is asked for."""
    switch(True)
    _low_findings_under_a_high_threshold(world)
    monkeypatch.setenv(STORAGE, "false")
    upload(world, SEMGREP, hours=1)
    monkeypatch.setenv(STORAGE, "true")
    sent.clear()
    upload(world, SEMGREP, hours=2)
    assert [(c["cause"], c["check_types"]) for c in sent] == [("upload_ingest", ["sast"])]
    assert _waits(await _gate(db_factory, world))


async def test_an_upload_past_the_inline_limit_waits_for_its_recompute(
    world, db_factory, switch, monkeypatch, sent
) -> None:
    """Case B, first half: the work is the task's, and until it is done a
    finding whose severity rose is not judged by its old tier."""
    switch(True)
    _low_findings_under_a_high_threshold(world)
    sent.clear()
    monkeypatch.setattr(store, "INLINE_ROW_LIMIT", 2)
    upload(world, SEMGREP, hours=1)

    assert [c["cause"] for c in sent] == ["upload_ingest"]
    assert {f.priority_tier for f in counted_sast(world)} == {"medium"}
    assert _waits(await _gate(db_factory, world))
    _recompute(world.project.id, "sast")
    assert _blocks(await _gate(db_factory, world))


async def test_a_failed_recompute_keeps_the_gate_waiting(
    world, db_factory, switch, monkeypatch
) -> None:
    """Case B, second half: the inline computation fails, then the task's."""
    switch(True)
    _low_findings_under_a_high_threshold(world)
    with monkeypatch.context() as broken:
        _fail_in_sql(broken)
        upload(world, SEMGREP, hours=1)
        assert _waits(await _gate(db_factory, world))
        assert _recompute(world.project.id, "sast").failed == 1
        assert _waits(await _gate(db_factory, world))
    _recompute(world.project.id, "sast")
    assert _blocks(await _gate(db_factory, world))


async def test_an_inline_recompute_keeps_the_pair_settled(world, db_factory, switch, sent) -> None:
    switch(True)
    _low_findings_under_a_high_threshold(world)
    sent.clear()
    upload(world, SEMGREP, hours=1)
    assert _blocks(await _gate(db_factory, world))
    assert sent == [] and not _owes(world.project.id, "sast")


async def test_the_list_names_nothing_by_a_tier_that_is_not_current(
    world, db_factory, switch
) -> None:
    """``top_violations`` reads the same tier as the counts."""
    from services.gate_checks import top_violations

    switch(True)
    _low_findings_under_a_high_threshold(world)
    upload(world, SEMGREP, hours=1)
    check = await _gate(db_factory, world)
    assert _blocks(check)
    async with db_factory() as session:
        listed, _total = await top_violations(session, world.project.id, [check], limit=10)
    assert len(listed) == 3
    with sync_session_scope() as s:
        priority_debt.inputs_changed(s, [(world.project.id, "sast")])
        s.commit()
    async with db_factory() as session:
        listed, _total = await top_violations(session, world.project.id, [check], limit=10)
    assert listed == ()


async def test_another_gate_or_project_that_owes_does_not_hold_this_one(
    world, db_factory, switch
) -> None:
    switch(True)
    _low_findings_under_a_high_threshold(world)
    other, _, _ = _project()
    with sync_session_scope() as s:
        priority_debt.inputs_changed(s, [(world.project.id, "iac"), (other, "sast")])
        s.commit()
    assert (await _gate(db_factory, world)).state == "pass"


async def test_the_other_model_in_force_makes_the_tiers_old(
    world, db_factory, switch, monkeypatch
) -> None:
    switch(True)
    _low_findings_under_a_high_threshold(world)
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    assert _waits(await _gate(db_factory, world))
    _recompute(world.project.id, "sast")
    assert (await _gate(db_factory, world)).state == "pass"


async def test_with_the_threshold_off_the_debt_is_not_read(world, db_factory, switch) -> None:
    switch(False)
    _low_findings_under_a_high_threshold(world)
    with sync_session_scope() as s:
        priority_debt.inputs_changed(s, [(world.project.id, "sast")])
        s.commit()
    statements: list[str] = []

    def record(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        statements.append(statement)

    engine = db_factory.kw["bind"].sync_engine
    sa.event.listen(engine, "before_cursor_execute", record)
    try:
        assert (await _gate(db_factory, world)).state == "pass"
    finally:
        sa.event.remove(engine, "before_cursor_execute", record)
    assert statements and not [q for q in statements if "priority_" in q and "settled" in q]


# ---------------------------------------------------------------------------
# Races
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("first", [True, False])
def test_a_change_during_a_recompute_keeps_the_pair_owing(
    monkeypatch: pytest.MonkeyPatch, first: bool
) -> None:
    """A change that commits after the computation read its inputs, on the
    pair's first computation (no row yet) and on a later one."""
    monkeypatch.setenv(STORAGE, "true")
    project_id, _, _ = _project()
    _finding(project_id, ref=_cve())
    if not first:
        _recompute(project_id, "sca")
        assert not _owes(project_id)
    real = store._snapshot_facts

    def changed_meanwhile(*args: Any) -> Any:
        facts = real(*args)
        with sync_session_scope() as other:
            priority_debt.inputs_changed(other, [(project_id, "sca")])
            other.commit()
        return facts

    with monkeypatch.context() as racing:
        racing.setattr(store, "_snapshot_facts", changed_meanwhile)
        assert _recompute(project_id, "sca").pairs == 1
    assert _owes(project_id)
    _recompute(project_id, "sca")
    assert not _owes(project_id)


def test_a_change_waits_for_an_uncommitted_first_settlement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(STORAGE, "true")
    project_id, _, _ = _project()

    def change() -> None:
        with sync_session_scope() as other:
            priority_debt.inputs_changed(other, [(project_id, "sca")])
            other.commit()

    thread = threading.Thread(target=change)
    with sync_session_scope() as s:
        priority_debt.settle(s, project_id, "sca", priority_debt.read(s, project_id, "sca"))
        thread.start()
        thread.join(0.5)
        assert thread.is_alive(), "the change did not wait for the row"
        s.commit()
    thread.join(10)
    assert not thread.is_alive()
    assert _state(project_id) == (1, 0, "p1")
    assert _owes(project_id)


def test_a_change_that_rolls_back_leaves_the_pair_settled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(STORAGE, "true")
    project_id, _, _ = _project()
    _finding(project_id, ref=_cve())
    _recompute(project_id, "sca")
    with sync_session_scope() as s:
        priority_debt.inputs_changed(s, [(project_id, "sca")])
        s.rollback()
    assert not _owes(project_id)


def test_while_storage_is_off_only_a_settled_pair_is_marked_and_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(STORAGE, "true")
    settled_project, _, _ = _project()
    _finding(settled_project, ref=_cve())
    _recompute(settled_project, "sca")
    never, _, _ = _project()
    monkeypatch.setenv(STORAGE, "false")
    for _ in range(2):
        with sync_session_scope() as s:
            priority_debt.inputs_changed(s, [(settled_project, "sca"), (never, "sca")])
            s.commit()
    assert _state(settled_project) == (1, 0, "p1")
    assert _state(never) is None


# ---------------------------------------------------------------------------
# What marks a pair
# ---------------------------------------------------------------------------


def _with_observation(reachable: bool | None = False) -> tuple[uuid.UUID, uuid.UUID, str]:
    project_id, _, _ = _project()
    cve = _cve()
    vulnerability = _catalogue(cve, score=None, percentile=None)
    finding_id = _finding(project_id, ref=cve)
    scan_id = _portal_observation(
        project_id,
        finding_id,
        vulnerability,
        reachable=reachable,
        fixed_version=None,
        created_at=datetime.now(tz=UTC) - timedelta(days=400),
    )
    return project_id, scan_id, cve


def _reachability(project_id: uuid.UUID, scan_id: uuid.UUID, cve: str) -> None:
    from tasks import scan_reachability

    assert scan_reachability._apply_verdicts(scan_uuid=scan_id, verdicts={cve: True}) == (1, 1)


def _superseded_scan_removed(project_id: uuid.UUID, scan_id: uuid.UUID, cve: str) -> None:
    from tasks.scan_retention import scan_retention_task

    with sync_session_scope() as s:
        s.execute(
            sa.update(Scan)
            .where(Scan.id == scan_id)
            .values(superseded_at=datetime.now(tz=UTC) - timedelta(days=400))
        )
        # The scan that replaced it: the project's current scan is never removed.
        s.add(Scan(project_id=project_id, kind="source", status="succeeded", progress_percent=0))
        s.commit()
    assert scan_retention_task()["reclaimed_superseded"] >= 1


def _aged_scan_removed(project_id: uuid.UUID, scan_id: uuid.UUID, cve: str) -> None:
    from tasks import scan_retention

    with sync_session_scope() as s:
        s.add(Scan(project_id=project_id, kind="source", status="succeeded", progress_percent=0))
        s.commit()
        removed = scan_retention._reclaim_aged(
            s, now=datetime.now(tz=UTC), keep_last=1, max_age_days=30
        )
    assert removed >= 1


def _listed(project_id: uuid.UUID, scan_id: uuid.UUID, cve: str) -> None:
    from integrations.kev_feed import KevEntry
    from tasks import kev_catalog_refresh as task

    task._store_kev_list({cve: KevEntry(date_added=None, due_date=None)}, delete_missing=False)


@pytest.mark.parametrize("storage", ["true", "false"])
@pytest.mark.parametrize(
    "change", [_reachability, _superseded_scan_removed, _aged_scan_removed, _listed]
)
def test_an_input_that_moves_outside_the_pair_lock_marks_its_pair(
    monkeypatch: pytest.MonkeyPatch,
    change: Callable[[uuid.UUID, uuid.UUID, str], None],
    storage: str,
) -> None:
    """Marked by the change's own commit, before any recompute; also while
    stored priorities are off. A pair the change does not reach stays."""
    monkeypatch.setenv(STORAGE, "true")
    project_id, scan_id, cve = _with_observation()
    untouched, _, _ = _project()
    _finding(untouched, ref=_cve())
    for project in (project_id, untouched):
        _recompute(project, "sca")
        assert not _owes(project)
    monkeypatch.setenv(STORAGE, storage)

    change(project_id, scan_id, cve)

    assert _owes(project_id)
    if storage == "true":
        assert not _owes(untouched)


async def test_a_deleted_scan_marks_its_pair(monkeypatch: pytest.MonkeyPatch, db_factory) -> None:
    from services.scan_service import delete_scan

    monkeypatch.setenv(STORAGE, "true")
    project_id, group_id, admin = _project()
    cve = _cve()
    vulnerability = _catalogue(cve, score=None, percentile=None)
    finding_id = _finding(project_id, ref=cve)
    scan_id = _portal_observation(
        project_id, finding_id, vulnerability, reachable=False, fixed_version=None
    )
    _recompute(project_id, "sca")
    async with db_factory() as session:
        actor = principal_for(admin, team_ids=[group_id], role="group_admin")
        await delete_scan(session, scan_id=scan_id, actor=actor)
    assert _owes(project_id)


def test_a_portal_scan_saved_while_storage_is_off_marks_its_pair(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(STORAGE, "true")
    world.link(world.persist(world.scan()))
    _recompute(world.project.id, "sca")
    assert not _owes(world.project.id)
    monkeypatch.setenv(STORAGE, "false")
    world.link(world.persist(world.scan()))
    assert _owes(world.project.id)


def _kev_run(monkeypatch: pytest.MonkeyPatch, cves: set[str]) -> None:
    from integrations.kev_feed import KevEntry
    from tasks import kev_catalog_refresh as task

    monkeypatch.setenv("KEV_REFRESH_ENABLED", "true")
    monkeypatch.setattr(task, "_FEED_SANITY_FLOOR", 1)
    monkeypatch.setattr(task, "_RELATIVE_FLOOR", 0)
    feed = {c: KevEntry(date_added=None, due_date=None) for c in cves}
    monkeypatch.setattr(task, "fetch_kev_catalog", lambda: feed)
    task.refresh_kev_catalog.run()


@pytest.mark.parametrize("list_fails", [False, True])
def test_a_kev_refresh_marks_the_pairs_it_lists_and_delists(
    monkeypatch: pytest.MonkeyPatch, list_fails: bool
) -> None:
    """Also when only the catalogue flags moved and storing the list failed."""
    from tasks import kev_catalog_refresh as task

    monkeypatch.setenv(STORAGE, "true")
    listed, _, cve = _with_observation()
    kept, _, same = _with_observation()
    if list_fails:

        def broken(*_a: Any, **_k: Any) -> Any:
            raise RuntimeError("no list")

        monkeypatch.setattr(task, "_store_kev_list", broken)
    _kev_run(monkeypatch, {same})
    for project in (listed, kept):
        _recompute(project, "sca")
    _kev_run(monkeypatch, {same, cve})
    assert _owes(listed) and not _owes(kept)
    _recompute(listed, "sca")
    _kev_run(monkeypatch, {same})
    assert _owes(listed) and not _owes(kept)


@pytest.mark.parametrize(
    ("before", "after", "owes"),
    [("0.10", "0.96", True), ("0.96", "0.10", True), (None, "0.95", True)]
    + [("0.10", "0.94", False), ("0.96", "0.99", False), (None, "0.20", False)],
)
def test_an_epss_refresh_marks_a_pair_only_when_a_tier_can_move(
    monkeypatch: pytest.MonkeyPatch, before: str | None, after: str, owes: bool
) -> None:
    from integrations.epss_feed import EpssEntry, EpssFeed
    from tasks import epss_catalog_refresh as task

    monkeypatch.setenv(STORAGE, "true")
    project_id, _, _ = _project()
    cve = _cve()
    _catalogue(cve, score="0.5" if before else None, percentile=before)
    _finding(project_id, ref=cve)
    _recompute(project_id, "sca")
    feed = EpssFeed(
        scores={cve: EpssEntry(score=Decimal("0.6"), percentile=Decimal(after))},
        model_version="v",
        score_date=None,
        rows_read=1,
    )
    with sync_session_scope() as s:
        assert task._apply_scores(s, feed) == 1
    assert _owes(project_id) is owes


def test_the_deployment_inputs_mark_under_p2_and_remember_it_under_p1(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(STORAGE, "true")
    p1_project, _, _ = _project()
    p2_project, _, _ = _project()
    for project in (p1_project, p2_project):
        _finding(project, ref=_cve())
    _recompute(p1_project, "sca")

    def changed() -> None:
        with sync_session_scope() as s:
            priority_debt.deployment_inputs_changed(s, [p1_project, p2_project])
            s.commit()

    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    _recompute(p2_project, "sca")
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "false")
    changed()
    assert not _owes(p1_project), "p1 does not read the records"
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    assert _owes(p2_project), "computed with p2 before the change"
    _recompute(p2_project, "sca")
    changed()
    assert _owes(p2_project)


def test_an_owed_pair_that_settles_asks_for_its_gates_even_if_no_tier_moved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A verdict that waited has to be judged again."""
    monkeypatch.setenv(STORAGE, "true")
    asked: list[tuple[uuid.UUID, str]] = []
    monkeypatch.setattr(
        store, "_request_gate_reevaluation", lambda _s, project, gate: asked.append((project, gate))
    )
    project_id, _, _ = _project()
    _finding(project_id, ref=_cve())
    _recompute(project_id, "sca")
    asked.clear()
    _recompute(project_id, "sca")
    assert asked == []
    with sync_session_scope() as s:
        priority_debt.inputs_changed(s, [(project_id, "sca")])
        s.commit()
    _recompute(project_id, "sca")
    assert asked == [(project_id, "sca")]


def test_the_test_helper_settles(monkeypatch: pytest.MonkeyPatch) -> None:
    """``stored_tier`` writes a tier the gate may judge by."""
    monkeypatch.setenv(STORAGE, "true")
    project_id, _, _ = _project()
    finding_id = _finding(project_id, ref=_cve())
    assert _owes(project_id)
    with sync_session_scope() as s:
        settled(s, finding_id)
        assert s.get(SecurityFinding, finding_id) is not None
    assert not _owes(project_id)


# ---------------------------------------------------------------------------
# The catch-up beat
# ---------------------------------------------------------------------------


@pytest.fixture
def only_mine(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """The database holds other tests' projects: show the catch-up some of it."""
    real = priority_debt.owed_pairs

    def narrow(*project_ids: uuid.UUID) -> None:
        monkeypatch.setattr(
            priority_debt,
            "owed_pairs",
            lambda s, limit: [p for p in real(s, 1_000_000) if p[0] in project_ids][:limit],
        )

    return narrow


def _attempted_at(project_id: uuid.UUID, check_type: str = "sca") -> datetime | None:
    with sync_session_scope() as s:
        return s.execute(
            sa.select(J.priority_attempted_at).where(
                J.project_id == project_id, J.check_type == check_type
            )
        ).scalar_one_or_none()


def _owed_of(*project_ids: uuid.UUID, limit: int = 1_000_000) -> list[tuple[uuid.UUID, str]]:
    with sync_session_scope() as s:
        return [p for p in priority_debt.owed_pairs(s, limit) if p[0] in project_ids]


def test_the_catch_up_computes_what_is_owed_without_gate_verdicts(
    monkeypatch: pytest.MonkeyPatch, switch, only_mine, sent
) -> None:
    """A lost request: nothing else runs for the pair, and no gate verdict
    asks. It queues nothing, and a settled pair is left alone."""
    from tasks.finding_priority import finding_priority_catch_up_task as task

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    switch(True)
    owed, settled_, unknown = (_project()[0] for _ in range(3))
    for project_id in (owed, settled_, unknown):
        _finding(project_id, ref=_cve())
    for project_id in (owed, settled_):
        _recompute(project_id, "sca")
    with sync_session_scope() as s:
        priority_debt.inputs_changed(s, [(owed, "sca")])
        s.commit()
    assert _state(unknown) is None, "a pair with no row owes one as well"
    only_mine(owed, settled_, unknown)

    result = task.run()

    assert (result["pairs"], result["failed"], result["busy"]) == (2, 0, 0)
    assert not _owes(owed) and not _owes(unknown)
    assert _attempted_at(settled_) is None
    assert sent == []
    assert task.run()["pairs"] == 0


@pytest.mark.parametrize("off", [SWITCH, STORAGE])
def test_the_catch_up_reads_nothing_while_a_setting_is_off(
    monkeypatch: pytest.MonkeyPatch, switch, off: str
) -> None:
    from tasks import finding_priority as task

    switch(True)
    monkeypatch.setenv(off, "false")

    def refuse(*_: Any, **__: Any) -> Any:
        raise AssertionError("a session was opened")

    monkeypatch.setattr(task, "sync_session_scope", refuse)
    assert task.run_catch_up() == {"enabled": False, "skipped_reason": "disabled"}


def test_a_pair_that_always_fails_goes_behind_the_others(
    monkeypatch: pytest.MonkeyPatch, switch, only_mine
) -> None:
    """One pair per run: the failing one is tried first, then every other
    before it is tried again."""
    from tasks import finding_priority as task

    switch(True)
    monkeypatch.setattr(task, "CATCH_UP_BATCH", 1)
    projects = [_project()[0] for _ in range(3)]
    for project_id in projects:
        _finding(project_id, ref=_cve())
        with sync_session_scope() as s:
            priority_debt.inputs_changed(s, [(project_id, "sca")])
            s.commit()
    failing = projects[0]
    assert [p for p, _ in _owed_of(*projects)] == projects, "oldest first"
    only_mine(*projects)
    tried: list[uuid.UUID] = []
    marked_first: list[bool] = []
    real = store.recompute_pair

    def compute(session: Session, project_id: uuid.UUID, check_type: str, **kw: Any) -> Any:
        tried.append(project_id)
        if project_id == failing:
            marked_first.append(_attempted_at(failing) is not None)
            raise RuntimeError("always")
        return real(session, project_id, check_type, **kw)

    monkeypatch.setattr(store, "recompute_pair", compute)
    results = [task.run_catch_up() for _ in range(4)]
    assert tried == [*projects, failing]
    assert [r["failed"] for r in results] == [1, 0, 0, 1]
    assert marked_first == [True, True], "marked as tried before the attempt"
    assert _owes(failing)
    # A pair that owes one again after its turn does not overtake it.
    with sync_session_scope() as s:
        priority_debt.inputs_changed(s, [(projects[1], "sca")])
        s.commit()
    task.run_catch_up()
    assert tried[-1] == projects[1], "tried longer ago than the failing one"


def test_the_catch_up_stops_at_its_deadline_and_the_rest_comes_first(
    monkeypatch: pytest.MonkeyPatch, switch, only_mine
) -> None:
    from tasks import finding_priority as task

    switch(True)
    projects = [_project()[0] for _ in range(2)]
    for project_id in projects:
        _finding(project_id, ref=_cve())
        with sync_session_scope() as s:
            priority_debt.inputs_changed(s, [(project_id, "sca")])
            s.commit()
    only_mine(*projects)
    monkeypatch.setattr(task, "chunk_seconds", lambda: 0.0)
    first = task.run_catch_up()
    assert (first["pairs"], first["remaining"]) == (1, 1)
    assert _attempted_at(projects[1]) is None, "not reached, so not marked as tried"
    assert task.run_catch_up()["remaining"] == 0
    assert not _owes(projects[1])


def test_archived_and_empty_pairs_are_not_taken(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(STORAGE, "true")
    archived, empty, live = (_project()[0] for _ in range(3))
    for project_id in (archived, live):
        _finding(project_id, ref=_cve())
    with sync_session_scope() as s:
        priority_debt.inputs_changed(s, [(empty, "sca")])
        s.execute(sa.text("UPDATE projects SET archived_at = now() WHERE id = :p"), {"p": archived})
        s.commit()
    assert _owed_of(archived, empty, live) == [(live, "sca")]
    with sync_session_scope() as s:
        assert len(priority_debt.owed_pairs(s, 1)) == 1


def test_a_locked_state_row_does_not_stop_the_catch_up(
    monkeypatch: pytest.MonkeyPatch, switch, only_mine
) -> None:
    from tasks import finding_priority as task

    switch(True)
    monkeypatch.setattr(task, "_ATTEMPT_LOCK_TIMEOUT_MS", 50)
    locked, other = _project()[0], _project()[0]
    for project_id in (locked, other):
        _finding(project_id, ref=_cve())
        with sync_session_scope() as s:
            priority_debt.inputs_changed(s, [(project_id, "sca")])
            s.commit()
    only_mine(locked, other)
    monkeypatch.setattr(store, "recompute_pair", lambda *a, **kw: store.PairRecompute("recomputed"))
    with sync_session_scope() as holding:
        holding.execute(sa.select(J).where(J.project_id == locked).with_for_update())
        assert task.run_catch_up()["pairs"] == 2
        holding.rollback()
    assert _attempted_at(locked) is None and _attempted_at(other) is not None
