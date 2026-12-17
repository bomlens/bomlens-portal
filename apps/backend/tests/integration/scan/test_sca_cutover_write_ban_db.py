# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The cutover write ban (migration 0114) and the cutover beat, stage 2b-12.

With the trigger attached for every test (the database is at head), on a
cut-over pair:

* a source scan, a container scan and an SBOM ingest save their findings,
  and a rematch saves the same scan again (kept, added and removed rows),
  without a refusal, carrying nothing to the snapshot rows; a direct write of
  a moved column on the same rows is refused, so the trigger is live where
  the saves wrote;
* a save that read its pair as not cut over (the deferred save race: a
  cutover commits between the read and the flush) is refused by the trigger
  at its flush, raised as a busy lock, and saved again cleanly by the save
  step's retry;
* a save that deferred its link keeps any cutover of the pair out until it
  commits (its shared cutover lock), then the cutover runs;
* a cutover statement past the pair's budget rolls the pair back
  (``statement_timeout``).

The beat: the task moves nothing with the flag off, cuts the pair over as
``beat`` with it on, and a second run changes nothing. A pair rolled back for
time four passes in a row fails the run, shows in the admin status and the
metric, and its streak ends when a pass moves it.

Scans are saved through the real persist path with recorded Trivy reports
(hardening rule 3), on the first resolution suite's world.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import AuditLog, Scan
from services import sca_verdict_cutover as cutover
from services.sca_identity_link import ScanIdentityLinkBusy, is_cutover_write_refused
from services.sca_verdict import MOVED_SNAPSHOT_COLUMNS
from services.security_check_ingest_service import acquire_judgment_lock
from services.vulnerability_matching import FindingReconciler, persist_trivy_findings
from tasks import _scan_pipeline as pipeline
from tests.integration.scan.test_sca_cutover_first_resolution_db import (
    APP,
    CENTOS,
    NPM,
    ROCKY,
    T1,
    VF,
    F,
    J,
    World,
    load,
    without,
)
from tests.integration.scan.test_sca_cutover_first_resolution_db import (
    _migrate_once as _migrate_once,
)
from tests.integration.scan.test_sca_cutover_first_resolution_db import (
    _no_link_task as _no_link_task,
)
from tests.integration.scan.test_sca_cutover_first_resolution_db import (
    _states_on as _states_on,
)

pytestmark = pytest.mark.integration

BAN = "trg_vulnerability_findings_cutover_verdict_write"
#: A moved column's value at the insert default, per column.
DEFAULTS: dict[str, Any] = {name: None for name in MOVED_SNAPSHOT_COLUMNS} | {"status": "new"}

#: kind -> (report, decided package, package the rematch drops, scan options)
KINDS: dict[str, tuple[str, str, str, dict[str, Any]]] = {
    "source": (NPM, "minimist", "axios", {}),
    "container": (ROCKY, "openssl", "gnutls", {"image": f"{APP}:1.0"}),
    "sbom": (
        CENTOS,
        "curl",
        "glibc",
        {"document": {"format": "cyclonedx", "subject_key": "name:record-input"}},
    ),
}


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture(autouse=True)
def _trigger_attached(sync_session: Session) -> None:
    """Every test here runs with the trigger of 0114 in place."""
    found = sync_session.execute(
        sa.text("SELECT tgenabled FROM pg_trigger WHERE tgname = :t AND NOT tgisinternal"),
        {"t": BAN},
    ).scalar_one()
    assert found == "O"


def _gate(kind: str) -> str:
    return "container" if kind == "container" else "sca"


def _rematch(world: World, scan_id: Any, report: dict[str, Any]) -> None:
    """A rematch saves the scan's findings again through the same call
    (``tasks.vulnerability_rematch``), for every scan kind."""
    persist_trivy_findings(world.s, scan_uuid=scan_id, trivy_report=report)
    world.s.commit()


def _moved(world: World, scan_id: Any) -> list[dict[str, Any]]:
    world.s.expire_all()
    columns = [getattr(VF, n) for n in MOVED_SNAPSHOT_COLUMNS]
    return [
        dict(zip(MOVED_SNAPSHOT_COLUMNS, row, strict=True))
        for row in world.s.execute(select(*columns).where(VF.scan_id == scan_id)).all()
    ]


def _refused_write(world: World, scan_id: Any) -> None:
    with pytest.raises(sa.exc.IntegrityError) as excinfo:
        world.s.execute(sa.update(VF).where(VF.scan_id == scan_id).values(status="exploitable"))
    world.s.rollback()
    assert is_cutover_write_refused(excinfo.value)


def _cut(world: World, gate: str = "sca", **kwargs: Any) -> cutover.PairCutover:
    with sync_session_scope() as session:
        return cutover.cutover_pair(session, world.project.id, gate, **kwargs)


def _cutover_at(world: World, gate: str = "sca") -> Any:
    with sync_session_scope() as session:
        return session.execute(
            select(J.sca_verdict_cutover_at).where(
                J.project_id == world.project.id, J.check_type == gate
            )
        ).scalar_one_or_none()


# ---------------------------------------------------------------------------
# Saves and rematches of a cut-over pair
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_saves_and_a_rematch_of_a_cut_over_pair_pass_under_the_ban(world: World, kind: str) -> None:
    name, decided, dropped, options = KINDS[kind]
    report = load(name)
    first = world.run(kind, report, **options)
    # A person's verdict, assignment and ticket on the snapshot rows before
    # the cutover: what the rescan inheritance would carry.
    identities = world.set_snapshot(
        first,
        decided,
        status="not_affected",
        analysis_state="not_affected",
        analysis_justification="code_not_reachable",
        analyzed_at=T1,
        ticket_url="https://tracker.example.com/browse/SEC-1",
        ticket_key="SEC-1",
    )
    assert _cut(world, _gate(kind)).outcome == "cut_over"
    _refused_write(world, first)

    # A new scan: its rows are inserted at the defaults (nothing carried).
    second = world.run(kind, report, **options)
    rows = _moved(world, second)
    assert rows and all(row == DEFAULTS for row in rows)
    # A rematch of the first scan: kept rows refreshed, a package dropped.
    before = len(_moved(world, first))
    _rematch(world, first, without(report, dropped))
    assert 0 < len(_moved(world, first)) < before
    # The verdict stayed on the identity rows; the trigger is live on the
    # rows the saves wrote.
    world.s.expire_all()
    verdicts = set(world.s.execute(select(F.verdict_status).where(F.id.in_(identities))).scalars())
    assert verdicts == {"not_affected"}
    _refused_write(world, second)


def test_a_pair_not_cut_over_keeps_carrying_under_the_ban(world: World) -> None:
    """The ban is per pair: before the cutover a rescan carries the verdict
    to its new rows, as it always did."""
    report = load(NPM)
    first = world.run("source", report)
    world.set_snapshot(first, "minimist", status="not_affected", analyzed_at=T1)
    second = world.run("source", report)
    world.s.expire_all()
    carried = (
        world.s.execute(select(VF.status).where(VF.scan_id == second, VF.status == "not_affected"))
        .scalars()
        .all()
    )
    assert len(carried) == 2


# ---------------------------------------------------------------------------
# The deferred save race
# ---------------------------------------------------------------------------


def test_a_save_that_read_its_pair_as_not_cut_over_is_refused_and_saved_again(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The race the locks rule out, forced: the save reads the pair as not
    cut over (as if a cutover committed between that read and the flush) and
    carries the verdict. The trigger refuses the flush; the reconciler raises
    it as a busy lock; the save step rolls back and saves again, reads the
    pair as cut over, and carries nothing."""
    report = load(NPM)
    first = world.run("source", report)
    world.set_snapshot(first, "minimist", status="not_affected", analyzed_at=T1)
    assert _cut(world).outcome == "cut_over"
    scan_id = world.scan("source")
    world.components(scan_id, report)

    real = FindingReconciler._pair_cut_over
    reads: list[bool] = []

    def stale_once(self: FindingReconciler) -> bool:
        value = real(self)
        reads.append(value)
        return False if len(reads) == 1 else value

    monkeypatch.setattr(FindingReconciler, "_pair_cut_over", stale_once)
    monkeypatch.setattr(pipeline, "SAVE_STEP_BACKOFF_SECONDS", (0.0, 0.0))
    errors: list[BaseException] = []

    def step() -> int:
        with sync_session_scope() as session:
            try:
                inserted = persist_trivy_findings(session, scan_uuid=scan_id, trivy_report=report)
            except ScanIdentityLinkBusy as exc:
                errors.append(exc)
                raise
            session.commit()
            return inserted

    assert pipeline.run_save_step(scan_id, step) > 0
    assert reads == [True, True]
    [busy] = errors
    assert is_cutover_write_refused(busy.__cause__)  # type: ignore[arg-type]
    rows = _moved(world, scan_id)
    assert rows and all(row == DEFAULTS for row in rows)
    unlinked = world.s.execute(
        select(func.count()).where(VF.scan_id == scan_id, VF.security_finding_id.is_(None))
    ).scalar_one()
    assert unlinked == 0


def test_a_moved_column_write_on_a_pair_read_as_cut_over_fails_fast(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A save that read its pair as cut over writes no moved column; if one
    is written anyway (a defect), the refusal is raised as it is, not as a
    busy lock that would be retried for hours."""
    report = load(NPM)
    scan_id = world.run("source", report)
    assert _cut(world).outcome == "cut_over"
    real = FindingReconciler._link_identities
    reads: list[bool] = []

    def defect(self: FindingReconciler, *, keep_stale: bool) -> None:
        reads.append(self.cut_over)
        next(iter(self._existing.values())).status = "exploitable"
        real(self, keep_stale=keep_stale)

    monkeypatch.setattr(FindingReconciler, "_link_identities", defect)
    with pytest.raises(sa.exc.IntegrityError) as excinfo:
        persist_trivy_findings(world.s, scan_uuid=scan_id, trivy_report=report)
    world.s.rollback()
    assert reads == [True]
    assert is_cutover_write_refused(excinfo.value)
    assert not isinstance(excinfo.value, ScanIdentityLinkBusy)


@pytest.mark.parametrize("save", ["new_scan", "rematch_moving_first_detection"])
def test_a_deferred_save_that_meets_the_ban_is_refused_inside_the_save(
    world: World, monkeypatch: pytest.MonkeyPatch, save: str
) -> None:
    """A save that deferred its link never flushes through the link, so the
    reconciler flushes before it returns: a refused write is raised there as
    a busy lock (the save step retries), not later at the caller's commit as
    an integrity error. Forced: the deferral misreads the cut-over pair as
    not cut over while an upload holds the judgment lock.

    ``new_scan`` carries a verdict into new rows (an audit query flushes them
    on its own); ``rematch_moving_first_detection`` only moves the first
    detection of kept rows, which nothing after it flushes but the
    reconciler's own flush."""
    from services import sca_identity_link, security_check_ingest_service

    monkeypatch.setattr(
        security_check_ingest_service, "security_check_ingest_lock_timeout_seconds", lambda: 1
    )
    monkeypatch.setattr(sca_identity_link, "cut_over_condition", lambda *a: sa.false())
    report = load(NPM)
    first = world.run("source", report)
    if save == "new_scan":
        world.set_snapshot(first, "minimist", status="not_affected", analyzed_at=T1)
        assert _cut(world).outcome == "cut_over"
        scan_id = world.scan("source")
        world.components(scan_id, report)
    else:
        scan_id = world.run("source", report)
        # The later scan's rows say they were first seen later than the
        # first scan's: a rematch would move them back to the earliest.
        world.s.execute(
            sa.update(VF).where(VF.scan_id == scan_id).values(first_detected_at=func.now())
        )
        world.s.commit()
        assert _cut(world).outcome == "cut_over"
    before = _moved(world, scan_id)
    bind = world.s.get_bind()

    with Session(bind=bind) as saver, Session(bind=bind) as holder:
        acquire_judgment_lock(holder, world.project.id, "sca")
        with pytest.raises(ScanIdentityLinkBusy) as excinfo:
            persist_trivy_findings(saver, scan_uuid=scan_id, trivy_report=report)
        saver.rollback()
        holder.rollback()
    assert is_cutover_write_refused(excinfo.value.__cause__)  # type: ignore[arg-type]
    assert _moved(world, scan_id) == before


def test_a_deferred_save_keeps_a_cutover_out_until_it_commits(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The race closed by the locks: a save whose wait for the judgment lock
    ran out (an upload held it) defers its link and carries the verdict. Its
    shared cutover lock makes a cutover started meanwhile busy, so no cutover
    commits between the save's read and its commit; after the commit the
    cutover runs and the trigger refuses nothing."""
    from services import security_check_ingest_service

    monkeypatch.setattr(
        security_check_ingest_service, "security_check_ingest_lock_timeout_seconds", lambda: 1
    )
    report = load(NPM)
    first = world.run("source", report)
    world.set_snapshot(first, "minimist", status="not_affected", analyzed_at=T1)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    bind = world.s.get_bind()

    with Session(bind=bind) as saver:
        with Session(bind=bind) as holder:
            acquire_judgment_lock(holder, world.project.id, "sca")
            persist_trivy_findings(saver, scan_uuid=scan_id, trivy_report=report)
            holder.rollback()
        # The save deferred its link and wrote carried rows, uncommitted.
        outcomes: list[Any] = []
        errors: list[BaseException] = []

        def do_cutover() -> None:
            try:
                outcomes.append(_cut(world))
            except BaseException as exc:  # noqa: BLE001 - asserted below
                errors.append(exc)

        mover = threading.Thread(target=do_cutover)
        mover.start()
        mover.join(60)
        assert outcomes == [] and [type(e) for e in errors] == [cutover.CutoverBusy]
        assert _cutover_at(world) is None
        saver.commit()

    world.s.expire_all()
    carried = (
        world.s.execute(select(VF.status).where(VF.scan_id == scan_id, VF.status == "not_affected"))
        .scalars()
        .all()
    )
    assert len(carried) == 2
    assert _cut(world).outcome == "cut_over"
    _refused_write(world, scan_id)


# ---------------------------------------------------------------------------
# The cutover's statement budget
# ---------------------------------------------------------------------------


def test_one_cutover_statement_past_the_budget_rolls_the_pair_back(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The checks between steps never run (the clock stands still); only
    ``statement_timeout`` stops the slow statement."""
    world.run("source", load(NPM))
    real = cutover._link_unlinked

    def slow(session: Session, *args: Any) -> None:
        session.execute(sa.text("SELECT pg_sleep(3)"))
        real(session, *args)

    monkeypatch.setattr(cutover, "_link_unlinked", slow)
    outcome = _cut(world, budget_seconds=1.0, clock=lambda: 0.0)
    assert (outcome.outcome, outcome.reason) == ("skipped", "time_budget")
    assert _cutover_at(world) is None
    # The setting is the transaction's: the next transaction is unbounded.
    with sync_session_scope() as session:
        assert session.execute(sa.text("SHOW statement_timeout")).scalar_one() == "0"


# ---------------------------------------------------------------------------
# The beat
# ---------------------------------------------------------------------------


def _scoped_task(world: World, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The task, its pass narrowed to this world's project (the database is
    shared with other tests' leftovers)."""
    from tasks import sca_verdict_cutover as task_mod

    real = cutover.run_cutover
    monkeypatch.setattr(
        task_mod,
        "run_cutover",
        lambda **kwargs: real(project_ids=[world.project.id], **kwargs),
    )
    # Armed: the arming marker is the installation's, tested on its own
    # (test_sca_cutover_eligibility_db.py, 2b-12b).
    monkeypatch.setattr(task_mod, "_armed", lambda: True)
    return task_mod.sca_verdict_cutover_task


def _summary_rows(world: World) -> list[AuditLog]:
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(AuditLog).where(
                    AuditLog.diff["reason"].astext == cutover.AUDIT_REASON,
                    AuditLog.diff["event"].astext == "pair_cut_over",
                    AuditLog.diff["project_id"].astext == str(world.project.id),
                )
            ).scalars()
        )
        session.expunge_all()
    return rows


def test_the_beat_moves_nothing_while_the_flag_is_off(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.run("source", load(NPM))
    task = _scoped_task(world, monkeypatch)
    monkeypatch.delenv("SCA_VERDICT_CUTOVER_ENABLED", raising=False)
    assert task.run() == {"skipped_reason": "disabled"}
    assert _cutover_at(world) is None and _summary_rows(world) == []


def test_the_beat_cuts_over_once_with_the_flag_on(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = load(NPM)
    first = world.run("source", report)
    world.set_snapshot(first, "minimist", status="not_affected", analyzed_at=T1)
    task = _scoped_task(world, monkeypatch)
    monkeypatch.setenv("SCA_VERDICT_CUTOVER_ENABLED", "true")

    result = task.run()
    assert result["pairs_cut_over"] == 1 and result["pairs_failed"] == 0
    moved_at = _cutover_at(world)
    assert moved_at is not None
    [summary] = _summary_rows(world)
    assert summary.diff is not None
    assert summary.diff["invoked_by"] == "beat"
    assert summary.diff["system_action"] is True

    again = task.run()
    assert again["pairs_cut_over"] == 0 and again["pairs_failed"] == 0
    assert _cutover_at(world) == moved_at and len(_summary_rows(world)) == 1
    # A scan after the move saves under the ban.
    second = world.run("source", report)
    assert all(row == DEFAULTS for row in _moved(world, second))
    assert world.s.get(Scan, second) is not None


# ---------------------------------------------------------------------------
# Pairs that keep running out of time
# ---------------------------------------------------------------------------


@pytest.fixture
def streak_key() -> Iterator[None]:
    import redis

    from core.config import redis_url
    from services import sca_verdict_cutover_budget as budget

    yield
    client = redis.Redis.from_url(redis_url())
    client.delete(budget.REDIS_KEY)
    client.close()


def test_a_pair_out_of_time_four_passes_in_a_row_fails_the_run(
    world: World, monkeypatch: pytest.MonkeyPatch, streak_key: None
) -> None:
    from services import sca_verdict_cutover_budget as budget
    from tasks import sca_verdict_cutover as task_mod

    world.run("source", load(NPM))
    real_link = cutover._link_unlinked

    def slow(session: Session, *args: Any) -> None:
        session.execute(sa.text("SELECT pg_sleep(1)"))
        real_link(session, *args)

    monkeypatch.setattr(cutover, "_link_unlinked", slow)
    real = cutover.run_cutover
    seconds = {"pair": 0.3}
    monkeypatch.setattr(
        task_mod,
        "run_cutover",
        lambda **kw: real(project_ids=[world.project.id], pair_seconds=seconds["pair"], **kw),
    )
    monkeypatch.setattr(task_mod, "_armed", lambda: True)
    monkeypatch.setenv("SCA_VERDICT_CUTOVER_ENABLED", "true")
    pair = (world.project.id, "sca")

    for passes in range(1, budget.STREAK_LIMIT):
        result = task_mod.sca_verdict_cutover_task.run()
        assert (result["pairs_time_budget"], result["pairs_time_budget_repeated"]) == (1, 0)
        assert (budget.load_streaks() or {}).get(pair) == passes
    with pytest.raises(RuntimeError, match="--pair-seconds 0"):
        task_mod.sca_verdict_cutover_task.run()
    assert (budget.load_streaks() or {}).get(pair) == budget.STREAK_LIMIT
    assert _cutover_at(world) is None

    # A pass that moves the pair ends its streak.
    seconds["pair"] = 60.0
    result = task_mod.sca_verdict_cutover_task.run()
    assert result["pairs_cut_over"] == 1 and result["pairs_time_budget"] == 0
    assert pair not in (budget.load_streaks() or {})


def test_what_ends_a_streak_and_what_leaves_it(streak_key: None) -> None:
    import uuid

    from services import sca_verdict_cutover_budget as budget

    ids = {name: uuid.uuid4() for name in ("out", "moved", "already", "other", "busy", "failed")}

    def outcome(name: str, kind: str, reason: str | None = None) -> cutover.PairCutover:
        return cutover.PairCutover(ids[name], "sca", outcome=kind, reason=reason)  # type: ignore[arg-type]

    every = [outcome(n, "skipped", "time_budget") for n in ids]
    assert budget.record_pass(every) == {(i, "sca"): 1 for i in ids.values()}
    counts = budget.record_pass(
        [
            outcome("out", "skipped", "time_budget"),
            outcome("moved", "cut_over"),
            outcome("already", "already"),
            outcome("other", "skipped", "no_baseline_scan"),
            outcome("busy", "busy"),
            outcome("failed", "failed"),
        ]
    )
    assert counts == {(ids["out"], "sca"): 2}
    assert budget.load_streaks() == {
        (ids["out"], "sca"): 2,
        (ids["busy"], "sca"): 1,
        (ids["failed"], "sca"): 1,
    }


async def test_the_admin_status_and_the_metric_show_the_streaks(
    world: World, streak_key: None, db_factory: Any
) -> None:
    import uuid

    from httpx import ASGITransport, AsyncClient

    from core.security import create_access_token
    from main import app
    from models import User
    from services import sca_verdict_cutover_budget as budget
    from services.metrics_service import render_metrics

    stuck, slow = uuid.uuid4(), uuid.uuid4()
    for _ in range(budget.STREAK_LIMIT):
        budget.record_pass(
            [cutover.PairCutover(stuck, "container", outcome="skipped", reason="time_budget")]
        )
    budget.record_pass([cutover.PairCutover(slow, "sca", outcome="skipped", reason="time_budget")])
    admin = User(
        email=f"root-{uuid.uuid4().hex[:8]}@example.com",
        hashed_password="x",
        full_name="Root",
        is_superuser=True,
    )
    world.s.add(admin)
    world.s.commit()
    token = create_access_token(subject=str(admin.id), role="super_admin")
    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://testserver"
    ) as client:
        response = await client.get(
            "/v1/admin/sca-verdict-cutover", headers={"Authorization": f"Bearer {token}"}
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["time_budget_streak_limit"] == budget.STREAK_LIMIT == 4
    listed = {(p["project_id"], p["check_type"]): p["passes"] for p in body["time_budget_pairs"]}
    assert listed[(str(stuck), "container")] == 4 and listed[(str(slow), "sca")] == 1
    assert body["time_budget_pairs"][0]["passes"] >= 4

    async with db_factory() as session:
        document = await render_metrics(session)
    lines = {
        line.rsplit(" ", 1)[0]: float(line.rsplit(" ", 1)[1])
        for line in document.splitlines()
        if line.startswith("bomlens_portal_sca_verdict_time_budget_pairs{")
    }
    assert lines == {
        'bomlens_portal_sca_verdict_time_budget_pairs{repeated="false"}': 1.0,
        'bomlens_portal_sca_verdict_time_budget_pairs{repeated="true"}': 1.0,
    }
