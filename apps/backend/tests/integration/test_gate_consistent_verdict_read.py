# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-13a: the PR gate reads every verdict from one snapshot.

Under READ COMMITTED each statement sees the data committed before it
started. A gate that counted criticals in one statement and EPSS findings in
the next could mix two committed states when a rematch, a cutover or a
verdict write committed in between, and answer ``pass`` for a scan that
fails in both. The PR comment had the same problem across the gate and its
severity table.

Each test commits a real write (the rematch through the persist path, the
pair's cutover) from a second session after the gate's first read of the
verdict view, and checks the answer is the one the state before the commit
gives. The world is captured Trivy output persisted through the real path
(``_sca_verdict_world``, hardening rule 3).

The last test holds the combined statement to the per-axis queries it
replaced: copies of those queries, as they were before this unit, feed the
same classification, over the axis settings and both pair states.
"""

from __future__ import annotations

import dataclasses
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import String, case, cast, delete, event, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

import api.v1.policy_gate as gate_api
from core.db import sync_session_scope
from core.security import create_access_token
from models import KevSyncState, Membership, Scan, User, VulnerabilityFinding
from models import Vulnerability as VulnerabilityModel
from services import policy_gate, sca_comment
from services import sca_verdict_cutover as cutover
from services.policy_gate import GateResult, evaluate_gate
from tests._db_required import migrate_to_head
from tests.integration._sca_verdict_world import (
    AXIOS,
    CRITICAL,
    MINIMIST,
    World,
    after_cutover,
    before_cutover,
    keys_of,
)

pytestmark = pytest.mark.integration

VF = VulnerabilityFinding
T1 = datetime(2026, 11, 1, 8, tzinfo=UTC)
T2 = datetime(2026, 12, 1, 8, tzinfo=UTC)
_EPOCH = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    # The upgrades here take a package out at once; the drop hold is not
    # what these tests are about.
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "100000")
    for name in (
        "GATE_EPSS_THRESHOLD",
        "GATE_EPSS_ON_MISSING_DATA",
        "GATE_KEV_ENABLED",
        "GATE_KEV_ON_MISSING_DATA",
        "GATE_REACHABLE_CRITICAL_ONLY",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
def kev_sync(sync_session: Session) -> Iterator[Callable[[datetime | None], None]]:
    """Set the one KEV sync row (shared), and put the old one back."""
    saved = [
        (r.id, r.last_synced_at, r.last_result)
        for r in sync_session.execute(select(KevSyncState)).scalars()
    ]

    def set_sync(at: datetime | None) -> None:
        sync_session.execute(delete(KevSyncState))
        if at is not None:
            sync_session.add(KevSyncState(id=True, last_synced_at=at, last_result="synced"))
        sync_session.commit()

    yield set_sync
    sync_session.rollback()
    sync_session.execute(delete(KevSyncState))
    for kid, synced, result in saved:
        sync_session.add(KevSyncState(id=kid, last_synced_at=synced, last_result=result))
    sync_session.commit()


# ---------------------------------------------------------------------------
# A second session's commit between the statements of a read
# ---------------------------------------------------------------------------


@contextmanager
def commit_after_first_verdict_read(writer: Callable[[], None]) -> Iterator[dict[str, int]]:
    """Run ``writer`` (which commits on its own connection) right after the
    first statement that reads the gate's verdict view, on any engine.

    Yields counters: ``fired`` (the writer ran) and ``verdict_reads`` (the
    statements that read the view), so a test can tell the interleaving
    happened and how many statements it could fall between."""
    seen = {"fired": 0, "verdict_reads": 0}

    def after(conn: Any, cursor: Any, statement: str, *_: Any) -> None:
        if "gate_verdict" not in statement:
            return
        seen["verdict_reads"] += 1
        if not seen["fired"]:
            seen["fired"] = 1
            writer()

    event.listen(Engine, "after_cursor_execute", after)
    try:
        yield seen
    finally:
        event.remove(Engine, "after_cursor_execute", after)


async def gate(
    factory: async_sessionmaker[Any], project_id: uuid.UUID, scan_id: uuid.UUID
) -> GateResult:
    async with factory() as session:
        # A read before the gate in the same transaction, as the routes'
        # access checks make.
        await session.execute(select(Scan.id).where(Scan.id == scan_id))
        result = await evaluate_gate(session, project_id, scan_id=scan_id)
        await session.rollback()
    return dataclasses.replace(result, evaluated_at=_EPOCH)


def _rematch_world(world: World) -> tuple[uuid.UUID, Callable[[], None]]:
    """S0: the lockfile without minimist, one axios advisory at EPSS 0.9:
    no critical, one EPSS finding. The rematch (the same scan saved again)
    then drops axios and reports minimist with its critical: one critical,
    no EPSS finding. Both states fail the gate, for different reasons."""
    scan_id = world.scan(ref="main")
    rows = world.persist(scan_id, drop={MINIMIST})
    world.set_vulnerability(keys_of(rows, AXIOS)[0][0], epss_score=0.9)

    def rematch() -> None:
        world.persist(scan_id, drop={AXIOS})

    return scan_id, rematch


@pytest.mark.parametrize("cut_over", [False, True], ids=["not_cut_over", "cut_over"])
async def test_a_rematch_committing_mid_gate_cannot_mix_states(
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    cut_over: bool,
) -> None:
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
    scan_id, rematch = _rematch_world(world)
    if cut_over:
        world.cut_over()
    before = await gate(db_factory, world.project.id, scan_id)
    assert (before.gate, before.critical_cve_count, before.epss_gate_count) == ("fail", 0, 1)

    with commit_after_first_verdict_read(rematch) as seen:
        during = await gate(db_factory, world.project.id, scan_id)
    after = await gate(db_factory, world.project.id, scan_id)

    assert seen["fired"], "the rematch did not commit during the gate"
    assert (after.gate, after.critical_cve_count, after.epss_gate_count) == ("fail", 1, 0)
    # The gate read before the commit; it is the first state, whole. (Read
    # half before and half after, it passed: no critical, no EPSS finding.)
    assert during.gate == "fail"
    assert during == before


async def test_a_cutover_committing_mid_gate_cannot_mix_states(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pull request scan pinned by the gate while the pair cuts over.
    Before: its own snapshot (X open with EPSS 0.9, the critical Y closed).
    After: the identity rows' verdicts, the latest decided on ``main`` (X
    closed, Y open). Both fail; a gate that read the critical count before
    the commit and the EPSS count after passed."""
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
    pr = world.scan(ref="feature-x")
    world.s.execute(sa.update(Scan).where(Scan.id == pr).values(scan_metadata={"ref": "feature-x"}))
    world.s.commit()
    pr_rows = world.persist(pr)
    main = world.scan(ref="main")
    world.s.execute(sa.update(Scan).where(Scan.id == main).values(scan_metadata={"ref": "main"}))
    world.s.commit()
    main_rows = world.persist(main)
    x = keys_of(pr_rows, AXIOS)[0]
    y = next(k for k in pr_rows if k[0] == world.cve(CRITICAL))
    world.set_vulnerability(x[0], epss_score=0.9)
    for rows in (pr_rows, main_rows):
        for key, vid in rows.items():
            if key not in (x, y):
                world.set_snapshot(vid, status="false_positive", analyzed_at=T1)
    world.set_snapshot(
        pr_rows[y], status="not_affected", analysis_state="not_affected", analyzed_at=T1
    )
    world.set_snapshot(
        main_rows[x], status="not_affected", analysis_state="not_affected", analyzed_at=T2
    )
    world.set_snapshot(main_rows[y], status="analyzing", analyzed_at=T2)

    before = await gate(db_factory, world.project.id, pr)
    assert (before.gate, before.critical_cve_count, before.epss_gate_count) == ("fail", 0, 1)

    outcomes: list[cutover.PairCutover] = []

    def cut() -> None:
        with sync_session_scope() as s:
            outcomes.append(cutover.cutover_pair(s, world.project.id, "sca"))

    with commit_after_first_verdict_read(cut) as seen:
        during = await gate(db_factory, world.project.id, pr)
    after = await gate(db_factory, world.project.id, pr)

    assert seen["fired"] and [o.outcome for o in outcomes] == ["cut_over"]
    assert (after.gate, after.critical_cve_count, after.epss_gate_count) == ("fail", 1, 0)
    assert during.gate == "fail"
    assert during == before


async def test_the_pr_comment_reports_the_snapshot_its_gate_read(
    world: World, sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Default gate settings. The rematch commits after the gate's verdict
    read and before the comment's severity table: the comment must not
    report a critical next to a gate that passed for want of one."""
    scan_id, rematch = _rematch_world(world)
    user = User(email=f"c-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name="C")
    sync_session.add(user)
    sync_session.flush()
    sync_session.add(Membership(user_id=user.id, team_id=world.group.id, role="developer"))
    sync_session.commit()

    sent: list[tuple[GateResult, Any]] = []
    real_post = sca_comment.post_pr_comment

    async def recording_post(**kwargs: Any) -> Any:
        sent.append((kwargs["gate_result"], kwargs["summary"]))
        return await real_post(**kwargs)

    monkeypatch.setattr(gate_api, "post_pr_comment", recording_post)

    from httpx import ASGITransport, AsyncClient

    from main import app

    body = {"repo_full_name": "bomlens/portal", "pr_number": 7, "dry_run": True}
    headers = {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}
    with commit_after_first_verdict_read(rematch) as seen:
        async with AsyncClient(
            transport=ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://testserver",
        ) as client:
            response = await client.post(
                f"/v1/scans/{scan_id}/post-pr-comment", headers=headers, json=body
            )
    assert response.status_code == 200, response.text
    assert seen["fired"], "the rematch did not commit during the comment"
    ((result, summary),) = sent
    assert (result.gate, result.critical_cve_count) == ("pass", 0)
    assert summary.severity_distribution["critical"] == 0
    # Only the state before the rematch: no minimist upgrade advice either.
    assert not [u for u in summary.recommended_upgrades if "minimist" in u.component_name]


async def test_the_pr_comment_snapshot_ends_before_the_forge_call(
    world: World, sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The REPEATABLE READ transaction covers the reads only. While the forge
    is called no transaction of the route is open, the audit row is written
    at READ COMMITTED, and it is committed when the route returns."""
    from httpx import ASGITransport, AsyncClient

    from main import app
    from models import AuditLog

    scan_id, _ = _rematch_world(world)
    user = User(email=f"c-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name="C")
    sync_session.add(user)
    sync_session.flush()
    sync_session.add(Membership(user_id=user.id, team_id=world.group.id, role="developer"))
    sync_session.commit()

    started = sync_session.execute(sa.text("SELECT clock_timestamp()")).scalar_one()
    sync_session.commit()

    def open_transactions() -> int:
        """Other backends idle inside a transaction begun during this test:
        the route's, left open across the forge call."""
        count = sync_session.execute(
            sa.text(
                "SELECT count(*) FROM pg_stat_activity "
                "WHERE datname = current_database() AND pid <> pg_backend_pid() "
                "AND state LIKE 'idle in transaction%' AND xact_start >= :started"
            ),
            {"started": started},
        ).scalar_one()
        sync_session.commit()
        return int(count)

    during_forge: list[int] = []

    async def forge(**_: Any) -> sca_comment.PostedComment:
        during_forge.append(open_transactions())
        return sca_comment.PostedComment(
            status="posted", comment_id=1, comment_url=None, body_preview="preview"
        )

    monkeypatch.setattr(gate_api, "post_pr_comment", forge)
    monkeypatch.setattr(gate_api, "_resolve_comment_token", lambda _provider: "token")

    audit_isolation: list[str] = []

    def on_insert(conn: Any, cursor: Any, statement: str, *_: Any) -> None:
        if statement.lstrip().upper().startswith("INSERT INTO AUDIT_LOGS"):
            audit_isolation.append(str(conn.exec_driver_sql("SHOW transaction_isolation").scalar()))

    body = {"repo_full_name": "bomlens/portal", "pr_number": 7, "dry_run": False}
    headers = {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}
    event.listen(Engine, "after_cursor_execute", on_insert)
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://testserver",
        ) as client:
            response = await client.post(
                f"/v1/scans/{scan_id}/post-pr-comment", headers=headers, json=body
            )
    finally:
        event.remove(Engine, "after_cursor_execute", on_insert)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "posted"

    assert during_forge == [0]
    assert audit_isolation == ["read committed"]
    sync_session.rollback()
    audited = sync_session.execute(
        select(func.count())
        .select_from(AuditLog)
        .where(AuditLog.action == "sca_pr_comment.posted", AuditLog.target_id == str(scan_id))
    ).scalar_one()
    assert audited == 1


# ---------------------------------------------------------------------------
# The combined statement against the queries it replaced
# ---------------------------------------------------------------------------


def _legacy_open(verdict: Any) -> Any:
    return cast(verdict.c.status, String).notin_(policy_gate._CLOSED_FINDING_STATUSES)


async def _legacy_counts(
    session: AsyncSession, scan_id: uuid.UUID, *, epss_threshold: float | None, kev: bool
) -> policy_gate.VerdictCounts:
    """The gate's verdict reads as they were before unit 2b-13a: one
    statement per count, each over its own view. Copied, not imported."""
    v = policy_gate._gate_verdict
    vuln = VulnerabilityModel

    def base(verdict: Any, *cols: Any) -> Any:
        return (
            select(*cols)
            .select_from(VF)
            .join(verdict, verdict.c.vulnerability_finding_id == VF.id)
            .join(vuln, vuln.id == VF.vulnerability_id)
            .where(VF.scan_id == scan_id)
            .where(_legacy_open(verdict))
        )

    crit = (
        await session.execute(
            base(
                verdict := v(),
                func.count(),
                func.coalesce(func.sum(case((VF.reachable.is_(True), 1), else_=0)), 0),
                func.coalesce(func.sum(case((VF.reachable.isnot(None), 1), else_=0)), 0),
                func.coalesce(func.sum(case((VF.reachable.is_(False), 1), else_=0)), 0),
            ).where(cast(vuln.severity, String) == "critical")
        )
    ).one()
    epss = epss_open = epss_scored = 0
    if epss_threshold is not None:
        epss = int(
            (
                await session.execute(
                    base(v(), func.count()).where(vuln.epss_score >= epss_threshold)
                )
            ).scalar_one()
        )
        epss_open, epss_scored = (
            await session.execute(base(v(), func.count(), func.count(vuln.epss_score)))
        ).one()
    kev_count = kev_open = kev_reconciled = 0
    if kev:
        kev_count = int(
            (await session.execute(base(v(), func.count()).where(vuln.kev.is_(True)))).scalar_one()
        )
        synced = (
            await session.execute(select(KevSyncState.last_synced_at).limit(1))
        ).scalar_one_or_none()
        verdict = v()
        kev_open = int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(VF)
                    .join(verdict, verdict.c.vulnerability_finding_id == VF.id)
                    .where(VF.scan_id == scan_id)
                    .where(_legacy_open(verdict))
                )
            ).scalar_one()
        )
        if synced is not None:
            kev_reconciled = int(
                (
                    await session.execute(base(v(), func.count()).where(vuln.created_at <= synced))
                ).scalar_one()
            )
    return policy_gate.VerdictCounts(
        critical=int(crit[0]),
        critical_reachable=int(crit[1]),
        critical_analysed=int(crit[2]),
        critical_unreachable=int(crit[3]),
        epss_above=epss,
        epss_open=int(epss_open),
        epss_scored=int(epss_scored),
        kev_listed=kev_count,
        kev_open=kev_open,
        kev_reconciled=kev_reconciled,
    )


_AXES = [
    pytest.param({}, id="defaults"),
    pytest.param({"GATE_REACHABLE_CRITICAL_ONLY": "true"}, id="reachable_only"),
    pytest.param({"GATE_EPSS_THRESHOLD": "0.5"}, id="epss"),
    pytest.param({"GATE_EPSS_THRESHOLD": "0.95"}, id="epss_high_threshold"),
    pytest.param(
        {"GATE_EPSS_THRESHOLD": "0.5", "GATE_EPSS_ON_MISSING_DATA": "block"}, id="epss_block"
    ),
    pytest.param({"GATE_KEV_ENABLED": "true"}, id="kev"),
    pytest.param({"GATE_KEV_ENABLED": "true", "GATE_KEV_ON_MISSING_DATA": "block"}, id="kev_block"),
    pytest.param(
        {
            "GATE_EPSS_THRESHOLD": "0.5",
            "GATE_EPSS_ON_MISSING_DATA": "block",
            "GATE_KEV_ENABLED": "true",
            "GATE_KEV_ON_MISSING_DATA": "block",
            "GATE_REACHABLE_CRITICAL_ONLY": "true",
        },
        id="all",
    ),
]


@pytest.mark.parametrize("axes", _AXES)
@pytest.mark.parametrize("sync", ["never", "before", "after"])
@pytest.mark.parametrize("pair", ["before_cutover", "after_cutover"])
async def test_the_combined_read_answers_as_the_queries_it_replaced(
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    kev_sync: Callable[[datetime | None], None],
    axes: dict[str, str],
    sync: str,
    pair: str,
) -> None:
    started = datetime.now(tz=UTC)
    state = (before_cutover if pair == "before_cutover" else after_cutover)(world)
    # Three open criticals, one per reachability value (FALSE, TRUE, NULL),
    # and two non-critical rows with a value, so every reachability count
    # differs from the others and from its neighbours without the critical
    # filter. axios 5 and 6 stay open in both pair states.
    (critical,) = [k for k in state.rows if k[0] == world.cve(CRITICAL)]
    for key in (state.axios[5], state.axios[6]):
        world.set_vulnerability(key[0], severity="critical")
    reach = {
        critical: False,
        state.axios[5]: True,
        state.axios[6]: None,
        state.axios[8]: True,
        state.lodash[4]: False,
    }
    for key, reachable in reach.items():
        world.s.execute(sa.update(VF).where(VF.id == state.rows[key]).values(reachable=reachable))
    world.s.commit()
    # A score exactly at the 0.5 threshold: counted by ``>=``, not by ``>``.
    world.set_vulnerability(state.axios[7][0], epss_score=0.5)
    kev_sync(
        None
        if sync == "never"
        else started - timedelta(days=1)
        if sync == "before"
        else datetime.now(tz=UTC) + timedelta(minutes=1)
    )
    for name, value in axes.items():
        monkeypatch.setenv(name, value)

    new = await gate(db_factory, world.project.id, state.scan_id)
    async with db_factory() as session:
        threshold = policy_gate._resolve_epss_threshold()
        kev = policy_gate._resolve_axis_enabled("GATE_KEV_ENABLED")
        legacy_counts = await _legacy_counts(
            session, state.scan_id, epss_threshold=threshold, kev=kev
        )
        combined = await policy_gate._verdict_counts(
            session, state.scan_id, epss_threshold=threshold, kev=kev
        )

    async def legacy_reads(*_: Any, **__: Any) -> policy_gate.VerdictCounts:
        return legacy_counts

    monkeypatch.setattr(policy_gate, "_verdict_counts", legacy_reads)
    old = await gate(db_factory, world.project.id, state.scan_id)

    assert combined == legacy_counts
    assert new == old
    # The data reaches every axis the settings turn on.
    assert (
        legacy_counts.critical,
        legacy_counts.critical_reachable,
        legacy_counts.critical_analysed,
        legacy_counts.critical_unreachable,
    ) == (3, 1, 2, 1)
    if threshold is not None:
        assert legacy_counts.epss_open > legacy_counts.epss_scored > 0
        # The row at 0.5 is the one only ``>=`` counts at that threshold.
        assert legacy_counts.epss_above == (3 if threshold == 0.5 else 0)
    if kev:
        assert legacy_counts.kev_listed > 0
        assert legacy_counts.kev_reconciled == (legacy_counts.kev_open if sync == "after" else 0)
