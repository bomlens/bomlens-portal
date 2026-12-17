# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-10a: the cutover of a pair's SCA verdict to the finding layer.

On real PostgreSQL, with the snapshot rows of captured Trivy output persisted
through the real persist path and linked by it (``_sca_verdict_world``,
hardening rule 3). Every cutover runs in its own session
(``sync_session_scope``) and the result is read back on the world's
connection, so a cutover that did not commit fails (rule 6).

What this pins:

* the rules of plan 4.2, one finding each: the latest decided verdict wins,
  a missing ``analyzed_at`` ranks latest, the identity row's own person's
  verdict competes (and a stage 2a person's ``fixed`` without a verdict is
  filled), an automatic resolution is kept, a tracked row's lifecycle moves
  with the verdict, the assignment and ticket of the latest row win with
  their NULLs unless only the identity row holds one, the first detection and
  the SLA start, an oversized ``vex_origin``;
* the audit: one row per identity that changed or disagreed, with
  ``verdict_status`` for the history panel, and one summary row per pair;
* the pairs that are not cut over and why (no baseline scan, the workflow
  off), counted the way the metric and ``--check`` count them; an archived
  project is cut over as a system action;
* a dry run writes nothing and reports what a run writes; a second run does
  nothing; the script's exit codes;
* the sequence cutover, scan, rematch, verdict write, scan; a cutover against
  a held lock, a scan save waiting for a cutover; a person's ``fixed`` read
  on a pull request scan.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    AuditLog,
    Project,
    Scan,
    SecurityCheckJudgmentState,
    SecurityFinding,
    VulnerabilityFinding,
)
from services import sca_verdict_cutover as cutover
from services.security_check_ingest_service import acquire_judgment_lock
from services.vulnerability_matching import _build_inherited_triage
from services.vulnerability_service import (
    VulnerabilityConflict,
    get_vulnerability_detail,
    update_vulnerability_status,
)
from tests._db_required import migrate_to_head
from tests.integration._sca_verdict_world import (
    AXIOS,
    LODASH,
    MINIMIST,
    World,
    keys_of,
)

pytestmark = pytest.mark.integration

VF = VulnerabilityFinding
F = SecurityFinding
J = SecurityCheckJudgmentState

T0 = datetime(2026, 9, 1, 8, tzinfo=UTC)
T1 = datetime(2026, 10, 1, 8, tzinfo=UTC)
T2 = datetime(2026, 11, 1, 8, tzinfo=UTC)
T3 = datetime(2026, 12, 1, 8, tzinfo=UTC)
ASSIGNEE_TICKET = "https://tracker.example.com/browse/SEC-1"
CHECK_ERROR = "HTTP 401 from https://bob:s3cret@tracker.example.com/rest/api/2/issue/SEC-1"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


@pytest.fixture(autouse=True)
def _no_drop_hold(monkeypatch: pytest.MonkeyPatch) -> None:
    """The upgrades here take most of the recorded report out at once, which
    is a sudden drop; a pair whose every unit is held is not cut over (stage
    2b-12b, tested with the first resolution). These tests are about the
    move, so the drop hold is out of their way."""
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "100000")


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def session(db_factory: async_sessionmaker[Any]) -> AsyncIterator[AsyncSession]:
    async with db_factory() as s:
        yield s


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def run(world: World, **kwargs: Any) -> cutover.PairCutover:
    with sync_session_scope() as s:
        return cutover.cutover_pair(s, world.project.id, "sca", **kwargs)


def finding(world: World, fid: uuid.UUID) -> Any:
    world.s.expire_all()
    return world.s.execute(select(F).where(F.id == fid)).scalar_one()


def cutover_audits(world: World) -> list[AuditLog]:
    world.s.expire_all()
    return list(
        world.s.execute(
            select(AuditLog)
            .where(AuditLog.diff["reason"].astext == cutover.AUDIT_REASON)
            .where(AuditLog.diff["project_id"].astext == str(world.project.id))
            .order_by(AuditLog.created_at, AuditLog.id)
        ).scalars()
    )


def summary_audits(world: World) -> list[AuditLog]:
    world.s.expire_all()
    return list(
        world.s.execute(
            select(AuditLog).where(
                AuditLog.target_table == "security_check_judgment_states",
                AuditLog.target_id == f"{world.project.id}:sca",
                AuditLog.diff["reason"].astext == cutover.AUDIT_REASON,
            )
        ).scalars()
    )


def cutover_at(world: World) -> datetime | None:
    world.s.expire_all()
    return world.s.execute(
        select(J.sca_verdict_cutover_at).where(
            J.project_id == world.project.id, J.check_type == "sca"
        )
    ).scalar_one_or_none()


def set_metadata(world: World, scan_id: uuid.UUID, metadata: dict[str, Any]) -> None:
    world.s.execute(sa.update(Scan).where(Scan.id == scan_id).values(scan_metadata=metadata))
    world.s.commit()


def decide(world: World, vid: uuid.UUID, status: str, at: datetime | None, **extra: Any) -> None:
    world.set_snapshot(vid, status=status, analysis_state=status, analyzed_at=at, **extra)


class Two:
    """A baseline scan and a newer pull request scan of the captured report,
    every row linked by the persist path, the verdicts set per test.
    ``minimist`` is reported by the pull request scan only."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.base = world.scan(ref=None, created_at=datetime.now(tz=UTC) - timedelta(days=2))
        self.base_rows = world.persist(self.base, drop={MINIMIST})
        self.pr = world.scan(ref="feature/x", created_at=datetime.now(tz=UTC) - timedelta(days=1))
        self.pr_rows = world.persist(self.pr)
        # The persist path carried nothing (no verdict yet) and linked every
        # row; set each row's verdict by hand.
        self.axios = keys_of(self.pr_rows, AXIOS)
        self.lodash = keys_of(self.pr_rows, LODASH)
        self.minimist = keys_of(self.pr_rows, MINIMIST)
        world.s.expire_all()

    def upgrade(self, *packages: str) -> uuid.UUID:
        """A newer baseline scan once ``packages`` were upgraded: the base
        scan is no longer the current one, so a person's ``fixed`` on those
        packages stands through the first resolution (2b-10c)."""
        scan = self.world.scan(ref=None, created_at=datetime.now(tz=UTC))
        self.world.persist(scan, drop=set(packages))
        self.world.s.expire_all()
        return scan

    def fid(self, key: Any) -> uuid.UUID:
        fid = self.world.s.execute(
            select(VF.security_finding_id).where(VF.id == self.pr_rows[key])
        ).scalar_one()
        assert fid is not None
        return fid


# ---------------------------------------------------------------------------
# The rules of plan 4.2, one finding each
# ---------------------------------------------------------------------------


def test_the_rules_row_by_row(world: World) -> None:
    two = Two(world)
    a, lo, m = two.axios, two.lodash, two.minimist
    base, pr = two.base_rows, two.pr_rows

    # a0: the same verdict carried to both scans: no conflict.
    for rows in (base, pr):
        decide(world, rows[a[0]], "not_affected", T1, analysis_justification="code_not_reachable")
    # a1: two verdicts, the later analysed one wins; a conflict.
    decide(world, base[a[1]], "analyzing", T1)
    decide(world, pr[a[1]], "exploitable", T2, analysis_justification="Reached from the API.")
    # a2: a verdict with no analysed time ranks latest (the inheritance rule).
    decide(world, base[a[2]], "false_positive", None)
    decide(world, pr[a[2]], "not_affected", T3)
    # a3: the identity row's own (stage 2a) verdict is later than the
    # snapshot's, and disagrees with it: a conflict.
    decide(world, pr[a[3]], "analyzing", T1)
    world.set_finding(two.fid(a[3]), status="not_affected", analyzed_at=T3)
    # a4: a person's fixed through stage 2a, no verdict_status (2a hand-off).
    world.set_finding(two.fid(a[4]), status="fixed", resolved_at=T2, analyzed_at=T2)
    # a5: resolved automatically; the person's verdict does not undo it.
    world.set_finding(two.fid(a[5]), status="fixed", resolved_at=T2, resolution_context="general")
    decide(world, pr[a[5]], "not_affected", T1)
    # a6: tracked and open: the lifecycle takes the verdict.
    world.set_finding(two.fid(a[6]), status="new")
    decide(world, pr[a[6]], "not_affected", T1)
    # a7: tracked and open, a person's fixed: resolved now.
    world.set_finding(two.fid(a[7]), status="new")
    decide(world, pr[a[7]], "fixed", T1)
    # a8: decided on the old scan, left new on the newer one: the decision holds.
    decide(world, base[a[8]], "not_affected", T1)
    # a9: tracked, open, nobody decided: only its clock moves.
    world.set_finding(two.fid(a[9]), status="new")

    # lo0: assigned on the old scan, unassigned on the latest: unassigned.
    world.set_snapshot(base[lo[0]], assignee_user_id=world.member.id, ticket_key="SEC-0")
    # lo1: the latest row's assignment, date and ticket move together.
    world.set_snapshot(
        pr[lo[1]],
        assignee_user_id=world.member.id,
        due_on=date(2027, 1, 15),
        ticket_url=ASSIGNEE_TICKET,
        ticket_key="SEC-1",
        ticket_status="Open",
        ticket_resolved=False,
        ticket_checked_at=T2,
        ticket_check_error=CHECK_ERROR,
    )
    # lo2: only the identity row holds an assignment: kept.
    world.set_finding(two.fid(lo[2]), assignee_user_id=world.stranger.id, ticket_key="SEC-2")
    # lo3: both hold one: the snapshot's wins, a conflict.
    world.set_finding(two.fid(lo[3]), assignee_user_id=world.stranger.id)
    world.set_snapshot(pr[lo[3]], assignee_user_id=world.member.id)

    # First detection: the earliest of every linked row; the SLA starts at
    # the earliest baseline row; a pull-request-only finding has no start.
    world.set_snapshot(base[lo[4]], first_detected_at=T0)
    world.set_snapshot(pr[lo[4]], first_detected_at=T1)
    world.set_snapshot(pr[m[0]], first_detected_at=T1)

    outcome = run(world)
    assert outcome.outcome == "cut_over", outcome
    assert cutover_at(world) == outcome.cutover_at

    r = {k: finding(world, two.fid(k)) for k in (*a[:10], *lo[:5], m[0])}
    assert (r[a[0]].verdict_status, r[a[0]].analysis_justification) == (
        "not_affected",
        "code_not_reachable",
    )
    assert r[a[0]].analysis_state == "not_affected" and r[a[0]].analyzed_at == T1
    # Outside the workflow before the cutover; the baseline scan shows it, so
    # the first resolution (2b-10c) opens it with the person's verdict.
    assert r[a[0]].status == "not_affected"
    assert (r[a[1]].verdict_status, r[a[1]].analysis_justification) == (
        "exploitable",
        "Reached from the API.",
    )
    assert r[a[2]].verdict_status == "false_positive"
    assert r[a[3]].verdict_status == "not_affected" and r[a[3]].status == "not_affected"
    assert r[a[3]].analyzed_at == T3
    # a4, a5 and a7 are resolved by the move (their audit rows below), and
    # the baseline scan still shows them: the first resolution opens them
    # again (2b-10c, R10), a person's fixed cleared, no recurrence counted.
    assert (r[a[4]].verdict_status, r[a[4]].status, r[a[4]].resolved_at) == (None, "new", None)
    assert r[a[4]].reopened_count == 0
    assert r[a[5]].verdict_status == "not_affected"
    assert (r[a[5]].status, r[a[5]].resolved_at, r[a[5]].resolution_context) == (
        "not_affected",
        None,
        None,
    )
    assert r[a[6]].verdict_status == "not_affected" and r[a[6]].status == "not_affected"
    # The SLA of the cut-over pair was refreshed in the same transaction:
    # an open tracked row the baseline scan saw has its deadline (2b-09b).
    assert r[a[9]].sla_started_at is not None and r[a[9]].due_on is not None
    assert (r[a[7]].verdict_status, r[a[7]].status, r[a[7]].resolved_at) == (None, "new", None)
    assert r[a[8]].verdict_status == "not_affected"

    assert (r[lo[0]].assignee_user_id, r[lo[0]].ticket_key) == (None, None)
    assert r[lo[1]].assignee_user_id == world.member.id
    assert r[lo[1]].committed_due_on == date(2027, 1, 15)
    assert (r[lo[1]].ticket_url, r[lo[1]].ticket_key, r[lo[1]].ticket_status) == (
        ASSIGNEE_TICKET,
        "SEC-1",
        "Open",
    )
    assert r[lo[1]].ticket_resolved is False and r[lo[1]].ticket_checked_at == T2
    # The column keeps what the tracker said; the audit row never the credential.
    assert r[lo[1]].ticket_check_error == CHECK_ERROR
    assert (r[lo[2]].assignee_user_id, r[lo[2]].ticket_key) == (world.stranger.id, "SEC-2")
    assert r[lo[3]].assignee_user_id == world.member.id

    assert r[lo[4]].first_detected_at == T0 and r[lo[4]].sla_started_at == T0
    assert r[m[0]].first_detected_at == T1 and r[m[0]].sla_started_at is None
    # Nothing on the snapshot moved.
    world.s.expire_all()
    assert world.s.execute(select(VF.status).where(VF.id == pr[a[1]])).scalar_one() == (
        "exploitable"
    )

    # The counts and the audit.
    assert outcome.conflicts == 3  # a1, a2, a3
    assert outcome.ownership_conflicts == 1  # lo3
    audits: dict[str, dict[str, Any]] = {
        str(row.target_id): row.diff or {}
        for row in cutover_audits(world)
        if row.target_table == "security_findings"
    }
    a1 = audits[str(two.fid(a[1]))]
    assert a1["verdict_status"] == "exploitable" and a1["previous_verdict_status"] is None
    assert [loser["status"] for loser in a1["conflict"]["losers"]] == ["analyzing"]
    # A verdict with no analysed time outranks a later analysed one (the
    # inheritance's order, kept), and the loser is on record (N2).
    a2 = audits[str(two.fid(a[2]))]
    assert a2["verdict_status"] == "false_positive"
    assert [
        (x["status"], datetime.fromisoformat(x["analyzed_at"])) for x in a2["conflict"]["losers"]
    ] == [("not_affected", T3)]
    assert audits[str(two.fid(a[4]))]["verdict_status"] == "fixed"
    a7 = audits[str(two.fid(a[7]))]
    assert (a7["verdict_status"], a7["status"]) == ("fixed", "fixed")
    assert audits[str(two.fid(a[6]))]["status"] == "not_affected"
    assert "verdict_status" not in audits[str(two.fid(lo[3]))]
    assert audits[str(two.fid(lo[3]))]["ownership_previous"]["assignee_user_id"] == str(
        world.stranger.id
    )
    assert str(two.fid(a[5])) in audits and "status" not in audits[str(two.fid(a[5]))]
    lo1 = audits[str(two.fid(lo[1]))]["ownership"]
    assert lo1["ticket_check_error"] == (
        "HTTP 401 from https://***@tracker.example.com/rest/api/2/issue/SEC-1"
    )
    assert "s3cret" not in str(audits)
    # Every row of the cutover is a system action; the summary says who ran it.
    assert all(d.get("system_action") is True for d in audits.values())
    (summary,) = summary_audits(world)
    diff = summary.diff or {}
    assert diff["system_action"] is True and diff["invoked_by"] == "script"
    assert diff["event"] == "pair_cut_over"
    assert diff["verdicts_transferred"] == outcome.verdicts_transferred
    assert diff["conflicts"] == 3
    # a4 and a7: the persons' fixed the baseline scan still shows; a5: the
    # automatic resolution it still shows.
    assert (diff["fixed_reopened"], diff["first_resolution_reopened"]) == (2, 1)
    assert summary.actor_user_id is None


def test_the_winner_is_the_rescan_inheritance_winner(world: World) -> None:
    """The verdict rule is the inheritance's (``_build_inherited_triage``):
    over three scans with different analysed times, the identity gets the
    verdict a fourth scan would have inherited."""
    scans = [
        world.scan(ref=None, created_at=datetime.now(tz=UTC) - timedelta(days=d)) for d in (3, 2, 1)
    ]
    rows = [world.persist(s) for s in scans]
    keys = keys_of(rows[0], AXIOS)[:6]
    plan = [
        ("analyzing", T1, "exploitable", T2, "not_affected", None),
        ("not_affected", T3, "exploitable", T2, "analyzing", T1),
        ("false_positive", None, "exploitable", None, "not_affected", T1),
        ("not_affected", T1, "new", None, "new", None),
        ("exploitable", T2, "analyzing", T2, "new", None),
        ("new", None, "new", None, "suppressed", T0),
    ]
    for key, (s0, t0, s1, t1, s2, t2) in zip(keys, plan, strict=True):
        for scan_rows, status, at in ((rows[0], s0, t0), (rows[1], s1, t1), (rows[2], s2, t2)):
            decide(world, scan_rows[key], status, at)
    inherited = _build_inherited_triage(
        world.s, project_id=world.project.id, exclude_scan_id=uuid.uuid4()
    )
    world.s.commit()
    assert run(world).outcome == "cut_over"
    for key in keys:
        vid = rows[2][key]
        cv, vuln = world.s.execute(
            select(VF.component_version_id, VF.vulnerability_id).where(VF.id == vid)
        ).one()
        fid = world.s.execute(select(VF.security_finding_id).where(VF.id == vid)).scalar_one()
        assert finding(world, fid).verdict_status == inherited[(cv, vuln)]["status"], key


def test_an_oversized_vex_origin_is_kept_within_the_identity_row(world: World) -> None:
    scan = world.scan(ref=None)
    rows = world.persist(scan)
    key = keys_of(rows, AXIOS)[0]
    big = {
        "format": "openvex",
        "document_id": "https://vex.example.com/" + "a" * 5000,
        "author": "Security <security@example.com>",
        "vex_status": "not_affected",
        "extra": "x" * 3000,
    }
    decide(world, rows[key], "not_affected", T1, vex_origin=big, analysis_source="vex_import")
    assert run(world).outcome == "cut_over"
    fid = world.s.execute(select(VF.security_finding_id).where(VF.id == rows[key])).scalar_one()
    origin = finding(world, fid).vex_origin
    assert origin["truncated"] is True and "extra" not in origin
    assert origin["format"] == "openvex" and origin["vex_status"] == "not_affected"
    assert len(origin["document_id"].encode()) == 256
    stored = world.s.execute(
        sa.text("SELECT octet_length(vex_origin::text) FROM security_findings WHERE id = :i"),
        {"i": fid},
    ).scalar_one()
    assert stored <= cutover.VEX_ORIGIN_MAX_BYTES


def test_a_small_vex_origin_is_moved_as_it_is(world: World) -> None:
    assert cutover.bounded_vex_origin({"format": "csaf"}) == {"format": "csaf"}
    assert cutover.bounded_vex_origin(None) is None
    assert cutover.bounded_vex_origin(["not", "an", "object"]) == {"truncated": True}


# ---------------------------------------------------------------------------
# Which pairs are cut over
# ---------------------------------------------------------------------------


def _states(world: World) -> dict[str, int]:
    with sync_session_scope() as s:
        return cutover.count_states(cutover.pair_states(s, [world.project.id]))


def test_a_pair_without_a_baseline_scan_is_left_with_its_reason(world: World) -> None:
    scan = world.scan(ref="feature/x")
    rows = world.persist(scan)
    decide(world, rows[keys_of(rows, AXIOS)[0]], "not_affected", T1)
    assert _states(world)["no_baseline_scan"] == 1
    outcome = run(world)
    assert (outcome.outcome, outcome.reason) == ("skipped", "no_baseline_scan")
    summary = cutover.run_cutover(project_ids=[world.project.id])
    assert summary.skipped == {"no_baseline_scan": 1} and summary.pairs_cut_over == 0
    assert cutover_at(world) is None and cutover_audits(world) == []
    # A tag named like the main line is no baseline scan either.
    tagged = world.scan(ref="main")
    set_metadata(world, tagged, {"ref": "refs/tags/main"})
    world.persist(tagged)
    assert run(world).reason == "no_baseline_scan"
    # Naming the branch the scans requested as the default branch makes the
    # first scan one.
    set_metadata(world, scan, {"ref": "feature/x"})
    world.s.execute(
        sa.update(Project).where(Project.id == world.project.id).values(default_branch="feature/x")
    )
    world.s.commit()
    assert _states(world)["pending"] == 1
    assert run(world).outcome == "cut_over"
    assert _states(world)["cut_over"] == 1


def test_the_workflow_off_leaves_every_pair(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    scan = world.scan(ref=None)
    world.persist(scan)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    assert _states(world)["states_disabled"] == 1
    assert run(world).reason == "states_disabled"
    summary = cutover.run_cutover(project_ids=[world.project.id])
    assert summary.skipped == {"states_disabled": 1}
    assert cutover_at(world) is None
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    assert _states(world)["pending"] == 1


def test_an_archived_project_is_cut_over_as_a_system_action(world: World) -> None:
    scan = world.scan(ref=None)
    rows = world.persist(scan)
    decide(world, rows[keys_of(rows, AXIOS)[0]], "not_affected", T1)
    world.s.execute(
        sa.update(Project).where(Project.id == world.project.id).values(archived_at=func.now())
    )
    world.s.commit()
    outcome = run(world)
    assert outcome.outcome == "cut_over" and outcome.archived
    assert outcome.verdicts_transferred == 1
    audits = cutover_audits(world)
    assert audits and all((row.diff or {}).get("system_action") is True for row in audits)
    assert all(row.actor_user_id is None for row in audits)


def test_unlinked_rows_are_linked_by_the_cutover(world: World) -> None:
    scan = world.scan(ref=None)
    rows = world.persist(scan)
    key = keys_of(rows, AXIOS)[0]
    decide(world, rows[key], "not_affected", T1)
    world.s.execute(sa.update(VF).where(VF.scan_id == scan).values(security_finding_id=None))
    world.s.commit()
    assert _states(world)["unlinked_rows"] == 1
    outcome = run(world)
    assert outcome.outcome == "cut_over" and outcome.scans_linked == 1
    assert outcome.rows_linked == len(rows)
    world.s.expire_all()
    fid = world.s.execute(select(VF.security_finding_id).where(VF.id == rows[key])).scalar_one()
    assert fid is not None and finding(world, fid).verdict_status == "not_affected"


def test_too_many_scans_with_unlinked_rows_leave_the_pair(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = world.scan(ref=None)
    rows = world.persist(scan)
    world.s.execute(sa.update(VF).where(VF.scan_id == scan).values(security_finding_id=None))
    world.s.commit()
    monkeypatch.setattr(cutover, "LINK_SCAN_CAP", 0)
    outcome = run(world)
    assert (outcome.outcome, outcome.reason) == ("skipped", "unlinked_rows")
    assert cutover_at(world) is None
    world.s.expire_all()
    assert (
        world.s.execute(
            select(func.count())
            .select_from(VF)
            .where(VF.scan_id == scan, VF.security_finding_id.is_not(None))
        ).scalar_one()
        == 0
    ), "a refused cutover keeps nothing it did"
    assert len(rows) > 0


def test_a_pair_over_its_time_budget_is_left_whole(world: World) -> None:
    scan = world.scan(ref=None)
    rows = world.persist(scan)
    decide(world, rows[keys_of(rows, AXIOS)[0]], "not_affected", T1)
    ticks = iter(range(0, 10_000, 100))
    outcome = run(world, budget_seconds=150, clock=lambda: float(next(ticks)))
    assert (outcome.outcome, outcome.reason) == ("skipped", "time_budget")
    assert cutover_at(world) is None and cutover_audits(world) == []


# ---------------------------------------------------------------------------
# Dry run, second run, the script
# ---------------------------------------------------------------------------


def _pair_snapshot(world: World) -> tuple[Any, ...]:
    world.s.expire_all()
    findings = world.s.execute(
        sa.text(
            "SELECT id, verdict_status, status, assignee_user_id, first_detected_at, "
            "sla_started_at, updated_at, verdict_changed_at FROM security_findings "
            "WHERE project_id = :p ORDER BY id"
        ),
        {"p": world.project.id},
    ).all()
    audits = world.s.execute(select(func.count()).select_from(AuditLog)).scalar_one()
    states = world.s.execute(
        select(J.sca_verdict_cutover_at).where(J.project_id == world.project.id)
    ).all()
    return (tuple(findings), audits, tuple(states))


def test_a_dry_run_writes_nothing_and_counts_what_a_run_writes(world: World) -> None:
    two = Two(world)
    decide(world, two.base_rows[two.axios[0]], "analyzing", T1)
    decide(world, two.pr_rows[two.axios[0]], "not_affected", T2)
    decide(world, two.base_rows[two.axios[1]], "fixed", T1)
    before = _pair_snapshot(world)
    preview = run(world, dry_run=True)
    assert preview.outcome == "cut_over" and preview.dry_run
    assert _pair_snapshot(world) == before
    real = run(world)
    for name in ("verdicts_transferred", "conflicts", "identities"):
        assert getattr(preview, name) == getattr(real, name), name
    assert preview.first_resolution.counts() == real.first_resolution.counts()
    assert preview.audit_rows == real.audit_rows
    assert real.first_resolution.fixed_reopened == 1  # the baseline scan still has axios 1


def test_a_second_run_changes_nothing(world: World) -> None:
    two = Two(world)
    decide(world, two.pr_rows[two.axios[0]], "not_affected", T1)
    first = run(world)
    assert first.outcome == "cut_over"
    before = _pair_snapshot(world)
    second = run(world)
    assert second.outcome == "already" and second.cutover_at == first.cutover_at
    assert _pair_snapshot(world) == before
    summary = cutover.run_cutover(project_ids=[world.project.id])
    assert summary.pairs_cut_over == 0 and summary.pairs_already == 0
    assert _pair_snapshot(world) == before


def test_the_script_moves_checks_and_previews(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    two = Two(world)
    decide(world, two.pr_rows[two.axios[0]], "not_affected", T1)
    project = str(world.project.id)
    assert main(["--check", "--project", project]) == 1
    out = capsys.readouterr().out
    assert "pairs_left: 1" in out and "reason=pending" in out
    assert main(["--dry-run", "--project", project]) == 0
    out = capsys.readouterr().out
    assert "verdicts_transferred: 1" in out
    # The preview shows the first resolution: every finding the baseline
    # scan shows opens (axios and lodash; minimist only the pull request saw).
    assert "first_resolution_opened: 32" in out
    assert cutover_at(world) is None
    # A run needs no flag since the first resolution ships with it (2b-10c).
    assert main(["--project", project]) == 0
    out = capsys.readouterr().out
    assert "pairs_cut_over: 1" in out and "first_resolution_opened: 32" in out
    # Committed: read on another connection.
    assert cutover_at(world) is not None
    assert finding(world, two.fid(two.axios[0])).verdict_status == "not_affected"
    assert main(["--check", "--project", project]) == 0
    assert "pairs_left: 0" in capsys.readouterr().out


def test_the_script_check_reports_a_pair_without_a_baseline_scan(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    world.persist(world.scan(ref="feature/x"))
    project = str(world.project.id)
    assert main(["--project", project]) == 1
    out = capsys.readouterr().out
    assert "pairs_left_no_baseline_scan: 1" in out and "reason=no_baseline_scan" in out
    with pytest.raises(SystemExit) as usage:
        main(["--check", "--dry-run"])
    assert usage.value.code == 2


# ---------------------------------------------------------------------------
# The sequence a finding lives through, and the others on the pair
# ---------------------------------------------------------------------------


async def test_cutover_scan_rematch_verdict_write_scan(world: World, session: AsyncSession) -> None:
    first = world.scan(ref=None, created_at=datetime.now(tz=UTC) - timedelta(days=1))
    rows = world.persist(first)
    key = keys_of(rows, AXIOS)[0]
    decide(world, rows[key], "not_affected", T1, analysis_justification="code_not_reachable")
    world.set_snapshot(rows[key], first_detected_at=T0, assignee_user_id=world.member.id)
    assert run(world).outcome == "cut_over"
    fid = world.s.execute(select(VF.security_finding_id).where(VF.id == rows[key])).scalar_one()

    # A scan after the cutover: its rows carry nothing, every row is linked,
    # and they read the identity's verdict.
    second = world.scan(ref=None)
    rows2 = world.persist(second)
    world.s.expire_all()
    new_row = world.s.execute(select(VF).where(VF.id == rows2[key])).scalar_one()
    assert (new_row.status, new_row.analysis_state, new_row.first_detected_at) == (
        "new",
        None,
        None,
    )
    assert new_row.assignee_user_id is None and new_row.security_finding_id == fid
    detail = await get_vulnerability_detail(session, finding_id=rows2[key], actor=world.actor)
    assert detail["status"] == "not_affected"

    # The rematch of that scan: kept rows keep their columns at the defaults.
    world.persist(second, drop={MINIMIST})
    world.s.expire_all()
    assert world.s.execute(select(VF.status).where(VF.id == rows2[key])).scalar_one() == "new"
    assert (
        world.s.execute(
            select(func.count())
            .select_from(VF)
            .where(VF.scan_id == second, VF.security_finding_id.is_(None))
        ).scalar_one()
        == 0
    )

    # A person's write lands on the identity row; no snapshot row moves.
    await update_vulnerability_status(
        session, finding_id=rows2[key], actor=world.actor, target_status="analyzing"
    )
    assert finding(world, fid).verdict_status == "analyzing"
    world.s.expire_all()
    assert set(
        world.s.execute(select(VF.status).where(VF.id.in_([rows[key], rows2[key]]))).scalars()
    ) == {"not_affected", "new"}

    # And the next scan reads it; the history runs from the cutover.
    third = world.scan(ref=None)
    rows3 = world.persist(third)
    detail = await get_vulnerability_detail(session, finding_id=rows3[key], actor=world.actor)
    assert detail["status"] == "analyzing"
    history = [h["new_status"] for h in detail["status_history"]]
    assert history == ["new", "not_affected", "analyzing"]


def _tokens(world: World) -> dict[uuid.UUID, datetime]:
    world.s.expire_all()
    return dict(
        world.s.execute(
            select(F.id, F.verdict_changed_at).where(F.project_id == world.project.id)
        ).all()  # type: ignore[arg-type]
    )


async def test_the_cutover_gives_every_identity_a_new_token(
    world: World, session: AsyncSession
) -> None:
    """Unit 2b-10e: the ``If-Match`` token moves from the snapshot row's
    ``updated_at`` to the identity row's ``verdict_changed_at``. The save
    made both rows in one transaction, so both hold the same ``now()``: a
    drawer opened before the cutover would match the identity row's token
    unless the cutover moved it, on a row whose columns it changes and on
    one whose person's columns it leaves alone alike."""
    scan_id = world.scan(ref=None)
    rows = world.persist(scan_id)
    decided, untouched = keys_of(rows, AXIOS)[:2]
    decide(world, rows[decided], "analyzing", T1)
    held = {
        key: (await get_vulnerability_detail(session, finding_id=rows[key], actor=world.actor))[
            "updated_at"
        ]
        for key in (decided, untouched)
    }
    fid = world.s.execute(
        select(VF.security_finding_id).where(VF.id == rows[untouched])
    ).scalar_one()
    assert fid is not None
    before = _tokens(world)
    # The collision the renewal is for.
    assert before[fid] == held[untouched]

    outcome = run(world)
    assert outcome.outcome == "cut_over"
    # No person's verdict or ownership of it moved (its clock columns did).
    untouched_row = finding(world, fid)
    assert (untouched_row.verdict_status, untouched_row.assignee_user_id) == (None, None)
    after = _tokens(world)
    assert set(after) == set(before)
    assert all(after[f] > before[f] for f in before)

    for key in (decided, untouched):
        with pytest.raises(VulnerabilityConflict):
            await update_vulnerability_status(
                session,
                finding_id=rows[key],
                actor=world.actor,
                target_status="analyzing" if key == untouched else "exploitable",
                justification="A reviewer can follow this reasoning.",
                if_match=held[key],
            )
        await session.rollback()
    fresh = await get_vulnerability_detail(session, finding_id=rows[untouched], actor=world.actor)
    assert fresh["updated_at"] == after[fid]
    await update_vulnerability_status(
        session,
        finding_id=rows[untouched],
        actor=world.actor,
        target_status="analyzing",
        if_match=fresh["updated_at"],
    )
    assert finding(world, fid).verdict_status == "analyzing"


def test_a_cutover_waits_for_a_write_holding_the_lock_and_moves_it(world: World) -> None:
    scan = world.scan(ref=None)
    rows = world.persist(scan)
    key = keys_of(rows, AXIOS)[0]
    with sync_session_scope() as holder:
        # A verdict write of the pair in progress: lock, then the row.
        acquire_judgment_lock(holder, world.project.id, "sca")
        holder.execute(
            sa.update(VF)
            .where(VF.id == rows[key])
            .values(status="not_affected", analysis_state="not_affected", analyzed_at=T2)
        )
        with pytest.raises(cutover.CutoverBusy):
            run(world)
        holder.commit()
    assert cutover_at(world) is None
    outcome = run(world)
    assert outcome.outcome == "cut_over"
    fid = world.s.execute(select(VF.security_finding_id).where(VF.id == rows[key])).scalar_one()
    assert finding(world, fid).verdict_status == "not_affected"


def test_a_busy_pair_is_counted_and_left_for_the_next_pass(world: World) -> None:
    world.persist(world.scan(ref=None))
    with sync_session_scope() as holder:
        acquire_judgment_lock(holder, world.project.id, "sca")
        summary = cutover.run_cutover(project_ids=[world.project.id])
        holder.rollback()
    assert summary.pairs_busy == 1 and cutover_at(world) is None
    assert cutover.run_cutover(project_ids=[world.project.id]).pairs_cut_over == 1


def test_a_scan_save_waiting_for_the_cutover_carries_nothing(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services.vulnerability_matching import persist_trivy_findings

    first = world.scan(ref=None, created_at=datetime.now(tz=UTC) - timedelta(days=1))
    rows = world.persist(first)
    key = keys_of(rows, AXIOS)[0]
    decide(world, rows[key], "not_affected", T1)
    world.set_snapshot(rows[key], assignee_user_id=world.member.id, first_detected_at=T0)
    # The second scan's components, and no findings yet: the save below
    # inserts every row of it. A branch scan: a baseline scan that shows
    # nothing when the cutover reads it would hold its unit, and a pair whose
    # every unit is held is not cut over (2b-12b).
    second = world.scan(ref="feature/x")
    world.persist(second)
    world.s.execute(sa.delete(VF).where(VF.scan_id == second))
    world.s.commit()

    locked = threading.Event()
    go = threading.Event()
    real = cutover._link_unlinked

    def held(*args: Any, **kwargs: Any) -> None:
        locked.set()
        assert go.wait(30)
        real(*args, **kwargs)

    monkeypatch.setattr(cutover, "_link_unlinked", held)
    bind = world.s.get_bind()
    errors: list[BaseException] = []
    outcomes: list[Any] = []

    def do_cutover() -> None:
        try:
            outcomes.append(run(world))
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    def do_save() -> None:
        with Session(bind=bind) as other:
            try:
                persist_trivy_findings(other, scan_uuid=second, trivy_report=world.report)
                other.commit()
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

    mover = threading.Thread(target=do_cutover)
    mover.start()
    assert locked.wait(30)
    saver = threading.Thread(target=do_save)
    saver.start()
    saver.join(1.0)
    assert saver.is_alive(), "the save waits for the cutover's lock"
    go.set()
    mover.join(60)
    saver.join(60)
    assert errors == [] and outcomes[0].outcome == "cut_over"
    world.s.expire_all()
    saved = world.s.execute(select(VF).where(VF.scan_id == second)).scalars().all()
    assert saved and all(row.security_finding_id is not None for row in saved)
    assert all(row.status == "new" and row.first_detected_at is None for row in saved)
    assert all(row.assignee_user_id is None and row.analyzed_at is None for row in saved)


async def test_a_persons_fixed_reads_open_on_a_pull_request_scan(
    world: World, session: AsyncSession
) -> None:
    """2b-06 hand-off: in ``scan_pinned`` a person's ``fixed`` holds for the
    baseline scans and reads ``new`` on a scan that is not one."""
    from services import sca_verdict

    two = Two(world)
    key = two.axios[0]
    decide(world, two.base_rows[key], "fixed", T1)
    decide(world, two.pr_rows[key], "fixed", T1)
    two.upgrade(AXIOS)
    assert run(world).outcome == "cut_over"
    view = sca_verdict.verdict_view("scan_pinned")
    pinned: dict[Any, Any] = dict(
        world.s.execute(
            select(view.c.vulnerability_finding_id, view.c.status).where(
                view.c.vulnerability_finding_id.in_([two.base_rows[key], two.pr_rows[key]])
            )
        ).all()
    )
    assert pinned == {two.base_rows[key]: "fixed", two.pr_rows[key]: "new"}
    current = sca_verdict.verdict_view("current")
    now: dict[Any, Any] = dict(
        world.s.execute(
            select(current.c.vulnerability_finding_id, current.c.status).where(
                current.c.vulnerability_finding_id == two.pr_rows[key]
            )
        ).all()
    )
    assert now == {two.pr_rows[key]: "fixed"}


# ---------------------------------------------------------------------------
# The project API and the admin status
# ---------------------------------------------------------------------------


@pytest.fixture
async def client() -> AsyncIterator[Any]:
    from httpx import ASGITransport, AsyncClient

    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _bearer(user: Any, *, super_admin: bool = False) -> dict[str, str]:
    from core.security import create_access_token

    token = create_access_token(subject=str(user.id), role="super_admin" if super_admin else None)
    return {"Authorization": f"Bearer {token}"}


def _super_admin(world: World) -> Any:
    from models import User

    admin = User(
        email=f"root-{uuid.uuid4().hex[:8]}@example.com",
        hashed_password="x",
        full_name="Root",
        is_superuser=True,
    )
    world.s.add(admin)
    world.s.commit()
    return admin


async def test_the_project_says_when_its_default_branch_needs_setting(
    world: World, client: Any
) -> None:
    world.persist(world.scan(ref="feature/x"))
    url = f"/v1/projects/{world.project.id}"
    response = await client.get(url, headers=_bearer(world.member))
    assert response.status_code == 200, response.text
    assert response.json()["verdict_cutover"] == [
        {"check_type": "sca", "state": "no_baseline_scan", "needs_default_branch": True}
    ]
    # Another group's member does not learn anything new: the project hides.
    hidden = await client.get(url, headers=_bearer(world.stranger))
    assert hidden.status_code in (403, 404)
    assert "verdict_cutover" not in hidden.text

    world.persist(world.scan(ref=None))
    assert run(world).outcome == "cut_over"
    response = await client.get(url, headers=_bearer(world.member))
    assert response.json()["verdict_cutover"] == [
        {"check_type": "sca", "state": "cut_over", "needs_default_branch": False}
    ]
    listed = await client.get("/v1/projects", headers=_bearer(world.member))
    assert all(item["verdict_cutover"] is None for item in listed.json()["items"])


async def test_the_admin_status_counts_pairs_and_lists_default_branches(
    world: World, client: Any
) -> None:
    world.persist(world.scan(ref="feature/x"))
    url = "/v1/admin/sca-verdict-cutover"
    assert (await client.get(url)).status_code == 401
    assert (await client.get(url, headers=_bearer(world.member))).status_code == 404
    admin = _super_admin(world)
    response = await client.get(url, headers=_bearer(admin, super_admin=True))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["states_enabled"] is True
    assert set(body["pairs"]) == set(cutover.PAIR_STATES)
    with sync_session_scope() as s:
        counts = cutover.count_states(cutover.pair_states(s))
    assert body["pairs"] == counts
    assert body["default_branch_needed_total"] == (
        counts["no_baseline_scan"] + counts["stale_baseline_scan"]
    )
    mine = [i for i in body["default_branch_needed"] if i["project_id"] == str(world.project.id)]
    if body["default_branch_needed_total"] <= cutover.DEFAULT_BRANCH_LISTED:
        assert mine == [
            {
                "project_id": str(world.project.id),
                "project_name": world.project.name,
                "team_id": str(world.group.id),
                "check_type": "sca",
                "default_branch": None,
                "state": "no_baseline_scan",
            }
        ]
    # Not armed on a fresh database (the arming tests arm it and say so).
    assert body["armed"] is (body["arming"] is not None)


async def test_the_metric_counts_the_pairs_by_state(world: World, session: AsyncSession) -> None:
    from services.metrics_service import render_metrics

    world.persist(world.scan(ref="feature/x"))
    document = await render_metrics(session)
    with sync_session_scope() as s:
        counts = cutover.count_states(cutover.pair_states(s))
    lines = {
        line.split(" ")[0]: float(line.split(" ")[1])
        for line in document.splitlines()
        if line.startswith("bomlens_portal_sca_verdict_pairs{")
    }
    assert lines == {
        f'bomlens_portal_sca_verdict_pairs{{state="{state}"}}': float(count)
        for state, count in counts.items()
    }
    assert counts["no_baseline_scan"] >= 1


# ---------------------------------------------------------------------------
# A large pair: statements and the time the lock is held
# ---------------------------------------------------------------------------

#: Component versions times advisories: 10,000 snapshot rows.
LARGE_VERSIONS = 2000
LARGE_ADVISORIES = 5


def _large_scan(world: World, scan_id: uuid.UUID) -> int:
    """10,000 snapshot rows in one scan, with catalogue rows of their own,
    linked through the real link path; three in ten decided, one in ten
    assigned."""
    from services.sca_identity_link import link_scan_findings

    tag = world.suffix.lower()
    world.s.execute(
        sa.text(
            "INSERT INTO components (purl, package_type, name) "
            "SELECT 'pkg:npm/large-' || :t || '-' || g, 'npm', 'large-' || :t || '-' || g "
            "FROM generate_series(1, :n) g"
        ),
        {"t": tag, "n": LARGE_VERSIONS},
    )
    world.s.execute(
        sa.text(
            "INSERT INTO component_versions (component_id, version, purl_with_version) "
            "SELECT id, '1.0.' || split_part(name, '-', 3), "
            "purl || '@1.0.' || split_part(name, '-', 3) "
            "FROM components WHERE name LIKE 'large-' || :t || '-%'"
        ),
        {"t": tag},
    )
    world.s.execute(
        sa.text(
            "INSERT INTO vulnerabilities (external_id, source, severity) "
            "SELECT 'CVE-2099-' || :t || '-' || g, 'NVD', 'high' FROM generate_series(1, :n) g"
        ),
        {"t": tag, "n": LARGE_ADVISORIES},
    )
    world.s.execute(
        sa.text(
            "INSERT INTO vulnerability_findings (scan_id, component_version_id, vulnerability_id, "
            "status, first_detected_at) "
            "SELECT :s, cv.id, v.id, 'new', now() - interval '30 days' "
            "FROM component_versions cv JOIN components c ON c.id = cv.component_id "
            "CROSS JOIN vulnerabilities v "
            "WHERE c.name LIKE 'large-' || :t || '-%' "
            "AND v.external_id LIKE 'CVE-2099-' || :t || '-%'"
        ),
        {"s": scan_id, "t": tag},
    )
    world.s.commit()
    link_scan_findings(world.s, scan_uuid=scan_id)
    world.s.commit()
    world.s.execute(
        sa.text(
            "UPDATE vulnerability_findings SET status = 'not_affected', "
            "analysis_state = 'not_affected', analyzed_at = now() "
            "WHERE scan_id = :s AND abs(hashtext(id::text)) % 10 < 3"
        ),
        {"s": scan_id},
    )
    world.s.execute(
        sa.text(
            "UPDATE vulnerability_findings SET assignee_user_id = :u "
            "WHERE scan_id = :s AND abs(hashtext(id::text)) % 10 = 9"
        ),
        {"s": scan_id, "u": world.member.id},
    )
    world.s.commit()
    return int(
        world.s.execute(
            select(func.count()).select_from(VF).where(VF.scan_id == scan_id)
        ).scalar_one()
    )


def test_a_large_pair_takes_a_bounded_number_of_statements(world: World) -> None:
    import time

    from tests.integration._sca_verdict_world import StatementCounter

    scan_id = world.scan(ref=None)
    rows = _large_scan(world, scan_id)
    assert rows == LARGE_VERSIONS * LARGE_ADVISORIES
    decided = world.s.execute(
        select(func.count()).select_from(VF).where(VF.scan_id == scan_id, VF.status != "new")
    ).scalar_one()
    engine = world.s.get_bind()
    counter = StatementCounter()
    with counter.watching(engine), Session(bind=engine) as s:
        started = time.monotonic()
        outcome = cutover.cutover_pair(s, world.project.id, "sca")
        held = time.monotonic() - started
    assert outcome.outcome == "cut_over"
    assert outcome.identities == rows and outcome.verdicts_transferred == decided
    batches = -(-rows // cutover.BATCH_SIZE)
    # Fixed statements (lock, state, reads, the cutover time, exceptions and
    # the SLA, the preview) plus the batched writes: the update and the
    # audit insert per thousand rows. Nothing per row. Unit 2b-11: the
    # exception recomputation of a portal-judged pair reads its candidates
    # now (the rows the portal judges take exceptions), a fixed few more.
    assert counter.count <= 64 + 2 * batches, counter.count
    assert held < cutover.PAIR_SECONDS
    print(f"\nlarge pair: {rows} rows, {counter.count} statements, lock held {held:.2f}s")
    world.s.expire_all()
    moved = world.s.execute(
        select(func.count())
        .select_from(F)
        .where(F.project_id == world.project.id, F.verdict_status == "not_affected")
    ).scalar_one()
    assert moved == decided


# ---------------------------------------------------------------------------
# The recompute's relink of a cut-over pair is bounded (2b-03 hand-off)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bound", ["scans", "seconds"])
def test_a_cut_over_pairs_relink_is_bounded(
    world: World, monkeypatch: pytest.MonkeyPatch, bound: str
) -> None:
    from services import sca_identity_backfill as backfill

    scan = world.scan(ref=None)
    rows = world.persist(scan)
    assert run(world).outcome == "cut_over"
    # A cut-over pair is never left under package rule 1.
    assert not backfill.pair_pending(world.s, world.project.id, "sca")
    key = keys_of(rows, AXIOS)[0]
    cv, vuln, fid = world.s.execute(
        select(VF.component_version_id, VF.vulnerability_id, VF.security_finding_id).where(
            VF.id == rows[key]
        )
    ).one()
    # A row whose identity has no row yet: its scan would be linked again
    # under the lock.
    links = {fid: [(scan, cv, vuln, "f" * 64)]}
    if bound == "scans":
        monkeypatch.setattr(backfill, "CUT_OVER_RELINK_SCAN_CAP", 0)
    else:
        monkeypatch.setattr(backfill, "CUT_OVER_RELINK_SECONDS", -1.0)
    with pytest.raises(backfill.CutOverRelinkTooLarge):
        backfill._relink(
            world.s,
            project_id=world.project.id,
            check_type="sca",
            rows=[],
            merged_into={},
            links=links,
            result=backfill.PairRecompute(),
            link_scans_here=False,
        )
    world.s.rollback()


def test_a_pair_under_package_rule_1_is_recomputed_first(world: World) -> None:
    """The cutover moves a pair still under package rule 1 to rule 2 in its
    own transaction, so no cut-over pair is ever pending (the recompute's
    uncapped relink of a cut-over pair is then never reached)."""
    from services import sca_identity_backfill as backfill

    scan = world.scan(ref=None)
    rows = world.persist(scan)
    decide(world, rows[keys_of(rows, AXIOS)[0]], "not_affected", T1)
    world.s.execute(
        sa.update(F).where(F.project_id == world.project.id).values(fingerprint_version=1)
    )
    world.s.commit()
    assert backfill.pair_pending(world.s, world.project.id, "sca")
    outcome = run(world)
    assert outcome.outcome == "cut_over" and outcome.recomputed
    assert outcome.verdicts_transferred == 1
    world.s.expire_all()
    assert not backfill.pair_pending(world.s, world.project.id, "sca")


# ---------------------------------------------------------------------------
# Security review of 2b-10a
# ---------------------------------------------------------------------------


def test_the_time_budget_is_checked_between_the_scans_it_links(world: World) -> None:
    """N1: the budget is checked before each scan the cutover links, so a
    pair with many unlinked scans stops at the scan that ran over."""
    for _ in range(3):
        scan = world.scan(ref=None)
        world.persist(scan)
        world.s.execute(sa.update(VF).where(VF.scan_id == scan).values(security_finding_id=None))
    world.s.commit()
    ticks = iter(range(10_000))
    # 0 start, 1 before the recompute, 2 after it, 3 and 4 before scans 1, 2.
    outcome = run(world, budget_seconds=3.5, clock=lambda: float(next(ticks)))
    assert (outcome.outcome, outcome.reason) == ("skipped", "time_budget")
    assert outcome.scans_linked == 1


def test_the_time_budget_is_checked_before_the_recompute(world: World) -> None:
    world.persist(world.scan(ref=None))
    world.s.execute(
        sa.update(F).where(F.project_id == world.project.id).values(fingerprint_version=1)
    )
    world.s.commit()
    ticks = iter(range(10_000))
    outcome = run(world, budget_seconds=0.5, clock=lambda: float(next(ticks)))
    assert (outcome.reason, outcome.recomputed) == ("time_budget", False)


def test_every_lock_after_the_judgment_lock_is_bounded(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N1: a row another transaction holds (here the project row, which the
    cutover reads FOR SHARE) leaves the pair busy instead of hanging."""
    world.persist(world.scan(ref=None))
    monkeypatch.setattr(cutover, "ROW_LOCK_TIMEOUT_SECONDS", 1)
    with sync_session_scope() as holder:
        holder.execute(select(Project.id).where(Project.id == world.project.id).with_for_update())
        import time

        started = time.monotonic()
        with pytest.raises(cutover.CutoverBusy):
            run(world)
        assert time.monotonic() - started < 10
        holder.rollback()
    assert run(world).outcome == "cut_over"


def test_a_dry_run_waits_for_a_row_lock_as_briefly_as_for_the_pair_lock(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N6: a preview gives up on a held row after LOCK_TIMEOUT_SECONDS, not
    after the run's longer row wait (raised here so the two differ)."""
    import time

    world.persist(world.scan(ref=None))
    monkeypatch.setattr(cutover, "ROW_LOCK_TIMEOUT_SECONDS", 30)
    with sync_session_scope() as holder:
        holder.execute(select(Project.id).where(Project.id == world.project.id).with_for_update())
        started = time.monotonic()
        with pytest.raises(cutover.CutoverBusy):
            run(world, dry_run=True)
        assert time.monotonic() - started < cutover.LOCK_TIMEOUT_SECONDS + 5
        holder.rollback()
    assert cutover_at(world) is None


def test_the_exception_rows_a_cutover_causes_are_system_actions(world: World) -> None:
    """N5: apply_exceptions runs inside the cutover; the rows it writes are
    the cutover's and carry system_action."""
    from models import FindingException

    scan = world.scan(ref=None)
    rows = world.persist(scan)
    fid = world.s.execute(
        select(VF.security_finding_id).where(VF.id == rows[keys_of(rows, AXIOS)[0]])
    ).scalar_one()
    stale = FindingException(
        scope_kind="finding",
        project_id=world.project.id,
        check_type="sca",
        security_finding_id=fid,
        justification="Recorded exception past its last day, for this test.",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        approver_user_id=world.stranger.id,
        status="approved",
        requested_at=datetime.now(tz=UTC) - timedelta(days=20),
        approved_at=datetime.now(tz=UTC) - timedelta(days=10),
        expires_on=datetime.now(tz=UTC).date() - timedelta(days=1),
    )
    world.s.add(stale)
    world.s.commit()
    world.set_finding(fid, active_exception_id=stale.id)
    assert run(world).outcome == "cut_over"
    assert finding(world, fid).active_exception_id is None
    world.s.expire_all()
    caused = (
        world.s.execute(
            select(AuditLog).where(
                AuditLog.target_id == str(fid),
                AuditLog.diff["cause"].astext == cutover.AUDIT_REASON,
            )
        )
        .scalars()
        .all()
    )
    assert caused and all((row.diff or {}).get("system_action") is True for row in caused)


def test_a_save_that_gives_up_while_a_cutover_runs_retries_instead_of_deferring(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S2: the save's wait (1 s here) is shorter than the cutover. Without
    the cutover lock the save would defer its link and commit unlinked rows
    next to a pair cut over a moment later; it raises ScanIdentityLinkBusy
    (the save step is retried) and commits nothing."""
    from services import security_check_ingest_service
    from services.sca_identity_link import ScanIdentityLinkBusy
    from services.vulnerability_matching import persist_trivy_findings
    from tasks import sca_identity_link as link_task

    monkeypatch.setattr(link_task, "enqueue_link", lambda scan_id: None)
    monkeypatch.setattr(
        security_check_ingest_service, "security_check_ingest_lock_timeout_seconds", lambda: 1
    )
    world.persist(world.scan(ref=None, created_at=datetime.now(tz=UTC) - timedelta(days=1)))
    # A branch scan, so the cutover's first resolution does not hold the
    # unit for an empty current scan (2b-12b).
    second = world.scan(ref="feature/x")
    world.persist(second)
    world.s.execute(sa.delete(VF).where(VF.scan_id == second))
    world.s.commit()

    locked = threading.Event()
    go = threading.Event()
    real = cutover._link_unlinked

    def held(*args: Any, **kwargs: Any) -> None:
        locked.set()
        assert go.wait(30)
        real(*args, **kwargs)

    monkeypatch.setattr(cutover, "_link_unlinked", held)
    bind = world.s.get_bind()
    outcomes: list[Any] = []
    errors: list[BaseException] = []

    def do_cutover() -> None:
        outcomes.append(run(world))

    mover = threading.Thread(target=do_cutover)
    mover.start()
    assert locked.wait(30)
    with Session(bind=bind) as other:
        try:
            persist_trivy_findings(other, scan_uuid=second, trivy_report=world.report)
            other.commit()
        except BaseException as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)
            other.rollback()
    go.set()
    mover.join(60)
    assert outcomes[0].outcome == "cut_over"
    assert [type(e) for e in errors] == [ScanIdentityLinkBusy]
    world.s.expire_all()
    assert (
        world.s.execute(
            select(func.count()).select_from(VF).where(VF.scan_id == second)
        ).scalar_one()
        == 0
    )


def test_a_save_that_gives_up_on_another_holder_still_defers(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cutover lock is asked only to tell a cutover from any other
    holder: a save behind an upload of the pair defers its link as before."""
    from services import security_check_ingest_service
    from services.vulnerability_matching import persist_trivy_findings
    from tasks import sca_identity_link as link_task

    monkeypatch.setattr(link_task, "enqueue_link", lambda scan_id: None)
    monkeypatch.setattr(
        security_check_ingest_service, "security_check_ingest_lock_timeout_seconds", lambda: 1
    )
    scan = world.scan(ref=None)
    world.persist(scan)
    world.s.execute(sa.delete(VF).where(VF.scan_id == scan))
    world.s.commit()
    with sync_session_scope() as holder:
        acquire_judgment_lock(holder, world.project.id, "sca")
        with Session(bind=world.s.get_bind()) as other:
            persist_trivy_findings(other, scan_uuid=scan, trivy_report=world.report)
            other.commit()
        holder.rollback()
    world.s.expire_all()
    saved = world.s.execute(select(VF.security_finding_id).where(VF.scan_id == scan)).all()
    assert saved and all(row[0] is None for row in saved)


async def test_a_vex_export_of_a_pull_request_scan_drops_the_fixed_justification(
    world: World, session: AsyncSession
) -> None:
    """N7: a person's fixed reads new on a scan that is not a baseline scan;
    its justification is the reason for fixed and is not exported beside
    new."""
    from services import vex_export

    two = Two(world)
    key = two.axios[0]
    reason = "Upgraded on the default branch."
    for rows in (two.base_rows, two.pr_rows):
        decide(world, rows[key], "fixed", T1, analysis_justification=reason)
    two.upgrade(AXIOS)
    assert run(world).outcome == "cut_over"
    base = {r["finding_id"]: r for r in await vex_export._load_findings(session, scan_id=two.base)}
    pr = {r["finding_id"]: r for r in await vex_export._load_findings(session, scan_id=two.pr)}
    assert (base[two.base_rows[key]]["status"], base[two.base_rows[key]]["justification"]) == (
        "fixed",
        reason,
    )
    assert (pr[two.pr_rows[key]]["status"], pr[two.pr_rows[key]]["justification"]) == (
        "new",
        None,
    )


def test_every_analysis_column_of_an_overridden_fixed_reads_null(world: World) -> None:
    """N7: on a scan that is not a baseline scan a person's fixed reads new,
    and none of the analysis that explains it (source, origin, analyst, time)
    goes out beside new."""
    from services.sca_verdict import VERDICT_COLUMNS, verdict_select

    two = Two(world)
    key = two.axios[0]
    for rows in (two.base_rows, two.pr_rows):
        decide(world, rows[key], "fixed", T1, analysis_justification="Upgraded.")
    two.upgrade(AXIOS)
    assert run(world).outcome == "cut_over"
    view = verdict_select("scan_pinned").subquery()
    analysis = [name for name in VERDICT_COLUMNS if name != "status"]

    def read(finding_id: uuid.UUID) -> sa.Row[Any]:
        return world.s.execute(
            sa.select(view.c.status, *(view.c[name] for name in analysis)).where(
                view.c.vulnerability_finding_id == finding_id
            )
        ).one()

    base = read(two.base_rows[key])
    pr = read(two.pr_rows[key])
    world.s.rollback()
    assert base.status == "fixed"
    assert base.analyzed_at is not None and base.analysis_justification == "Upgraded."
    assert pr.status == "new"
    assert {name: getattr(pr, name) for name in analysis} == dict.fromkeys(analysis)


def test_the_unlinked_question_uses_its_partial_index(world: World) -> None:
    """S1: the pair state's "any unlinked row" probe reads
    ``ix_vuln_findings_unlinked``, not every snapshot row of the pair."""
    scan_id = world.scan(ref=None)
    _large_scan(world, scan_id)
    world.s.execute(sa.text("ANALYZE vulnerability_findings"))
    statement = cutover.pair_states_select(states_enabled=True, project_ids=[world.project.id])
    # Bound, not rendered literally: a NULL rendered as a literal would let
    # the planner fold away the branches it compares.
    compiled = statement.compile(
        bind=world.s.get_bind(), compile_kwargs={"render_postcompile": True}
    )
    plan = "\n".join(
        row[0]
        for row in world.s.connection().exec_driver_sql("EXPLAIN " + str(compiled), compiled.params)
    )
    world.s.rollback()
    assert "ix_vuln_findings_unlinked" in plan, plan
