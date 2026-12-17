# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-10d: moving a cut-over pair's SCA verdict back, on real Postgres.

Every scan is a recorded Trivy output (``tests/fixtures/trivy/PROVENANCE.md``,
hardening rule 3) saved through the real persist path and succeeded through
``claim_success``, then cut over by the real cutover and judged by the real
live judgment. The reverse sync runs in a session of its own and every result
is read back on another, so a reverse sync that did not commit fails here
(rule 6).

What this pins:

* the sequence cutover, live judgment and a person's write, reverse sync,
  cutover again (rule 5): after the reverse sync every snapshot row holds its
  finding's verdict, ownership and requests, the latest scan reads as it did
  before the first cutover, the finding layer holds no verdict, no portal unit
  and no marked run; the second cutover is not refused and gives back the same
  verdicts, ownership, requests and open findings, with no stale automatic
  ``fixed``;
* a dry run writes nothing; a second run does nothing; an archived project;
* requests: an orphan is rejected or left as decided and reported, a request
  on a finding a SARIF upload observes stays, a stage 2a request from before
  the cutover stays, a hold a request names refuses the pair;
* the write ban trigger of 2b-12 (attached by 0114) lets the reverse sync
  write and refuses a direct write before it and after a new cutover;
* concurrency: a held lock leaves the pair busy; a scan save and a verdict
  write waiting behind a reverse sync land on the snapshot rows after it;
* the script's modes and exit codes.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, date, datetime
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    AuditLog,
    Membership,
    Scan,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    TransitionApproval,
    User,
    VulnerabilityFinding,
)
from services import sca_portal_judgment as portal
from services import sca_verdict_cutover as cutover
from services import sca_verdict_reverse_sync as reverse
from services.sca_verdict import MOVED_SNAPSHOT_COLUMNS, VerdictChange, is_open, write_verdicts
from services.sca_verdict_consistency import check_consistency
from services.security_check_ingest_service import acquire_judgment_lock
from tests._db_required import migrate_to_head
from tests.integration.scan.test_sca_cutover_first_resolution_db import (
    NPM,
    World,
    load,
    without,
)

pytestmark = pytest.mark.integration

F = SecurityFinding
VF = VulnerabilityFinding
J = SecurityCheckJudgmentState
TA = TransitionApproval

T1 = datetime(2026, 10, 1, 8, tzinfo=UTC)
TICKET = "https://tracker.example.com/browse/SEC-7"

#: The identity row columns a cutover writes and the round trip must give back.
PERSON = (
    "verdict_status",
    "analysis_state",
    "analysis_justification",
    "analysis_source",
    "vex_origin",
    "analyst_user_id",
    "analyzed_at",
    "assignee_user_id",
    "committed_due_on",
    "ticket_url",
    "ticket_key",
    "ticket_status",
    "ticket_resolved",
    "ticket_checked_at",
    "ticket_check_error",
    "first_detected_at",
    "sla_started_at",
)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _no_link_task(monkeypatch: pytest.MonkeyPatch) -> None:
    from tasks import sca_identity_link as task_mod

    monkeypatch.setattr(task_mod, "enqueue_link", lambda scan_id: None)


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


class Scene(World):
    """The first resolution's world with a member who decides."""

    def __init__(self, session: Session) -> None:
        super().__init__(session)
        suffix = uuid.uuid4().hex[:8]
        self.member = User(
            email=f"member-{suffix}@example.com", hashed_password="x", full_name="Member"
        )
        session.add(self.member)
        session.flush()
        session.add(Membership(user_id=self.member.id, team_id=self.team.id, role="developer"))
        session.commit()

    def request(
        self,
        *,
        finding_id: uuid.UUID | None = None,
        security_finding_id: uuid.UUID | None = None,
        state: str = "pending",
        created_at: datetime | None = None,
    ) -> uuid.UUID:
        decided = state != "pending"
        values: dict[str, Any] = {
            "team_id": self.team.id,
            "finding_id": finding_id,
            "security_finding_id": security_finding_id,
            "target_status": "suppressed",
            "justification": "accepted until the next release",
            "requested_by_user_id": self.member.id,
            "state": state,
            "decided_by_user_id": self.member.id if decided else None,
            "decided_at": func.now() if decided else None,
        }
        if created_at is not None:
            values["created_at"] = created_at
        approval_id: uuid.UUID = self.s.execute(
            sa.insert(TA).values(**values).returning(TA.id)
        ).scalar_one()
        self.s.commit()
        return approval_id

    def rows_of(self, scan_id: uuid.UUID, package: str) -> dict[uuid.UUID, uuid.UUID]:
        """identity -> snapshot row of the scan."""
        return {fid: vid for vid, fid in self._rows(scan_id, package)}


@pytest.fixture
def world(sync_session: Session) -> Iterator[Scene]:
    yield Scene(sync_session)
    sync_session.rollback()


@pytest.fixture
async def session(db_factory: async_sessionmaker[Any]) -> AsyncIterator[AsyncSession]:
    async with db_factory() as s:
        yield s


def cut(world: World, gate: str = "sca") -> cutover.PairCutover:
    with sync_session_scope() as s:
        return cutover.cutover_pair(s, world.project.id, gate)


def back(world: World, gate: str = "sca", **kwargs: Any) -> reverse.PairReverse:
    with sync_session_scope() as s:
        return reverse.reverse_pair(s, world.project.id, gate, **kwargs)


def cutover_at(world: World, gate: str = "sca") -> datetime | None:
    with sync_session_scope() as s:
        return s.execute(
            select(J.sca_verdict_cutover_at).where(
                J.project_id == world.project.id, J.check_type == gate
            )
        ).scalar_one_or_none()


def snapshots(world: World) -> dict[uuid.UUID, dict[str, Any]]:
    """Every snapshot row of the project: its scan, identity, moved columns
    and token."""
    names = ("scan_id", "security_finding_id", *MOVED_SNAPSHOT_COLUMNS, "updated_at")
    with sync_session_scope() as s:
        rows = s.execute(
            select(VF.id, *(getattr(VF, n) for n in names))
            .join(Scan, Scan.id == VF.scan_id)
            .where(Scan.project_id == world.project.id)
        ).all()
    return {row[0]: dict(zip(names, row[1:], strict=True)) for row in rows}


def identities(world: World, gate: str = "sca") -> dict[uuid.UUID, dict[str, Any]]:
    names = (
        *PERSON,
        "status",
        "resolved_at",
        "resolution_context",
        "reopened_count",
        "due_on",
        "observed_by",
        "verdict_changed_at",
        "updated_at",
    )
    with sync_session_scope() as s:
        rows = s.execute(
            select(F.id, *(getattr(F, n) for n in names)).where(
                F.project_id == world.project.id, F.check_type == gate
            )
        ).all()
    return {row[0]: dict(zip(names, row[1:], strict=True)) for row in rows}


def approvals(world: World) -> dict[uuid.UUID, tuple[Any, ...]]:
    with sync_session_scope() as s:
        rows = s.execute(
            select(
                TA.id,
                TA.finding_id,
                TA.security_finding_id,
                TA.state,
                TA.decision_note,
                TA.target_status,
            ).where(TA.team_id == world.team.id)
        ).all()
    return {row[0]: tuple(row[1:]) for row in rows}


def portal_state(world: World) -> tuple[int, int, int, int]:
    """Portal units, targets, holds and marked runs of the project."""
    pid = world.project.id
    with sync_session_scope() as s:
        unit_count = s.execute(
            select(func.count()).where(SecurityCheckUnit.project_id == pid)
        ).scalar_one()
        target_count = s.execute(
            select(func.count()).where(SecurityFindingTarget.project_id == pid)
        ).scalar_one()
        hold_count = s.execute(
            select(func.count()).where(SecurityFindingHold.project_id == pid)
        ).scalar_one()
        marked = s.execute(
            select(func.count()).where(
                SecurityCheckRun.project_id == pid,
                SecurityCheckRun.tool_family == portal.TOOL_FAMILY,
            )
        ).scalar_one()
    return int(unit_count), int(target_count), int(hold_count), int(marked)


def audits(world: World, reason: str = reverse.AUDIT_REASON) -> list[AuditLog]:
    with sync_session_scope() as s:
        rows = list(
            s.execute(
                select(AuditLog)
                .where(
                    AuditLog.diff["reason"].astext == reason,
                    AuditLog.diff["project_id"].astext == str(world.project.id),
                )
                .order_by(AuditLog.created_at, AuditLog.id)
            ).scalars()
        )
        s.expunge_all()
    return rows


def audit_count() -> int:
    with sync_session_scope() as s:
        return int(s.execute(select(func.count()).select_from(AuditLog)).scalar_one())


def defects(world: World) -> dict[Any, dict[str, int]]:
    with sync_session_scope() as s:
        return check_consistency(s, [world.project.id]).pairs


def latest_row(world: World, identity: uuid.UUID) -> uuid.UUID:
    with sync_session_scope() as s:
        return s.execute(
            select(VF.id)
            .where(VF.security_finding_id == identity)
            .order_by(VF.created_at.desc(), VF.id.desc())
            .limit(1)
        ).scalar_one()


def _open(row: dict[str, Any]) -> bool:
    return is_open("sca", row["status"], row["resolved_at"])


def decided_world(world: Scene) -> dict[str, Any]:
    """Three baseline scans and a pull request scan of the recorded npm
    report, minimist upgraded on the latest, with persons' verdicts, an
    assignment and a waiting request on the snapshot rows (before any
    cutover)."""
    report = load(NPM)
    older = world.run("source", report)
    pr = world.run("source", report, ref="feature/x")
    current = world.run("source", without(report, "minimist"))
    member = world.member.id
    for scan in (older, pr, current):
        world.set_snapshot(
            scan,
            "axios",
            status="not_affected",
            analysis_state="not_affected",
            analysis_justification="code_not_reachable",
            analyst_user_id=member,
            analyzed_at=T1,
        )
        world.set_snapshot(
            scan,
            "lodash",
            assignee_user_id=member,
            due_on=date(2027, 1, 31),
            ticket_url=TICKET,
            ticket_key="SEC-7",
        )
    for scan in (older, pr):
        world.set_snapshot(
            scan,
            "minimist",
            status="fixed",
            analysis_state="fixed",
            analyst_user_id=member,
            analyzed_at=T1,
        )
    axios = world.rows_of(current, "axios")
    asked = sorted(axios)[0]
    waiting = world.request(finding_id=axios[asked])
    return {
        "report": report,
        "older": older,
        "pr": pr,
        "current": current,
        "asked": asked,
        "waiting": waiting,
    }


# ---------------------------------------------------------------------------
# The round trip (rule 5)
# ---------------------------------------------------------------------------


async def test_cutover_reverse_sync_and_cutover_again_give_the_same_verdicts(
    world: Scene, session: AsyncSession
) -> None:
    scene = decided_world(world)
    before = snapshots(world)
    assert cut(world).outcome == "cut_over"

    # After the cutover: a new baseline scan judged live, a person's verdict
    # through the accessor, and a decided request opened on an identity row.
    latest = world.run("source", without(scene["report"], "minimist"))
    lodash = world.rows_of(latest, "lodash")
    decided_on = sorted(lodash)[0]
    await write_verdicts(
        session,
        project_id=world.project.id,
        check_type="sca",
        snapshot_ids=[lodash[decided_on]],
        change=VerdictChange(target="analyzing", analyst_id=world.member.id),
    )
    await session.commit()
    approved = world.request(security_finding_id=decided_on, state="approved")
    assert portal_state(world)[3] >= 2  # the first resolution's run and the live one

    held = identities(world)
    asked_before = approvals(world)
    outcome = back(world)

    assert outcome.outcome == "reversed", outcome
    assert cutover_at(world) is None
    # Every linked snapshot row holds its finding's person's verdict.
    now = snapshots(world)
    for row in now.values():
        identity = held[row["security_finding_id"]]
        assert row["status"] == (identity["verdict_status"] or "new")
        assert row["due_on"] == identity["committed_due_on"]
        for name in MOVED_SNAPSHOT_COLUMNS:
            if name not in ("status", "due_on", "first_detected_at"):
                assert row[name] == identity[name], name
        assert row["first_detected_at"] == identity["first_detected_at"]
    # The latest scan before the cutover reads as it did, but for the verdict
    # written after it.
    for vid, row in before.items():
        if row["scan_id"] != scene["current"] or row["security_finding_id"] == decided_on:
            continue
        for name in MOVED_SNAPSHOT_COLUMNS:
            assert now[vid][name] == row[name], (name, vid)
    assert now[lodash[decided_on]]["status"] == "analyzing"
    assert now[lodash[decided_on]]["analyst_user_id"] == world.member.id
    # The finding layer holds no verdict and no portal judgment.
    cleared = identities(world)
    for fid, row in cleared.items():
        assert all(row[name] is None for name in reverse.CUTOVER_ONLY_COLUMNS), fid
        assert row["observed_by"] == ["portal"]
        assert all(row[name] is None for name in reverse.PERSON_2A_COLUMNS), fid
        assert (row["status"], row["resolved_at"], row["reopened_count"]) == (None, None, 0)
        assert row["first_detected_at"] is None and row["due_on"] is None
    moved = {fid for fid, row in held.items() if row["verdict_status"] or row["assignee_user_id"]}
    assert moved and all(
        cleared[fid]["verdict_changed_at"] > held[fid]["verdict_changed_at"] for fid in moved
    )
    assert portal_state(world) == (0, 0, 0, 0)
    # The requests: back on the latest snapshot row of their finding.
    asked = approvals(world)
    asked_row = latest_row(world, scene["asked"])
    assert asked[scene["waiting"]][:3] == (asked_row, None, "pending")
    # A decided request stays on its finding, as the cutover leaves decided
    # requests where they are (2b-10b): on a scan row retention would take it.
    assert asked[approved][:3] == (None, decided_on, "approved")
    assert asked_row in {vid for vid, row in now.items() if row["scan_id"] == latest}
    # Audit: one row per finding changed, per request, per unit, and a summary.
    rows = audits(world)
    assert rows and all((r.diff or {}).get("system_action") is True for r in rows)
    assert all(r.actor_user_id is None for r in rows)
    summary = [r for r in rows if (r.diff or {}).get("event") == "pair_reversed"]
    assert len(summary) == 1
    diff = summary[0].diff or {}
    assert diff["approvals_moved_back"] == 1 and diff["units_removed"] == 1
    assert diff["snapshot_rows_written"] == outcome.snapshot_rows_written > 0
    per_finding = [r for r in rows if r.target_table == "security_findings"]
    assert len(per_finding) == len(held) == outcome.lifecycle_cleared
    assert len(rows) == outcome.audit_rows
    assert {
        (r.diff or {}).get("event") for r in rows if r.target_table == "transition_approvals"
    } == {"approval_moved_back"}
    assert defects(world) == {}

    # Cut over again: not refused, and the same verdicts come back.
    again = cut(world)
    assert again.outcome == "cut_over", again
    redone = identities(world)
    for fid, row in held.items():
        assert {n: redone[fid][n] for n in PERSON} == {n: row[n] for n in PERSON}, fid
        assert _open(redone[fid]) == _open(row), fid
    # No stale automatic fixed: nothing the latest scan shows is resolved;
    # only what it no longer shows is.
    shown = {row["security_finding_id"] for row in now.values() if row["scan_id"] == latest}
    assert all(redone[fid]["resolved_at"] is None for fid in shown)
    assert {fid for fid, row in redone.items() if row["status"] == "fixed"} == set(
        world.identities(scene["older"], "minimist")
    )
    assert approvals(world) == asked_before
    assert defects(world) == {}


async def _responses(
    world: Scene, session: AsyncSession, scans: dict[str, uuid.UUID | None]
) -> dict[str, dict[Any, dict[str, Any]]]:
    """The vulnerability list as the API answers it, for the project's
    current scan (``None``) and for named past scans, by finding row."""
    from services.vulnerability_service import list_project_vulnerabilities
    from tests._helpers import principal_for

    actor = principal_for(world.member, team_ids=[world.team.id])
    found: dict[str, dict[Any, dict[str, Any]]] = {}
    for name, scan_id in scans.items():
        await session.rollback()
        items, _, _ = await list_project_vulnerabilities(
            session, project_id=world.project.id, actor=actor, limit=500, snapshot_scan_id=scan_id
        )
        found[name] = {item["id"]: item for item in items}
    return found


async def test_a_round_trip_gives_back_a_fixed_the_first_resolution_reopened(
    world: Scene, session: AsyncSession
) -> None:
    """Stage 2b-12b: a person's fixed on a package the current scan still
    shows is cleared by the first resolution (R10). The reverse sync brings it
    back from the first resolution's audit rows, and writes the scan rows of
    findings nobody changed since the cutover not at all, so the API answers
    for the current scan and a past one exactly as before the cutover,
    an older scan's own conflicting verdict included."""
    report = load(NPM)
    older = world.run("source", report)
    current = world.run("source", report)
    member = world.member.id
    for scan in (older, current):
        world.set_snapshot(
            scan,
            "lodash",
            status="fixed",
            analysis_state="fixed",
            analyst_user_id=member,
            analyzed_at=T1,
        )
    # The older scan says otherwise about axios than the current one: the
    # cutover keeps the latest, the older scan's own answer must survive.
    world.set_snapshot(older, "axios", status="analyzing", analyst_user_id=member, analyzed_at=T1)
    world.set_snapshot(
        current,
        "axios",
        status="not_affected",
        analysis_state="not_affected",
        analysis_justification="code_not_reachable",
        analyst_user_id=member,
        analyzed_at=datetime(2026, 10, 2, 8, tzinfo=UTC),
    )
    scans: dict[str, uuid.UUID | None] = {"current": None, "older": older}
    before = await _responses(world, session, scans)
    lodash = set(world.identities(current, "lodash"))
    assert {
        i["status"]
        for i in before["current"].values()
        if i["id"] in set(world.rows_of(current, "lodash").values())
    } == {"fixed"}

    outcome = cut(world)
    assert outcome.outcome == "cut_over"
    assert outcome.first_resolution.fixed_reopened == len(lodash) > 0
    held = identities(world)
    assert {held[f]["verdict_status"] for f in lodash} == {None}

    back_outcome = back(world)
    assert back_outcome.outcome == "reversed", back_outcome
    assert back_outcome.verdicts_restored == len(lodash)
    after = await _responses(world, session, scans)
    assert after == before
    # The clearing audit row says which verdict went back.
    restored = [
        r
        for r in audits(world)
        if r.target_table == "security_findings"
        and (r.diff or {}).get("first_resolution_fixed_restored") is True
    ]
    assert {uuid.UUID(r.target_id) for r in restored} == lodash
    assert all((r.diff or {}).get("previous_verdict_status") == "fixed" for r in restored)
    assert defects(world) == {}


async def test_a_fixed_a_person_changed_after_the_cutover_is_not_restored(
    world: Scene, session: AsyncSession
) -> None:
    """The first resolution cleared the fixed, then a person decided again:
    the person's verdict goes back to every row, the cleared fixed does not."""
    report = load(NPM)
    older = world.run("source", report)
    current = world.run("source", report)
    for scan in (older, current):
        world.set_snapshot(scan, "lodash", status="fixed", analyzed_at=T1)
    cut(world)
    rows = world.rows_of(current, "lodash")
    decided = sorted(rows)[0]
    await write_verdicts(
        session,
        project_id=world.project.id,
        check_type="sca",
        snapshot_ids=[rows[decided]],
        change=VerdictChange(target="analyzing", analyst_id=world.member.id),
    )
    await session.commit()

    outcome = back(world)
    assert outcome.verdicts_restored == len(rows) - 1
    now = snapshots(world)
    of_decided = [r for r in now.values() if r["security_finding_id"] == decided]
    assert len(of_decided) == 2 and {r["status"] for r in of_decided} == {"analyzing"}
    others = [r for r in now.values() if r["security_finding_id"] in set(rows) - {decided}]
    assert others and {r["status"] for r in others} == {"fixed"}


async def test_a_fixed_live_judgment_cleared_again_is_not_restored(
    world: Scene, session: AsyncSession
) -> None:
    """After the cutover a person says fixed again and the next baseline scan
    still shows the package, so live judgment clears it again (R10). The row
    holds no verdict, as after the first resolution, but its last word is
    live judgment's: the first resolution's clearing is not undone."""
    report = load(NPM)
    first = world.run("source", report)
    current = world.run("source", report)
    world.set_snapshot(current, "lodash", status="fixed", analyzed_at=T1)
    cut(world)
    rows = world.rows_of(current, "lodash")
    again = sorted(rows)[0]
    for target in ("analyzing", "fixed"):
        await write_verdicts(
            session,
            project_id=world.project.id,
            check_type="sca",
            snapshot_ids=[rows[again]],
            change=VerdictChange(target=target, analyst_id=world.member.id),
        )
        await session.commit()
    latest = world.run("source", report)
    assert identities(world)[again]["verdict_status"] is None

    outcome = back(world)
    assert outcome.verdicts_restored == len(rows) - 1
    now = snapshots(world)
    assert {r["status"] for r in now.values() if r["security_finding_id"] == again} == {"new"}
    others = set(rows) - {again}

    def of_others(scan_id: uuid.UUID) -> set[Any]:
        return {
            r["status"]
            for r in now.values()
            if r["scan_id"] == scan_id and r["security_finding_id"] in others
        }

    # The restored fixed: on the scan that held it, and carried to the scan
    # saved after the cutover; the first scan never held it.
    assert (of_others(current), of_others(latest), of_others(first)) == (
        {"fixed"},
        {"fixed"},
        {"new"},
    )


def test_the_restore_never_overwrites_a_verdict_a_row_holds(world: Scene) -> None:
    """Without an audit row to say so (audit retention took it), a verdict
    on the identity row still wins over the first resolution's clearing."""
    report = load(NPM)
    world.run("source", report)
    current = world.run("source", report)
    world.set_snapshot(current, "lodash", status="fixed", analyzed_at=T1)
    cut(world)
    rows = world.rows_of(current, "lodash")
    kept = sorted(rows)[0]
    world.set_finding(kept, verdict_status="not_affected")
    outcome = back(world)
    assert outcome.verdicts_restored == len(rows) - 1
    restored = {
        uuid.UUID(r.target_id)
        for r in audits(world)
        if (r.diff or {}).get("first_resolution_fixed_restored") is True
    }
    assert restored == set(rows) - {kept}


def test_an_automatic_resolution_is_not_written_back(world: Scene) -> None:
    """Plan 4.4: the scan rows get a person's verdict, never the lifecycle's
    automatic fixed (a pull request scan would read the package as fixed)."""
    scene = decided_world(world)
    cut(world)
    world.run("source", without(scene["report"], "minimist", "lodash"))
    lodash = set(world.identities(scene["current"], "lodash"))
    held = identities(world)
    assert {(held[f]["status"], held[f]["verdict_status"]) for f in lodash} == {("fixed", None)}

    assert back(world).outcome == "reversed"

    rows = [r for r in snapshots(world).values() if r["security_finding_id"] in lodash]
    assert rows and {r["status"] for r in rows} == {"new"}
    # The ownership still goes back with it.
    assert {r["ticket_key"] for r in rows} == {"SEC-7"}


def test_a_row_an_upload_also_observes_keeps_its_lifecycle_for_a_source_switch(
    world: Scene,
) -> None:
    """Rule 5: reverse sync, then the pair's source becomes the uploads. A row
    a SARIF upload also observes keeps the lifecycle it had, so the switch
    catches it up from the uploads' own targets: what they still show
    reopens with its SLA start, what they no longer show resolves."""
    from services import security_finding_ingest as ingest
    from services.security_check_baseline_source import rederive_findings

    scene = decided_world(world)
    shown = world.identities(scene["older"], "minimist")[0]
    gone = world.identities(scene["current"], "lodash")[0]
    for fid in (shown, gone):
        world.set_finding(fid, observed_by=["sarif", "portal"])
    cut(world)
    held = identities(world)
    assert (held[shown]["status"], held[gone]["status"]) == ("fixed", "new")
    with sync_session_scope() as s:
        unit_id = s.execute(
            sa.insert(SecurityCheckUnit)
            .values(
                project_id=world.project.id, check_type="sca", tool_family="trivy", scan_target=""
            )
            .returning(SecurityCheckUnit.id)
        ).scalar_one()
        for fid, state in ((shown, "present"), (gone, "absent")):
            s.execute(
                sa.insert(SecurityFindingTarget).values(
                    finding_id=fid,
                    unit_id=unit_id,
                    project_id=world.project.id,
                    check_type="sca",
                    state=state,
                )
            )
        s.commit()

    assert back(world).outcome == "reversed"
    kept = identities(world)
    for fid in (shown, gone):
        for name in ("status", "resolved_at", "sla_started_at", "first_detected_at"):
            assert kept[fid][name] == held[fid][name], (fid, name)
        assert kept[fid]["verdict_status"] is None

    switched_at = datetime.now(tz=UTC)
    with sync_session_scope() as s:
        rederive_findings(
            s,
            world.project.id,
            "sca",
            new_source="sarif_upload",
            switched_at=switched_at,
            audit=ingest.AuditBatch(world.team.id),
        )
        s.commit()
    after = identities(world)
    assert (after[shown]["status"], after[shown]["resolved_at"]) == ("new", None)
    assert after[shown]["reopened_count"] == held[shown]["reopened_count"] + 1
    assert after[shown]["sla_started_at"] == held[shown]["sla_started_at"] < switched_at
    assert (after[gone]["status"], after[gone]["resolution_context"]) == ("fixed", "general")


# ---------------------------------------------------------------------------
# Dry run, a second run, an archived project
# ---------------------------------------------------------------------------


def _everything(world: World) -> tuple[Any, ...]:
    return (
        snapshots(world),
        identities(world),
        approvals(world),
        portal_state(world),
        cutover_at(world),
        audit_count(),
    )


def test_a_dry_run_counts_and_writes_nothing(world: Scene) -> None:
    scene = decided_world(world)
    cut(world)
    # Rows a scan saved after the cutover carry no verdict of their own.
    world.run("source", without(scene["report"], "minimist"))
    before = _everything(world)

    outcome = back(world, dry_run=True)

    assert outcome.outcome == "reversed" and outcome.dry_run
    assert outcome.snapshot_rows_written > 0 and outcome.lifecycle_cleared > 0
    assert outcome.approvals_moved_back == 1 and outcome.units_removed == 1
    assert outcome.runs_unmarked == 2 and outcome.targets_removed > 0
    assert outcome.audit_rows > 0
    assert _everything(world) == before


def test_a_second_run_does_nothing(world: Scene) -> None:
    decided_world(world)
    cut(world)
    assert back(world).outcome == "reversed"
    before = _everything(world)

    assert back(world).outcome == "not_cut_over"
    summary = reverse.run_reverse(project_ids=[world.project.id])

    assert summary.pairs_reversed == 0 and summary.pairs == []
    assert _everything(world) == before


def test_an_archived_project_moves_back_as_a_system_action(world: Scene) -> None:
    decided_world(world)
    cut(world)
    world.archive()

    outcome = back(world)

    assert outcome.outcome == "reversed" and outcome.archived
    assert cutover_at(world) is None
    rows = audits(world)
    assert rows and all((r.diff or {}).get("system_action") is True for r in rows)
    summary = next(r for r in rows if (r.diff or {}).get("event") == "pair_reversed")
    assert (summary.diff or {})["archived"] is True


def test_a_pair_never_cut_over_is_left_alone(world: Scene) -> None:
    world.run("source", load(NPM))
    before = _everything(world)
    assert back(world).outcome == "not_cut_over"
    assert _everything(world) == before


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------


def test_a_request_without_a_scan_row_is_an_orphan(world: Scene) -> None:
    scene = decided_world(world)
    cut(world)
    gone = world.identities(scene["older"], "minimist")
    waiting = world.request(security_finding_id=gone[0])
    decided = world.request(security_finding_id=gone[1], state="approved")
    # Retention took every scan row of the two findings.
    world.s.execute(sa.delete(VF).where(VF.security_finding_id.in_(gone)))
    world.s.commit()

    outcome = back(world)

    assert outcome.outcome == "reversed"
    assert outcome.orphans == [(waiting, gone[0])]
    assert (outcome.approvals_orphaned, outcome.approvals_rejected) == (1, 1)
    asked = approvals(world)
    assert asked[waiting][:4] == (None, gone[0], "rejected", reverse.ORPHAN_NOTE)
    # A decided record stays as it is.
    assert asked[decided][:4] == (None, gone[1], "approved", None)
    events = {
        r.target_id: (r.diff or {}).get("event")
        for r in audits(world)
        if r.target_table == "transition_approvals"
    }
    assert events[str(waiting)] == "approval_orphaned" and str(decided) not in events


def test_one_waiting_request_per_scan_row_the_most_recent_stays(world: Scene) -> None:
    scene = decided_world(world)
    cut(world)
    # A request left waiting on the scan row the moved one goes back to (a
    # defect the consistency check counts): the more recent one stays.
    row = latest_row(world, scene["asked"])
    left = world.request(finding_id=row)

    outcome = back(world)

    asked = approvals(world)
    assert asked[left][:3] == (row, None, "pending")
    assert asked[scene["waiting"]][:4] == (row, None, "rejected", reverse.DUPLICATE_NOTE)
    assert outcome.approvals_rejected == 1 and outcome.approvals_moved_back == 1


def test_requests_a_sarif_upload_can_hold_stay_on_the_finding(world: Scene) -> None:
    scene = decided_world(world)
    shared = world.identities(scene["older"], "minimist")[1]
    axios = world.rows_of(scene["current"], "axios")
    sarif_row = sorted(axios)[1]
    # A finding a SARIF upload also observes, with a stage 2a request from
    # before the cutover.
    world.set_finding(sarif_row, observed_by=["sarif", "portal"])
    world.set_finding(shared, observed_by=["sarif", "portal"])
    before_cutover = world.request(security_finding_id=sarif_row)
    cut(world)
    # After it, a request on a SARIF-observed finding with no scan row left.
    world.s.execute(sa.delete(VF).where(VF.security_finding_id == shared))
    world.s.commit()
    after = world.request(security_finding_id=shared)

    outcome = back(world)

    assert outcome.outcome == "reversed" and outcome.orphans == []
    asked = approvals(world)
    assert asked[before_cutover][:3] == (None, sarif_row, "pending")
    assert asked[after][:3] == (None, shared, "pending")
    assert outcome.approvals_kept_on_finding == 1


def test_a_hold_a_request_names_refuses_the_pair(world: Scene) -> None:
    decided_world(world)
    cut(world)
    with sync_session_scope() as s:
        unit = s.execute(
            select(SecurityCheckUnit).where(SecurityCheckUnit.project_id == world.project.id)
        ).scalar_one()
        hold_id = s.execute(
            sa.insert(SecurityFindingHold)
            .values(
                project_id=world.project.id,
                check_type="sca",
                unit_id=unit.id,
                run_id=unit.current_run_id,
                reason="drop",
                finding_count=1,
            )
            .returning(SecurityFindingHold.id)
        ).scalar_one()
        s.execute(
            sa.insert(TA).values(
                team_id=world.team.id,
                hold_id=hold_id,
                target_status="fixed",
                justification="the drop is real",
                requested_by_user_id=world.member.id,
            )
        )
        s.commit()
    before = _everything(world)

    outcome = back(world)

    assert (outcome.outcome, outcome.reason) == ("skipped", "hold_approval_recorded")
    assert _everything(world) == before


def test_a_hold_nobody_asked_about_goes_with_its_unit(world: Scene) -> None:
    decided_world(world)
    cut(world)
    with sync_session_scope() as s:
        unit = s.execute(
            select(SecurityCheckUnit).where(SecurityCheckUnit.project_id == world.project.id)
        ).scalar_one()
        decided_at = datetime(2026, 11, 2, 9, tzinfo=UTC)
        alerted_at = datetime(2026, 11, 1, 9, tzinfo=UTC)
        hold = s.execute(
            sa.insert(SecurityFindingHold)
            .values(
                project_id=world.project.id,
                check_type="sca",
                unit_id=unit.id,
                run_id=unit.current_run_id,
                reason="drop",
                finding_count=3,
                status="dismissed",
                decided_by_user_id=world.member.id,
                decided_at=decided_at,
                last_alerted_at=alerted_at,
            )
            .returning(SecurityFindingHold.id, SecurityFindingHold.created_at)
        ).one()
        run_id = unit.current_run_id
        unit_id = unit.id
        s.commit()

    outcome = back(world)

    assert outcome.outcome == "reversed" and outcome.holds_removed == 1
    assert portal_state(world) == (0, 0, 0, 0)
    removed = {str((r.diff or {}).get("event")): r for r in audits(world) if r.action == "delete"}
    assert sorted(removed) == ["hold_removed", "unit_removed"]
    # The audit row is the only record of a removed hold: all of it.
    row = removed["hold_removed"]
    assert row.target_table == "security_finding_holds" and row.target_id == str(hold.id)
    diff = {
        k: v
        for k, v in (row.diff or {}).items()
        if k not in ("reason", "project_id", "check_type", "system_action")
    }
    for name in ("decided_at", "created_at", "last_alerted_at"):
        diff[name] = datetime.fromisoformat(diff[name])
    assert diff == {
        "event": "hold_removed",
        "unit_id": str(unit_id),
        "run_id": str(run_id),
        "hold_reason": "drop",
        "previous_status": "dismissed",
        "decided_by_user_id": str(world.member.id),
        "decided_at": decided_at,
        "finding_count": 3,
        "created_at": hold.created_at,
        "last_alerted_at": alerted_at,
    }


# ---------------------------------------------------------------------------
# The write ban of 2b-12 (migration 0114, attached for every test)
# ---------------------------------------------------------------------------


def _write_verdict(world: World) -> None:
    world.s.execute(
        sa.update(VF)
        .where(VF.scan_id.in_(select(Scan.id).where(Scan.project_id == world.project.id)))
        .values(status="exploitable")
    )


def test_the_write_ban_lets_the_reverse_sync_write_and_holds_again_after_a_new_cutover(
    world: Scene,
) -> None:
    """The trigger is attached (0114): a direct write on the cut-over pair is
    refused; the reverse sync writes the snapshot rows in the same
    transaction that clears the cutover time; a pair moved back takes writes;
    a new cutover refuses them again."""
    scene = decided_world(world)
    cut(world)
    world.run("source", without(scene["report"], "minimist"))
    with pytest.raises(sa.exc.DBAPIError, match="kept on the finding layer"):
        _write_verdict(world)
    world.s.rollback()

    outcome = back(world)
    assert outcome.outcome == "reversed" and outcome.snapshot_rows_written > 0
    assert cutover_at(world) is None
    _write_verdict(world)
    world.s.rollback()

    assert cut(world).outcome == "cut_over"
    with pytest.raises(sa.exc.DBAPIError, match="kept on the finding layer"):
        _write_verdict(world)
    world.s.rollback()


# ---------------------------------------------------------------------------
# Concurrency
# ---------------------------------------------------------------------------


def test_one_statement_past_the_budget_rolls_the_pair_back(
    world: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The budget bounds each statement too: the checks between steps never
    run here (the clock stands still), so only statement_timeout stops it."""
    decided_world(world)
    cut(world)
    real = reverse._copy_back

    def slow(session: Session, *args: Any) -> int:
        session.execute(sa.text("SELECT pg_sleep(3)"))
        return real(session, *args)

    monkeypatch.setattr(reverse, "_copy_back", slow)
    before = _everything(world)

    outcome = back(world, budget_seconds=1.0, clock=lambda: 0.0)

    assert (outcome.outcome, outcome.reason) == ("skipped", "time_budget")
    assert _everything(world) == before


def test_a_busy_pair_is_left_for_the_next_run(world: Scene) -> None:
    decided_world(world)
    cut(world)
    with sync_session_scope() as holder:
        acquire_judgment_lock(holder, world.project.id, "sca")
        summary = reverse.run_reverse(project_ids=[world.project.id])
        holder.rollback()
    assert summary.pairs_busy == 1 and cutover_at(world) is not None
    assert reverse.run_reverse(project_ids=[world.project.id]).pairs_reversed == 1


def _paused(monkeypatch: pytest.MonkeyPatch) -> tuple[threading.Event, threading.Event]:
    locked, go = threading.Event(), threading.Event()
    real = reverse._copy_back

    def held(*args: Any, **kwargs: Any) -> int:
        locked.set()
        assert go.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(reverse, "_copy_back", held)
    return locked, go


def test_a_scan_save_waiting_for_the_reverse_sync_carries_the_verdict(
    world: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services.vulnerability_matching import persist_trivy_findings

    scene = decided_world(world)
    cut(world)
    report = without(scene["report"], "minimist")
    second = world.scan("source")
    world.components(second, report)
    locked, go = _paused(monkeypatch)
    bind = world.s.get_bind()
    errors: list[BaseException] = []
    outcomes: list[Any] = []

    def do_reverse() -> None:
        try:
            outcomes.append(back(world))
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    def do_save() -> None:
        with Session(bind=bind) as other:
            try:
                persist_trivy_findings(other, scan_uuid=second, trivy_report=report)
                other.commit()
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

    mover = threading.Thread(target=do_reverse)
    mover.start()
    assert locked.wait(30)
    saver = threading.Thread(target=do_save)
    saver.start()
    saver.join(1.0)
    assert saver.is_alive(), "the save waits for the reverse sync's lock"
    go.set()
    mover.join(60)
    saver.join(60)
    assert errors == [] and outcomes[0].outcome == "reversed"
    # The pair is not cut over when the save gets the lock: it carries the
    # verdicts the reverse sync wrote back onto the previous scan's rows.
    axios = [row for row in snapshots(world).values() if row["scan_id"] == second]
    carried = {row["status"] for row in axios if row["analysis_justification"]}
    assert carried == {"not_affected"}
    assert sum(1 for row in axios if row["status"] == "not_affected") == 25


async def test_a_verdict_write_waiting_for_the_reverse_sync_lands_on_the_scan_row(
    world: Scene, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = decided_world(world)
    cut(world)
    lodash = world.rows_of(scene["current"], "lodash")
    target = sorted(lodash)[0]
    locked, go = _paused(monkeypatch)
    outcomes: list[Any] = []
    mover = threading.Thread(target=lambda: outcomes.append(back(world)))
    mover.start()
    assert locked.wait(30)

    write = asyncio.ensure_future(
        write_verdicts(
            session,
            project_id=world.project.id,
            check_type="sca",
            snapshot_ids=[lodash[target]],
            change=VerdictChange(target="analyzing", analyst_id=world.member.id),
        )
    )
    await asyncio.sleep(1.0)
    assert not write.done(), "the write waits for the reverse sync's lock"
    go.set()
    await asyncio.to_thread(mover.join, 60)
    written = await write
    await session.commit()

    assert outcomes[0].outcome == "reversed"
    assert [w.layer for w in written] == ["snapshot"]
    row = snapshots(world)[lodash[target]]
    assert (row["status"], row["analyst_user_id"]) == ("analyzing", world.member.id)
    assert identities(world)[target]["verdict_status"] is None


# ---------------------------------------------------------------------------
# The script
# ---------------------------------------------------------------------------


def test_the_script_previews_moves_back_and_checks(
    world: Scene, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_reverse_sync import main

    decided_world(world)
    cut(world)
    project = str(world.project.id)
    with pytest.raises(SystemExit) as usage:
        main([])
    assert usage.value.code == 2
    assert main(["--project", project, "--check"]) == 1
    assert "pairs_cut_over: 1" in capsys.readouterr().out
    before = _everything(world)
    assert main(["--project", project, "--dry-run"]) == 0
    assert _everything(world) == before
    assert main(["--project", project, "--operator", "  ops-oncall  "]) == 0
    printed = capsys.readouterr().out
    summary = next(r for r in audits(world) if (r.diff or {}).get("event") == "pair_reversed")
    assert (summary.diff or {})["operator"] == "ops-oncall"
    assert "pairs_reversed: 1" in printed and f"project_id={project}" in printed
    assert cutover_at(world) is None
    assert main(["--project", project, "--check"]) == 0
    printed = capsys.readouterr().out
    assert "pairs_cut_over: 0" in printed and "defect " not in printed


def test_the_script_records_the_os_user_by_default(
    world: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scripts.sca_verdict_reverse_sync as script

    decided_world(world)
    cut(world)
    import getpass

    monkeypatch.setattr(getpass, "getuser", lambda: "deploy")
    assert script.main(["--project", str(world.project.id)]) == 0
    summary = next(r for r in audits(world) if (r.diff or {}).get("event") == "pair_reversed")
    assert (summary.diff or {})["operator"] == "deploy"


def test_the_script_exits_1_when_a_pair_is_refused(world: Scene) -> None:
    from scripts.sca_verdict_reverse_sync import main

    decided_world(world)
    cut(world)
    with sync_session_scope() as holder:
        acquire_judgment_lock(holder, world.project.id, "sca")
        code = main(["--project", str(world.project.id)])
        holder.rollback()
    assert code == 1 and cutover_at(world) is not None


def test_the_rows_keep_their_first_detection_when_the_finding_has_none(world: Scene) -> None:
    """A finding a cutover gave no first detection (a guard): the snapshot
    rows keep theirs."""
    scene = decided_world(world)
    cut(world)
    axios = world.rows_of(scene["current"], "axios")
    fid = sorted(axios)[0]
    world.set_finding(fid, first_detected_at=None)
    before = snapshots(world)[axios[fid]]["first_detected_at"]
    back(world)
    assert before is not None
    assert snapshots(world)[axios[fid]]["first_detected_at"] == before
