# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-16b: finalizing the pairs the SCA verdict cutover refuses, on real
Postgres.

Every scan is a recorded Trivy output (``tests/fixtures/trivy/PROVENANCE.md``,
hardening rule 3) saved through the real persist path and succeeded through
``claim_success``. The finalize, the script and the task run in sessions of
their own and every result is read back on another, so a write that did not
commit fails here (rule 6).

What this pins:

* a finalize moves the verdict, the assignment and the first detection to the
  identity rows and records the cutover time with the reason, and gives no
  first resolution (no unit, no target, no run marked, ``status`` NULL) and
  no SLA start (``sla_started_at`` and ``due_on`` NULL);
* the reads of a finalized pair: the list, the drawer, the CSV and the build
  gate read the person's verdict from the identity row, and the overdue
  census counts none of its findings (no SLA, D2b-7);
* rule 5, the lifecycle: finalize, then a default branch scan is judged live
  (opens what it shows with the person's verdict, starts the SLA), then the
  next one resolves what it no longer shows;
* every refusal a finalize takes (``upload_only``, ``no_baseline_scan``,
  ``stale_baseline_scan``, ``no_unit_target``, ``states_disabled``, an
  archived project), and the ones it leaves (``pending``, already cut over);
* the script: ``--finalize --dry-run`` counts by reason and changes nothing,
  ``--finalize`` ends the pairs, ``--check`` fails while a pair is left or a
  request names a scan row;
* decided two-person requests move to the identity row, in a finalize and as
  the one-off over a pair cut over before, idempotently;
* the beat finalizes a pair only after it stayed left for the same reason for
  ``SCA_VERDICT_FINALIZE_AFTER_DAYS``, and not at all with ``0``;
* once converged, a new pair starts finalized at its first save and its first
  default branch scan is judged live; a pair with rows does not;
* a reverse sync of a finalized pair clears the reason;
* the admin status counts the finalized pairs and the old-kind requests.
"""

from __future__ import annotations

import csv
import io
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    AuditLog,
    ScaVerdictCutoverArming,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityFinding,
    TransitionApproval,
    VulnerabilityFinding,
)
from services import sca_portal_judgment as portal
from services import sca_verdict_cutover as cutover
from services.policy_gate import evaluate_gate
from services.table_export_service import stream_vulnerabilities_csv
from services.vulnerability_service import (
    get_vulnerability_detail,
    list_project_vulnerabilities,
    overdue_counts_by_severity,
)
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests.integration.scan.test_sca_cutover_eligibility_db import (
    OLD,
    _member,
    age,
    state,
)
from tests.integration.scan.test_sca_cutover_first_resolution_db import (
    NPM,
    ROCKY,
    T1,
    World,
    findings,
    load,
    run_of,
    statuses,
    targets,
    units,
    without,
)

pytestmark = pytest.mark.integration

F = SecurityFinding
VF = VulnerabilityFinding
J = SecurityCheckJudgmentState
TA = TransitionApproval
UPLOAD = {"source_type": "upload"}
#: The report's one critical, on minimist (``_sca_verdict_world.CRITICAL``).
CRITICAL = "CVE-2021-44906"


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


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def session(db_factory: async_sessionmaker[Any]) -> AsyncIterator[AsyncSession]:
    async with db_factory() as s:
        yield s


@pytest.fixture
def no_arming() -> Iterator[None]:
    """The arming marker is one row for the installation: these tests start
    and end without it."""

    def clear() -> None:
        with sync_session_scope() as s:
            s.execute(sa.delete(ScaVerdictCutoverArming))
            s.commit()

    clear()
    yield
    clear()


def finalize(world: World, gate: str = "sca", **kwargs: Any) -> cutover.PairCutover:
    with sync_session_scope() as s:
        return cutover.finalize_pair(s, world.project.id, gate, **kwargs)


def pair_row(world: World, gate: str = "sca") -> dict[str, Any] | None:
    with sync_session_scope() as s:
        row = (
            s.execute(
                select(
                    J.sca_verdict_cutover_at,
                    J.sca_verdict_finalized_reason,
                    J.sca_verdict_cutover_refusal,
                    J.sca_verdict_left_state,
                    J.sca_verdict_left_since,
                ).where(J.project_id == world.project.id, J.check_type == gate)
            )
            .mappings()
            .one_or_none()
        )
    return None if row is None else dict(row)


def summary_rows(world: World, gate: str = "sca") -> list[dict[str, Any]]:
    with sync_session_scope() as s:
        return [
            dict(diff or {})
            for diff in s.execute(
                select(AuditLog.diff)
                .where(
                    AuditLog.target_table == "security_check_judgment_states",
                    AuditLog.target_id == f"{world.project.id}:{gate}",
                )
                .order_by(AuditLog.created_at, AuditLog.id)
            ).scalars()
        ]


def runs_marked(world: World) -> int:
    with sync_session_scope() as s:
        return int(
            s.execute(
                select(func.count()).where(
                    SecurityCheckRun.project_id == world.project.id,
                    SecurityCheckRun.tool_family.is_not(None),
                )
            ).scalar_one()
        )


def decide_not_affected(world: World, scan_id: uuid.UUID, package: str) -> None:
    world.set_snapshot(
        scan_id,
        package,
        status="not_affected",
        analysis_state="not_affected",
        analysis_justification="code_not_reachable",
        analyzed_at=T1,
    )


# ---------------------------------------------------------------------------
# What a finalize writes, and what it does not
# ---------------------------------------------------------------------------


def test_a_finalize_moves_the_verdict_without_a_first_resolution_or_an_sla(
    world: World,
) -> None:
    scan = world.run("source", load(NPM), metadata=UPLOAD)
    decide_not_affected(world, scan, "minimist")
    assert state(world) == "upload_only"
    assert cutover.cutover_pair(world.s, world.project.id, "sca").reason == "upload_only"

    outcome = finalize(world)

    assert (outcome.outcome, outcome.finalized_reason) == ("finalized", "upload_only")
    assert outcome.verdicts_transferred == 2
    found = findings(world)
    for row in found["minimist"]:
        assert row.verdict_status == "not_affected"
        assert row.analysis_justification == "code_not_reachable"
    every = [row for rows in found.values() for row in rows]
    assert len(every) == 34
    # No first resolution, no SLA start: the meaning of a pull request only
    # finding (D2b-7).
    assert statuses(every) == {None}
    assert {(r.sla_started_at, r.due_on, r.resolved_at) for r in every} == {(None, None, None)}
    # The first detection moves as in a cutover.
    assert all(row.first_detected_at is not None for row in every)
    assert units(world) == [] and targets(world) == {} and runs_marked(world) == 0
    marker = pair_row(world)
    assert marker is not None
    assert marker["sca_verdict_cutover_at"] == outcome.cutover_at
    assert marker["sca_verdict_finalized_reason"] == "upload_only"
    assert marker["sca_verdict_cutover_refusal"] is None
    assert state(world) == "cut_over"
    (audit,) = [d for d in summary_rows(world) if d.get("event") == "pair_finalized"]
    assert audit["finalized_reason"] == "upload_only" and audit["system_action"] is True
    assert audit["first_resolution_units"] == 0

    # Done once: a second finalize and a cutover leave it.
    assert finalize(world).outcome == "already"
    assert cutover.cutover_pair(world.s, world.project.id, "sca").outcome == "already"
    with sync_session_scope() as s:
        assert cutover.remaining(s, [world.project.id]) == {}
        assert cutover.finalized_counts(s, [world.project.id]) == {"upload_only": 1}


def test_a_dry_run_counts_and_writes_nothing(world: World) -> None:
    scan = world.run("source", load(NPM), metadata=UPLOAD)
    decide_not_affected(world, scan, "minimist")
    outcome = finalize(world, dry_run=True)
    assert (outcome.outcome, outcome.verdicts_transferred) == ("finalized", 2)
    assert pair_row(world) is None
    assert statuses(findings(world)["minimist"]) == {None}
    assert {r.verdict_status for r in findings(world)["minimist"]} == {None}
    assert state(world) == "upload_only"


def test_a_finalize_counts_the_gate_reads_that_change_on_branch_scans(world: World) -> None:
    """A person's fixed reads open on a scan that is not a default branch
    scan once the pair is finalized; the preview says how many."""
    scan = world.run("source", load(NPM), metadata=UPLOAD)
    world.set_snapshot(scan, "minimist", status="fixed", analyzed_at=T1)
    outcome = finalize(world, dry_run=True)
    assert (outcome.gate_read_changes, outcome.gate_fixed_read_new) == (2, 2)
    assert pair_row(world) is None


def test_a_reverse_sync_reads_when_the_finalize_ran(world: World) -> None:
    """The reverse sync dates the move from its summary audit row; a
    finalize's row is one too."""
    from datetime import UTC, datetime

    from services.sca_verdict_reverse_sync import _cutover_started

    world.run("source", load(NPM), metadata=UPLOAD)
    assert finalize(world).outcome == "finalized"
    with sync_session_scope() as s:
        written = s.execute(
            select(AuditLog.created_at).where(
                AuditLog.target_table == "security_check_judgment_states",
                AuditLog.target_id == f"{world.project.id}:sca",
                AuditLog.diff["event"].astext == "pair_finalized",
            )
        ).scalar_one()
        fallback = datetime(2000, 1, 1, tzinfo=UTC)
        assert _cutover_started(s, world.project.id, "sca", fallback) == written


def test_a_pending_pair_is_the_cutovers(world: World) -> None:
    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "minimist"))
    assert state(world) == "pending"
    outcome = finalize(world)
    assert (outcome.outcome, outcome.reason) == ("skipped", "pending")
    assert outcome.finalized_reason is None
    assert pair_row(world) is None
    assert cutover.cutover_pair(world.s, world.project.id, "sca").outcome == "cut_over"
    assert finalize(world).outcome == "already"
    row = pair_row(world)
    assert row is not None and row["sca_verdict_finalized_reason"] is None


# ---------------------------------------------------------------------------
# Reads of a finalized pair
# ---------------------------------------------------------------------------


async def test_the_reads_of_a_finalized_pair_take_the_persons_verdict(
    world: World, session: AsyncSession
) -> None:
    scan = world.run("source", load(NPM), metadata=UPLOAD)
    decide_not_affected(world, scan, "minimist")
    # Long detected: the snapshot rule calls every open finding overdue.
    world.s.execute(
        sa.update(VF)
        .where(VF.scan_id == scan)
        .values(first_detected_at=func.now() - timedelta(days=400))
    )
    world.s.commit()
    actor = principal_for(_member(world), team_ids=[world.team.id])
    census_before = sum((await overdue_counts_by_severity(session)).values())
    await session.rollback()
    assert finalize(world).outcome == "finalized"
    census_after = sum((await overdue_counts_by_severity(session)).values())
    await session.rollback()

    items, _total, _dist = await list_project_vulnerabilities(
        session, project_id=world.project.id, actor=actor, limit=500
    )
    by_name: dict[str, set[tuple[Any, Any]]] = {}
    for item in items:
        by_name.setdefault(item["affected_component_name"], set()).add(
            (item["status"], item["verdict_status"])
        )
    assert by_name["minimist"] == {("not_affected", "not_affected")}
    assert by_name["axios"] == by_name["lodash"] == {("new", "new")}
    assert all(item["verdict_cut_over"] is True for item in items)
    # The project's current scan is an upload, not a default branch scan: the
    # list reads it as a past scan, with the deadline it shows there (stage
    # 2b-14; the admin guide says so).
    axios = [i for i in items if i["affected_component_name"] == "axios"]
    assert {i["sla_status"] for i in axios} == {"overdue"}

    minimist = next(i for i in items if i["affected_component_name"] == "minimist")
    detail = await get_vulnerability_detail(session, finding_id=minimist["id"], actor=actor)
    assert (detail["status"], detail["verdict_status"]) == ("not_affected", "not_affected")
    # The drawer reads the identity row's deadline, which a finalized pair
    # does not have until its first live judgment.
    assert (detail["sla_status"], detail["sla_due_date"]) == (None, None)
    # Its 32 open findings left the census: no SLA runs for them.
    assert census_before - census_after == 32

    chunks = [
        chunk
        async for chunk in stream_vulnerabilities_csv(
            session, project_id=world.project.id, actor=actor, filters={}
        )
    ]
    rows = list(csv.DictReader(io.StringIO("".join(chunks).lstrip("﻿"))))
    status_column = next(c for c in rows[0] if c.strip().lower() == "status")
    cve_column = next(c for c in rows[0] if "cve" in c.lower())
    by_cve = {row[cve_column]: row[status_column] for row in rows}
    assert by_cve[CRITICAL] == "not_affected"
    assert {v for k, v in by_cve.items() if k != CRITICAL and "44906" not in k} >= {"new"}

    # The gate reads the identity row: the critical is not affected, so it
    # passes; take the person's verdict away there and it fails.
    gate = await evaluate_gate(session, world.project.id, scan_id=scan)
    assert (gate.gate, gate.critical_cve_count) == ("pass", 0)
    await session.rollback()
    for fid in world.identities(scan, "minimist"):
        world.set_finding(fid, verdict_status=None)
    gate = await evaluate_gate(session, world.project.id, scan_id=scan)
    assert gate.critical_cve_count == 1


# ---------------------------------------------------------------------------
# Rule 5: finalize, then live judgment
# ---------------------------------------------------------------------------


def test_after_a_finalize_the_next_baseline_scan_is_judged_live(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Axios's 25 findings going at once is not held as a sudden drop here.
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "100")
    report = load(NPM)
    branch = world.run("source", report, ref="feature/x")
    decide_not_affected(world, branch, "minimist")
    assert state(world) == "no_baseline_scan"
    assert finalize(world).finalized_reason == "no_baseline_scan"
    assert statuses([r for rows in findings(world).values() for r in rows]) == {None}

    # The first default branch scan, without lodash: live judgment opens what
    # it shows with the person's verdict and starts the SLA; lodash, which
    # only the branch scan showed, keeps no lifecycle.
    first = world.run("source", without(report, "lodash"))
    found = findings(world)
    assert statuses(found["minimist"]) == {"not_affected"}
    assert statuses(found["axios"]) == {"new"}
    for row in found["axios"] + found["minimist"]:
        assert row.sla_started_at is not None and row.resolved_at is None
    assert all(row.due_on is not None for row in found["axios"])
    assert statuses(found["lodash"]) == {None}
    (unit,) = units(world)
    assert unit.current_run_id == run_of(first).id
    assert run_of(branch).tool_family is None

    # The next one resolves what it no longer shows, as a live judgment.
    following = world.run("source", without(report, "lodash", "axios"))
    found = findings(world)
    assert {(r.status, r.resolution_context) for r in found["axios"]} == {("fixed", "general")}
    assert {r.resolved_at for r in found["axios"]} == {run_of(following).received_at}
    assert statuses(found["minimist"]) == {"not_affected"}


# ---------------------------------------------------------------------------
# Every refusal a finalize takes
# ---------------------------------------------------------------------------


def test_a_stale_pair_is_finalized(world: World) -> None:
    report = load(NPM)
    base = world.run("source", report)
    age(world, base, OLD)
    world.run("source", report, ref="feature/x")
    assert state(world) == "stale_baseline_scan"
    assert finalize(world).finalized_reason == "stale_baseline_scan"
    # The stale baseline scan does not start an SLA either.
    assert {r.sla_started_at for rows in findings(world).values() for r in rows} == {None}


def test_a_pair_with_no_unit_target_is_finalized(world: World) -> None:
    world.run("container", load(ROCKY))
    assert cutover.cutover_pair(world.s, world.project.id, "container").reason == ("no_unit_target")
    assert state(world, "container") == "no_unit_target"
    outcome = finalize(world, "container")
    assert (outcome.outcome, outcome.finalized_reason) == ("finalized", "no_unit_target")
    row = pair_row(world, "container")
    assert row is not None and row["sca_verdict_cutover_refusal"] is None


def test_a_pair_with_a_unit_already_judged_is_finalized(world: World) -> None:
    report = load(NPM)
    first_scan = world.run("source", report)
    world.run("source", without(report, "minimist"))
    world.s.execute(
        sa.update(SecurityCheckRun)
        .where(SecurityCheckRun.scan_id == first_scan)
        .values(tool_family=portal.TOOL_FAMILY, scan_target="source:")
    )
    world.s.commit()
    assert state(world) == "unit_already_judged"
    outcome = finalize(world)
    assert (outcome.outcome, outcome.finalized_reason) == ("finalized", "unit_already_judged")
    # No first resolution: minimist, which the current scan no longer shows,
    # is not resolved.
    assert statuses(findings(world)["minimist"]) == {None}


def test_an_archived_projects_pair_is_finalized_as_a_system_action(world: World) -> None:
    world.run("source", load(NPM), metadata=UPLOAD)
    world.archive()
    outcome = finalize(world)
    assert (outcome.outcome, outcome.archived) == ("finalized", True)
    (audit,) = [d for d in summary_rows(world) if d.get("event") == "pair_finalized"]
    assert audit["archived"] is True and audit["system_action"] is True


def test_with_the_finding_workflow_off_a_pair_is_finalized(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = world.run("source", load(NPM))
    decide_not_affected(world, scan, "minimist")
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    assert state(world) == "states_disabled"
    outcome = finalize(world)
    assert (outcome.outcome, outcome.finalized_reason) == ("finalized", "states_disabled")
    assert {r.verdict_status for r in findings(world)["minimist"]} == {"not_affected"}
    assert units(world) == []


def test_the_consistency_check_counts_no_unjudged_scan_while_the_workflow_is_off(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pair finalized with the finding workflow off gets default branch
    scans live judgment does not judge (2b-09a skips them); that is not a
    defect until the workflow is on."""
    from services.sca_verdict_consistency import unjudged_scans

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    report = load(NPM)
    world.run("source", report)
    assert finalize(world).finalized_reason == "states_disabled"
    world.s.execute(
        sa.update(J)
        .where(J.project_id == world.project.id)
        .values(sca_verdict_cutover_at=J.sca_verdict_cutover_at - timedelta(days=3))
    )
    world.s.commit()
    later = world.run("source", report)
    age(world, later, timedelta(days=1))
    with sync_session_scope() as s:
        assert unjudged_scans(s, [world.project.id]) == []
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    with sync_session_scope() as s:
        assert unjudged_scans(s, [world.project.id]) == [(world.project.id, "sca", 1)]


# ---------------------------------------------------------------------------
# The script
# ---------------------------------------------------------------------------


def test_the_script_previews_finalizes_and_checks(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    project = ["--project", str(world.project.id)]
    world.run("source", load(NPM), metadata=UPLOAD)
    world.run("container", load(ROCKY))

    assert main(["--check", *project]) == 1
    capsys.readouterr()
    assert main(["--finalize", "--dry-run", *project]) == 0
    out = capsys.readouterr().out
    # The container pair is pending until a cutover tries it.
    assert "pairs_finalized: 1" in out and "finalized_upload_only: 1" in out
    assert "skipped_pending: 1" in out
    assert "finalized: no (preview only)" in out
    assert state(world) == "upload_only"

    assert main(["--finalize", *project]) == 1
    out = capsys.readouterr().out
    assert "finalized_upload_only: 1" in out and "pairs_left_pending: 1" in out
    assert state(world) == "cut_over"

    # The cutover refuses the container pair; a finalize then ends it.
    assert main(project) == 1
    capsys.readouterr()
    assert state(world, "container") == "no_unit_target"
    assert main(["--finalize", *project]) == 0
    out = capsys.readouterr().out
    assert "finalized_no_unit_target: 1" in out and "pairs_left: 0" in out
    assert "approvals_left_finding_id: 0" in out
    assert main(["--check", *project]) == 0
    out = capsys.readouterr().out
    assert "pairs_finalized: 2" in out
    assert "pairs_finalized_no_unit_target: 1" in out and "pairs_finalized_upload_only: 1" in out


@pytest.mark.parametrize("argv", [["--finalize", "--check"], ["--finalize", "--dry-run", "--arm"]])
def test_finalize_with_check_or_arm_is_a_usage_error(argv: list[str]) -> None:
    from scripts.sca_verdict_cutover import main

    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2


# ---------------------------------------------------------------------------
# Decided requests
# ---------------------------------------------------------------------------


def _decided_request(world: World, snapshot_id: uuid.UUID, state_: str = "approved") -> uuid.UUID:
    approval_id: uuid.UUID = world.s.execute(
        sa.insert(TA)
        .values(
            finding_id=snapshot_id,
            team_id=world.team.id,
            target_status="not_affected",
            justification="code_not_reachable",
            state=state_,
            decided_at=func.now(),
            decision_note="agreed",
        )
        .returning(TA.id)
    ).scalar_one()
    world.s.commit()
    return approval_id


def _request(world: World, approval_id: uuid.UUID) -> tuple[Any, ...]:
    with sync_session_scope() as s:
        return tuple(
            s.execute(
                select(TA.finding_id, TA.security_finding_id, TA.state, TA.decision_note).where(
                    TA.id == approval_id
                )
            ).one()
        )


def _snapshot(world: World, scan_id: uuid.UUID, package: str) -> tuple[uuid.UUID, uuid.UUID]:
    vid, fid = world.s.execute(
        select(VF.id, VF.security_finding_id)
        .join(F, F.id == VF.security_finding_id)
        .where(VF.scan_id == scan_id, F.package_purl.like(f"%/{package}@%"))
        .limit(1)
    ).one()
    return vid, fid


def test_a_finalize_moves_the_decided_requests(world: World) -> None:
    scan = world.run("source", load(NPM), metadata=UPLOAD)
    vid, fid = _snapshot(world, scan, "minimist")
    approval = _decided_request(world, vid, "rejected")
    outcome = finalize(world)
    assert outcome.approvals_decided_moved == 1
    assert _request(world, approval) == (None, fid, "rejected", "agreed")


def test_the_one_off_moves_the_requests_of_a_pair_cut_over_before(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    report = load(NPM)
    world.run("source", report)
    scan = world.run("source", without(report, "minimist"))
    assert cutover.cutover_pair(world.s, world.project.id, "sca").outcome == "cut_over"
    # A request decided on a scan row of a pair cut over before stage 2b-16b
    # (the cutover then left decided requests where they were).
    vid, fid = _snapshot(world, scan, "axios")
    approval = _decided_request(world, vid)
    project = ["--project", str(world.project.id)]
    assert main(["--check", *project]) == 1
    assert "approvals_left_finding_id: 1" in capsys.readouterr().out

    moved = cutover.run_approval_moves(project_ids=[world.project.id])
    assert (moved.pairs, moved.moved, moved.failed) == (1, 1, 0)
    assert _request(world, approval) == (None, fid, "approved", "agreed")
    with sync_session_scope() as s:
        (audit,) = s.execute(
            select(AuditLog.diff).where(
                AuditLog.target_table == "transition_approvals",
                AuditLog.target_id == str(approval),
            )
        ).scalars()
    assert audit is not None
    assert (audit["event"], audit["previous_finding_id"]) == ("approval_moved", str(vid))
    # Idempotent: nothing is left to move.
    again = cutover.run_approval_moves(project_ids=[world.project.id])
    assert (again.pairs, again.moved) == (0, 0)
    assert main(["--check", *project]) == 0
    assert "approvals_left_finding_id: 0" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# The beat
# ---------------------------------------------------------------------------


def _beat_on(world: World, monkeypatch: pytest.MonkeyPatch) -> Any:
    from tasks import sca_verdict_cutover as task

    real_cutover, real_finalize, real_states = (
        cutover.run_cutover,
        cutover.run_finalize,
        cutover.pair_states,
    )
    ids = [world.project.id]
    monkeypatch.setattr(task, "run_cutover", lambda **kw: real_cutover(project_ids=ids, **kw))
    monkeypatch.setattr(task, "run_finalize", lambda **kw: real_finalize(project_ids=ids, **kw))
    monkeypatch.setattr(task, "pair_states", lambda s, project_ids=None: real_states(s, ids))
    monkeypatch.setattr(
        task, "run_approval_moves", lambda **kw: cutover.run_approval_moves(project_ids=ids, **kw)
    )
    monkeypatch.setattr(task, "record_pass", lambda pairs: {})
    monkeypatch.setattr(task, "_armed", lambda: True)
    monkeypatch.setenv("SCA_VERDICT_CUTOVER_ENABLED", "true")
    return task


def _left_since(world: World, by: timedelta) -> None:
    world.s.execute(
        sa.update(J)
        .where(J.project_id == world.project.id)
        .values(sca_verdict_left_since=J.sca_verdict_left_since - by)
    )
    world.s.commit()


def test_the_beat_finalizes_a_pair_left_for_the_same_reason_long_enough(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = _beat_on(world, monkeypatch)
    world.run("source", load(NPM), metadata=UPLOAD)

    result = task.sca_verdict_cutover_task.run()
    assert result["finalize_after_days"] == 30 and result["finalize_pairs_finalized"] == 0
    row = pair_row(world)
    assert row is not None and row["sca_verdict_left_state"] == "upload_only"
    since = row["sca_verdict_left_since"]
    # The same state again: the time it started is kept.
    task.sca_verdict_cutover_task.run()
    row = pair_row(world)
    assert row is not None and row["sca_verdict_left_since"] == since

    _left_since(world, timedelta(days=29))
    assert task.sca_verdict_cutover_task.run()["finalize_pairs_finalized"] == 0
    _left_since(world, timedelta(days=2))
    result = task.sca_verdict_cutover_task.run()
    assert result["finalize_pairs_finalized"] == 1
    assert result["finalize_finalized_upload_only"] == 1
    row = pair_row(world)
    assert row is not None
    assert row["sca_verdict_finalized_reason"] == "upload_only"
    assert (row["sca_verdict_left_state"], row["sca_verdict_left_since"]) == (None, None)
    (audit,) = [d for d in summary_rows(world) if d.get("event") == "pair_finalized"]
    assert audit["invoked_by"] == "beat"


def test_a_changed_reason_starts_the_wait_again(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = _beat_on(world, monkeypatch)
    report = load(NPM)
    world.run("source", report, metadata=UPLOAD)
    task.sca_verdict_cutover_task.run()
    _left_since(world, timedelta(days=40))
    # A branch scan: the pair is now no_baseline_scan, a new reason.
    world.run("source", report, ref="feature/x")
    result = task.sca_verdict_cutover_task.run()
    assert result["finalize_pairs_finalized"] == 0
    row = pair_row(world)
    assert row is not None and row["sca_verdict_left_state"] == "no_baseline_scan"
    assert row["sca_verdict_cutover_at"] is None


def test_zero_days_turns_the_beats_finalize_off(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = _beat_on(world, monkeypatch)
    monkeypatch.setenv("SCA_VERDICT_FINALIZE_AFTER_DAYS", "0")
    world.run("source", load(NPM), metadata=UPLOAD)
    task.sca_verdict_cutover_task.run()
    _left_since(world, timedelta(days=400))
    result = task.sca_verdict_cutover_task.run()
    assert result["finalize_after_days"] == 0
    assert "finalize_pairs_finalized" not in result
    assert state(world) == "upload_only"


# ---------------------------------------------------------------------------
# New pairs once converged
# ---------------------------------------------------------------------------


def _converge(states_enabled: bool = True) -> None:
    with sync_session_scope() as s:
        s.execute(
            sa.insert(ScaVerdictCutoverArming).values(
                id=1,
                operator="test",
                pair_counts={"states_enabled": states_enabled},
                converged_at=func.now(),
            )
        )
        s.commit()


@pytest.mark.usefixtures("no_arming")
@pytest.mark.parametrize("case", ["flag_off", "armed_with_another_setting"])
def test_a_new_pair_starts_on_the_scan_rows_unless_the_cutover_is_on_and_armed(
    world: World, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Security review of 2b-16b: convergence alone does not finalize a new
    pair; the cutover must be on and armed with the finding workflow setting
    in force, as the beat requires."""
    if case == "flag_off":
        monkeypatch.setenv("SCA_VERDICT_CUTOVER_ENABLED", "false")
        _converge()
    else:
        monkeypatch.setenv("SCA_VERDICT_CUTOVER_ENABLED", "true")
        _converge(states_enabled=False)
    world.run("container", load(ROCKY), image="registry.example.com/team/app:1")
    assert pair_row(world, "container") is None
    assert state(world, "container") == "pending"


@pytest.mark.usefixtures("no_arming")
def test_a_reverse_sync_ends_convergence(world: World) -> None:
    from services.sca_verdict_reverse_sync import reverse_pair

    world.run("source", load(NPM), metadata=UPLOAD)
    assert finalize(world).outcome == "finalized"
    _converge()
    with sync_session_scope() as s:
        assert reverse_pair(s, world.project.id, "sca").outcome == "reversed"
    with sync_session_scope() as s:
        assert s.execute(select(ScaVerdictCutoverArming.converged_at)).scalar_one() is None
        assert cutover.converged(s) is False


@pytest.mark.usefixtures("no_arming")
def test_once_converged_a_new_pair_starts_finalized_and_is_judged_live(world: World) -> None:
    report = load(NPM)
    # Before convergence a new pair starts on the scan rows.
    branch = world.run("source", report, ref="feature/x")
    assert pair_row(world) is None
    assert state(world) == "no_baseline_scan"

    _converge()
    # A pair with rows already is not new: the next save leaves it.
    world.run("source", report, ref="feature/y")
    assert state(world) == "no_baseline_scan"
    assert run_of(branch).tool_family is None

    # A container pair with nothing yet starts finalized at its first save.
    image = world.run("container", load(ROCKY), image="registry.example.com/team/app:1")
    row = pair_row(world, "container")
    assert row is not None and row["sca_verdict_finalized_reason"] == "new_pair"
    assert state(world, "container") == "cut_over"
    (audit,) = [d for d in summary_rows(world, "container") if d.get("event") == "pair_finalized"]
    assert (audit["finalized_reason"], audit["invoked_by"]) == ("new_pair", "scan_save")
    # Its first default branch scan was judged live in the same success.
    found = [r for rows in findings(world, "container").values() for r in rows]
    assert found and statuses(found) == {"new"}
    assert all(r.sla_started_at is not None for r in found)
    (unit,) = units(world)
    assert unit.current_run_id == run_of(image).id


@pytest.mark.usefixtures("no_arming")
def test_the_beat_finalizes_a_pair_with_no_rows_once_converged(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = _beat_on(world, monkeypatch)
    # A branch scan that found nothing: no row is ever saved for this pair.
    world.run("source", without(load(NPM), "axios", "lodash", "minimist"), ref="feature/x")
    assert state(world) == "no_baseline_scan"
    assert task.sca_verdict_cutover_task.run()["finalize_pairs_finalized"] == 0
    _converge()
    result = task.sca_verdict_cutover_task.run()
    assert result["finalize_finalized_new_pair"] == 1
    row = pair_row(world)
    assert row is not None and row["sca_verdict_finalized_reason"] == "new_pair"


@pytest.mark.usefixtures("no_arming")
def test_convergence_is_recorded_only_when_armed_and_nothing_is_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with sync_session_scope() as s:
        monkeypatch.setattr(cutover, "remaining", lambda session: {})
        assert cutover.mark_converged(s) is False  # not armed: no marker row
        s.execute(
            sa.insert(ScaVerdictCutoverArming).values(
                id=1, operator="test", pair_counts={"states_enabled": True}
            )
        )
        monkeypatch.setattr(cutover, "remaining", lambda session: {"pending": 1})
        assert cutover.mark_converged(s) is False
        assert cutover.converged(s) is False
        monkeypatch.setattr(cutover, "remaining", lambda session: {})
        assert cutover.mark_converged(s) is True
        first = s.execute(select(ScaVerdictCutoverArming.converged_at)).scalar_one()
        s.commit()
    with sync_session_scope() as s:
        # Kept from then on, even when a pair is left again.
        monkeypatch.setattr(cutover, "remaining", lambda session: {"pending": 1})
        assert cutover.mark_converged(s) is True
        monkeypatch.setattr(cutover, "remaining", lambda session: {})
        cutover.mark_converged(s)
        assert s.execute(select(ScaVerdictCutoverArming.converged_at)).scalar_one() == first


# ---------------------------------------------------------------------------
# Reverse sync, admin status
# ---------------------------------------------------------------------------


def test_a_reverse_sync_of_a_finalized_pair_clears_the_reason(world: World) -> None:
    from services.sca_verdict_reverse_sync import reverse_pair

    scan = world.run("source", load(NPM), metadata=UPLOAD)
    decide_not_affected(world, scan, "minimist")
    assert finalize(world).outcome == "finalized"
    with sync_session_scope() as s:
        outcome = reverse_pair(s, world.project.id, "sca")
    assert outcome.outcome == "reversed", outcome
    row = pair_row(world)
    assert row is not None
    assert (row["sca_verdict_cutover_at"], row["sca_verdict_finalized_reason"]) == (None, None)
    assert state(world) == "upload_only"


async def test_the_admin_status_counts_finalized_pairs_and_old_kind_requests(
    world: World, client: Any
) -> None:
    from tests.integration.test_sca_verdict_cutover import _bearer, _super_admin

    scan = world.run("source", load(NPM), metadata=UPLOAD)
    admin = _super_admin(world)  # type: ignore[arg-type]
    headers = _bearer(admin, super_admin=True)
    before = (await client.get("/v1/admin/sca-verdict-cutover", headers=headers)).json()
    vid, _ = _snapshot(world, scan, "axios")
    _decided_request(world, vid)
    assert finalize(world).outcome == "finalized"
    body = (await client.get("/v1/admin/sca-verdict-cutover", headers=headers)).json()
    assert set(body["finalized"]) == set(cutover.FINALIZABLE_STATES) | {"new_pair"}
    assert body["finalized"]["upload_only"] == before["finalized"]["upload_only"] + 1
    # The finalize moved the request it found.
    assert body["old_kind_approvals"] == before["old_kind_approvals"]


@pytest.fixture
async def client() -> AsyncIterator[Any]:
    from httpx import ASGITransport, AsyncClient

    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac
