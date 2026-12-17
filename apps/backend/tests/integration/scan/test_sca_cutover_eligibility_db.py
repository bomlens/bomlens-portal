# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-12b: which pairs the SCA verdict cutover may move, and when the
beat may start, on real Postgres.

Every scan is a recorded Trivy output (``tests/fixtures/trivy/PROVENANCE.md``,
hardening rule 3) saved through the real persist path and succeeded through
``claim_success``. The cutover, the script and the task run in sessions of
their own and every result is read back on another, so a write that did not
commit fails here (rule 6).

What this pins:

* ``stale_baseline_scan``: a pair whose latest succeeded scan is not a
  baseline scan and whose latest baseline scan finished more than
  ``SECURITY_CHECK_TARGET_RETIRE_DAYS`` ago is not cut over; a fresh
  baseline scan, or the latest scan being the old baseline scan, lets it go;
* ``upload_only``: a source pair with only uploaded archives is left and not
  told to set its default branch; a git branch scan beside them makes it
  ``no_baseline_scan`` again;
* a refusal only a new scan ends (``no_unit_target``, ``units_held``) is
  recorded, read by the pair states, not tried again by the beat, tried by
  the script, and ended by a new scan or a project change (rule 5: refuse,
  scan, cut over);
* the preview counts the findings whose build gate read changes on scans
  that are not baseline scans, as a run does;
* the project API and the admin status list the pairs whose default branch
  needs a look, with their state, and leave ``upload_only`` out;
* arming: a full ``--dry-run`` arms the beat with its operator and counts, a
  narrowed one or one with a failed pair does not; the beat skips as
  ``not_armed`` and moves nothing until armed;
* the project's current vulnerability list shows the lifecycle only on a
  baseline scan of a cut-over pair.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    AuditLog,
    Membership,
    Project,
    Scan,
    ScaVerdictCutoverArming,
    SecurityCheckJudgmentState,
    SecurityFinding,
    User,
    VulnerabilityFinding,
)
from services import sca_verdict_cutover as cutover
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests.integration.scan.test_sca_cutover_first_resolution_db import (
    APP,
    NPM,
    ROCKY,
    T1,
    World,
    load,
    without,
)

pytestmark = pytest.mark.integration

F = SecurityFinding
VF = VulnerabilityFinding
J = SecurityCheckJudgmentState
OLD = timedelta(days=100)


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
async def client() -> AsyncIterator[Any]:
    from httpx import ASGITransport, AsyncClient

    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
def no_arming() -> Iterator[None]:
    """The arming marker is one row for the installation: these tests start
    and end without it (the test role owns the table; the application role
    has no DELETE)."""

    def clear() -> None:
        with sync_session_scope() as s:
            s.execute(sa.delete(ScaVerdictCutoverArming))
            s.commit()

    clear()
    yield
    clear()


def state(world: World, gate: str = "sca") -> str:
    with sync_session_scope() as s:
        rows = cutover.pair_states(s, [world.project.id])
    found = {check_type: value for _, check_type, value in rows}
    return found[gate]


def judgment(world: World, gate: str = "sca") -> tuple[Any, ...] | None:
    with sync_session_scope() as s:
        row = s.execute(
            select(
                J.sca_verdict_cutover_at,
                J.sca_verdict_cutover_refusal,
                J.sca_verdict_cutover_refused_at,
                J.sca_verdict_cutover_refusal_basis,
            ).where(J.project_id == world.project.id, J.check_type == gate)
        ).one_or_none()
    return None if row is None else tuple(row)


def age(world: World, scan_id: Any, by: timedelta) -> None:
    """Move a scan's creation and completion ``by`` into the past."""
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == scan_id)
        .values(created_at=Scan.created_at - by, completed_at=Scan.completed_at - by)
    )
    world.s.commit()


def cut(world: World, gate: str = "sca", **kwargs: Any) -> cutover.PairCutover:
    with sync_session_scope() as s:
        return cutover.cutover_pair(s, world.project.id, gate, **kwargs)


# ---------------------------------------------------------------------------
# stale_baseline_scan
# ---------------------------------------------------------------------------


def test_a_pair_whose_baseline_scan_is_stale_is_not_cut_over(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = load(NPM)
    base = world.run("source", report)
    age(world, base, OLD)
    world.run("source", report, ref="feature/x")

    assert state(world) == "stale_baseline_scan"
    outcome = cut(world)
    assert (outcome.outcome, outcome.reason) == ("skipped", "stale_baseline_scan")
    assert judgment(world) is None
    # The setting is read at each call: a window that reaches the scan lets
    # the pair go.
    monkeypatch.setenv("SECURITY_CHECK_TARGET_RETIRE_DAYS", "120")
    assert state(world) == "pending"
    monkeypatch.delenv("SECURITY_CHECK_TARGET_RETIRE_DAYS")
    assert state(world) == "stale_baseline_scan"

    # A fresh baseline scan: the pair moves (rule 5).
    world.run("source", report)
    assert state(world) == "pending"
    assert cut(world).outcome == "cut_over"
    assert state(world) == "cut_over"


def test_a_pair_whose_latest_scan_is_its_old_baseline_scan_is_pending(world: World) -> None:
    """Old alone is not stale: nothing newer has passed the baseline scan."""
    report = load(NPM)
    pr = world.run("source", report, ref="feature/x")
    base = world.run("source", report)
    age(world, pr, OLD + timedelta(days=1))
    age(world, base, OLD)
    assert state(world) == "pending"
    assert cut(world).outcome == "cut_over"


def test_a_recent_baseline_scan_behind_a_newer_branch_scan_is_pending(world: World) -> None:
    report = load(NPM)
    world.run("source", report)
    world.run("source", report, ref="feature/x")
    assert state(world) == "pending"


# ---------------------------------------------------------------------------
# upload_only
# ---------------------------------------------------------------------------


async def test_a_source_pair_with_only_uploaded_archives_is_upload_only(
    world: World, session: AsyncSession, client: Any
) -> None:
    from tests.integration.test_sca_verdict_cutover import _bearer, _super_admin

    report = load(NPM)
    world.run("source", report, metadata={"source_type": "upload"})
    assert state(world) == "upload_only"
    outcome = cut(world)
    assert (outcome.outcome, outcome.reason) == ("skipped", "upload_only")
    assert judgment(world) is None
    # Not told to set its default branch: no default branch makes an upload a
    # baseline scan.
    assert await cutover.project_pair_states(session, world.project.id) == [("sca", "upload_only")]
    admin = _super_admin(world)  # type: ignore[arg-type]
    body = (
        await client.get("/v1/admin/sca-verdict-cutover", headers=_bearer(admin, super_admin=True))
    ).json()
    assert not any(i["project_id"] == str(world.project.id) for i in body["default_branch_needed"])
    member = _member(world)
    project = (await client.get(f"/v1/projects/{world.project.id}", headers=_bearer(member))).json()
    assert project["verdict_cutover"] == [
        {"check_type": "sca", "state": "upload_only", "needs_default_branch": False}
    ]

    # A git branch scan beside it: a default branch scan could exist.
    world.run("source", report, ref="feature/x")
    assert state(world) == "no_baseline_scan"
    project = (await client.get(f"/v1/projects/{world.project.id}", headers=_bearer(member))).json()
    assert project["verdict_cutover"] == [
        {"check_type": "sca", "state": "no_baseline_scan", "needs_default_branch": True}
    ]


async def test_the_admin_status_lists_a_stale_pair_with_its_state(
    world: World, client: Any
) -> None:
    from tests.integration.test_sca_verdict_cutover import _bearer, _super_admin

    report = load(NPM)
    age(world, world.run("source", report), OLD)
    world.run("source", report, ref="feature/x")
    admin = _super_admin(world)  # type: ignore[arg-type]
    body = (
        await client.get("/v1/admin/sca-verdict-cutover", headers=_bearer(admin, super_admin=True))
    ).json()
    assert body["pairs"]["stale_baseline_scan"] >= 1
    if body["default_branch_needed_total"] <= cutover.DEFAULT_BRANCH_LISTED:
        mine = [
            i for i in body["default_branch_needed"] if i["project_id"] == str(world.project.id)
        ]
        assert [(i["check_type"], i["state"]) for i in mine] == [("sca", "stale_baseline_scan")]
    member = _member(world)
    project = (await client.get(f"/v1/projects/{world.project.id}", headers=_bearer(member))).json()
    assert project["verdict_cutover"] == [
        {"check_type": "sca", "state": "stale_baseline_scan", "needs_default_branch": True}
    ]


def _member(world: World) -> User:
    user = User(
        email=f"dev-{world.project.id.hex[:8]}@example.com", hashed_password="x", full_name="Dev"
    )
    world.s.add(user)
    world.s.flush()
    world.s.add(Membership(user_id=user.id, team_id=world.team.id, role="developer"))
    world.s.commit()
    return user


# ---------------------------------------------------------------------------
# Refusals only a new scan ends
# ---------------------------------------------------------------------------


def test_a_no_unit_target_refusal_is_recorded_and_ended_by_a_new_scan(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.run("container", load(ROCKY))
    assert state(world, "container") == "pending"
    outcome = cut(world, "container")
    assert (outcome.outcome, outcome.reason) == ("skipped", "no_unit_target")
    recorded = judgment(world, "container")
    assert recorded is not None
    cutover_at, refusal, refused_at, basis = recorded
    assert (cutover_at, refusal) == (None, "no_unit_target")
    assert refused_at is not None and basis is not None
    assert state(world, "container") == "no_unit_target"

    # The beat does not try it again; the script does.
    tried: list[Any] = []
    real = cutover.cutover_pair

    def spy(session: Session, project_id: Any, check_type: str, **kwargs: Any) -> Any:
        tried.append((project_id, check_type))
        return real(session, project_id, check_type, **kwargs)

    monkeypatch.setattr(cutover, "cutover_pair", spy)
    beat = cutover.run_cutover(project_ids=[world.project.id])
    assert tried == [] and beat.skipped == {"no_unit_target": 1}
    script = cutover.run_cutover(project_ids=[world.project.id], retry_refused=True)
    assert tried == [(world.project.id, "container")]
    assert script.skipped == {"no_unit_target": 1}

    # A scan with a readable image: the refusal is over and the pair moves.
    world.run("container", load(ROCKY), image=f"{APP}:2")
    assert state(world, "container") == "pending"
    assert cut(world, "container").outcome == "cut_over"
    after = judgment(world, "container")
    assert after is not None and after[0] is not None
    assert after[1:] == (None, None, None)


def test_a_project_change_ends_a_recorded_refusal(world: World) -> None:
    """A changed default branch changes which scans are baseline scans; any
    project change after the refusal's basis ends it."""
    world.run("container", load(ROCKY))
    cut(world, "container")
    recorded = judgment(world, "container")
    assert recorded is not None
    basis = recorded[3]
    for moved, expected in (
        (basis, "no_unit_target"),
        (basis + timedelta(microseconds=1), "pending"),
    ):
        world.s.execute(
            sa.update(Project).where(Project.id == world.project.id).values(updated_at=moved)
        )
        world.s.commit()
        assert state(world, "container") == expected, moved


def test_a_refusal_basis_in_the_future_still_lets_an_older_scan_hold_it(world: World) -> None:
    """The basis is compared with the columns it was taken from: a scan that
    finished before it does not end the refusal, one after does."""
    world.run("container", load(ROCKY))
    cut(world, "container")
    recorded = judgment(world, "container")
    assert recorded is not None
    other = world.run("container", load(ROCKY))
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == other)
        .values(completed_at=recorded[3], created_at=recorded[3] - timedelta(minutes=1))
    )
    world.s.commit()
    assert state(world, "container") == "no_unit_target"
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == other)
        .values(completed_at=recorded[3] + timedelta(microseconds=1))
    )
    world.s.commit()
    assert state(world, "container") == "pending"


def test_a_pair_whose_every_unit_is_held_is_recorded_and_a_dry_run_records_too(
    world: World,
) -> None:
    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "axios"))
    # A preview finds it too, and records what it found; it moves nothing.
    preview = cut(world, dry_run=True)
    assert (preview.outcome, preview.reason) == ("skipped", "units_held")
    assert [u.held for u in preview.first_resolution.by_unit] == ["drop"]
    recorded = judgment(world)
    assert recorded is not None and recorded[:2] == (None, "units_held")
    assert state(world) == "units_held"
    with sync_session_scope() as s:
        statuses = set(
            s.execute(select(F.status).where(F.project_id == world.project.id)).scalars()
        )
    assert statuses == {None}


def test_a_refused_pair_counts_nothing_in_the_pass_totals(world: World) -> None:
    """A refused pair rolled back: its line keeps what it found, the pass
    totals (the preview's and the arming marker's) leave it out."""
    report = load(NPM)
    base = world.run("source", report)
    world.run("source", without(report, "axios"))
    world.set_snapshot(base, "lodash", status="not_affected", analyzed_at=T1)
    summary = cutover.run_cutover(project_ids=[world.project.id], dry_run=True)
    assert summary.skipped == {"units_held": 1}
    (pair,) = summary.pairs
    assert pair.verdicts_transferred > 0 and pair.first_detection_written > 0
    assert summary.verdicts_transferred == 0
    assert summary.as_dict()["verdicts_transferred"] == 0


# ---------------------------------------------------------------------------
# Gate reads the move changes
# ---------------------------------------------------------------------------


def test_the_preview_counts_the_gate_reads_that_change_on_branch_scans(world: World) -> None:
    """A person's fixed of minimist, which the default branch upgraded, on a
    pull request scan that still has it: after the move the build gate of
    that scan reads it ``new`` (plan 4.0)."""
    report = load(NPM)
    base = world.run("source", report)
    pr = world.run("source", report, ref="feature/x")
    world.run("source", without(report, "minimist"))
    fixed = world.set_snapshot(base, "minimist", status="fixed", analyzed_at=T1)
    world.set_snapshot(pr, "minimist", status="fixed", analyzed_at=T1)
    assert fixed

    preview = cut(world, dry_run=True)
    assert preview.outcome == "cut_over"
    assert preview.gate_fixed_read_new == len(fixed)
    assert preview.gate_read_changes >= preview.gate_fixed_read_new
    real = cut(world)
    assert (real.gate_read_changes, real.gate_fixed_read_new) == (
        preview.gate_read_changes,
        preview.gate_fixed_read_new,
    )
    from tests.integration.scan.test_sca_cutover_first_resolution_db import summary

    diff = summary(world)
    assert diff["gate_fixed_read_new"] == len(fixed)
    assert diff["gate_read_changes"] == real.gate_read_changes


def test_no_gate_read_changes_without_a_branch_scan(world: World) -> None:
    """Reads on baseline scans are not counted, even where the move changes
    them: an older baseline scan's own conflicting verdict reads the winner
    after it, which no pull request's gate sees."""
    report = load(NPM)
    base = world.run("source", report)
    current = world.run("source", without(report, "minimist"))
    world.set_snapshot(base, "minimist", status="fixed", analyzed_at=T1)
    world.set_snapshot(base, "axios", status="analyzing", analyzed_at=T1)
    world.set_snapshot(current, "axios", status="not_affected", analyzed_at=T1 + timedelta(days=1))
    preview = cut(world, dry_run=True)
    assert preview.conflicts > 0
    assert (preview.gate_read_changes, preview.gate_fixed_read_new) == (0, 0)


# ---------------------------------------------------------------------------
# Arming
# ---------------------------------------------------------------------------


def _narrow_script_to(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """The full preview covers every pair of the database, which holds other
    tests' projects; here it covers this world's."""
    from scripts import sca_verdict_cutover as script

    real = cutover.pair_states
    monkeypatch.setattr(script, "pair_states", lambda s, ids=None: real(s, [world.project.id]))


def _arming() -> tuple[Any, ...] | None:
    with sync_session_scope() as s:
        row = s.execute(
            select(
                ScaVerdictCutoverArming.armed_at,
                ScaVerdictCutoverArming.operator,
                ScaVerdictCutoverArming.pair_counts,
            )
        ).one_or_none()
    return None if row is None else tuple(row)


@pytest.mark.usefixtures("no_arming")
def test_a_full_dry_run_arms_the_beat_and_a_narrowed_one_does_not(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "minimist"))
    world.run("container", load(ROCKY))

    assert main(["--dry-run", "--project", str(world.project.id)]) == 0
    assert "armed: no (a preview narrowed by --project" in capsys.readouterr().out
    assert _arming() is None

    _narrow_script_to(world, monkeypatch)
    assert main(["--dry-run", "--arm", "--operator", "  ops-on-call  "]) == 0
    out = capsys.readouterr().out
    assert "armed: yes" in out and "operator=ops-on-call" in out
    assert f"skipped project_id={world.project.id} check_type=container" in out
    marked = _arming()
    assert marked is not None
    _, operator, counts = marked
    assert operator == "ops-on-call"
    assert counts["would_cut_over"] == 1
    assert counts["skipped"] == {"no_unit_target": 1}
    # The narrowed preview before it recorded the container pair's refusal.
    assert (counts["states"]["pending"], counts["states"]["no_unit_target"]) == (1, 1)
    assert counts["failed"] == 0
    # Nothing moved.
    assert state(world) == "pending"


@pytest.mark.usefixtures("no_arming")
def test_a_full_preview_arms_only_with_arm(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Stage 2b-13 review: reading the counts and arming are two steps. A
    clean full preview without --arm writes no marker and no audit row."""
    from scripts.sca_verdict_cutover import PREVIEW_ONLY, main

    world.run("source", load(NPM))
    _narrow_script_to(world, monkeypatch)
    before = len(_arming_audits())
    assert main(["--dry-run", "--operator", "ops"]) == 0
    out = capsys.readouterr().out
    assert PREVIEW_ONLY in out and "armed: yes" not in out
    assert _arming() is None
    assert len(_arming_audits()) == before
    assert state(world) == "pending"

    assert main(["--dry-run", "--arm", "--operator", "ops"]) == 0
    assert "armed: yes" in capsys.readouterr().out
    assert _arming() is not None


@pytest.mark.usefixtures("no_arming")
@pytest.mark.parametrize(
    "argv",
    [
        ["--arm"],
        ["--check", "--arm"],
        ["--dry-run", "--arm", "--project", "00000000-0000-0000-0000-000000000001"],
    ],
)
def test_arm_outside_a_full_preview_is_a_usage_error(argv: list[str]) -> None:
    from scripts.sca_verdict_cutover import main

    with pytest.raises(SystemExit) as exit_info:
        main(argv)
    assert exit_info.value.code == 2
    assert _arming() is None


def _arming_audits() -> list[dict[str, Any]]:
    with sync_session_scope() as s:
        rows = s.execute(
            select(AuditLog.diff, AuditLog.actor_user_id)
            .where(
                AuditLog.target_table == "sca_verdict_cutover_arming",
                AuditLog.target_id == "1",
            )
            .order_by(AuditLog.created_at, AuditLog.id)
        ).all()
    assert all(actor is None for _, actor in rows)
    return [dict(diff or {}) for diff, _ in rows]


@pytest.mark.usefixtures("no_arming")
def test_each_arming_writes_a_system_audit_row_with_the_previous_marker(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    world.run("source", load(NPM))
    _narrow_script_to(world, monkeypatch)
    before = len(_arming_audits())
    assert main(["--dry-run", "--arm", "--operator", "first-op"]) == 0
    first = _arming()
    assert first is not None
    assert main(["--dry-run", "--arm", "--operator", "second-op"]) == 0
    capsys.readouterr()
    rows = _arming_audits()[before:]
    assert [r["event"] for r in rows] == ["cutover_armed", "cutover_armed"]
    assert (rows[0]["operator"], rows[0]["previous_operator"]) == ("first-op", None)
    assert rows[0]["previous_armed_at"] is None
    assert (rows[1]["operator"], rows[1]["previous_operator"]) == ("second-op", "first-op")
    assert rows[1]["previous_armed_at"] == first[0].isoformat()
    assert all(r["system_action"] is True for r in rows)
    assert rows[1]["pair_counts"]["states_enabled"] is True
    assert rows[1]["pair_counts"]["would_cut_over"] == 1


@pytest.mark.usefixtures("no_arming")
@pytest.mark.parametrize(
    ("outcome", "message"),
    [
        ("busy", "armed: no (1 pairs busy, 0 over the time budget; rerun, or --pair-seconds 0)"),
        (
            "time_budget",
            "armed: no (0 pairs busy, 1 over the time budget; rerun, or --pair-seconds 0)",
        ),
    ],
)
def test_a_preview_with_a_pair_busy_or_out_of_time_does_not_arm(
    world: World,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    outcome: str,
    message: str,
) -> None:
    """A pair the preview could not look at was not previewed."""
    from scripts.sca_verdict_cutover import main

    world.run("source", load(NPM))
    _narrow_script_to(world, monkeypatch)

    def not_looked_at(session: Session, project_id: Any, check_type: str, **kw: Any) -> Any:
        if outcome == "busy":
            raise cutover.CutoverBusy(f"{project_id}:{check_type}")
        return cutover.PairCutover(
            project_id, check_type, outcome="skipped", reason="time_budget", dry_run=True
        )

    monkeypatch.setattr(cutover, "cutover_pair", not_looked_at)
    before = len(_arming_audits())
    assert main(["--dry-run", "--arm"]) == 1
    assert message in capsys.readouterr().out
    assert _arming() is None
    assert len(_arming_audits()) == before


@pytest.mark.usefixtures("no_arming")
def test_a_preview_with_the_finding_workflow_off_does_not_arm(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    world.run("source", load(NPM))
    _narrow_script_to(world, monkeypatch)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    assert state(world) == "states_disabled"
    assert main(["--dry-run", "--arm"]) == 1
    assert "armed: no (SECURITY_FINDING_STATES_ENABLED is off" in capsys.readouterr().out
    assert _arming() is None


@pytest.mark.usefixtures("no_arming")
def test_a_marker_recorded_with_another_workflow_setting_does_not_arm_the_beat(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main
    from services.sca_verdict_cutover_arming import is_armed

    world.run("source", load(NPM))
    _narrow_script_to(world, monkeypatch)
    assert main(["--dry-run", "--arm"]) == 0
    capsys.readouterr()
    with sync_session_scope() as s:
        assert is_armed(s)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    with sync_session_scope() as s:
        assert not is_armed(s)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    # A marker without the setting (or with the other value) is not one.
    for recorded in ({"would_cut_over": 1}, {"states_enabled": False}):
        with sync_session_scope() as s:
            s.execute(sa.update(ScaVerdictCutoverArming).values(pair_counts=recorded))
            s.commit()
            assert not is_armed(s), recorded


@pytest.mark.usefixtures("no_arming")
def test_a_preview_with_a_failed_pair_does_not_arm(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    world.run("source", load(NPM))
    _narrow_script_to(world, monkeypatch)

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(cutover, "cutover_pair", broken)
    assert main(["--dry-run", "--arm"]) == 1
    assert "armed: no (1 pairs failed" in capsys.readouterr().out
    assert _arming() is None


@pytest.mark.usefixtures("no_arming")
def test_the_beat_moves_nothing_until_armed(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main
    from tasks import sca_verdict_cutover as task

    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "minimist"))
    real = cutover.run_cutover
    monkeypatch.setattr(
        task, "run_cutover", lambda **kw: real(project_ids=[world.project.id], **kw)
    )
    monkeypatch.setattr(task, "record_pass", lambda pairs: {})
    monkeypatch.setenv("SCA_VERDICT_CUTOVER_ENABLED", "true")

    assert task.sca_verdict_cutover_task.run() == {"skipped_reason": "not_armed"}
    assert state(world) == "pending"

    _narrow_script_to(world, monkeypatch)
    assert main(["--dry-run", "--arm"]) == 0
    capsys.readouterr()
    result = task.sca_verdict_cutover_task.run()
    assert result["pairs_cut_over"] == 1
    assert state(world) == "cut_over"


# ---------------------------------------------------------------------------
# The current list on a scan that is not a baseline scan
# ---------------------------------------------------------------------------


async def test_the_current_list_shows_the_lifecycle_only_on_a_baseline_scan(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import vulnerability_service

    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "minimist"))
    assert cut(world).outcome == "cut_over"
    with sync_session_scope() as s:
        resolved = set(
            s.execute(
                select(F.status).where(
                    F.project_id == world.project.id, F.resolution_context == "initial_calc"
                )
            ).scalars()
        )
    assert resolved == {"fixed"}
    # The newest scan is a pull request that still has minimist; nothing on
    # the main line names a ref, so it is the project's current scan.
    world.run("source", report, ref="feature/x")
    member = _member(world)
    actor = principal_for(member, team_ids=[world.team.id])

    modes: list[bool] = []
    real = vulnerability_service._list_verdicts

    def spy(scan_id: Any, *, pinned: bool) -> Any:
        modes.append(pinned)
        return real(scan_id, pinned=pinned)

    monkeypatch.setattr(vulnerability_service, "_list_verdicts", spy)
    items, _, _ = await vulnerability_service.list_project_vulnerabilities(
        session, project_id=world.project.id, actor=actor, limit=500
    )
    minimist = [i for i in items if i["affected_component_name"] == "minimist"]
    assert minimist and {i["status"] for i in minimist} == {"new"}
    # Read as a pinned scan, its deadline is the snapshot rule's (a pinned
    # view carries no identity deadline to read).
    assert all(i["sla_due_date"] is not None for i in minimist)
    assert modes == [True]

    # A baseline scan as the newest: the lifecycle again.
    world.run("source", without(report, "minimist"))
    await session.rollback()
    await vulnerability_service.list_project_vulnerabilities(
        session, project_id=world.project.id, actor=actor, limit=500
    )
    assert modes == [True, False]
