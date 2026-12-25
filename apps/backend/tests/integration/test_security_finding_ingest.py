# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stage 2a judgment on the ingest path (unit 2a-05) against real Postgres.

Every run goes through the real ingest task path (``run_ingest``: claim,
normalize, persist, judge, commit), and every assertion reads committed rows
through a session that did not write them (hardening rule 6). Documents are
the recorded tool outputs of ``tests/fixtures/sarif``; a "fixed" run is the
recorded document with whole results removed, which keeps the real density
and rule listing (rule 3).
"""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from integrations.sarif import NormalizerLimits, normalize_sarif
from models import (
    AuditLog,
    Project,
    SecurityCheckJudgmentState,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
)
from models import SecurityCheckRun as SecurityCheckRunModel
from models.security_check_vocab import (
    BASELINE_INELIGIBLE_API_REASONS,
    BASELINE_INELIGIBLE_REASON_VALUES,
)
from services.security_finding_ingest import AUDIT_REQUEST_ID
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team
from tests._security_check_ingest import findings_of, get_run, ingest_run, seed_upload
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

T0 = datetime.now(tz=UTC).replace(microsecond=0) - timedelta(days=20)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def workspace(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    return tmp_path


@pytest.fixture(autouse=True)
def states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


@pytest.fixture
async def other_project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


# ---------------------------------------------------------------------------
# Documents and runs
# ---------------------------------------------------------------------------


def variant(name: str, *changes: Callable[[dict[str, Any]], None]) -> bytes:
    document = fx.load(name)
    before = json.dumps(document, sort_keys=True)
    for change in changes:
        change(document)
    assert json.dumps(document, sort_keys=True) != before, "the change did not apply"
    return fx.encode(document)


def drop_results(keep: Callable[[dict[str, Any]], bool], *, prune_rules: bool = False) -> Any:
    """Remove whole results; with ``prune_rules`` also the rules no result
    uses, renumbering ``ruleIndex`` (what a fired-only tool writes)."""

    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        run["results"] = [r for r in run["results"] if keep(r)]
        if not prune_rules:
            return
        driver = run["tool"]["driver"]
        used = {r["ruleId"] for r in run["results"]}
        driver["rules"] = [rule for rule in driver["rules"] if rule["id"] in used]
        index = {rule["id"]: i for i, rule in enumerate(driver["rules"])}
        for result in run["results"]:
            if "ruleIndex" in result:
                result["ruleIndex"] = index[result["ruleId"]]

    return change


def fingerprints(data: bytes, gate: str) -> set[str]:
    return {r.fingerprint for r in normalize_sarif(data, check_type=gate).results}


def upload(
    project_id: uuid.UUID,
    data: bytes,
    *,
    gate: str,
    hours: float,
    eligible: bool = True,
    reasons: tuple[str, ...] | None = None,
    **columns: Any,
) -> uuid.UUID:
    """Seed and process one run received ``hours`` after T0."""
    if reasons is None:
        reasons = () if eligible else ("pull_request_trigger",)
    run_id = seed_upload(
        project_id,
        data,
        check_type=gate,
        reasons=reasons,
        received_at=T0 + timedelta(hours=hours),
        **columns,
    )
    assert ingest_run(run_id)["status"] == "completed"
    assert get_run(run_id).baseline_eligible is (eligible and not reasons)
    return run_id


# ---------------------------------------------------------------------------
# Reading committed rows
# ---------------------------------------------------------------------------


def units_of(project_id: uuid.UUID) -> list[SecurityCheckUnit]:
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(SecurityCheckUnit).where(SecurityCheckUnit.project_id == project_id)
            ).scalars()
        )
        session.expunge_all()
    return rows


def judgment_state(project_id: uuid.UUID, gate: str) -> SecurityCheckJudgmentState | None:
    """The state the stage 2a calculation wrote: a row that has no
    ``initial_calc_completed_at`` yet is one the priority store made (it keeps
    its revision there), and is not that calculation's."""
    with sync_session_scope() as session:
        row = session.get(SecurityCheckJudgmentState, (project_id, gate))
        if row is not None and row.initial_calc_completed_at is None:
            return None
        if row is not None:
            session.expunge(row)
        return row


def targets_of(project_id: uuid.UUID) -> dict[str, tuple[str, str | None]]:
    """``(state, hold_reason)`` per fingerprint (one unit per test)."""
    with sync_session_scope() as session:
        rows = session.execute(
            select(
                SecurityFinding.fingerprint,
                SecurityFindingTarget.state,
                SecurityFindingTarget.hold_reason,
            )
            .join(SecurityFinding, SecurityFinding.id == SecurityFindingTarget.finding_id)
            .where(SecurityFindingTarget.project_id == project_id)
        ).all()
    return {fingerprint: (state, reason) for fingerprint, state, reason in rows}


def by_fingerprint(project_id: uuid.UUID) -> dict[str, SecurityFinding]:
    return {f.fingerprint: f for f in findings_of(project_id)}


def audit_rows(project_id: uuid.UUID, table: str | None = None) -> int:
    """Audit rows of the project's team written by the worker."""
    with sync_session_scope() as session:
        team_id = session.execute(
            select(Project.team_id).where(Project.id == project_id)
        ).scalar_one()
        query = select(func.count()).select_from(AuditLog).where(AuditLog.group_id == team_id)
        if table is not None:
            query = query.where(AuditLog.target_table == table)
        return int(session.execute(query).scalar_one())


def judgment_audits(project_id: uuid.UUID, table: str | None = None) -> list[AuditLog]:
    """The explicit judgment audit rows of the project (R13)."""
    with sync_session_scope() as session:
        team_id = session.execute(
            select(Project.team_id).where(Project.id == project_id)
        ).scalar_one()
        query = select(AuditLog).where(
            AuditLog.group_id == team_id, AuditLog.request_id == AUDIT_REQUEST_ID
        )
        if table is not None:
            query = query.where(AuditLog.target_table == table)
        rows = list(session.execute(query.order_by(AuditLog.created_at)).scalars())
        session.expunge_all()
    return rows


def finding_audits(project_id: uuid.UUID, run_id: uuid.UUID) -> dict[str, list[str]]:
    """Transition kinds per finding id written for ``run_id``."""
    found: dict[str, list[str]] = {}
    for row in judgment_audits(project_id, "security_findings"):
        assert row.diff is not None and row.target_id is not None
        if row.diff["run_id"] == str(run_id):
            found.setdefault(row.target_id, []).append(row.diff["transition"])
    return found


def holds_of(project_id: uuid.UUID) -> list[SecurityFindingHold]:
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(SecurityFindingHold)
                .where(SecurityFindingHold.project_id == project_id)
                .order_by(SecurityFindingHold.created_at)
            ).scalars()
        )
        session.expunge_all()
    return rows


def hold_ids_of(project_id: uuid.UUID) -> dict[str, uuid.UUID | None]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(SecurityFinding.fingerprint, SecurityFindingTarget.hold_id)
            .join(SecurityFinding, SecurityFinding.id == SecurityFindingTarget.finding_id)
            .where(SecurityFindingTarget.project_id == project_id)
        ).all()
    return dict(rows)


def set_status(finding_id: uuid.UUID, status: str) -> None:
    """What a person's transition leaves (unit 2a-09 writes it later)."""
    values: dict[str, Any] = {"status": status}
    if status == "fixed":
        values["resolved_at"] = T0
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding).where(SecurityFinding.id == finding_id).values(**values)
        )
        session.commit()


def retire(unit_id: uuid.UUID) -> None:
    with sync_session_scope() as session:
        session.execute(
            update(SecurityCheckUnit)
            .where(SecurityCheckUnit.id == unit_id)
            .values(retired_at=T0, retired_kind="auto")
        )
        session.commit()


def read(name: str) -> bytes:
    return (fx.FIXTURES / name).read_bytes()


CHECKOV = read(fx.CHECKOV)
CHECKOV_RULE = "CKV_AWS_145"
SEMGREP = read(fx.SEMGREP)


def checkov_without_rule(*extra: Callable[[dict[str, Any]], None]) -> bytes:
    return variant(
        fx.CHECKOV,
        drop_results(lambda r: r["ruleId"] != CHECKOV_RULE, prune_rules=True),
        *extra,
    )


# ---------------------------------------------------------------------------
# Flag off: ingestion as in stage 1
# ---------------------------------------------------------------------------


def test_with_states_off_nothing_of_stage_2a_is_written(project, monkeypatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    first = upload(project.id, checkov_without_rule(), gate="iac", hours=0)
    # An older run (smaller order key) that arrives later: stage 1 records it
    # as baseline evidence, which R3 stops only while states are on.
    late = upload(project.id, CHECKOV, gate="iac", hours=1, executed_at=T0 - timedelta(hours=5))

    assert units_of(project.id) == []
    assert judgment_state(project.id, "iac") is None
    assert targets_of(project.id) == {}
    rows = findings_of(project.id)
    assert len(rows) == 21
    assert {f.status for f in rows} == {None}
    assert {f.first_detected_at for f in rows} == {None}
    late_received = get_run(late).received_at
    for row in rows:
        if row.rule_id == CHECKOV_RULE:
            assert row.first_seen_baseline_at == late_received
            assert row.last_seen_baseline_run_id == late
        else:
            assert row.first_seen_baseline_at == get_run(first).received_at
            assert row.last_seen_baseline_run_id == first
    assert audit_rows(project.id, "security_check_runs") == 2
    assert audit_rows(project.id) == 2


# ---------------------------------------------------------------------------
# Unit bookkeeping and targets (R1, R3)
# ---------------------------------------------------------------------------


def test_first_baseline_run_starts_judgment_and_writes_the_unit(project) -> None:
    run_id = upload(project.id, CHECKOV, gate="iac", hours=0, scan_target="infra/main")
    run = get_run(run_id)

    state = judgment_state(project.id, "iac")
    assert state is not None and state.initial_calc_completed_at is not None
    [unit] = units_of(project.id)
    assert (unit.tool_family, unit.scan_target) == ("checkov", "infra/main")
    assert (unit.current_run_id, unit.previous_current_run_id) == (run_id, None)
    assert unit.last_baseline_received_at == run.received_at
    assert unit.retired_at is None
    expected = fingerprints(CHECKOV, "iac")
    assert targets_of(project.id) == dict.fromkeys(expected, ("present", None))


def test_a_pull_request_run_makes_no_unit_but_starts_the_pair(project) -> None:
    upload(project.id, CHECKOV, gate="iac", hours=0, eligible=False)

    assert units_of(project.id) == []
    assert targets_of(project.id) == {}
    state = judgment_state(project.id, "iac")
    assert state is not None and state.initial_calc_completed_at is not None


def test_the_next_current_run_moves_the_unit_and_marks_what_is_gone(project) -> None:
    first = upload(project.id, CHECKOV, gate="iac", hours=0)
    second = upload(project.id, checkov_without_rule(), gate="iac", hours=1)

    [unit] = units_of(project.id)
    assert (unit.current_run_id, unit.previous_current_run_id) == (second, first)
    assert unit.last_baseline_received_at == get_run(second).received_at
    gone = {f.fingerprint for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE}
    assert len(gone) == 3
    targets = targets_of(project.id)
    assert {fp for fp, (state, _) in targets.items() if state == "absent"} == gone
    assert {state for fp, (state, _) in targets.items() if fp not in gone} == {"present"}


def test_a_run_that_does_not_become_current_moves_no_baseline_column(project) -> None:
    """R3: an older run (smaller order key) arriving later is not used. It
    leaves the unit's current run, the targets and the baseline observation
    columns alone, and still counts as the unit's latest receipt."""
    first = upload(project.id, checkov_without_rule(), gate="iac", hours=0)
    late = upload(project.id, CHECKOV, gate="iac", hours=1, executed_at=T0 - timedelta(hours=5))

    [unit] = units_of(project.id)
    assert (unit.current_run_id, unit.previous_current_run_id) == (first, None)
    assert unit.last_baseline_received_at == get_run(late).received_at
    rows = by_fingerprint(project.id)
    only_late = {fp for fp, f in rows.items() if f.rule_id == CHECKOV_RULE}
    assert len(only_late) == 3
    for fp, row in rows.items():
        if fp in only_late:
            # Seen only by the unused run: not baseline evidence.
            assert row.first_seen_baseline_at is None
            assert row.last_seen_baseline_run_id is None
        else:
            assert row.first_seen_baseline_at == get_run(first).received_at
            assert row.last_seen_baseline_run_id == first
    assert set(targets_of(project.id)) == set(rows) - only_late


def test_history_without_the_flag_skips_live_judgment(project, monkeypatch) -> None:
    """R1: a pair with baseline runs from before the flag waits for the first
    calculation. The unit row is kept so that task starts from it."""
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    first = upload(project.id, CHECKOV, gate="iac", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    second = upload(project.id, checkov_without_rule(), gate="iac", hours=1)

    assert judgment_state(project.id, "iac") is None
    assert targets_of(project.id) == {}
    [unit] = units_of(project.id)
    assert (unit.current_run_id, unit.previous_current_run_id) == (second, first)
    assert {f.status for f in findings_of(project.id)} == {None}


def test_history_is_also_a_baseline_run_that_found_nothing(project, monkeypatch) -> None:
    """A clean baseline run leaves no finding, and is history all the same."""
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    empty = variant(fx.CHECKOV, drop_results(lambda r: False, prune_rules=True))
    upload(project.id, empty, gate="iac", hours=0)
    assert findings_of(project.id) == []
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    upload(project.id, CHECKOV, gate="iac", hours=1)

    assert judgment_state(project.id, "iac") is None
    assert targets_of(project.id) == {}
    assert {f.status for f in findings_of(project.id)} == {None}


def test_history_is_also_a_baseline_finding_whose_runs_are_gone(project, monkeypatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    first = upload(project.id, CHECKOV, gate="iac", hours=0)
    with sync_session_scope() as session:
        # What retention leaves when it removed the run but not the finding.
        session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.project_id == project.id)
            .values(first_seen_run_id=None, last_seen_run_id=None, last_seen_baseline_run_id=None)
        )
        session.execute(
            SecurityCheckJudgmentState.__table__.delete().where(  # type: ignore[attr-defined]
                SecurityCheckJudgmentState.project_id == project.id
            )
        )
        from models import SecurityCheckResult, SecurityCheckRun

        session.execute(
            SecurityCheckResult.__table__.delete().where(  # type: ignore[attr-defined]
                SecurityCheckResult.run_id == first
            )
        )
        session.execute(
            SecurityCheckRun.__table__.delete().where(  # type: ignore[attr-defined]
                SecurityCheckRun.id == first
            )
        )
        session.commit()
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    upload(project.id, CHECKOV, gate="iac", hours=1)

    assert judgment_state(project.id, "iac") is None
    assert targets_of(project.id) == {}


def test_a_baseline_run_brings_a_retired_unit_back(project) -> None:
    upload(project.id, CHECKOV, gate="iac", hours=0)
    [unit] = units_of(project.id)
    retire(unit.id)
    # Even one that does not become current (plan: it comes back).
    upload(project.id, CHECKOV, gate="iac", hours=1, executed_at=T0 - timedelta(hours=5))

    [unit] = units_of(project.id)
    assert (unit.retired_at, unit.retired_kind) == (None, None)


def test_each_scan_target_is_a_unit_of_its_own(project) -> None:
    a = upload(project.id, CHECKOV, gate="iac", hours=0, scan_target="a")
    b = upload(project.id, checkov_without_rule(), gate="iac", hours=1, scan_target="b")

    units = {u.scan_target: u for u in units_of(project.id)}
    assert set(units) == {"a", "b"}
    assert (units["a"].current_run_id, units["b"].current_run_id) == (a, b)
    assert units["b"].previous_current_run_id is None
    with sync_session_scope() as session:
        per_unit: dict[uuid.UUID, str] = dict(
            session.execute(
                select(SecurityFindingTarget.unit_id, SecurityFindingTarget.state)
                .where(SecurityFindingTarget.project_id == project.id)
                .distinct()
            ).all()
        )
    # Nothing is absent: b's first run resolves nothing in a.
    assert set(per_unit.values()) == {"present"}


# ---------------------------------------------------------------------------
# State transitions and their audit rows (C2, C3, C14)
# ---------------------------------------------------------------------------


def test_first_baseline_run_opens_every_finding_with_one_audit_row_each(project) -> None:
    run_id = upload(project.id, CHECKOV, gate="iac", hours=0, scan_target="infra")
    received = get_run(run_id).received_at

    rows = findings_of(project.id)
    assert len(rows) == 21
    for row in rows:
        assert row.status == "new"
        assert row.first_detected_at == row.sla_started_at == received
        assert (row.resolved_at, row.resolution_context, row.reopened_count) == (None, None, 0)
    audits = finding_audits(project.id, run_id)
    assert audits == {str(row.id): ["new"] for row in rows}
    [started] = judgment_audits(project.id, "security_check_judgment_states")
    assert started.diff is not None
    assert started.diff["reason"] == "security_finding_judgment_started"
    assert started.actor_user_id is None


def test_appear_fix_reappear(project) -> None:
    """C2 and the lifecycle (rule 5): one row across runs; a fix records the
    fixing run's receipt (R3); a reappearance reopens it and counts."""
    first = upload(project.id, CHECKOV, gate="iac", hours=0)
    fixed = upload(project.id, checkov_without_rule(), gate="iac", hours=1)
    back = upload(project.id, CHECKOV, gate="iac", hours=2)

    rows = by_fingerprint(project.id)
    assert len(rows) == 21  # C2: one row per finding, however many runs
    gone = {fp: row for fp, row in rows.items() if row.rule_id == CHECKOV_RULE}
    assert len(gone) == 3
    ids = {str(row.id) for row in gone.values()}
    assert finding_audits(project.id, fixed) == dict.fromkeys(ids, ["fixed"])
    assert finding_audits(project.id, back) == dict.fromkeys(ids, ["reopen"])
    for row in gone.values():
        assert row.status == "new"
        assert row.reopened_count == 1
        assert (row.resolved_at, row.resolution_context) == (None, None)
        # The SLA start is kept across the recurrence (2a-04).
        assert row.sla_started_at == get_run(first).received_at
    fixed_audit = next(
        a
        for a in judgment_audits(project.id, "security_findings")
        if a.diff is not None and a.diff["run_id"] == str(fixed)
    )
    assert fixed_audit.diff is not None
    assert fixed_audit.diff["resolved_at"] == get_run(fixed).received_at.isoformat()
    assert fixed_audit.diff["resolution_context"] == "general"
    assert (fixed_audit.diff["previous_status"], fixed_audit.diff["status"]) == ("new", "fixed")
    # Nothing else moved: one audit row per change.
    assert len(judgment_audits(project.id, "security_findings")) == 21 + 3 + 3


def test_a_fixed_finding_records_the_fixing_run(project) -> None:
    upload(project.id, CHECKOV, gate="iac", hours=0)
    fixed = upload(project.id, checkov_without_rule(), gate="iac", hours=1)

    for row in findings_of(project.id):
        if row.rule_id == CHECKOV_RULE:
            assert row.status == "fixed"
            assert row.resolved_at == get_run(fixed).received_at
            assert row.resolution_context == "general"
        else:
            assert (row.status, row.resolved_at) == ("new", None)


def test_same_commit_rerun_is_judged_and_an_old_commit_is_not(project) -> None:
    """C10, C12: a rerun of the current commit with a larger order key is
    used; a late build of an older commit neither resolves nor reopens."""
    upload(project.id, CHECKOV, gate="iac", hours=0, commit_sha="a" * 40)
    upload(project.id, CHECKOV, gate="iac", hours=1, commit_sha="b" * 40)
    rerun = upload(project.id, checkov_without_rule(), gate="iac", hours=2, commit_sha="b" * 40)
    assert {f.status for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE} == {"fixed"}

    # Commit a built again, after b: an old commit, not used (contract 5.3).
    old = upload(project.id, CHECKOV, gate="iac", hours=3, commit_sha="a" * 40)

    [unit] = units_of(project.id)
    assert unit.current_run_id == rerun
    assert finding_audits(project.id, old) == {}
    assert {f.status for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE} == {"fixed"}
    assert {f.reopened_count for f in findings_of(project.id)} == {0}


def test_pull_request_runs_neither_resolve_nor_reopen(project) -> None:
    """C6: unmerged pull request runs that show and hide a finding leave it
    alone."""
    upload(project.id, CHECKOV, gate="iac", hours=0)
    upload(project.id, checkov_without_rule(), gate="iac", hours=1)
    pr_show = upload(project.id, CHECKOV, gate="iac", hours=2, eligible=False)
    pr_hide = upload(project.id, checkov_without_rule(), gate="iac", hours=3, eligible=False)
    upload(project.id, CHECKOV, gate="iac", hours=4, eligible=False)

    rows = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {(f.status, f.reopened_count) for f in rows} == {("fixed", 0)}
    assert finding_audits(project.id, pr_show) == finding_audits(project.id, pr_hide) == {}


def test_a_finding_first_seen_in_a_pull_request_gets_no_state(project) -> None:
    upload(project.id, checkov_without_rule(), gate="iac", hours=0)
    upload(project.id, CHECKOV, gate="iac", hours=1, eligible=False)

    rows = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert len(rows) == 3
    assert {(f.status, f.first_detected_at) for f in rows} == {(None, None)}


@pytest.mark.parametrize("status", ["not_affected", "false_positive", "suppressed"])
def test_a_status_a_person_chose_is_kept(project, status: str) -> None:
    """D2-3, R10: resolved_at and the count move, the status does not."""
    upload(project.id, CHECKOV, gate="iac", hours=0)
    target = next(f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE)
    set_status(target.id, status)
    fixed = upload(project.id, checkov_without_rule(), gate="iac", hours=1)
    row = by_fingerprint(project.id)[target.fingerprint]
    assert (row.status, row.resolved_at) == (status, get_run(fixed).received_at)
    assert finding_audits(project.id, fixed)[str(target.id)] == ["closed_resolved"]

    back = upload(project.id, CHECKOV, gate="iac", hours=2)
    row = by_fingerprint(project.id)[target.fingerprint]
    assert (row.status, row.resolved_at, row.reopened_count) == (status, None, 1)
    assert finding_audits(project.id, back)[str(target.id)] == ["closed_reopen"]


def test_a_person_s_fixed_reopens_when_still_present(project) -> None:
    upload(project.id, CHECKOV, gate="iac", hours=0)
    target = next(f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE)
    set_status(target.id, "fixed")
    upload(project.id, CHECKOV, gate="iac", hours=1)

    row = by_fingerprint(project.id)[target.fingerprint]
    assert (row.status, row.reopened_count) == ("new", 1)


def test_two_units_resolve_only_when_both_lose_it(project) -> None:
    """C4, C5: a finding seen in two scan targets resolves when it is gone
    from both."""
    upload(project.id, CHECKOV, gate="iac", hours=0, scan_target="a")
    upload(project.id, CHECKOV, gate="iac", hours=1, scan_target="b")
    upload(project.id, checkov_without_rule(), gate="iac", hours=2, scan_target="b")
    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {f.status for f in gone} == {"new"}

    last = upload(project.id, checkov_without_rule(), gate="iac", hours=3, scan_target="a")
    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {(f.status, f.resolved_at) for f in gone} == {("fixed", get_run(last).received_at)}


# ---------------------------------------------------------------------------
# C3: one failed eligibility condition, neither resolution nor recurrence
# ---------------------------------------------------------------------------


def semgrep_one_fixed(*extra: Callable[[dict[str, Any]], None]) -> bytes:
    return variant(fx.SEMGREP, lambda d: d["runs"][0]["results"].pop(), *extra)


def tool_failed(document: dict[str, Any]) -> None:
    document["runs"][0]["invocations"][0]["executionSuccessful"] = False


def results_missing(document: dict[str, Any]) -> None:
    del document["runs"][0]["results"]


def ineligible_upload(project_id: uuid.UUID, code: str, data: bytes, hours: float) -> uuid.UUID:
    """A run that breaks exactly one condition, processed for real."""
    received = T0 + timedelta(hours=hours)
    if code in BASELINE_INELIGIBLE_API_REASONS:
        return upload(project_id, data, gate="sast", hours=hours, reasons=(code,))
    if code == "processing_failed":
        run_id = seed_upload(
            project_id, data, check_type="sast", received_at=received, write_file=False
        )
        assert ingest_run(run_id)["status"] == "failed"
        return run_id
    if code == "tool_execution_failed":
        data = fx.encode(_changed(data, tool_failed))
    elif code == "results_missing":
        data = fx.encode(_changed(data, results_missing))
    run_id = seed_upload(project_id, data, check_type="sast", received_at=received)
    with pytest.MonkeyPatch.context() as patch:
        if code == "truncated":
            from services import security_check_ingest_service as service

            patch.setattr(
                service, "_limits", lambda: NormalizerLimits(max_stored_results_per_run=1)
            )
        assert ingest_run(run_id)["status"] == "completed"
    run = get_run(run_id)
    assert run.baseline_ineligible_reasons == [code]
    return run_id


def _changed(data: bytes, change: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(data)
    change(document)
    return document


@pytest.mark.parametrize("code", BASELINE_INELIGIBLE_REASON_VALUES)
def test_a_run_failing_one_condition_neither_resolves_nor_reopens(project, code: str) -> None:
    upload(project.id, SEMGREP, gate="sast", hours=0)
    not_a_fix = ineligible_upload(project.id, code, semgrep_one_fixed(), 1)
    assert {f.status for f in findings_of(project.id)} == {"new"}
    assert finding_audits(project.id, not_a_fix) == {}

    fixed = upload(project.id, semgrep_one_fixed(), gate="sast", hours=2)
    [gone] = finding_audits(project.id, fixed)
    not_a_recurrence = ineligible_upload(project.id, code, SEMGREP, 3)

    row = next(f for f in findings_of(project.id) if str(f.id) == gone)
    assert (row.status, row.reopened_count) == ("fixed", 0)
    assert finding_audits(project.id, not_a_recurrence) == {}
    assert holds_of(project.id) == []
    [unit] = units_of(project.id)
    assert unit.current_run_id == fixed


# ---------------------------------------------------------------------------
# Holds (C7, C8, C9)
# ---------------------------------------------------------------------------


SEMGREP_RULE = "rules.python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"


def semgrep_rule_unlisted(document: dict[str, Any]) -> None:
    """The rule's results are gone and so is the rule from the full listing."""
    drop_results(lambda r: r["ruleId"] != SEMGREP_RULE, prune_rules=False)(document)
    driver = document["runs"][0]["tool"]["driver"]
    driver["rules"] = [rule for rule in driver["rules"] if rule["id"] != SEMGREP_RULE]


def test_a_full_listing_without_the_rule_holds_and_a_reappearance_empties_it(project) -> None:
    upload(project.id, SEMGREP, gate="sast", hours=0)
    held_run = upload(project.id, variant(fx.SEMGREP, semgrep_rule_unlisted), gate="sast", hours=1)

    [hold] = holds_of(project.id)
    assert (hold.reason, hold.status, hold.run_id, hold.finding_count) == (
        "rules_listing",
        "open",
        held_run,
        4,
    )
    assert set(targets_of(project.id).values()) == {("held", "rules_listing")}
    assert set(hold_ids_of(project.id).values()) == {hold.id}
    assert {f.status for f in findings_of(project.id)} == {"new"}
    assert finding_audits(project.id, held_run) == {}
    [opened] = judgment_audits(project.id, "security_finding_holds")
    assert opened.action == "create" and opened.target_id == str(hold.id)

    upload(project.id, SEMGREP, gate="sast", hours=2)
    [hold] = holds_of(project.id)
    assert (hold.status, hold.decided_by_user_id) == ("dismissed", None)
    assert hold.decided_at is not None
    assert set(targets_of(project.id).values()) == {("present", None)}
    assert set(hold_ids_of(project.id).values()) == {None}
    assert len(judgment_audits(project.id, "security_finding_holds")) == 2


def test_a_full_listing_with_the_rule_resolves(project) -> None:
    upload(project.id, SEMGREP, gate="sast", hours=0)
    one_less = variant(fx.SEMGREP, lambda d: d["runs"][0]["results"].pop())
    upload(project.id, one_less, gate="sast", hours=1)

    assert holds_of(project.id) == []
    assert sorted(f.status or "" for f in findings_of(project.id)) == ["fixed", "new", "new", "new"]


def bump(version: str) -> Callable[[dict[str, Any]], None]:
    def change(document: dict[str, Any]) -> None:
        document["runs"][0]["tool"]["driver"]["version"] = version

    return change


def test_a_tool_version_change_holds_then_the_same_version_resolves(project) -> None:
    """C8: fired-only, the rule no longer fires and the tool changed: held.
    The next current run with the same version resolves at the time of the
    run that opened the hold, and releases the hold."""
    upload(project.id, CHECKOV, gate="iac", hours=0)
    held_run = upload(project.id, checkov_without_rule(bump("3.4.12")), gate="iac", hours=1)
    [hold] = holds_of(project.id)
    assert (hold.reason, hold.finding_count, hold.status) == ("tool_version_changed", 3, "open")
    assert {f.status for f in findings_of(project.id)} == {"new"}

    again = upload(project.id, checkov_without_rule(bump("3.4.12")), gate="iac", hours=2)
    [hold] = holds_of(project.id)
    assert hold.status == "released"
    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {(f.status, f.resolution_context) for f in gone} == {("fixed", "tool_version_changed")}
    assert {f.resolved_at for f in gone} == {get_run(held_run).received_at}
    assert list(finding_audits(project.id, again).values()) == [["fixed"]] * 3


def test_a_sharp_drop_holds_every_resolution_of_the_run(project) -> None:
    """C9 with the default limits: all 21 results gone at once."""
    upload(project.id, CHECKOV, gate="iac", hours=0)
    empty = variant(fx.CHECKOV, drop_results(lambda r: False, prune_rules=True))
    held_run = upload(project.id, empty, gate="iac", hours=1)

    [hold] = holds_of(project.id)
    assert (hold.reason, hold.finding_count, hold.run_id) == ("drop", 21, held_run)
    assert set(targets_of(project.id).values()) == {("held", "drop")}
    assert {f.status for f in findings_of(project.id)} == {"new"}

    upload(project.id, CHECKOV, gate="iac", hours=2)
    [hold] = holds_of(project.id)
    assert hold.status == "dismissed"
    assert {f.reopened_count for f in findings_of(project.id)} == {0}


def test_drop_limits_are_read_when_the_run_is_judged(project, monkeypatch) -> None:
    upload(project.id, CHECKOV, gate="iac", hours=0)
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "3")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.1")
    upload(project.id, checkov_without_rule(), gate="iac", hours=1)

    [hold] = holds_of(project.id)
    assert (hold.reason, hold.finding_count) == ("drop", 3)


def test_drop_limits_below_the_count_do_not_hold(project, monkeypatch) -> None:
    upload(project.id, CHECKOV, gate="iac", hours=0)
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "4")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.1")
    upload(project.id, checkov_without_rule(), gate="iac", hours=1)

    assert holds_of(project.id) == []


def test_a_version_change_then_an_empty_run_of_that_version_holds_for_drop(project) -> None:
    """Review M1, lifecycle: every result gone in a run of a new version
    (tool-version hold, nothing fresh), then an empty run of the same version.
    The re-check would resolve all 21 without a person; they count toward the
    drop limits and move to a drop hold. The emptied tool-version hold is
    dismissed (its findings stay open)."""
    upload(project.id, CHECKOV, gate="iac", hours=0)
    empty = variant(fx.CHECKOV, drop_results(lambda r: False, prune_rules=True), bump("3.4.12"))
    upload(project.id, empty, gate="iac", hours=1)
    [version_hold] = holds_of(project.id)
    assert (version_hold.reason, version_hold.finding_count) == ("tool_version_changed", 21)

    drop_run = upload(project.id, empty, gate="iac", hours=2)

    holds = {h.reason: h for h in holds_of(project.id)}
    assert set(holds) == {"tool_version_changed", "drop"}
    assert holds["tool_version_changed"].status == "dismissed"
    assert (holds["drop"].status, holds["drop"].finding_count, holds["drop"].run_id) == (
        "open",
        21,
        drop_run,
    )
    assert set(targets_of(project.id).values()) == {("held", "drop")}
    assert set(hold_ids_of(project.id).values()) == {holds["drop"].id}
    assert {f.status for f in findings_of(project.id)} == {"new"}
    assert finding_audits(project.id, drop_run) == {}
    hold_audits = [
        a.diff["reason"]
        for a in judgment_audits(project.id, "security_finding_holds")
        if a.diff is not None
    ]
    assert sorted(hold_audits) == [
        "security_finding_hold_emptied",
        "security_finding_hold_opened",
        "security_finding_hold_opened",
    ]


def repeat_results(times: int) -> Callable[[dict[str, Any]], None]:
    """Each result written ``times`` times: one fingerprint, many results."""

    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        run["results"] = [copy.deepcopy(r) for r in run["results"] for _ in range(times)]

    return change


def test_the_drop_ratio_counts_findings_not_raw_results(project) -> None:
    """Review S1: the previous run repeats every result ten times
    (result_count 210, 21 findings). Losing all 21 is a drop: the ratio is
    over the unit's present targets, not the raw result count."""
    inflated = upload(project.id, variant(fx.CHECKOV, repeat_results(10)), gate="iac", hours=0)
    assert get_run(inflated).result_count == 210
    assert len(findings_of(project.id)) == 21

    empty = variant(fx.CHECKOV, drop_results(lambda r: False, prune_rules=True))
    upload(project.id, empty, gate="iac", hours=1)

    [hold] = holds_of(project.id)
    assert (hold.reason, hold.finding_count) == ("drop", 21)
    assert {f.status for f in findings_of(project.id)} == {"new"}


# ---------------------------------------------------------------------------
# Secrets (R4, C11) and the secondary source (R14)
# ---------------------------------------------------------------------------


GITLEAKS_PR = read(fx.GITLEAKS_PR)


def test_a_secret_opens_in_any_completed_run(project) -> None:
    """R4: a pull request run opens a secret; the SLA starts at first sight."""
    run_id = upload(project.id, GITLEAKS_PR, gate="secret_detection", hours=0, eligible=False)

    rows = findings_of(project.id)
    assert len(rows) == 2
    received = get_run(run_id).received_at
    assert {(f.status, f.first_detected_at, f.sla_started_at) for f in rows} == {
        ("new", received, received)
    }
    assert units_of(project.id) == []
    assert list(finding_audits(project.id, run_id).values()) == [["new"]] * 2


def test_a_secret_opens_even_while_the_pair_awaits_the_first_calculation(
    project, monkeypatch
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    upload(project.id, read("gitleaks-8.30.1_git_empty.sarif"), gate="secret_detection", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    upload(project.id, GITLEAKS_PR, gate="secret_detection", hours=1)

    assert judgment_state(project.id, "secret_detection") is None
    secrets = findings_of(project.id)
    assert len(secrets) == 2 and {f.status for f in secrets} == {"new"}


def test_a_secret_gone_from_a_current_run_is_marked_not_resolved(project) -> None:
    """C11: disappearance leaves the status to a person; the targets carry
    the "no longer detected" mark, and a reappearance clears it."""
    upload(project.id, GITLEAKS_PR, gate="secret_detection", hours=0)
    empty = read("gitleaks-8.30.1_git_empty.sarif")
    gone = upload(project.id, empty, gate="secret_detection", hours=1)

    rows = findings_of(project.id)
    assert {f.status for f in rows} == {"new"}
    assert set(targets_of(project.id).values()) == {("absent", None)}
    assert finding_audits(project.id, gone) == {}
    assert holds_of(project.id) == []

    upload(project.id, GITLEAKS_PR, gate="secret_detection", hours=2)
    assert set(targets_of(project.id).values()) == {("present", None)}
    assert {(f.status, f.reopened_count) for f in findings_of(project.id)} == {("new", 0)}


async def test_secondary_source_findings_get_no_state(project, db_factory) -> None:
    """R14: the portal has scanned this project's SCA gate itself, so the
    SARIF upload is the secondary source."""
    with sync_session_scope() as session:
        from models import SecurityCheckRun

        session.add(
            SecurityCheckRun(
                project_id=project.id,
                check_type="sca",
                source="self_scan",
                processing_status="completed",
                baseline_eligible=False,
                baseline_ineligible_reasons=["self_scan"],
            )
        )
        session.commit()
    upload(project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)

    rows = findings_of(project.id)
    assert len(rows) == 13 and {f.status for f in rows} == {None}
    assert set(targets_of(project.id).values()) == {("present", None)}
    assert judgment_audits(project.id, "security_findings") == []


def test_without_a_portal_scan_sarif_is_the_primary_source(project) -> None:
    upload(project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert {f.status for f in findings_of(project.id)} == {"new"}


# ---------------------------------------------------------------------------
# Audit redaction and the write guard
# ---------------------------------------------------------------------------


def test_audit_rows_redact_the_scan_target(project) -> None:
    secret = "s3cr3tvalue"
    upload(
        project.id,
        SEMGREP,
        gate="sast",
        hours=0,
        scan_target=f"deploy:{secret}@example.com/app",
        scan_target_raw=f"https://deploy:{secret}@example.com/app",
    )
    rows = judgment_audits(project.id)
    assert len(rows) == 5  # four findings and the started flag
    finding_rows = [r for r in rows if r.target_table == "security_findings"]
    assert all(r.diff is not None and "scan_target" in r.diff for r in finding_rows)
    assert all(secret not in json.dumps(r.diff) for r in rows)


def test_a_state_changed_under_the_lock_fails_the_write(project) -> None:
    """The guard on the status read under the lock: a stale read raises
    instead of overwriting another writer's change."""
    from services import security_finding_ingest as writer
    from services import security_finding_judgment as j

    run_id = upload(project.id, SEMGREP, gate="sast", hours=0)
    row = findings_of(project.id)[0]
    set_status(row.id, "analyzing")
    stale = j.FindingRow(
        id=row.id,
        check_type="sast",
        rule_id=row.rule_id,
        status="new",
        first_seen_at=row.first_seen_at,
    )
    transition = j.FindingTransition(
        finding_id=row.id,
        kind=j.TRANSITION_FIXED,
        status="fixed",
        first_detected_at=row.first_detected_at,
        sla_started_at=row.sla_started_at,
        resolved_at=row.first_seen_at,
        resolution_context="general",
        reopened_count=0,
    )
    with sync_session_scope() as session:
        run = session.get(SecurityCheckRunModel, run_id)
        assert run is not None
        with pytest.raises(RuntimeError, match="under the judgment lock"):
            writer.write_transitions(
                session,
                run,
                [transition],
                {row.id: stale},
                writer.AuditBatch(project.team_id),
                unit=None,
            )
        session.rollback()
    assert by_fingerprint(project.id)[row.fingerprint].status == "analyzing"


def _fixed(row: SecurityFinding) -> Any:
    from services import security_finding_judgment as j

    return j.FindingTransition(
        finding_id=row.id,
        kind=j.TRANSITION_FIXED,
        status="fixed",
        first_detected_at=row.first_detected_at,
        sla_started_at=row.sla_started_at,
        resolved_at=row.first_seen_at,
        resolution_context="general",
        reopened_count=0,
    )


def _as_read(row: SecurityFinding, status: str | None) -> Any:
    from services import security_finding_judgment as j

    return j.FindingRow(
        id=row.id,
        check_type=row.check_type,
        rule_id=row.rule_id,
        status=status,
        first_seen_at=row.first_seen_at,
    )


def test_one_stale_row_among_several_fails_the_whole_write(project) -> None:
    """Review note 4: four transitions, one over a status another writer
    changed. The summed rowcount is 3 of 4, the write raises, and the
    rollback leaves all four rows as they were."""
    from services import security_finding_ingest as writer

    run_id = upload(project.id, SEMGREP, gate="sast", hours=0)
    rows = findings_of(project.id)[:4]
    assert len(rows) == 4
    set_status(rows[2].id, "analyzing")
    with sync_session_scope() as session:
        run = session.get(SecurityCheckRunModel, run_id)
        assert run is not None
        with pytest.raises(RuntimeError, match=r"\(3 of 4 written\)"):
            writer.write_transitions(
                session,
                run,
                [_fixed(r) for r in rows],
                {r.id: _as_read(r, "new") for r in rows},
                writer.AuditBatch(project.team_id),
                unit=None,
            )
        session.rollback()
    after = by_fingerprint(project.id)
    assert [after[r.fingerprint].status for r in rows] == ["new", "new", "analyzing", "new"]


def test_a_transition_reaches_only_the_run_s_own_pair(project, other_project) -> None:
    """Review note 3: the UPDATE names the run's project and gate, so a
    transition for a finding of another project or gate writes nothing (and
    the write raises), and the readers do not load such findings."""
    from services import security_finding_ingest as writer

    upload(project.id, CHECKOV, gate="iac", hours=0)
    upload(other_project.id, SEMGREP, gate="sast", hours=0)
    sast_run = upload(project.id, SEMGREP, gate="sast", hours=1)
    rows = {f.check_type: f for f in findings_of(project.id)}
    foreign = [findings_of(other_project.id)[0], rows["iac"]]
    with sync_session_scope() as session:
        run = session.get(SecurityCheckRunModel, sast_run)
        assert run is not None
        for row in foreign:
            with pytest.raises(RuntimeError, match=r"\(0 of 1 written\)"):
                writer.write_transitions(
                    session,
                    run,
                    [_fixed(row)],
                    {row.id: _as_read(row, "new")},
                    writer.AuditBatch(project.team_id),
                    unit=None,
                )
        ids = [row.id for row in foreign]
        assert writer._finding_rows(session, project.id, "sast", ids, secondary=False) == {}
        own = rows["sast"]
        assert set(
            writer._finding_rows(session, project.id, "sast", [*ids, own.id], secondary=False)
        ) == {own.id}
        assert writer._secret_targets(session, project.id, "sast", ids) == {}
        session.rollback()
    assert {f.status for f in findings_of(other_project.id)} == {"new"}


def test_a_decided_hold_is_not_reused(project) -> None:
    """Review S4: a second hold for the same unit, run and reason reuses an
    open one (no second audit row) and refuses a decided one."""
    from services import security_finding_ingest as writer
    from services import security_finding_judgment as j

    upload(project.id, SEMGREP, gate="sast", hours=0)
    upload(project.id, variant(fx.SEMGREP, semgrep_rule_unlisted), gate="sast", hours=1)
    [hold] = holds_of(project.id)
    item = j.HoldToOpen(hold.unit_id, hold.run_id, hold.reason, (uuid.uuid4(),))
    with sync_session_scope() as session:
        unit = session.get(SecurityCheckUnit, hold.unit_id)
        assert unit is not None
        audit = writer.AuditBatch(project.team_id)
        ids = writer.write_holds(session, unit, [item], audit)
        assert ids == {(hold.unit_id, hold.run_id, hold.reason): hold.id}
        assert audit.flush(session) == 0
        session.rollback()

    upload(project.id, SEMGREP, gate="sast", hours=2)
    [hold] = holds_of(project.id)
    assert hold.status == "dismissed"
    with sync_session_scope() as session:
        unit = session.get(SecurityCheckUnit, hold.unit_id)
        assert unit is not None
        with pytest.raises(RuntimeError, match="already dismissed"):
            writer.write_holds(session, unit, [item], writer.AuditBatch(project.team_id))
        session.rollback()


def test_a_held_target_without_its_hold_is_refused(project) -> None:
    """Review S4: write_targets raises on a held change whose hold was not
    opened, and writes the target only once the hold id is there."""
    from services import security_finding_ingest as writer
    from services import security_finding_judgment as j

    upload(project.id, CHECKOV, gate="iac", hours=0)
    [unit] = units_of(project.id)
    row = findings_of(project.id)[0]
    assert unit.current_run_id is not None
    change = j.TargetChange(
        row.id, unit.id, j.STATE_PRESENT, j.STATE_HELD, j.HOLD_DROP, unit.current_run_id
    )
    with sync_session_scope() as session:
        with pytest.raises(RuntimeError, match="has no hold"):
            writer.write_targets(session, project.id, "iac", [change], {})
        # Another reason's hold id is not this change's hold.
        other_key = (unit.id, unit.current_run_id, j.HOLD_RULES_LISTING)
        with pytest.raises(RuntimeError, match="has no hold"):
            writer.write_targets(session, project.id, "iac", [change], {other_key: uuid.uuid4()})
        session.rollback()
    assert set(targets_of(project.id).values()) == {("present", None)}


# ---------------------------------------------------------------------------
# Two runs of one pair at once
# ---------------------------------------------------------------------------


def test_concurrent_runs_of_one_pair_are_judged_one_after_the_other(project) -> None:
    """The judgment lock serializes the two transactions. Either order is a
    valid outcome of contract 5.3; a mix of the two is not."""
    import threading

    first = seed_upload(project.id, CHECKOV, check_type="iac", received_at=T0)
    second = seed_upload(
        project.id, checkov_without_rule(), check_type="iac", received_at=T0 + timedelta(hours=1)
    )
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def go(run_id: uuid.UUID) -> None:
        try:
            barrier.wait()
            assert ingest_run(run_id)["status"] == "completed"
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=go, args=(r,)) for r in (first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert not errors

    [unit] = units_of(project.id)
    assert unit.current_run_id == second
    rows = findings_of(project.id)
    gone = [f for f in rows if f.rule_id == CHECKOV_RULE]
    kept = [f for f in rows if f.rule_id != CHECKOV_RULE]
    assert {f.status for f in kept} == {"new"}
    statuses = {f.status for f in gone}
    # First run judged first: opened, then fixed. Second run first: the first
    # run arrives with a smaller order key and is not used.
    assert statuses in ({"fixed"}, {None})
    per_finding: dict[str, list[str]] = {}
    for row in judgment_audits(project.id, "security_findings"):
        assert row.diff is not None and row.target_id is not None
        per_finding.setdefault(row.target_id, []).append(row.diff["transition"])
    # created_at is the transaction's start time, and the run judged second may
    # have started its transaction first while it waited on the lock, so the
    # two rows are compared as a set. The final status above fixes the order.
    expected = ["fixed", "new"] if statuses == {"fixed"} else None
    for finding in gone:
        seen = per_finding.get(str(finding.id))
        assert (sorted(seen) if seen is not None else None) == expected
    for finding in kept:
        assert per_finding[str(finding.id)] == ["new"]
