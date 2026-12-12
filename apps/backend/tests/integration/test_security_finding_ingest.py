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

import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from integrations.sarif import normalize_sarif
from models import (
    AuditLog,
    Project,
    SecurityCheckJudgmentState,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingTarget,
)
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
    **columns: Any,
) -> uuid.UUID:
    """Seed and process one run received ``hours`` after T0."""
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
    assert get_run(run_id).baseline_eligible is eligible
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
    with sync_session_scope() as session:
        row = session.get(SecurityCheckJudgmentState, (project_id, gate))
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
