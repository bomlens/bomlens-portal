# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""First state calculation (unit 2a-06) against real Postgres.

The history is made the way it exists in a deployment: runs through the real
ingest path with ``SECURITY_FINDING_STATES_ENABLED`` off, from the recorded
tool output of ``tests/fixtures/sarif`` (rule 3). Then the beat task itself
runs (rule 6), restricted to the test's projects because the database is
shared with other tests, and every assertion reads committed rows.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import (
    AuditLog,
    Project,
    SecurityCheckResult,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
)
from services import security_finding_initial_calc as initial_calc
from services.security_check_ingest_service import acquire_judgment_lock
from services.security_finding_ingest import AUDIT_REQUEST_ID
from tasks.security_finding_initial_calc import security_finding_initial_calc_task
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team
from tests._security_check_ingest import findings_of, get_run, ingest_run, seed_upload
from tests.integration.test_security_finding_ingest import (
    CHECKOV,
    CHECKOV_RULE,
    GITLEAKS_PR,
    SEMGREP,
    T0,
    bump,
    checkov_without_rule,
    holds_of,
    judgment_state,
    read,
    retire,
    semgrep_rule_unlisted,
    set_status,
    targets_of,
    units_of,
    upload,
    variant,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def workspace(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    return tmp_path


@pytest.fixture(autouse=True)
def states_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """History is written with states off; :func:`calculate` turns them on."""
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")


async def _project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Any:
    return await _project(db_factory)


@pytest.fixture
async def other_project(db_factory: async_sessionmaker[Any]) -> Any:
    return await _project(db_factory)


@pytest.fixture
def mine(monkeypatch: pytest.MonkeyPatch) -> set[uuid.UUID]:
    """The projects the task sees: the real query, narrowed to this test's."""
    projects: set[uuid.UUID] = set()
    real = initial_calc.pairs_awaiting
    monkeypatch.setattr(
        initial_calc,
        "pairs_awaiting",
        lambda session: [pair for pair in real(session) if pair[0] in projects],
    )
    return projects


def calculate(monkeypatch: pytest.MonkeyPatch, *, throw: bool = True) -> dict[str, Any]:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    result: dict[str, Any] = security_finding_initial_calc_task.apply(throw=throw).get()
    return result


def history(project_id: uuid.UUID, data: bytes, *, gate: str, hours: float, **kw: Any) -> uuid.UUID:
    return upload(project_id, data, gate=gate, hours=hours, **kw)


def statuses(project_id: uuid.UUID) -> dict[str, str | None]:
    return {f.fingerprint: f.status for f in findings_of(project_id)}


def audits(project_id: uuid.UUID, table: str | None = None) -> list[AuditLog]:
    with sync_session_scope() as session:
        team_id = session.execute(
            select(Project.team_id).where(Project.id == project_id)
        ).scalar_one()
        query = select(AuditLog).where(
            AuditLog.group_id == team_id, AuditLog.request_id == AUDIT_REQUEST_ID
        )
        if table is not None:
            query = query.where(AuditLog.target_table == table)
        rows = list(session.execute(query).scalars())
        session.expunge_all()
    return rows


def calc_audits(project_id: uuid.UUID) -> dict[str, dict[str, Any]]:
    """The first calculation's transition rows, per finding id."""
    found: dict[str, dict[str, Any]] = {}
    for row in audits(project_id, "security_findings"):
        assert row.diff is not None and row.target_id is not None
        if row.diff["reason"] == initial_calc.AUDIT_REASON_TRANSITION:
            assert row.target_id not in found, "two rows for one change"
            found[row.target_id] = row.diff
    return found


def completed_row(project_id: uuid.UUID) -> dict[str, Any]:
    [row] = [
        r
        for r in audits(project_id, "security_check_judgment_states")
        if r.diff is not None and r.diff["reason"] == initial_calc.AUDIT_REASON_COMPLETED
    ]
    assert row.diff is not None
    return row.diff


def delete_run(run_id: uuid.UUID) -> None:
    """What retention's step 2 leaves: the run gone, its findings kept."""
    with sync_session_scope() as session:
        session.execute(delete(SecurityCheckResult).where(SecurityCheckResult.run_id == run_id))
        session.execute(delete(SecurityCheckRun).where(SecurityCheckRun.id == run_id))
        session.commit()


def prune_content(run_id: uuid.UUID) -> None:
    """What retention's step 1 leaves: the run row without its occurrences."""
    with sync_session_scope() as session:
        session.execute(delete(SecurityCheckResult).where(SecurityCheckResult.run_id == run_id))
        session.commit()
    assert get_run(run_id).results_stored > 0


# ---------------------------------------------------------------------------
# Flag off, pairs and the flag
# ---------------------------------------------------------------------------


def test_with_states_off_the_task_does_nothing(project, mine) -> None:
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)

    result: dict[str, Any] = security_finding_initial_calc_task.apply(throw=True).get()

    assert result == {"enabled": False, "skipped_reason": "disabled"}
    assert judgment_state(project.id, "iac") is None
    assert set(statuses(project.id).values()) == {None}
    assert audits(project.id, "security_findings") == []


def test_waiting_pairs_are_those_with_history_and_no_flag(
    project, other_project, monkeypatch
) -> None:
    history(project.id, CHECKOV, gate="iac", hours=0)
    history(project.id, CHECKOV, gate="sast", hours=0, eligible=False)  # no history
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    upload(other_project.id, CHECKOV, gate="iac", hours=0)  # flagged live

    with sync_session_scope() as session:
        pairs = set(initial_calc.pairs_awaiting(session))
    assert (project.id, "iac") in pairs
    assert (project.id, "sast") not in pairs
    assert (other_project.id, "iac") not in pairs


# ---------------------------------------------------------------------------
# Open findings (D2-10) and the audit rows (C1, C14)
# ---------------------------------------------------------------------------


def test_findings_in_the_current_run_open_with_the_sla_from_the_deploy_time(
    project, mine, monkeypatch
) -> None:
    mine.add(project.id)
    secret = "s3cr3tvalue"
    run_id = history(
        project.id,
        CHECKOV,
        gate="iac",
        hours=0,
        scan_target=f"deploy:{secret}@example.com/app",
        scan_target_raw=f"https://deploy:{secret}@example.com/app",
    )
    received = get_run(run_id).received_at

    summary = calculate(monkeypatch)

    assert summary["pairs_calculated"] == 1 and summary["opened"] == 21
    state = judgment_state(project.id, "iac")
    assert state is not None and state.initial_calc_completed_at is not None
    deploy = state.initial_calc_completed_at
    assert deploy > received
    rows = findings_of(project.id)
    assert len(rows) == 21
    for row in rows:
        assert row.status == "new"
        assert row.first_detected_at == received
        assert row.sla_started_at == deploy  # max(first detection, deploy time)
        assert (row.resolved_at, row.resolution_context) == (None, None)
        # The deadline is set in the same pass (unit 2a-12), without an audit row.
        from core.config import security_finding_sla_days
        from services.due_date import security_finding_due_on

        assert row.due_on == security_finding_due_on(
            sla_started_at=deploy, days=security_finding_sla_days("iac", row.severity)
        )
    assert any(row.due_on is not None for row in rows)
    assert set(targets_of(project.id).values()) == {("present", None)}
    [unit] = units_of(project.id)
    assert (unit.current_run_id, unit.previous_current_run_id) == (run_id, None)
    # C14: one row per change, and one for the flag; nothing else.
    per_finding = calc_audits(project.id)
    assert set(per_finding) == {str(row.id) for row in rows}
    assert {d["transition"] for d in per_finding.values()} == {"new"}
    assert {d["run_id"] for d in per_finding.values()} == {str(run_id)}
    assert len(audits(project.id)) == 21 + 1
    done = completed_row(project.id)
    assert (done["opened"], done["fixed"], done["held"]) == (21, 0, 0)
    assert all("scan_target" in d for d in per_finding.values())
    for audit_row in audits(project.id):
        assert secret not in json.dumps(audit_row.diff)


def test_a_finding_first_seen_after_the_deploy_time_keeps_its_own_start(
    project, mine, monkeypatch
) -> None:
    """D2-10 is a max: a later first detection is the start."""
    mine.add(project.id)
    future = T0 + timedelta(days=40)  # T0 is 20 days ago
    run_id = seed_upload(project.id, CHECKOV, check_type="iac", received_at=future)
    assert ingest_run(run_id)["status"] == "completed"

    calculate(monkeypatch)

    assert {(f.first_detected_at, f.sla_started_at) for f in findings_of(project.id)} == {
        (future, future)
    }


# ---------------------------------------------------------------------------
# Shown by no current run (R2)
# ---------------------------------------------------------------------------


def test_a_full_listing_with_the_rule_resolves_at_the_next_run(project, mine, monkeypatch) -> None:
    """C1: counts add up, and the one finding gone is fixed at the receipt of
    the first current run after its last sighting."""
    mine.add(project.id)
    history(project.id, SEMGREP, gate="sast", hours=0)
    gone_run = history(
        project.id,
        variant(fx.SEMGREP, lambda d: d["runs"][0]["results"].pop()),
        gate="sast",
        hours=1,
    )
    history(
        project.id,
        variant(fx.SEMGREP, lambda d: d["runs"][0]["results"].pop()),
        gate="sast",
        hours=2,
    )

    summary = calculate(monkeypatch)

    rows = findings_of(project.id)
    assert summary["opened"] + summary["fixed"] == len(rows) == 4
    [fixed] = [f for f in rows if f.status == "fixed"]
    assert fixed.resolved_at == get_run(gone_run).received_at
    assert fixed.resolution_context == "initial_calc"
    assert fixed.sla_started_at == fixed.first_detected_at
    assert targets_of(project.id)[fixed.fingerprint] == ("absent", None)
    assert calc_audits(project.id)[str(fixed.id)]["run_id"] == str(gone_run)
    assert holds_of(project.id) == []


def test_fired_only_with_the_same_tool_version_resolves(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    gone_run = history(project.id, checkov_without_rule(), gate="iac", hours=1)

    calculate(monkeypatch)

    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert len(gone) == 3
    assert {(f.status, f.resolution_context) for f in gone} == {("fixed", "initial_calc")}
    assert {f.resolved_at for f in gone} == {get_run(gone_run).received_at}
    assert holds_of(project.id) == []


def test_fired_only_with_a_tool_version_change_holds(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    held_run = history(project.id, checkov_without_rule(bump("3.4.12")), gate="iac", hours=1)

    summary = calculate(monkeypatch)

    [hold] = holds_of(project.id)
    assert (hold.reason, hold.run_id, hold.finding_count, hold.status) == (
        "initial_calc",
        held_run,
        3,
        "open",
    )
    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {f.status for f in gone} == {"new"}
    assert {targets_of(project.id)[f.fingerprint] for f in gone} == {("held", "initial_calc")}
    assert (summary["held"], summary["opened"], summary["holds_opened"]) == (3, 18, 1)
    assert len(audits(project.id, "security_finding_holds")) == 1
    assert len(audits(project.id)) == 21 + 1 + 1


def test_a_full_listing_without_the_rule_holds(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    history(project.id, SEMGREP, gate="sast", hours=0)
    history(project.id, variant(fx.SEMGREP, semgrep_rule_unlisted), gate="sast", hours=1)

    calculate(monkeypatch)

    [hold] = holds_of(project.id)
    assert (hold.reason, hold.finding_count) == ("initial_calc", 4)
    assert set(statuses(project.id).values()) == {"new"}


def test_fired_only_whose_previous_run_was_deleted_holds(project, mine, monkeypatch) -> None:
    """The run that last showed the findings is gone: their absence can no
    longer be checked against it. Without the deletion the same history
    resolves (``test_fired_only_with_the_same_tool_version_resolves``)."""
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    last = history(project.id, CHECKOV, gate="iac", hours=1)
    current = history(project.id, checkov_without_rule(), gate="iac", hours=2)
    delete_run(last)

    calculate(monkeypatch)

    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {f.status for f in gone} == {"new"}
    # The removed run's time is kept (R3: it cannot be explained otherwise).
    assert {(f.last_seen_baseline_at, f.last_seen_baseline_run_id) for f in gone} == {
        (T0 + timedelta(hours=1), None)
    }
    [hold] = holds_of(project.id)
    assert (hold.reason, hold.run_id, hold.finding_count) == ("initial_calc", current, 3)


def test_a_next_run_without_its_occurrences_holds(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    gone_run = history(project.id, checkov_without_rule(), gate="iac", hours=1)
    history(project.id, checkov_without_rule(), gate="iac", hours=2)
    prune_content(gone_run)

    calculate(monkeypatch)

    [hold] = holds_of(project.id)
    assert (hold.run_id, hold.finding_count) == (gone_run, 3)
    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {f.status for f in gone} == {"new"}


def test_an_active_unit_whose_current_run_lost_its_occurrences_holds(
    project, mine, monkeypatch
) -> None:
    """Another active unit's current run may still show the findings."""
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0, scan_target="a")
    history(project.id, checkov_without_rule(), gate="iac", hours=1, scan_target="a")
    other = history(project.id, CHECKOV, gate="iac", hours=2, scan_target="b")
    prune_content(other)

    calculate(monkeypatch)

    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {f.status for f in gone} == {"new"}
    [hold] = holds_of(project.id)
    assert hold.finding_count == 3


def test_a_retired_unit_holds_what_it_showed(project, mine, monkeypatch) -> None:
    """A stored retirement: the unit is not active, so nothing it decided is
    fixed, and what only it shows is held."""
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    current = upload(project.id, checkov_without_rule(), gate="iac", hours=1)  # waits, keeps unit
    [unit] = units_of(project.id)
    retire(unit.id)

    summary = calculate(monkeypatch)

    assert set(statuses(project.id).values()) == {"new"}
    [hold] = holds_of(project.id)
    assert (hold.run_id, hold.finding_count, hold.unit_id) == (current, 21, unit.id)
    assert set(targets_of(project.id).values()) == {("held", "initial_calc")}
    assert (summary["held"], summary["units_created"]) == (21, 0)


def test_a_unit_quiet_past_the_window_holds_without_a_stored_row(
    project, mine, monkeypatch
) -> None:
    mine.add(project.id)
    monkeypatch.setenv("SECURITY_CHECK_TARGET_RETIRE_DAYS", "7")  # T0 is 20 days ago
    history(project.id, CHECKOV, gate="iac", hours=0)
    history(project.id, checkov_without_rule(), gate="iac", hours=1)

    summary = calculate(monkeypatch)

    assert set(statuses(project.id).values()) == {"new"}
    [hold] = holds_of(project.id)
    assert hold.finding_count == 21
    assert summary["units_created"] == 1
    [unit] = units_of(project.id)
    # Retiring it is the daily sweep's job; the row is written as it stands.
    assert unit.retired_at is None


# ---------------------------------------------------------------------------
# R3, secrets, the secondary source, statuses already there
# ---------------------------------------------------------------------------


def test_baseline_columns_are_recomputed_from_current_making_runs(
    project, mine, monkeypatch
) -> None:
    """Stage 1 counted an older run arriving later as baseline evidence; it
    never became current, so what only it showed has no state."""
    mine.add(project.id)
    first = history(project.id, checkov_without_rule(), gate="iac", hours=0)
    history(project.id, CHECKOV, gate="iac", hours=1, executed_at=T0 - timedelta(hours=5))
    only_late = {f.fingerprint for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE}
    assert {f.first_seen_baseline_at is not None for f in findings_of(project.id)} == {True}

    summary = calculate(monkeypatch)

    for row in findings_of(project.id):
        if row.fingerprint in only_late:
            assert (row.status, row.first_seen_baseline_at, row.last_seen_baseline_run_id) == (
                None,
                None,
                None,
            )
        else:
            assert row.status == "new"
            assert row.last_seen_baseline_run_id == first
    assert (summary["without_state"], summary["baseline_recomputed"]) == (3, 3)
    assert completed_row(project.id)["recomputed_without_transition"] == 3
    assert set(targets_of(project.id)) == set(statuses(project.id)) - only_late


def test_secrets_open_and_carry_the_no_longer_detected_mark(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    first = history(project.id, GITLEAKS_PR, gate="secret_detection", hours=0)
    history(project.id, read("gitleaks-8.30.1_git_empty.sarif"), gate="secret_detection", hours=1)

    summary = calculate(monkeypatch)

    rows = findings_of(project.id)
    assert len(rows) == 2 and summary["secrets_opened"] == 2
    deploy = judgment_state(project.id, "secret_detection").initial_calc_completed_at  # type: ignore[union-attr]
    received = get_run(first).received_at
    assert {(f.status, f.first_detected_at, f.sla_started_at) for f in rows} == {
        ("new", received, deploy)
    }
    assert set(targets_of(project.id).values()) == {("absent", None)}
    assert holds_of(project.id) == []


def test_a_secret_opened_live_while_waiting_is_not_opened_again(project, mine, monkeypatch) -> None:
    """R4 opens secrets live even before the flag; the first calculation
    leaves them as they are (no second transition, no audit row)."""
    mine.add(project.id)
    history(project.id, read("gitleaks-8.30.1_git_empty.sarif"), gate="secret_detection", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    live = upload(project.id, GITLEAKS_PR, gate="secret_detection", hours=1)
    assert judgment_state(project.id, "secret_detection") is None
    received = get_run(live).received_at
    before = {f.id: (f.status, f.sla_started_at) for f in findings_of(project.id)}
    assert set(before.values()) == {("new", received)}

    summary = calculate(monkeypatch)

    assert summary["secrets_opened"] == 0
    assert {f.id: (f.status, f.sla_started_at) for f in findings_of(project.id)} == before
    assert calc_audits(project.id) == {}
    assert set(targets_of(project.id).values()) == {("present", None)}


async def test_secondary_source_findings_get_no_state(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    with sync_session_scope() as session:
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
    history(project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)

    calculate(monkeypatch)

    assert set(statuses(project.id).values()) == {None}
    assert set(targets_of(project.id).values()) == {("present", None)}
    assert calc_audits(project.id) == {}
    assert completed_row(project.id)["secondary_source"] is True


def test_a_status_already_there_is_left_alone(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    chosen = findings_of(project.id)[0]
    set_status(chosen.id, "false_positive")

    calculate(monkeypatch)

    assert statuses(project.id)[chosen.fingerprint] == "false_positive"
    assert str(chosen.id) not in calc_audits(project.id)
    assert len(calc_audits(project.id)) == 20


# ---------------------------------------------------------------------------
# Idempotency (C13), lifecycle, the lock, isolation
# ---------------------------------------------------------------------------


def _snapshot(project_id: uuid.UUID) -> list[tuple[Any, ...]]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(SecurityFinding).where(SecurityFinding.project_id == project_id)
        ).scalars()
        return sorted(
            (
                str(f.id),
                f.status,
                f.first_detected_at,
                f.sla_started_at,
                f.resolved_at,
                f.resolution_context,
                f.first_seen_baseline_at,
                f.last_seen_baseline_at,
                f.updated_at,
            )
            for f in rows
        )


def test_a_second_pass_changes_nothing(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    history(project.id, checkov_without_rule(bump("3.4.12")), gate="iac", hours=1)
    calculate(monkeypatch)
    before = (_snapshot(project.id), len(audits(project.id)), len(holds_of(project.id)))
    flagged = judgment_state(project.id, "iac")

    again = calculate(monkeypatch)

    assert again["pairs"] == 0
    assert (_snapshot(project.id), len(audits(project.id)), len(holds_of(project.id))) == before
    assert judgment_state(project.id, "iac").initial_calc_completed_at == (  # type: ignore[union-attr]
        flagged.initial_calc_completed_at  # type: ignore[union-attr]
    )


def test_a_pair_flagged_before_the_lock_is_taken_is_skipped(project, monkeypatch) -> None:
    """The pair was listed, then finished by another pass before this one got
    the lock: nothing is written."""
    history(project.id, CHECKOV, gate="iac", hours=0)
    history(project.id, checkov_without_rule(bump("3.4.12")), gate="iac", hours=1)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    with sync_session_scope() as session:
        initial_calc.calculate_pair(session, project.id, "iac")
        session.commit()
    before = (_snapshot(project.id), len(audits(project.id)), len(holds_of(project.id)))

    with sync_session_scope() as session:
        result = initial_calc.calculate_pair(session, project.id, "iac")
        session.commit()

    assert result.skipped
    assert (_snapshot(project.id), len(audits(project.id)), len(holds_of(project.id))) == before


def test_live_ingestion_takes_over_after_the_first_calculation(project, mine, monkeypatch) -> None:
    """Lifecycle (rule 5): history, first calculation, then live runs."""
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    history(project.id, checkov_without_rule(bump("3.4.12")), gate="iac", hours=1)
    calculate(monkeypatch)
    [hold] = holds_of(project.id)
    assert hold.status == "open"

    # The held findings show up again: the hold empties and closes.
    upload(project.id, variant(fx.CHECKOV, bump("3.4.12")), gate="iac", hours=2)
    [hold] = holds_of(project.id)
    assert hold.status == "dismissed"
    assert set(targets_of(project.id).values()) == {("present", None)}
    # Then they go for good, judged live.
    fixed_run = upload(project.id, checkov_without_rule(bump("3.4.12")), gate="iac", hours=3)
    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {(f.status, f.resolution_context) for f in gone} == {("fixed", "general")}
    assert {f.resolved_at for f in gone} == {get_run(fixed_run).received_at}


def test_the_calculation_waits_for_the_judgment_lock(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    done = threading.Event()
    errors: list[BaseException] = []

    def go() -> None:
        try:
            security_finding_initial_calc_task.apply(throw=True).get()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            done.set()

    with sync_session_scope() as holder:
        acquire_judgment_lock(holder, project.id, "iac")
        thread = threading.Thread(target=go)
        thread.start()
        assert not done.wait(timeout=2)
        assert judgment_state(project.id, "iac") is None
        holder.commit()
    thread.join(timeout=60)
    assert not errors and done.is_set()
    assert judgment_state(project.id, "iac") is not None


def test_a_live_run_racing_the_calculation_ends_the_same_either_way(
    project, mine, monkeypatch
) -> None:
    """Both wait for the lock; whichever goes first, every finding ends with a
    status and the three gone are fixed, never a mix of judged and not."""
    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    racing = seed_upload(
        project.id,
        checkov_without_rule(),
        check_type="iac",
        received_at=T0 + timedelta(hours=1),
    )
    errors: list[BaseException] = []

    def run(target: Any) -> None:
        try:
            target()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    with sync_session_scope() as holder:
        acquire_judgment_lock(holder, project.id, "iac")
        threads = [
            threading.Thread(
                target=run,
                args=(lambda: security_finding_initial_calc_task.apply(throw=True).get(),),
            ),
            threading.Thread(target=run, args=(lambda: ingest_run(racing),)),
        ]
        for thread in threads:
            thread.start()
        threading.Event().wait(1)
        holder.commit()
    for thread in threads:
        thread.join(timeout=120)
    assert not errors

    assert judgment_state(project.id, "iac") is not None
    rows = findings_of(project.id)
    gone = [f for f in rows if f.rule_id == CHECKOV_RULE]
    assert {f.status for f in gone} == {"fixed"}
    assert {f.resolved_at for f in gone} == {get_run(racing).received_at}
    assert {f.status for f in rows if f.rule_id != CHECKOV_RULE} == {"new"}


def test_one_failing_pair_does_not_stop_the_others(
    project, other_project, mine, monkeypatch
) -> None:
    """The first pair raises something other than a database error, after
    writing: its writes roll back, the second pair is committed, the task
    ends failed, and the next pass finishes the first pair."""
    mine.update({project.id, other_project.id})
    history(project.id, CHECKOV, gate="iac", hours=0)
    history(other_project.id, CHECKOV, gate="iac", hours=0)
    broken = min(project.id, other_project.id)
    healthy = max(project.id, other_project.id)
    real = initial_calc.set_flag  # type: ignore[attr-defined]

    def failing(session: Any, project_id: uuid.UUID, check_type: str, at: Any = None) -> None:
        if project_id == broken:
            raise ValueError("not a database error")
        real(session, project_id, check_type, at)

    monkeypatch.setattr(initial_calc, "set_flag", failing)
    with pytest.raises(RuntimeError, match="failed for 1 checks"):
        calculate(monkeypatch)

    assert judgment_state(broken, "iac") is None
    assert set(statuses(broken).values()) == {None}
    assert audits(broken) == [] or all(
        r.target_table == "security_check_runs" for r in audits(broken)
    )
    assert units_of(broken) == []
    assert judgment_state(healthy, "iac") is not None
    assert set(statuses(healthy).values()) == {"new"}

    monkeypatch.setattr(initial_calc, "set_flag", real)
    assert calculate(monkeypatch)["pairs_calculated"] == 1
    assert set(statuses(broken).values()) == {"new"}


def test_a_pass_out_of_time_leaves_the_rest_for_the_next(
    project, other_project, mine, monkeypatch
) -> None:
    """The budget is checked before each pair: with a budget that runs out
    during the first pair, one pass takes one pair, reports the other as
    left without failing, and the next pass takes it."""
    import tasks.security_finding_initial_calc as task_module

    mine.update({project.id, other_project.id})
    history(project.id, CHECKOV, gate="iac", hours=0)
    history(other_project.id, CHECKOV, gate="iac", hours=0)
    monkeypatch.setattr(task_module, "BUDGET_SECONDS", 0.05)
    real = initial_calc.calculate_pair

    def slow(*args: Any, **kwargs: Any) -> Any:
        result = real(*args, **kwargs)
        threading.Event().wait(0.1)  # longer than the budget
        return result

    monkeypatch.setattr(initial_calc, "calculate_pair", slow)

    first = calculate(monkeypatch)
    assert (first["pairs"], first["pairs_calculated"], first["pairs_left"]) == (2, 1, 1)
    assert first["unfinished"] is True and first["failed_checks"] == 0
    done = [p for p in (project.id, other_project.id) if judgment_state(p, "iac") is not None]
    assert len(done) == 1

    second = calculate(monkeypatch)
    assert (second["pairs"], second["pairs_calculated"], second["pairs_left"]) == (1, 1, 0)
    assert second["unfinished"] is False
    assert judgment_state(project.id, "iac") is not None
    assert judgment_state(other_project.id, "iac") is not None


def test_the_operator_script_runs_the_same_calculation(project, mine, monkeypatch, capsys) -> None:
    from scripts import security_finding_initial_calc as script

    mine.add(project.id)
    history(project.id, CHECKOV, gate="iac", hours=0)
    assert script.main() == 0
    assert "is off" in capsys.readouterr().out
    assert judgment_state(project.id, "iac") is None

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    assert script.main() == 0
    assert "pairs_calculated: 1" in capsys.readouterr().out
    assert set(statuses(project.id).values()) == {"new"}


def test_unit_rows_are_written_from_the_surviving_runs(project, mine, monkeypatch) -> None:
    mine.add(project.id)
    first = history(project.id, CHECKOV, gate="iac", hours=0)
    second = history(project.id, checkov_without_rule(), gate="iac", hours=1)
    assert units_of(project.id) == []

    calculate(monkeypatch)

    [unit] = units_of(project.id)
    assert (unit.current_run_id, unit.previous_current_run_id) == (second, first)
    assert unit.last_baseline_received_at == get_run(second).received_at
    with sync_session_scope() as session:
        kept = session.execute(
            select(SecurityCheckUnit.id).where(SecurityCheckUnit.project_id == project.id)
        ).all()
    assert len(kept) == 1
