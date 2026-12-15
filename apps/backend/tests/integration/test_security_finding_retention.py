# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Retention guards for the stage 2a finding layer (unit 2a-03, C17).

The retention task must not remove a finding with a status before it has been
resolved for ``SECURITY_FINDING_RESOLVED_RETENTION_DAYS``, nor a finding or run
that a decision record stands on. Several of those references are ``RESTRICT``
FKs, so a missing guard would not delete evidence: it would fail the whole
batch. Every test therefore executes the real task and requires that it
finished without a failed check, that an unprotected control row of the same
shape was removed (the step ran and committed), and that the protected row is
still there, read through a session of its own.

Which layer protects what is pinned separately: for each reference, whether a
plain ``DELETE`` is refused by the FK. Where it is, the guard is what turns
"the batch fails" into "the row is skipped"; where it is not
(``active_exception_id``, held targets), the guard is the only protection.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import (
    FindingException,
    SecurityCheckResult,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    TransitionApproval,
)
from models.security_finding_vocab import (
    HUMAN_CLOSED_STATUSES,
    RESOLVED_STATUS,
    TARGET_STATE_HELD,
    TARGET_STATE_VALUES,
)
from services import security_check_retention as retention
from tasks.security_check_retention import security_check_retention_task
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team, make_user
from tests._security_check_ingest import get_run, ingest_run, results_of, seed_upload
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

DOCUMENT = (fx.FIXTURES / fx.SEMGREP).read_bytes()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "security-checks").mkdir()
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_CHECK_RESULT_RETENTION_DAYS", "7")
    monkeypatch.setenv("SECURITY_CHECK_RESULT_KEEP_RUNS", "2")
    monkeypatch.setenv("SECURITY_CHECK_RUN_RETENTION_DAYS", "30")
    monkeypatch.setenv("SECURITY_CHECK_TARGET_RETIRE_DAYS", "90")
    # These tests write the verdict units and states themselves; with the
    # findings workflow on (the default since 2a-14c) processing would write
    # its own first.
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    # The default (730) is what the lifecycle tests are about.
    monkeypatch.delenv("SECURITY_FINDING_RESOLVED_RETENTION_DAYS", raising=False)


class Ctx:
    def __init__(self, project: Any, user: Any, approver: Any) -> None:
        self.project_id: uuid.UUID = project.id
        self.group_id: uuid.UUID = project.team_id
        self.user_id: uuid.UUID = user.id
        self.approver_id: uuid.UUID = approver.id


@pytest.fixture
async def ctx(db_factory: async_sessionmaker[Any]) -> Ctx:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        user = await make_user(session)
        approver = await make_user(session)
        return Ctx(project, user, approver)


def ago(days: float) -> datetime:
    return datetime.now(tz=UTC) - timedelta(days=days)


def insert(model: Any, **row: Any) -> uuid.UUID:
    with sync_session_scope() as session:
        new_id = session.execute(
            sa.insert(model.__table__).values(**row).returning(model.__table__.c.id)
        ).scalar_one()
        session.commit()
        return new_id  # type: ignore[no-any-return]


def finding(c: Ctx, *, status: str | None, resolved_days: float | None, **extra: Any) -> uuid.UUID:
    """A finding a baseline run last saw 1000 days ago and no result points at:
    old enough for today's rules to remove it."""
    row: dict[str, Any] = {
        "project_id": c.project_id,
        "check_type": "sast",
        "fingerprint": uuid.uuid4().hex * 2,
        "fingerprint_version": 1,
        "tool_family": "semgrep",
        "rule_id": "rule.a",
        "fingerprint_basis": "line",
        "severity": "high",
        "first_seen_at": ago(1000),
        "last_seen_at": ago(1000),
        "first_seen_baseline_at": ago(1000),
        "last_seen_baseline_at": ago(1000),
        "status": status,
        "resolved_at": None if resolved_days is None else ago(resolved_days),
    }
    row.update(extra)
    return insert(SecurityFinding, **row)


def upload(c: Ctx, *, days: float, baseline: bool = False, **columns: Any) -> uuid.UUID:
    run_id = seed_upload(
        c.project_id,
        DOCUMENT,
        check_type="sast",
        reasons=() if baseline else ("not_designated_key",),
        received_at=ago(days),
        **columns,
    )
    ingest_run(run_id)
    assert get_run(run_id).processing_status == "completed"
    assert get_run(run_id).baseline_eligible is baseline
    return run_id


def unit_of(c: Ctx, run_id: uuid.UUID, **extra: Any) -> uuid.UUID:
    """The unit row of ``run_id``'s verdict unit."""
    run = get_run(run_id)
    return insert(
        SecurityCheckUnit,
        project_id=c.project_id,
        check_type="sast",
        tool_family=run.tool_family,
        scan_target=run.scan_target,
        **extra,
    )


RETIRED = {"retired_at": ago(1), "retired_kind": "auto"}


def run_task() -> dict[str, Any]:
    """The real task. A failed check would raise ``RuntimeError`` here."""
    summary: dict[str, Any] = security_check_retention_task.apply().get()
    assert summary["failed_checks"] == 0
    return summary


def exists(model: Any, row_id: uuid.UUID) -> bool:
    with sync_session_scope() as session:
        return session.get(model, row_id) is not None


def fk_refuses_delete(model: Any, row_id: uuid.UUID) -> str | None:
    """The constraint that refuses a plain delete of the row, rolled back."""
    with sync_session_scope() as session:
        try:
            session.execute(sa.delete(model).where(model.id == row_id))
            session.flush()
        except IntegrityError as exc:
            return getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
        finally:
            session.rollback()
    return None


# ---------------------------------------------------------------------------
# Findings: the resolved window
# ---------------------------------------------------------------------------


def test_held_is_a_target_state() -> None:
    assert TARGET_STATE_HELD in TARGET_STATE_VALUES


def test_closed_statuses_are_fixed_and_the_human_closed_ones() -> None:
    assert set(retention.CLOSED_STATUSES) == {RESOLVED_STATUS, *HUMAN_CLOSED_STATUSES}


def test_every_refusing_fk_into_findings_and_runs_is_handled(ctx: Ctx) -> None:
    """A new RESTRICT / NO ACTION FK into either table would fail a batch
    until retention has a guard for it and lists it."""
    with sync_session_scope() as session:
        live = set(
            session.execute(
                sa.text(
                    "SELECT conname FROM pg_constraint WHERE contype = 'f' "
                    "AND confrelid IN ('security_findings'::regclass, "
                    "'security_check_runs'::regclass) "
                    "AND confdeltype IN ('r', 'a')"
                )
            ).scalars()
        )
    assert live == retention.RESTRICT_FOREIGN_KEYS


def test_a_resolved_finding_goes_once_the_window_has_passed(ctx: Ctx) -> None:
    """Lifecycle: resolved, kept through 730 days, removed after."""
    resolved = finding(ctx, status="fixed", resolved_days=700)
    stateless = finding(ctx, status=None, resolved_days=None)

    run_task()
    assert exists(SecurityFinding, resolved)
    # Today's rules still apply to a finding without a status.
    assert not exists(SecurityFinding, stateless)

    with sync_session_scope() as session:
        session.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.id == resolved)
            .values(resolved_at=ago(731))
        )
        session.commit()
    run_task()
    assert not exists(SecurityFinding, resolved)


@pytest.mark.parametrize(
    ("status", "resolved_days"),
    [
        ("new", None),
        ("analyzing", None),
        ("exploitable", None),
        ("not_affected", None),
        ("false_positive", None),
        ("suppressed", None),
        ("fixed", 729),
        ("not_affected", 729),
        # Open again after an old resolution: resolved_at stays, the row stays.
        ("new", 1000),
        ("analyzing", 1000),
        ("exploitable", 1000),
    ],
)
def test_a_finding_with_a_status_stays_until_resolved_for_the_window(
    ctx: Ctx, status: str, resolved_days: float | None
) -> None:
    kept = finding(ctx, status=status, resolved_days=resolved_days)
    control = finding(ctx, status="fixed", resolved_days=731)

    run_task()

    assert exists(SecurityFinding, kept)
    assert not exists(SecurityFinding, control)


def test_the_window_is_read_at_call_time(ctx: Ctx, monkeypatch: pytest.MonkeyPatch) -> None:
    row = finding(ctx, status="fixed", resolved_days=800)
    monkeypatch.setenv("SECURITY_FINDING_RESOLVED_RETENTION_DAYS", "1000")
    run_task()
    assert exists(SecurityFinding, row)

    monkeypatch.setenv("SECURITY_FINDING_RESOLVED_RETENTION_DAYS", "400")
    run_task()
    assert not exists(SecurityFinding, row)


def test_a_window_below_the_minimum_uses_the_default(
    ctx: Ctx, monkeypatch: pytest.MonkeyPatch
) -> None:
    """0 is not "delete at once", nor is 30 accepted: one year at least."""
    row = finding(ctx, status="fixed", resolved_days=400)
    for raw in ("0", "30", "-5"):
        monkeypatch.setenv("SECURITY_FINDING_RESOLVED_RETENTION_DAYS", raw)
        run_task()
        assert exists(SecurityFinding, row)


# ---------------------------------------------------------------------------
# Findings: decision records and held targets
# ---------------------------------------------------------------------------


def _exception_naming(c: Ctx, finding_id: uuid.UUID, status: str) -> None:
    row: dict[str, Any] = {
        "project_id": c.project_id,
        "scope_kind": "finding",
        "check_type": "sast",
        "security_finding_id": finding_id,
        "justification": "Compensated by input validation",
        "decision_kind": "accept",
        "requested_by_user_id": c.user_id,
        "expires_on": date.today() + timedelta(days=90),
        "status": status,
    }
    if status == "rejected":
        row.update(closed_at=ago(1), reject_reason="Not convincing")
    insert(FindingException, **row)


def _approval_naming(c: Ctx, finding_id: uuid.UUID, state: str) -> None:
    row: dict[str, Any] = {
        "security_finding_id": finding_id,
        "team_id": c.group_id,
        "target_status": "false_positive",
        "justification": "Test fixture only",
        "requested_by_user_id": c.user_id,
        "state": state,
    }
    if state != "pending":
        row["decided_at"] = ago(1)
    insert(TransitionApproval, **row)


def _active_exception(c: Ctx, finding_id: uuid.UUID, status: str) -> None:
    row: dict[str, Any] = {
        "project_id": c.project_id,
        "scope_kind": "project_rule",
        "check_type": "sast",
        "rule_id": "rule.a",
        "justification": "Accepted for the legacy module",
        "decision_kind": "accept",
        "requested_by_user_id": c.user_id,
        "expires_on": date.today() + timedelta(days=90),
        "status": status,
        "approver_user_id": c.approver_id,
        "approved_at": ago(2),
    }
    if status == "expired":
        row["closed_at"] = ago(1)
    exception_id = insert(FindingException, **row)
    with sync_session_scope() as session:
        session.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.id == finding_id)
            .values(active_exception_id=exception_id)
        )
        session.commit()


def _held_target(c: Ctx, finding_id: uuid.UUID, _: str) -> None:
    unit_id = insert(
        SecurityCheckUnit,
        project_id=c.project_id,
        check_type="sast",
        tool_family="semgrep",
        scan_target=uuid.uuid4().hex,
    )
    insert(
        SecurityFindingTarget,
        finding_id=finding_id,
        unit_id=unit_id,
        project_id=c.project_id,
        check_type="sast",
        state="held",
        hold_reason="drop",
    )


#: reference -> (builder, variant, the FK that refuses a plain delete or None).
REFERENCES = {
    "exception_requested": (
        _exception_naming,
        "requested",
        "fk_finding_exceptions_security_finding",
    ),
    "exception_rejected": (_exception_naming, "rejected", "fk_finding_exceptions_security_finding"),
    "approval_pending": (
        _approval_naming,
        "pending",
        "transition_approvals_security_finding_id_fkey",
    ),
    "approval_rejected": (
        _approval_naming,
        "rejected",
        "transition_approvals_security_finding_id_fkey",
    ),
    "active_exception_approved": (_active_exception, "approved", None),
    "active_exception_expired": (_active_exception, "expired", None),
    "held_target": (_held_target, "", None),
}


@pytest.mark.parametrize("status", [None, "fixed"])
@pytest.mark.parametrize("reference", sorted(REFERENCES))
def test_a_referenced_finding_stays_and_the_batch_does_not_fail(
    ctx: Ctx, reference: str, status: str | None
) -> None:
    """Past every window, without status or resolved long ago: still kept."""
    build, variant, _ = REFERENCES[reference]
    kept = finding(ctx, status=status, resolved_days=None if status is None else 1000)
    control = finding(ctx, status=status, resolved_days=None if status is None else 1000)
    build(ctx, kept, variant)

    summary = run_task()

    assert exists(SecurityFinding, kept)
    assert not exists(SecurityFinding, control)
    assert summary["findings_deleted"] >= 1


@pytest.mark.parametrize("reference", sorted(REFERENCES))
def test_which_layer_protects_each_reference(ctx: Ctx, reference: str) -> None:
    """The reference really landed, and whether the FK would also refuse.

    For the RESTRICT references, removing the guard turns a skip into a failed
    batch; for the others it turns a skip into lost evidence.
    """
    build, variant, constraint = REFERENCES[reference]
    row = finding(ctx, status="fixed", resolved_days=1000)
    build(ctx, row, variant)
    assert fk_refuses_delete(SecurityFinding, row) == constraint


def test_present_and_absent_targets_do_not_keep_a_finding(ctx: Ctx) -> None:
    """Only ``held`` is a pending decision; the guard does not keep every target."""
    row = finding(ctx, status="fixed", resolved_days=1000)
    for state in ("present", "absent"):
        unit_id = insert(
            SecurityCheckUnit,
            project_id=ctx.project_id,
            check_type="sast",
            tool_family="semgrep",
            scan_target=uuid.uuid4().hex,
        )
        insert(
            SecurityFindingTarget,
            finding_id=row,
            unit_id=unit_id,
            project_id=ctx.project_id,
            check_type="sast",
            state=state,
        )

    run_task()

    assert not exists(SecurityFinding, row)


def test_the_guard_skips_without_relying_on_the_fk(ctx: Ctx) -> None:
    """``delete_old_findings`` itself returns normally and leaves the row; it
    does not depend on an IntegrityError being raised and swallowed."""
    kept = finding(ctx, status=None, resolved_days=None)
    control = finding(ctx, status=None, resolved_days=None)
    _approval_naming(ctx, kept, "approved")
    with sync_session_scope() as session:
        now = session.execute(sa.select(sa.func.now())).scalar_one()
        removed = retention.delete_old_findings(session, ctx.project_id, "sast", now)
        session.commit()
    assert removed == 1
    assert exists(SecurityFinding, kept)
    assert not exists(SecurityFinding, control)


# ---------------------------------------------------------------------------
# Findings: identity rows a portal scan links (stage 2b, D2b-24)
# ---------------------------------------------------------------------------


def package_finding(c: Ctx) -> uuid.UUID:
    """An SCA identity row past every window, without a status and without an
    observation: what a portal scan's link leaves behind (2b-02)."""
    return finding(
        c,
        status=None,
        resolved_days=None,
        check_type="sca",
        tool_family=None,
        fingerprint_basis="package",
        rule_id="CVE-2026-0001",
    )


def linked_by_scan(c: Ctx, finding_id: uuid.UUID) -> uuid.UUID:
    """A source scan of the project with one snapshot row linked to it."""
    tag = uuid.uuid4().hex
    with sync_session_scope() as session:

        def one(sql: str, **params: Any) -> Any:
            return session.execute(sa.text(sql), params).scalar_one()

        scan = one(
            "INSERT INTO scans (project_id, kind) VALUES (:p, 'source') RETURNING id",
            p=c.project_id,
        )
        component = one(
            "INSERT INTO components (package_type, name, purl) VALUES ('npm', :n, :u) "
            "RETURNING id",
            n=f"pkg-{tag}",
            u=f"pkg:npm/pkg-{tag}",
        )
        version = one(
            "INSERT INTO component_versions (component_id, version, purl_with_version) "
            "VALUES (:c, '1.0.0', :u) RETURNING id",
            c=component,
            u=f"pkg:npm/pkg-{tag}@1.0.0",
        )
        vulnerability = one(
            "INSERT INTO vulnerabilities (external_id, source, severity) "
            "VALUES (:e, 'nvd', 'high') RETURNING id",
            e=f"CVE-R-{tag[:20]}",
        )
        one(
            "INSERT INTO vulnerability_findings "
            "(scan_id, component_version_id, vulnerability_id, security_finding_id) "
            "VALUES (:s, :v, :x, :f) RETURNING id",
            s=scan,
            v=version,
            x=vulnerability,
            f=finding_id,
        )
        session.commit()
        return scan  # type: ignore[no-any-return]


def test_a_finding_a_scan_links_stays_and_the_batch_does_not_fail(ctx: Ctx) -> None:
    """Without the guard the FK fails the whole batch at commit, and the
    unlinked control row of the same shape is not removed either."""
    kept = package_finding(ctx)
    control = package_finding(ctx)
    linked_by_scan(ctx, kept)

    summary = run_task()

    assert exists(SecurityFinding, kept)
    assert not exists(SecurityFinding, control)
    assert summary["findings_deleted"] >= 1


def test_the_scan_link_guard_skips_without_relying_on_the_fk(ctx: Ctx) -> None:
    kept = package_finding(ctx)
    control = package_finding(ctx)
    linked_by_scan(ctx, kept)
    # The FK is deferred to the commit; checking it at once shows it would
    # refuse a plain delete.
    with sync_session_scope() as session:
        session.execute(sa.delete(SecurityFinding).where(SecurityFinding.id == kept))
        with pytest.raises(IntegrityError) as refused:
            session.execute(
                sa.text("SET CONSTRAINTS fk_vulnerability_findings_security_finding IMMEDIATE")
            )
        session.rollback()
    constraint = getattr(getattr(refused.value.orig, "diag", None), "constraint_name", None)
    assert constraint == "fk_vulnerability_findings_security_finding"
    with sync_session_scope() as session:
        now = session.execute(sa.select(sa.func.now())).scalar_one()
        removed = retention.delete_old_findings(session, ctx.project_id, "sca", now)
        session.commit()
    assert removed == 1
    assert exists(SecurityFinding, kept)
    assert not exists(SecurityFinding, control)


def test_a_finding_goes_once_its_scans_do(ctx: Ctx) -> None:
    """Lifecycle: linked and kept; the scan goes (archive or project
    cleanup); the next pass removes the identity row."""
    row = package_finding(ctx)
    scan = linked_by_scan(ctx, row)
    run_task()
    assert exists(SecurityFinding, row)

    with sync_session_scope() as session:
        session.execute(sa.text("DELETE FROM scans WHERE id = :s"), {"s": scan})
        session.commit()
    run_task()
    assert not exists(SecurityFinding, row)


# ---------------------------------------------------------------------------
# Runs: holds, unit rows and stored retirement
# ---------------------------------------------------------------------------


def intact(run_id: uuid.UUID) -> bool:
    return bool(results_of(run_id)) and get_run(run_id).document_path is not None


def emptied(run_id: uuid.UUID) -> bool:
    return not results_of(run_id) and get_run(run_id).document_path is None


def hold_on(c: Ctx, run_id: uuid.UUID, unit_id: uuid.UUID, status: str) -> None:
    insert(
        SecurityFindingHold,
        project_id=c.project_id,
        check_type="sast",
        unit_id=unit_id,
        run_id=run_id,
        reason="drop",
        status=status,
        decided_at=None if status == "open" else ago(1),
    )


@pytest.mark.parametrize("status", ["open", "released", "dismissed"])
def test_the_run_a_hold_was_made_from_stays(ctx: Ctx, status: str) -> None:
    """Every hold keeps its run row (RESTRICT); only an open hold, whose release
    reads the run, keeps its results and copy."""
    baseline = upload(ctx, days=1, baseline=True)
    held = upload(ctx, days=40)
    control = upload(ctx, days=40)
    upload(ctx, days=2)
    hold_on(ctx, held, unit_of(ctx, baseline, current_run_id=baseline), status)
    assert fk_refuses_delete(SecurityCheckRun, held) == "fk_security_finding_holds_run"

    run_task()

    assert exists(SecurityCheckRun, held)
    assert intact(held) if status == "open" else emptied(held)
    assert not exists(SecurityCheckRun, control)


def only_in(run_id: uuid.UUID, finding_id: uuid.UUID) -> None:
    """Leave ``finding_id`` with its occurrences in ``run_id`` only, old and
    long resolved, so that once the run's results go nothing but a decision
    guard keeps it."""
    with sync_session_scope() as session:
        session.execute(
            sa.delete(SecurityCheckResult).where(
                SecurityCheckResult.finding_id == finding_id,
                SecurityCheckResult.run_id != run_id,
            )
        )
        session.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.id == finding_id)
            .values(
                first_seen_at=ago(1000),
                last_seen_at=ago(1000),
                first_seen_baseline_at=ago(1000),
                last_seen_baseline_at=ago(1000),
                status="fixed",
                resolved_at=ago(1000),
            )
        )
        session.commit()


def test_pruning_a_runs_results_does_not_free_a_referenced_finding(ctx: Ctx) -> None:
    """A released hold's run loses its results; a finding only those results
    pointed at is then kept by its approval, not by the results."""
    baseline = upload(ctx, days=1, baseline=True)
    pruned = upload(ctx, days=40)
    upload(ctx, days=2)
    hold_on(ctx, pruned, unit_of(ctx, baseline, current_run_id=baseline), "released")
    findings = sorted({r.finding_id for r in results_of(pruned)})
    assert len(findings) >= 2
    kept, freed = findings[0], findings[1]
    for finding_id in (kept, freed):
        only_in(pruned, finding_id)
    _approval_naming(ctx, kept, "approved")

    run_task()

    assert emptied(pruned)
    assert exists(SecurityFinding, kept)
    # The same shape without the approval goes: the results were the only
    # other thing keeping it.
    assert not exists(SecurityFinding, freed)


def test_a_retired_units_current_run_stays(ctx: Ctx) -> None:
    """Retired, so no selection protects it; the unit row's FK reference does.

    Received 40 days ago, so the computed activity would protect it: the stored
    retirement is what takes that protection away (R2), leaving the guard as
    the only layer.
    """
    current = upload(ctx, days=40, baseline=True, scan_target="retired")
    unit_of(ctx, current, current_run_id=current, **RETIRED)
    # Newer runs of the same tool, target and ref, so its content is old enough.
    for days in (3, 2):
        upload(ctx, days=days, scan_target="retired")
    control = upload(ctx, days=40)
    upload(ctx, days=1)
    assert fk_refuses_delete(SecurityCheckRun, current) == "fk_security_check_units_current_run"

    run_task()

    assert exists(SecurityCheckRun, current)
    # The row stays for the FK; the content goes with the unit retired.
    assert emptied(current)
    assert not exists(SecurityCheckRun, control)


def test_an_active_units_previous_current_run_stays(ctx: Ctx) -> None:
    """Older than the current run of an active unit, so its selection does not
    keep it, and removing it does not change which run is current."""
    previous = upload(ctx, days=40, baseline=True, scan_target="app")
    for days in (3, 2):
        upload(ctx, days=days, scan_target="app")
    current = upload(ctx, days=1, baseline=True, scan_target="app")
    unit_of(ctx, current, current_run_id=current, previous_current_run_id=previous)
    control = upload(ctx, days=40)
    assert (
        fk_refuses_delete(SecurityCheckRun, previous)
        == "fk_security_check_units_previous_current_run"
    )

    run_task()

    assert exists(SecurityCheckRun, previous)
    assert emptied(previous)
    assert intact(current)
    assert not exists(SecurityCheckRun, control)


def test_a_stored_unretired_unit_stays_active_past_the_computed_window(ctx: Ctx) -> None:
    """R2: the row says active, so its runs stay although the last baseline run
    is older than ``SECURITY_CHECK_TARGET_RETIRE_DAYS``. No FK points at it."""
    standing = upload(ctx, days=100, baseline=True, scan_target="kept")
    unit_of(ctx, standing)
    computed = upload(ctx, days=100, baseline=True, scan_target="no-row")
    upload(ctx, days=1)
    assert fk_refuses_delete(SecurityCheckRun, standing) is None

    run_task()

    assert exists(SecurityCheckRun, standing)
    assert not exists(SecurityCheckRun, computed)


def test_a_stored_retirement_ends_protection_inside_the_computed_window(ctx: Ctx) -> None:
    """R2: the row says retired, so a run the computed rule would keep goes."""
    retired = upload(ctx, days=40, baseline=True, scan_target="retired")
    unit_of(ctx, retired, **RETIRED)
    computed = upload(ctx, days=40, baseline=True, scan_target="no-row")
    upload(ctx, days=1)

    run_task()

    assert not exists(SecurityCheckRun, retired)
    assert exists(SecurityCheckRun, computed)
