# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit retirement (R2) and hold alerts (R15) against real Postgres.

The beat tasks are executed (hardening rule 6): ``trustedoss.security_check_unit_retire_sweep``
and ``trustedoss.security_check_alerts``, the latter with the notification
task it enqueues running too, so what is asserted is the committed inbox row.
The runs before them go through the real ingest path with recorded tool
output (rule 3).
"""

from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import (
    Notification,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFindingHold,
    User,
)
from tasks.notify import send_notification_task
from tasks.security_check_alerts import security_check_alerts_task
from tasks.security_check_unit_retire_sweep import security_check_unit_retire_sweep_task
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_ingest import findings_of, get_run
from tests.integration.test_security_finding_ingest import (
    CHECKOV,
    CHECKOV_RULE,
    SEMGREP,
    checkov_without_rule,
    drop_results,
    holds_of,
    judgment_audits,
    read,
    semgrep_rule_unlisted,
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
def states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("SECURITY_CHECK_TARGET_RETIRE_DAYS", "7")


@pytest.fixture(autouse=True)
def _deliver_inline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        send_notification_task,
        "delay",
        lambda *args, **kwargs: send_notification_task.apply(args=args, kwargs=kwargs).get(),
    )


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        admin = await make_user(session)
        developer = await make_user(session)
        await make_membership(session, user=admin, team=team, role="group_admin")
        await make_membership(session, user=developer, team=team, role="developer")
    return project, admin, developer


def unit_by_target(project_id: uuid.UUID) -> dict[str, SecurityCheckUnit]:
    return {u.scan_target: u for u in units_of(project_id)}


def receive_now(unit_id: uuid.UUID) -> None:
    """The unit had a baseline run just now (by the database's clock)."""
    from sqlalchemy import func

    with sync_session_scope() as session:
        session.execute(
            update(SecurityCheckUnit)
            .where(SecurityCheckUnit.id == unit_id)
            .values(last_baseline_received_at=func.now())
        )
        session.commit()


def sweep() -> dict[str, Any]:
    result: dict[str, Any] = security_check_unit_retire_sweep_task.apply().get()
    return result


# ---------------------------------------------------------------------------
# Retirement (R2)
# ---------------------------------------------------------------------------


def test_the_sweep_retires_a_quiet_unit_and_holds_what_only_it_shows(world) -> None:
    project, _, _ = world
    upload(project.id, CHECKOV, gate="iac", hours=0, scan_target="old")
    upload(project.id, checkov_without_rule(), gate="iac", hours=1, scan_target="live")
    units = unit_by_target(project.id)
    receive_now(units["live"].id)

    summary = sweep()

    # Other tests' projects share the database, so the summary is a floor.
    assert summary["enabled"] is True and summary["failed_checks"] == 0
    assert summary["units_retired"] >= 1 and summary["findings_held"] >= 3
    units = unit_by_target(project.id)
    assert units["old"].retired_kind == "auto" and units["old"].retired_at is not None
    assert units["live"].retired_at is None
    [hold] = holds_of(project.id)
    assert (hold.reason, hold.unit_id, hold.finding_count, hold.status) == (
        "unit_retired",
        units["old"].id,
        3,
        "open",
    )
    assert hold.run_id == units["old"].current_run_id
    only_old = {f.fingerprint for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE}
    with sync_session_scope() as session:
        from models import SecurityFinding, SecurityFindingTarget

        held = set(
            session.execute(
                select(SecurityFinding.fingerprint)
                .join(SecurityFindingTarget, SecurityFindingTarget.finding_id == SecurityFinding.id)
                .where(
                    SecurityFindingTarget.unit_id == units["old"].id,
                    SecurityFindingTarget.state == "held",
                    SecurityFindingTarget.hold_reason == "unit_retired",
                    SecurityFindingTarget.hold_id == hold.id,
                )
            ).scalars()
        )
    assert held == only_old
    # Retirement never resolves.
    assert {f.status for f in findings_of(project.id)} == {"new"}
    audits = {(a.target_table, a.action) for a in judgment_audits(project.id)} - {
        ("security_findings", "update"),
        ("security_check_judgment_states", "create"),
    }
    assert audits == {("security_check_units", "update"), ("security_finding_holds", "create")}
    assert len(judgment_audits(project.id, "security_check_units")) == 1

    # A second pass finds nothing to do here.
    sweep()
    assert len(holds_of(project.id)) == 1
    assert len(judgment_audits(project.id, "security_check_units")) == 1


def test_the_sweep_does_nothing_while_states_are_off(world, monkeypatch) -> None:
    project, _, _ = world
    upload(project.id, CHECKOV, gate="iac", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")

    assert sweep() == {"enabled": False, "skipped_reason": "disabled"}
    [unit] = units_of(project.id)
    assert unit.retired_at is None


def test_one_failing_pair_does_not_stop_the_sweep(world, monkeypatch) -> None:
    """Review S3: the first pair raises something other than a database error;
    the second is still retired and committed, and the task ends failed."""
    import tasks.security_check_unit_retire_sweep as task_module

    project, _, _ = world
    upload(project.id, CHECKOV, gate="iac", hours=0)
    broken = (uuid.uuid4(), "iac")
    seen: list[tuple[uuid.UUID, str]] = []
    from services.security_check_unit_retirement import retire_due_units as real

    def retire(session: Any, project_id: uuid.UUID, check_type: str, now: datetime) -> Any:
        seen.append((project_id, check_type))
        if (project_id, check_type) == broken:
            raise ValueError("not a database error")
        return real(session, project_id, check_type, now)

    monkeypatch.setattr(
        task_module, "pairs_with_due_units", lambda session, now: [broken, (project.id, "iac")]
    )
    monkeypatch.setattr(task_module, "retire_due_units", retire)

    with pytest.raises(RuntimeError, match="unit retirement failed for 1 checks"):
        security_check_unit_retire_sweep_task.apply(throw=True).get()

    assert seen == [broken, (project.id, "iac")]
    [unit] = units_of(project.id)
    assert unit.retired_kind == "auto"
    [hold] = holds_of(project.id)
    assert (hold.reason, hold.finding_count) == ("unit_retired", 21)


def test_retire_then_a_new_run_brings_the_unit_back(world) -> None:
    """Lifecycle (rule 5): retired, then a baseline run; what it shows again
    is present, what it no longer shows resolves, and the hold closes."""
    project, _, _ = world
    upload(project.id, CHECKOV, gate="iac", hours=0)
    sweep()
    [unit] = units_of(project.id)
    assert unit.retired_kind == "auto"
    [hold] = holds_of(project.id)
    assert hold.finding_count == 21

    back = upload(project.id, checkov_without_rule(), gate="iac", hours=2)

    [unit] = units_of(project.id)
    assert (unit.retired_at, unit.current_run_id) == (None, back)
    [hold] = holds_of(project.id)
    assert hold.status == "released"
    rows = findings_of(project.id)
    assert {f.status for f in rows if f.rule_id == CHECKOV_RULE} == {"fixed"}
    assert {f.resolved_at for f in rows if f.rule_id == CHECKOV_RULE} == {get_run(back).received_at}
    assert {f.status for f in rows if f.rule_id != CHECKOV_RULE} == {"new"}
    assert set(targets_of(project.id).values()) == {("present", None), ("absent", None)}
    reactivated = [
        a
        for a in judgment_audits(project.id, "security_check_units")
        if a.diff is not None and a.diff["reason"] == "security_check_unit_reactivated"
    ]
    assert len(reactivated) == 1


# ---------------------------------------------------------------------------
# Hold alerts (R15)
# ---------------------------------------------------------------------------


def run_alerts() -> None:
    # In a thread: the task starts its own event loop.
    errors: list[BaseException] = []

    def go() -> None:
        try:
            security_check_alerts_task.apply().get()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=go)
    thread.start()
    thread.join(timeout=120)
    assert not thread.is_alive()
    if errors:
        raise errors[0]


def held_alerts(user: User) -> list[Notification]:
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(Notification)
                .where(
                    Notification.user_id == user.id,
                    Notification.message_key == "security_check_findings_held",
                )
                .order_by(Notification.created_at)
            ).scalars()
        )
        session.expunge_all()
    return rows


def age_alert(hold_id: uuid.UUID, days: float) -> None:
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFindingHold)
            .where(SecurityFindingHold.id == hold_id)
            .values(last_alerted_at=datetime.now(tz=UTC) - timedelta(days=days))
        )
        session.commit()


def open_rules_listing_hold(project_id: uuid.UUID) -> SecurityFindingHold:
    upload(project_id, SEMGREP, gate="sast", hours=0)
    upload(project_id, variant(fx.SEMGREP, semgrep_rule_unlisted), gate="sast", hours=1)
    [hold] = [h for h in holds_of(project_id) if h.check_type == "sast"]
    return hold


def test_an_open_hold_is_reported_once_and_again_after_seven_days(world) -> None:
    project, admin, developer = world
    hold = open_rules_listing_hold(project.id)

    run_alerts()
    [alert] = held_alerts(admin)
    assert held_alerts(developer) == []
    assert (alert.target_table, alert.target_id) == ("projects", project.id)
    assert alert.params is not None
    assert alert.params == {
        "project_name": project.name,
        "check_type": "sast",
        "hold_count": 1,
        "finding_count": 4,
    }
    [hold] = holds_of(project.id)
    assert hold.last_alerted_at is not None

    run_alerts()
    assert len(held_alerts(admin)) == 1

    age_alert(hold.id, 6.9)
    run_alerts()
    assert len(held_alerts(admin)) == 1

    age_alert(hold.id, 7.1)
    run_alerts()
    assert len(held_alerts(admin)) == 2


def test_holds_of_one_gate_make_one_alert_and_wait_together(world, monkeypatch) -> None:
    """Review S2: two open holds of one project and gate are one alert per
    admin. A third hold opened inside the window waits for the next report,
    and that report covers all three; every open hold of the pair is marked."""
    project, admin, _ = world
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "3")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.1")
    for target in ("a", "b"):
        upload(project.id, CHECKOV, gate="iac", hours=0, scan_target=target)
        upload(project.id, checkov_without_rule(), gate="iac", hours=1, scan_target=target)
    assert [h.reason for h in holds_of(project.id)] == ["drop", "drop"]

    run_alerts()
    [alert] = held_alerts(admin)
    assert alert.params is not None
    assert (alert.params["hold_count"], alert.params["finding_count"]) == (2, 3)
    assert {h.last_alerted_at is not None for h in holds_of(project.id)} == {True}

    upload(project.id, CHECKOV, gate="iac", hours=2, scan_target="c")
    upload(project.id, checkov_without_rule(), gate="iac", hours=3, scan_target="c")
    assert len(holds_of(project.id)) == 3
    run_alerts()
    assert len(held_alerts(admin)) == 1

    for hold in holds_of(project.id):
        if hold.last_alerted_at is not None:
            age_alert(hold.id, 7.1)
    run_alerts()
    alerts = held_alerts(admin)
    assert len(alerts) == 2
    assert alerts[-1].params is not None
    assert alerts[-1].params["hold_count"] == 3
    assert len({h.last_alerted_at for h in holds_of(project.id)}) == 1


def test_one_recent_alert_in_the_pair_keeps_it_quiet(world, monkeypatch) -> None:
    """The window is per pair: with one hold reported a day ago, an older
    report on the other hold does not make the pair due."""
    project, admin, _ = world
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "3")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.1")
    for target in ("a", "b"):
        upload(project.id, CHECKOV, gate="iac", hours=0, scan_target=target)
        upload(project.id, checkov_without_rule(), gate="iac", hours=1, scan_target=target)
    first, second = holds_of(project.id)
    age_alert(first.id, 30)
    age_alert(second.id, 1)

    run_alerts()
    assert held_alerts(admin) == []


def test_a_closed_hold_is_not_reported(world) -> None:
    project, admin, _ = world
    open_rules_listing_hold(project.id)
    upload(project.id, SEMGREP, gate="sast", hours=2)
    [hold] = holds_of(project.id)
    assert hold.status == "dismissed"

    run_alerts()
    assert held_alerts(admin) == []


def test_no_hold_alert_while_states_are_off(world, monkeypatch) -> None:
    project, admin, _ = world
    hold = open_rules_listing_hold(project.id)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")

    run_alerts()
    assert held_alerts(admin) == []
    [hold] = holds_of(project.id)
    assert hold.last_alerted_at is None


def test_an_archived_project_s_hold_is_not_reported(world) -> None:
    project, admin, _ = world
    open_rules_listing_hold(project.id)
    with sync_session_scope() as session:
        from models import Project

        session.execute(
            update(Project).where(Project.id == project.id).values(archived_at=datetime.now(tz=UTC))
        )
        session.commit()

    run_alerts()
    assert held_alerts(admin) == []


def test_a_hold_of_secondary_source_findings_is_not_reported(world, monkeypatch) -> None:
    """R14: the findings have no state, so nobody is asked about them."""
    project, admin, _ = world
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
    grype = read(fx.GRYPE_CVE)
    upload(project.id, grype, gate="sca", hours=0)
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "3")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.1")
    upload(project.id, variant(fx.GRYPE_CVE, drop_results(lambda r: False)), gate="sca", hours=1)
    [hold] = holds_of(project.id)
    assert hold.reason == "drop"

    run_alerts()
    assert held_alerts(admin) == []


@pytest.mark.parametrize("pinned", [None, "self_scan", "sarif_upload"])
def test_a_gate_that_became_secondary_keeps_its_holds_unreported(
    world, monkeypatch, pinned
) -> None:
    """R14 after a source switch (2a-13): the findings kept the state they
    had as the baseline, so the status no longer tells them apart. A pinned
    portal source silences the gate. A record of the portal's own scan
    arriving after judging started does not: the source in effect was
    recorded then (``None``), and SARIF pinned keeps it too."""
    from models import ProjectSecurityCheckSetting

    project, admin, _ = world
    grype = read(fx.GRYPE_CVE)
    upload(project.id, grype, gate="sca", hours=0)
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "3")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.1")
    upload(project.id, variant(fx.GRYPE_CVE, drop_results(lambda r: False)), gate="sca", hours=1)
    [hold] = holds_of(project.id)
    assert hold.reason == "drop"
    assert {f.status for f in findings_of(project.id)} == {"new"}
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
        if pinned is not None:
            # The row the first upload recorded when judging started.
            pinning = session.execute(
                update(ProjectSecurityCheckSetting)
                .where(
                    ProjectSecurityCheckSetting.project_id == project.id,
                    ProjectSecurityCheckSetting.check_type == "sca",
                )
                .values(
                    baseline_source=pinned,
                    baseline_source_origin="pinned",
                    baseline_source_reason="test",
                    baseline_source_changed_at=datetime.now(tz=UTC),
                )
            )
            assert pinning.rowcount == 1
        session.commit()

    run_alerts()
    assert len(held_alerts(admin)) == (0 if pinned == "self_scan" else 1)


def test_every_held_target_kind_is_reported(world, monkeypatch) -> None:
    """The four automatic hold reasons each reach the admin."""
    project, admin, _ = world
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "3")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.1")
    upload(project.id, CHECKOV, gate="iac", hours=0, scan_target="drop")
    upload(project.id, checkov_without_rule(), gate="iac", hours=1, scan_target="drop")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "20")
    upload(project.id, CHECKOV, gate="iac", hours=2, scan_target="version")

    def bump(document: dict[str, Any]) -> None:
        document["runs"][0]["tool"]["driver"]["version"] = "3.4.12"

    upload(project.id, checkov_without_rule(bump), gate="iac", hours=3, scan_target="version")
    open_rules_listing_hold(project.id)
    upload(project.id, read(fx.ZAP), gate="dast", hours=4, scan_target="quiet")
    for unit in units_of(project.id):
        if unit.scan_target != "quiet":
            receive_now(unit.id)
    sweep()

    reasons = {h.reason for h in holds_of(project.id) if h.status == "open"}
    assert reasons == {"drop", "tool_version_changed", "rules_listing", "unit_retired"}
    run_alerts()
    # One alert per gate: iac has the drop and the tool-version hold, both
    # over the same three findings (counted once).
    reported = {
        a.params["check_type"]: (a.params["hold_count"], a.params["finding_count"])
        for a in held_alerts(admin)
        if a.params
    }
    assert len(held_alerts(admin)) == 3
    assert reported["iac"] == (2, 3)
    assert reported["sast"] == (1, 4)
    assert reported["dast"][0] == 1


def test_a_retired_unit_does_not_keep_another_unit_from_resolving(world) -> None:
    """Only active units block a resolution: once ``old`` is retired, ``live``
    losing a finding both showed resolves it."""
    project, _, _ = world
    upload(project.id, CHECKOV, gate="iac", hours=0, scan_target="old")
    upload(project.id, CHECKOV, gate="iac", hours=1, scan_target="live")
    receive_now(unit_by_target(project.id)["live"].id)
    sweep()
    assert unit_by_target(project.id)["old"].retired_at is not None
    assert holds_of(project.id) == []  # everything is still seen in live

    fixed = upload(project.id, checkov_without_rule(), gate="iac", hours=2, scan_target="live")

    gone = [f for f in findings_of(project.id) if f.rule_id == CHECKOV_RULE]
    assert {(f.status, f.resolved_at) for f in gone} == {("fixed", get_run(fixed).received_at)}


def test_retirement_leaves_secrets_out_of_the_hold(world) -> None:
    """Secrets are outside the resolution model (R4): the two secret results of
    the recorded image scan stay as they were when the unit retires."""
    project, _, _ = world
    upload(project.id, read(fx.TRIVY_IMAGE), gate="container", hours=0)
    rows = findings_of(project.id)
    secrets = {f.fingerprint for f in rows if f.secret_category}
    assert len(secrets) == 2 and len(rows) == 139

    sweep()

    [hold] = holds_of(project.id)
    assert (hold.reason, hold.finding_count) == ("unit_retired", 137)
    targets = targets_of(project.id)
    assert {targets[fp] for fp in secrets} == {("present", None)}
    assert {state for fp, state in targets.items() if fp not in secrets} == {
        ("held", "unit_retired")
    }
