# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Deployment records in the stored priority (model p2) and their
retention, on PostgreSQL (stage 3, unit 3-14).

What it pins:

* with ``DEPLOYMENT_RECORDS_ENABLED`` off the stored values are model p1's,
  byte for byte, whatever the records say (the golden output does not
  move);
* on, a finding seen by a scan of the project's current production record
  gets ``deployed_production`` and one tier up; one that scan did not see,
  a non-production record, another project's record, and a record that a
  newer one replaced give nothing; a release label resolves to the
  project's live succeeded scans carrying it; the raise never takes a
  finding below its p1 tier;
* the schema: the reasons CHECK takes the new code, the table refuses what
  the API never writes, and the application role may not update a row;
* retention: replaced rows older than the window go with an audit row each;
  a current row stays however old, and ``0`` keeps everything.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from core.db import sync_session_scope
from models import (
    AuditLog,
    Component,
    ComponentVersion,
    Organization,
    Project,
    Scan,
    SecurityFinding,
    Team,
    Vulnerability,
    VulnerabilityFinding,
)
from models.deployment_record import DeploymentRecord
from models.service import Service, ServiceProject
from services import deployment_record_retention as retention
from services import finding_priority_store as store
from services.finding_priority import PriorityInputs, compute_priority
from tests._db_required import migrate_to_head, no_app_role

pytestmark = pytest.mark.integration

PRIORITY = ("priority_tier", "priority_key", "priority_reasons", "priority_model")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _storage_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    # Model p2 needs services on as well; a test that asks otherwise says so.
    monkeypatch.setenv("SERVICES_ENABLED", "true")


# ---------------------------------------------------------------------------
# World
# ---------------------------------------------------------------------------


def _project() -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """A project in a group, and a service of that group holding it."""
    suffix = uuid.uuid4().hex[:10]
    with sync_session_scope() as s:
        org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        s.add(org)
        s.flush()
        group = Team(organization_id=org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        s.add(group)
        s.flush()
        project = Project(team_id=group.id, name=f"P {suffix}", slug=f"p-{suffix}")
        service = Service(organization_id=org.id, owner_group_id=group.id, name=f"svc-{suffix}")
        s.add_all([project, service])
        s.flush()
        s.add(ServiceProject(service_id=service.id, project_id=project.id))
        s.commit()
        return project.id, service.id, group.id


def _scan(
    project_id: uuid.UUID, *, release: str | None = None, status: str = "succeeded"
) -> uuid.UUID:
    with sync_session_scope() as s:
        scan = Scan(
            project_id=project_id,
            kind="source",
            status=status,
            progress_percent=0,
            scan_metadata={"release": release} if release is not None else {},
        )
        s.add(scan)
        s.commit()
        return scan.id


def _finding(project_id: uuid.UUID, *, severity: str = "medium") -> uuid.UUID:
    now = datetime.now(tz=UTC)
    ref = f"CVE-2099-{uuid.uuid4().int % 10**7:07d}"
    with sync_session_scope() as s:
        row = SecurityFinding(
            project_id=project_id,
            check_type="sca",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            rule_id=ref,
            vulnerability_ref=ref,
            fingerprint_basis="package",
            severity=severity,
            first_seen_at=now,
            last_seen_at=now,
            status="new",
        )
        s.add(row)
        s.commit()
        return row.id


def _seen_by(scan_id: uuid.UUID, finding_id: uuid.UUID) -> None:
    """A snapshot row of ``scan_id`` linked to the finding (no reachability,
    no fixed version, so the finding's other inputs do not move)."""
    suffix = uuid.uuid4().hex[:10]
    with sync_session_scope() as s:
        component = Component(purl=f"pkg:npm/x-{suffix}", package_type="npm", name=suffix)
        vulnerability = Vulnerability(external_id=f"X-{suffix}", source="nvd", severity="medium")
        s.add_all([component, vulnerability])
        s.flush()
        version = ComponentVersion(
            component_id=component.id, version="1.0.0", purl_with_version=f"{component.purl}@1.0.0"
        )
        s.add(version)
        s.flush()
        s.add(
            VulnerabilityFinding(
                scan_id=scan_id,
                component_version_id=version.id,
                vulnerability_id=vulnerability.id,
                security_finding_id=finding_id,
            )
        )
        s.commit()


def _record(
    service_id: uuid.UUID,
    project_id: uuid.UUID,
    *,
    environment: str = "production",
    scan_id: uuid.UUID | None = None,
    release_label: str | None = None,
    reported_at: datetime | None = None,
) -> uuid.UUID:
    with sync_session_scope() as s:
        row = DeploymentRecord(
            service_id=service_id,
            project_id=project_id,
            environment=environment,
            scan_id=scan_id,
            release_label=release_label,
            source="human",
        )
        if reported_at is not None:
            row.reported_at = reported_at
        s.add(row)
        s.commit()
        return row.id


def _recompute(project_id: uuid.UUID) -> None:
    with sync_session_scope() as s:
        s.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.project_id == project_id)
            .values(**dict.fromkeys((*PRIORITY, "priority_computed_at")))
        )
        s.commit()
    summary = store.recompute_pairs([(project_id, "sca")], cause="test")
    assert summary.failed == 0 and summary.busy == 0, summary


def _stored(finding_id: uuid.UUID) -> tuple[Any, ...]:
    with sync_session_scope() as s:
        row = s.execute(
            select(*(getattr(SecurityFinding, c) for c in PRIORITY)).where(
                SecurityFinding.id == finding_id
            )
        ).one()
        return tuple(row)


def _expected(model: str, deployed: bool, *, seen: bool = True) -> tuple[Any, ...]:
    result = compute_priority(
        PriorityInputs(
            # A CVE ref absent from the KEV list is known not to be in it.
            check_type="sca",
            severity="medium",
            kev=False,
            deployed_production=deployed,
            # A baseline scan saw the finding and named no fixed version.
            fix_available=False if seen else None,
        ),
        model=model,
    )
    return (result.tier, store.encode_priority_key(result), list(result.reasons), result.model)


# ---------------------------------------------------------------------------
# Priority
# ---------------------------------------------------------------------------


def test_off_the_stored_values_are_model_p1s_whatever_the_records_say(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("DEPLOYMENT_RECORDS_ENABLED", raising=False)
    project, service, _g = _project()
    scan = _scan(project)
    finding = _finding(project)
    _seen_by(scan, finding)
    _record(service, project, scan_id=scan)
    _recompute(project)
    assert _stored(finding) == _expected("p1", False)


def test_on_a_finding_of_the_deployed_scan_is_raised_and_the_others_are_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    project, service, _g = _project()
    deployed_scan = _scan(project)
    other_scan = _scan(project)
    deployed, other, unseen = _finding(project), _finding(project), _finding(project)
    _seen_by(deployed_scan, deployed)
    _seen_by(other_scan, other)
    _record(service, project, scan_id=deployed_scan)
    _recompute(project)
    assert _stored(deployed) == _expected("p2", True)
    assert _stored(deployed)[0] == "high"
    assert _stored(other) == _expected("p2", False)
    assert _stored(unseen) == _expected("p2", False, seen=False)
    p1_tier = _expected("p1", False)[0]
    assert _stored(other)[0] == p1_tier


def test_a_newer_record_takes_the_raise_away_and_never_lowers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    project, service, _g = _project()
    first, second = _scan(project), _scan(project)
    old_finding, new_finding = _finding(project), _finding(project)
    _seen_by(first, old_finding)
    _seen_by(second, new_finding)
    now = datetime.now(tz=UTC)
    _record(service, project, scan_id=first, reported_at=now - timedelta(hours=1))
    _record(service, project, scan_id=second, reported_at=now)
    _recompute(project)
    assert _stored(old_finding) == _expected("p2", False)
    assert _stored(new_finding) == _expected("p2", True)


def test_non_production_and_another_projects_records_give_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    project, service, _g = _project()
    other_project, other_service, _g2 = _project()
    scan = _scan(project)
    finding = _finding(project)
    _seen_by(scan, finding)
    _record(service, project, scan_id=scan, environment="non_production")
    # A record of another project naming this project's scan by id: refused
    # by the API; on the table it still gives nothing.
    _record(other_service, other_project, scan_id=scan)
    _recompute(project)
    assert _stored(finding) == _expected("p2", False)


def test_only_the_projects_own_scans_are_deployed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The API refuses another project's scan (422) but the table does not:
    a record naming one, or a label another project's scan carries, resolves
    to none of that project's scans. (A scan finding cannot link a finding of
    another project, a trigger refuses it, so this is read on the scan set.)"""
    from services.deployment_records import deployed_scan_ids

    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    project, service, _g = _project()
    other_project, _other_service, _g2 = _project()
    foreign = _scan(other_project)
    foreign_labelled = _scan(other_project, release="r5")
    own_labelled = _scan(project, release="r5")
    _record(service, project, scan_id=foreign, release_label="r5")
    with sync_session_scope() as s:
        assert deployed_scan_ids(s, project) == {own_labelled}
    assert foreign_labelled != own_labelled


def test_a_release_label_resolves_to_the_live_succeeded_scans_carrying_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    project, service, _g = _project()
    labelled = _scan(project, release=" r1 ")
    failed = _scan(project, release="r1", status="failed")
    other_label = _scan(project, release="r2")
    hit, in_failed, in_other = _finding(project), _finding(project), _finding(project)
    _seen_by(labelled, hit)
    _seen_by(failed, in_failed)
    _seen_by(other_label, in_other)
    _record(service, project, release_label="r1")
    _recompute(project)
    assert _stored(hit) == _expected("p2", True)
    assert _stored(in_failed) == _expected("p2", False, seen=False)
    assert _stored(in_other) == _expected("p2", False)


def test_a_scan_that_becomes_a_deployed_one_marks_its_project(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unit 4-23: a scan is one of its label's only once it has succeeded,
    after its save computed the priorities."""
    from services import priority_debt
    from tasks._scan_pipeline import mark_succeeded

    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    asked: list[dict[str, Any]] = []
    monkeypatch.setattr(store, "request_recompute", lambda **kw: asked.append(kw))
    project, service, _g = _project()
    _finding(project)
    _record(service, project, release_label="1.0")
    _recompute(project)

    def owes() -> bool:
        with sync_session_scope() as s:
            return not priority_debt.read(s, project, "sca").settled

    mark_succeeded(_scan(project, release="2.0", status="running"))
    assert not owes()
    assert asked == []
    mark_succeeded(_scan(project, release="1.0", status="running"))
    assert owes()
    assert [c["cause"] for c in asked] == ["deployed_scan"]


def test_two_services_each_with_a_current_record_both_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    project, service, group = _project()
    with sync_session_scope() as s:
        org_id = s.get(Team, group).organization_id  # type: ignore[union-attr]
        second = Service(
            organization_id=org_id, owner_group_id=group, name=f"b-{uuid.uuid4().hex[:6]}"
        )
        s.add(second)
        s.flush()
        s.add(ServiceProject(service_id=second.id, project_id=project))
        s.commit()
        second_id = second.id
    a, b = _scan(project), _scan(project)
    fa, fb = _finding(project), _finding(project)
    _seen_by(a, fa)
    _seen_by(b, fb)
    _record(service, project, scan_id=a)
    _record(second_id, project, scan_id=b)
    _recompute(project)
    assert _stored(fa) == _expected("p2", True)
    assert _stored(fb) == _expected("p2", True)


def test_with_services_off_the_model_stays_p1(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    monkeypatch.delenv("SERVICES_ENABLED", raising=False)
    project, service, _g = _project()
    scan = _scan(project)
    finding = _finding(project)
    _seen_by(scan, finding)
    _record(service, project, scan_id=scan)
    _recompute(project)
    assert _stored(finding) == _expected("p1", False)


def test_lifecycle_link_record_unlink_recompute(monkeypatch: pytest.MonkeyPatch) -> None:
    """A raise lasts only as long as the link that explains it."""
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    project, service, _g = _project()
    scan = _scan(project)
    finding = _finding(project)
    _seen_by(scan, finding)
    _record(service, project, scan_id=scan)
    _recompute(project)
    assert _stored(finding) == _expected("p2", True)

    with sync_session_scope() as s:
        link = s.execute(
            select(ServiceProject).where(
                ServiceProject.service_id == service, ServiceProject.project_id == project
            )
        ).scalar_one()
        s.delete(link)
        s.commit()
    _recompute(project)
    assert _stored(finding) == _expected("p2", False)

    # Linked again, the record still current: the raise comes back.
    with sync_session_scope() as s:
        s.add(ServiceProject(service_id=service, project_id=project))
        s.commit()
    _recompute(project)
    assert _stored(finding) == _expected("p2", True)


def test_a_stale_link_raises_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A project moved out of the owner group's tree keeps its link row until
    an owner move prunes it; every read drops it, and so does the raise."""
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    project, service, group = _project()
    scan = _scan(project)
    finding = _finding(project)
    _seen_by(scan, finding)
    _record(service, project, scan_id=scan)
    with sync_session_scope() as s:
        org_id = s.get(Team, group).organization_id  # type: ignore[union-attr]
        suffix = uuid.uuid4().hex[:8]
        elsewhere = Team(organization_id=org_id, name=f"E {suffix}", slug=f"e-{suffix}")
        s.add(elsewhere)
        s.flush()
        s.execute(sa.update(Project).where(Project.id == project).values(team_id=elsewhere.id))
        s.commit()
    _recompute(project)
    assert _stored(finding) == _expected("p2", False)


@pytest.mark.parametrize("records_on", [True, False])
async def test_a_group_move_marks_the_projects_whose_deployments_it_changes(
    monkeypatch: pytest.MonkeyPatch, db_factory: Any, records_on: bool
) -> None:
    """Out of the service's owner tree and back in. The project sits in a
    child of the moved group. A move that leaves the link as it was, and a
    project with nothing deployed, are not marked."""
    import tasks.finding_priority as task
    from services import priority_debt
    from services.group_service import reparent
    from tests._helpers import make_user, principal_for

    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(task, "enqueue_recompute", lambda **kw: sent.append(kw))
    deployed, service, owner = _project()
    with sync_session_scope() as s:
        org_id = s.get(Team, owner).organization_id  # type: ignore[union-attr]
    made: dict[str, uuid.UUID] = {}
    for name, parent in (("moved", owner), ("child", "moved"), ("within", owner), ("away", None)):
        with sync_session_scope() as s:
            suffix = uuid.uuid4().hex[:8]
            group = Team(
                organization_id=org_id,
                name=f"{name} {suffix}",
                slug=f"{name}-{suffix}",
                parent_group_id=made.get(parent, parent) if parent else None,  # type: ignore[arg-type]
            )
            s.add(group)
            s.commit()
            made[name] = group.id
    with sync_session_scope() as s:
        idle = Project(team_id=made["child"], name="idle", slug=f"idle-{uuid.uuid4().hex[:8]}")
        s.add(idle)
        s.execute(sa.update(Project).where(Project.id == deployed).values(group_id=made["child"]))
        s.commit()
        idle_id = idle.id
    scan = _scan(deployed)
    finding = _finding(deployed)
    _finding(idle_id)
    _seen_by(scan, finding)
    _record(service, deployed, scan_id=scan)

    def owes(project_id: uuid.UUID) -> bool:
        with sync_session_scope() as s:
            return not priority_debt.read(s, project_id, "sca").settled

    def compute() -> None:
        monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
        for project_id in (deployed, idle_id):
            _recompute(project_id)
            assert not owes(project_id)
        sent.clear()

    async def move(to: uuid.UUID) -> None:
        monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true" if records_on else "false")
        async with db_factory() as session:
            actor = principal_for(await make_user(session, is_superuser=True), role="super_admin")
            await reparent(session, actor=actor, group_id=made["moved"], new_parent_id=to)
        monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")

    compute()
    assert _stored(finding) == _expected("p2", True)
    await move(made["within"])
    assert not owes(deployed) and sent == [], "still inside the owner's tree"
    for to, raised in ((made["away"], False), (owner, True)):
        await move(to)
        assert owes(deployed) and not owes(idle_id)
        asked = [
            {
                "project_ids": [str(deployed)],
                "check_types": None,
                "naming_a_vulnerability": False,
                "cause": "service_link",
            }
        ]
        assert sent == (asked if records_on else [])
        compute()
        assert _stored(finding) == _expected("p2", raised)


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "values",
    [
        {"environment": "staging", "release_label": "v1"},
        {"source": "bot", "release_label": "v1"},
        {},  # names no version
        {"release_label": "  "},
        {"source": "human", "release_label": "v1", "key": True},
        {"source": "ci", "release_label": "v1", "user": True},
    ],
)
def test_the_table_refuses_what_the_api_never_writes(values: dict[str, Any]) -> None:
    project, service, _g = _project()
    with sync_session_scope() as s:
        user_id = s.execute(sa.text("SELECT id FROM users LIMIT 1")).scalar()
        key_id = s.execute(sa.text("SELECT id FROM api_keys LIMIT 1")).scalar()
    if (values.get("key") and key_id is None) or (values.get("user") and user_id is None):
        pytest.skip("no user or key row to point at")
    row = DeploymentRecord(
        service_id=service,
        project_id=project,
        environment=values.get("environment", "production"),
        source=values.get("source", "ci"),
        release_label=values.get("release_label"),
        reported_by_api_key_id=key_id if values.get("key") else None,
        reported_by_user_id=user_id if values.get("user") else None,
    )
    with pytest.raises(IntegrityError), sync_session_scope() as s:
        s.add(row)
        s.commit()


def test_the_reasons_check_takes_the_new_code() -> None:
    project, _service, _g = _project()
    finding = _finding(project)
    result = compute_priority(
        PriorityInputs(check_type="sca", severity="medium", deployed_production=True), model="p2"
    )
    with sync_session_scope() as s:
        s.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.id == finding)
            .values(
                priority_tier=result.tier,
                priority_key=store.encode_priority_key(result),
                priority_reasons=list(result.reasons),
                priority_model=result.model,
                priority_computed_at=sa.func.now(),
            )
        )
        s.commit()
    assert "deployed_production" in _stored(finding)[2]
    with pytest.raises(IntegrityError), sync_session_scope() as s:
        s.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.id == finding)
            .values(priority_reasons=["deployed_somewhere"])
        )
        s.commit()


def test_the_application_role_may_not_update_a_record() -> None:
    with sync_session_scope() as s:
        granted = set(
            s.execute(
                sa.text(
                    "SELECT privilege_type FROM information_schema.role_table_grants "
                    "WHERE grantee = 'trustedoss_app' AND table_name = 'deployment_records'"
                )
            ).scalars()
        )
    if not granted:
        no_app_role("the application role does not exist in this database")
    assert granted == {"SELECT", "INSERT", "DELETE"}


# ---------------------------------------------------------------------------
# Retention
# ---------------------------------------------------------------------------


def test_retention_removes_old_replaced_rows_and_keeps_current_ones() -> None:
    project, service, group = _project()
    now = datetime.now(tz=UTC)
    old_replaced = _record(
        service, project, release_label="a", reported_at=now - timedelta(days=400)
    )
    old_current = _record(
        service, project, release_label="b", reported_at=now - timedelta(days=300)
    )
    young_replaced = _record(
        service,
        project,
        environment="non_production",
        release_label="c",
        reported_at=now - timedelta(days=2),
    )
    young_current = _record(
        service,
        project,
        environment="non_production",
        release_label="d",
        reported_at=now - timedelta(days=1),
    )
    with sync_session_scope() as s:
        removed = retention.prune_old_records(s, retention_days=30)
    assert removed >= 1
    with sync_session_scope() as s:
        left = set(
            s.execute(
                select(DeploymentRecord.id).where(DeploymentRecord.project_id == project)
            ).scalars()
        )
        audits = list(
            s.execute(
                select(AuditLog).where(
                    AuditLog.target_table == "deployment_records",
                    AuditLog.target_id == str(old_replaced),
                    # The row's own insert may be audited too.
                    AuditLog.action == "delete",
                )
            ).scalars()
        )
    assert left == {old_current, young_replaced, young_current}
    [audit] = audits
    assert audit.action == "delete"
    assert audit.team_id == group


def test_retention_zero_keeps_everything() -> None:
    project, service, _g = _project()
    now = datetime.now(tz=UTC)
    _record(service, project, release_label="a", reported_at=now - timedelta(days=400))
    _record(service, project, release_label="b", reported_at=now - timedelta(days=300))
    with sync_session_scope() as s:
        assert retention.prune_old_records(s, retention_days=0) == 0
    with sync_session_scope() as s:
        count = s.execute(
            select(sa.func.count()).where(DeploymentRecord.project_id == project)
        ).scalar_one()
    assert count == 2
