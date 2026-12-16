# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-10c: the first resolution of a cut-over SCA pair, on real Postgres.

Every scan here is a recorded Trivy output (``tests/fixtures/trivy/
PROVENANCE.md``, hardening rule 3), or one with packages taken out of it as an
upgrade leaves it, saved through the real persist path and succeeded through
``claim_success`` before the pair is cut over (so the scans have their run
rows and their rows are linked, and nothing judged them). The cutover runs in
a session of its own (``sync_session_scope``) and every result is read back on
another, so a first resolution that did not commit fails here (rule 6).

What this pins:

* a finding the current baseline scan of its unit no longer shows resolves as
  ``fixed`` with ``initial_calc`` (left out of mean time to remediate) at the
  time of the first baseline scan after the last one that showed it; what it
  shows opens with the person's verdict, else ``new``;
* a person's ``fixed`` it still shows is cleared and the row is open, with an
  audit row, a new ``If-Match`` token, and no recurrence counted; an
  automatic resolution it still shows is open again the same way;
* pull request, other branch and tag scans drive nothing; a finding only they
  saw stays without a lifecycle;
* two images are two units, each resolved by its own current scan, and a
  finding one unit still shows is not resolved by the other;
* an archived project, the uploads' pairs and scans without a unit target;
* a second run does nothing; a dry run counts and writes nothing;
* live judgment (2b-09a) continues in the same units: the next baseline scan
  resolves against the first resolution's state, nothing resolves twice, and
  a finding resolved here that comes back is a recurrence;
* the script moves and resolves without ``--force``.
"""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    AuditLog,
    Organization,
    Project,
    ProjectSecurityCheckSetting,
    Scan,
    ScanComponent,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingTarget,
    Team,
    VulnerabilityFinding,
)
from models.security_finding_vocab import RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR
from services import sca_cutover_first_resolution as first
from services import sca_portal_judgment as portal
from services import sca_verdict_cutover as cutover
from services.scan_service import normalize_ref
from services.vulnerability_matching import (
    _build_purl,
    _purl_from_identifier,
    persist_trivy_findings,
)
from tasks import _scan_pipeline as pipeline
from tasks.scan_container import (
    _get_or_create_component,
    _get_or_create_component_version,
    _persist_trivy_report,
)
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

F = SecurityFinding
VF = VulnerabilityFinding
J = SecurityCheckJudgmentState

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "trivy"
NPM = "npm-lockfile-source-report.json"
ROCKY = "rocky-9-image-report.json"
APP = "registry.example.com/team/app"
WORKER = "registry.example.com/team/worker"
T1 = datetime(2026, 10, 1, 8, tzinfo=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _no_link_task(monkeypatch: pytest.MonkeyPatch) -> None:
    """The link task, never sent to a broker here."""
    from tasks import sca_identity_link as task_mod

    monkeypatch.setattr(task_mod, "enqueue_link", lambda scan_id: None)


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


def load(name: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return report


def without(report: dict[str, Any], *packages: str) -> dict[str, Any]:
    """The report once ``packages`` were upgraded."""
    trimmed = copy.deepcopy(report)
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["PkgName"] not in packages
        ]
    return trimmed


class World:
    def __init__(self, session: Session) -> None:
        self.s = session
        suffix = uuid.uuid4().hex[:10]
        org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        session.add(org)
        session.flush()
        self.team = Team(organization_id=org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        session.add(self.team)
        session.flush()
        self.project = Project(team_id=self.team.id, name=f"P {suffix}", slug=f"p-{suffix}")
        session.add(self.project)
        session.commit()

    def scan(self, kind: str, *, ref: str | None = None, image: str | None = None) -> uuid.UUID:
        """``ref`` is what the trigger sent (``metadata.ref``); ``Scan.ref``
        is its retention key, as the scan service stores it."""
        metadata: dict[str, Any] = {}
        if image:
            metadata["image_ref"] = image
        if ref is not None:
            metadata["ref"] = ref
        scan_id: uuid.UUID = self.s.execute(
            sa.text(
                "INSERT INTO scans (project_id, kind, status, ref, metadata) "
                "VALUES (:p, CAST(:k AS scan_kind), 'running', :r, CAST(:m AS jsonb)) "
                "RETURNING id"
            ),
            {"p": self.project.id, "k": kind, "r": normalize_ref(ref), "m": json.dumps(metadata)},
        ).scalar_one()
        self.s.commit()
        return scan_id

    def components(self, scan_id: uuid.UUID, report: dict[str, Any]) -> None:
        seen: set[uuid.UUID] = set()
        for result in report["Results"]:
            for vuln in result.get("Vulnerabilities") or []:
                purl = (vuln.get("PkgIdentifier") or {}).get("PURL") or _build_purl(
                    result.get("Type"), vuln["PkgName"], vuln["InstalledVersion"]
                )
                assert purl, vuln
                base = (_purl_from_identifier(vuln) or purl).rpartition("@")[0]
                component = _get_or_create_component(
                    self.s, purl=base, name=vuln["PkgName"], package_type=base[4:].split("/")[0]
                )
                cv = _get_or_create_component_version(
                    self.s,
                    component=component,
                    version=vuln["InstalledVersion"],
                    purl_with_version=purl,
                )
                if cv.id not in seen:
                    seen.add(cv.id)
                    self.s.add(
                        ScanComponent(
                            scan_id=scan_id, component_version_id=cv.id, dependency_path=purl
                        )
                    )
        self.s.commit()

    def run(self, kind: str, report: dict[str, Any], **scan: Any) -> uuid.UUID:
        """A scan saved through the real persist path and succeeded."""
        scan_id = self.scan(kind, **scan)
        if kind == "container":
            _persist_trivy_report(self.s, scan_uuid=scan_id, report=report)
        else:
            self.components(scan_id, report)
            persist_trivy_findings(self.s, scan_uuid=scan_id, trivy_report=report)
        self.s.commit()
        loaded = self.s.get(Scan, scan_id)
        assert loaded is not None
        assert pipeline.claim_success(self.s, loaded)
        self.s.commit()
        return scan_id

    def set_snapshot(self, scan_id: uuid.UUID, package: str, **values: Any) -> list[uuid.UUID]:
        """Set ``values`` on the scan's rows of ``package``; their identities."""
        ids = self._rows(scan_id, package)
        self.s.execute(sa.update(VF).where(VF.id.in_([i for i, _ in ids])).values(**values))
        self.s.commit()
        return sorted({fid for _, fid in ids})

    def identities(self, scan_id: uuid.UUID, package: str) -> list[uuid.UUID]:
        return sorted({fid for _, fid in self._rows(scan_id, package)})

    def _rows(self, scan_id: uuid.UUID, package: str) -> list[tuple[uuid.UUID, uuid.UUID]]:
        rows = self.s.execute(
            select(VF.id, VF.security_finding_id, F.package_purl, F.package_ref)
            .join(F, F.id == VF.security_finding_id)
            .where(VF.scan_id == scan_id)
        ).all()
        found = [
            (vid, fid)
            for vid, fid, purl, ref in rows
            if (purl or ref or "").rpartition("/")[2].startswith(f"{package}@")
        ]
        assert found, f"no row of {package}"
        return found

    def set_finding(self, fid: uuid.UUID, **values: Any) -> None:
        self.s.execute(sa.update(F).where(F.id == fid).values(**values))
        self.s.commit()

    def archive(self) -> None:
        self.s.execute(
            sa.update(Project).where(Project.id == self.project.id).values(archived_at=func.now())
        )
        self.s.commit()


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


def cut(world: World, gate: str = "sca", **kwargs: Any) -> cutover.PairCutover:
    with sync_session_scope() as session:
        return cutover.cutover_pair(session, world.project.id, gate, **kwargs)


def findings(world: World, gate: str = "sca") -> dict[str, list[SecurityFinding]]:
    """The committed identity rows, by package name, read on a session of
    their own."""
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(F).where(F.project_id == world.project.id, F.check_type == gate)
            ).scalars()
        )
        session.expunge_all()
    by_package: dict[str, list[SecurityFinding]] = {}
    for row in rows:
        name = (row.package_purl or row.package_ref or "").rpartition("/")[2].partition("@")[0]
        by_package.setdefault(name, []).append(row)
    return by_package


def run_of(scan_id: uuid.UUID) -> SecurityCheckRun:
    with sync_session_scope() as session:
        run = session.execute(
            select(SecurityCheckRun).where(SecurityCheckRun.scan_id == scan_id)
        ).scalar_one()
        session.expunge_all()
    return run


def units(world: World) -> list[SecurityCheckUnit]:
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(SecurityCheckUnit)
                .where(SecurityCheckUnit.project_id == world.project.id)
                .order_by(SecurityCheckUnit.scan_target)
            ).scalars()
        )
        session.expunge_all()
    return rows


def targets(world: World) -> dict[tuple[uuid.UUID, uuid.UUID], str]:
    with sync_session_scope() as session:
        return {
            (finding_id, unit_id): str(state)
            for finding_id, unit_id, state in session.execute(
                select(
                    SecurityFindingTarget.finding_id,
                    SecurityFindingTarget.unit_id,
                    SecurityFindingTarget.state,
                ).where(SecurityFindingTarget.project_id == world.project.id)
            )
        }


def audits(world: World, reason: str) -> list[AuditLog]:
    with sync_session_scope() as session:
        ids = select(sa.cast(F.id, sa.String)).where(F.project_id == world.project.id)
        rows = list(
            session.execute(
                select(AuditLog)
                .where(
                    AuditLog.target_table == "security_findings",
                    AuditLog.target_id.in_(ids),
                    AuditLog.diff["reason"].astext == reason,
                )
                .order_by(AuditLog.created_at, AuditLog.id)
            ).scalars()
        )
        session.expunge_all()
    return rows


def summary(world: World, gate: str = "sca") -> dict[str, Any]:
    with sync_session_scope() as session:
        diff = session.execute(
            select(AuditLog.diff).where(
                AuditLog.target_table == "security_check_judgment_states",
                AuditLog.target_id == f"{world.project.id}:{gate}",
                AuditLog.diff["reason"].astext == cutover.AUDIT_REASON,
            )
        ).scalar_one()
    return dict(diff or {})


def statuses(rows: list[SecurityFinding]) -> set[Any]:
    return {row.status for row in rows}


# ---------------------------------------------------------------------------
# Resolution and opening from the current baseline scan
# ---------------------------------------------------------------------------


def test_what_the_current_scan_no_longer_shows_resolves_as_initial_calc(world: World) -> None:
    report = load(NPM)
    older = world.run("source", report)
    current = world.run("source", without(report, "minimist"))

    outcome = cut(world)
    assert outcome.outcome == "cut_over", outcome
    found = findings(world)
    minimist, axios, lodash = found["minimist"], found["axios"], found["lodash"]
    assert (len(minimist), len(axios), len(lodash)) == (2, 25, 7)
    resolving = run_of(current)
    for row in minimist:
        assert (row.status, row.resolution_context) == ("fixed", "initial_calc")
        # The first baseline scan after the last one that showed it.
        assert row.resolved_at == resolving.received_at
        assert row.reopened_count == 0 and row.verdict_status is None
    assert "initial_calc" in RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR
    assert statuses(axios) == statuses(lodash) == {"new"}
    for row in axios + lodash:
        assert row.resolved_at is None and row.resolution_context is None
        assert row.sla_started_at is not None and row.due_on is not None

    # The unit live judgment continues in: the current scan's run is its
    # current run, marked with the unit; the older run is not.
    (unit,) = units(world)
    assert (unit.tool_family, unit.scan_target) == (portal.TOOL_FAMILY, "source:")
    assert (unit.current_run_id, unit.previous_current_run_id) == (resolving.id, None)
    assert (resolving.tool_family, resolving.scan_target) == (portal.TOOL_FAMILY, "source:")
    assert run_of(older).tool_family is None
    shown = targets(world)
    assert {shown[(row.id, unit.id)] for row in axios + lodash} == {"present"}
    assert {shown[(row.id, unit.id)] for row in minimist} == {"absent"}

    # One audit row per transition, a system action, and the counts.
    rows = audits(world, first.AUDIT_REASON)
    assert len(rows) == 34
    assert all((r.diff or {}).get("system_action") is True for r in rows)
    assert all(r.actor_user_id is None for r in rows)
    by_id = {r.target_id: r.diff or {} for r in rows}
    assert {by_id[str(row.id)]["transition"] for row in minimist} == {"fixed"}
    assert by_id[str(minimist[0].id)]["run_id"] == str(resolving.id)
    diff = summary(world)
    assert (diff["first_resolution_fixed"], diff["first_resolution_opened"]) == (2, 32)
    assert (diff["first_resolution_units"], diff["fixed_reopened"]) == (1, 0)
    assert diff["first_resolution_skipped"] is None


def test_a_finding_open_on_an_older_scan_resolves_at_the_scan_after_its_last_sighting(
    world: World,
) -> None:
    report = load(NPM)
    world.run("source", report)
    gone_at = world.run("source", without(report, "minimist"))
    world.run("source", without(report, "minimist", "lodash"))
    cut(world)
    found = findings(world)
    assert {row.resolved_at for row in found["minimist"]} == {run_of(gone_at).received_at}
    assert {row.resolution_context for row in found["lodash"]} == {"initial_calc"}
    assert statuses(found["axios"]) == {"new"}


def test_the_persons_verdict_opens_and_a_persons_fixed_still_shown_is_reopened(
    world: World,
) -> None:
    report = load(NPM)
    pr = world.run("source", report, ref="feature/x")
    base = world.run("source", without(report, "minimist"))
    # A person's verdicts on the baseline scan's rows, carried by the cutover.
    (fixed_id, *_) = world.set_snapshot(
        base, "lodash", status="fixed", analysis_state="resolved", analyzed_at=T1
    )
    closed = world.set_snapshot(base, "axios", status="not_affected", analyzed_at=T1)
    # A person's fixed on a finding only the pull request scan saw.
    (pr_only, *_) = world.set_snapshot(pr, "minimist", status="fixed", analyzed_at=T1)
    with sync_session_scope() as session:
        token_before = session.execute(
            select(F.verdict_changed_at).where(F.id == fixed_id)
        ).scalar_one()

    outcome = cut(world)
    assert outcome.first_resolution.fixed_reopened == 7  # every lodash finding
    found = findings(world)
    for row in found["lodash"]:
        assert (row.verdict_status, row.status, row.resolved_at) == (None, "new", None)
        assert row.reopened_count == 0  # not a recurrence
    # The person's closed verdict is the status it opens with.
    assert {row.status for row in found["axios"] if row.id in closed} == {"not_affected"}
    assert {row.verdict_status for row in found["axios"] if row.id in closed} == {"not_affected"}
    # Only a pull request scan saw it: no lifecycle, the verdict stands.
    (pr_row,) = [row for row in found["minimist"] if row.id == pr_only]
    assert (pr_row.status, pr_row.verdict_status) == (None, "fixed")

    # The token moved past the cutover's own renewal of every row.
    reopened = next(row for row in found["lodash"] if row.id == fixed_id)
    assert reopened.verdict_changed_at > token_before
    # Every row of the pair got the cutover's token; a reopened one moves on.
    assert reopened.verdict_changed_at > pr_row.verdict_changed_at

    cleared = audits(world, portal.VERDICT_CLEARED_REASON)
    assert len(cleared) == 7
    diff = cleared[0].diff or {}
    assert (diff["previous_verdict_status"], diff["verdict_status"]) == ("fixed", None)
    assert diff["event"] == "first_resolution" and diff["system_action"] is True
    assert summary(world)["fixed_reopened"] == 7


def test_a_resolved_row_still_shown_is_open_again_without_a_recurrence(world: World) -> None:
    """A row the lifecycle resolved (minimist, automatically) and a tracked
    row a person closed as ``fixed`` through stage 2a (lodash): the current
    scan still shows both, so both are open, and neither counts as a
    recurrence."""
    report = load(NPM)
    base = world.run("source", report)
    for fid in world.identities(base, "minimist"):
        world.set_finding(
            fid, status="fixed", resolved_at=T1, resolution_context="general", reopened_count=1
        )
    for fid in world.identities(base, "lodash"):
        world.set_finding(
            fid, status="fixed", verdict_status="fixed", resolved_at=T1, reopened_count=1
        )
    outcome = cut(world)
    assert outcome.first_resolution.reopened == 2
    assert outcome.first_resolution.fixed_reopened == 7
    found = findings(world)
    for row in found["minimist"] + found["lodash"]:
        assert (row.status, row.resolved_at, row.resolution_context) == ("new", None, None)
        assert row.reopened_count == 1
    assert {row.verdict_status for row in found["lodash"]} == {None}
    by_id = {r.target_id: r.diff or {} for r in audits(world, first.AUDIT_REASON)}
    assert {by_id[str(row.id)]["transition"] for row in found["lodash"]} == {"reopen"}
    diff = summary(world)
    assert (diff["first_resolution_reopened"], diff["fixed_reopened"]) == (2, 7)


def test_pull_request_branch_and_tag_scans_drive_nothing(world: World) -> None:
    report = load(NPM)
    base = world.run("source", without(report, "minimist"))
    # Newer than the baseline scan, each without packages the baseline has.
    world.run("source", without(report, "axios"), ref="refs/merge-requests/7/head")
    world.run("source", without(report, "lodash"), ref="feature/x")
    world.run("source", without(report, "axios", "lodash"), ref="refs/tags/main")

    cut(world)
    found = findings(world)
    assert statuses(found["axios"]) == statuses(found["lodash"]) == {"new"}
    # Seen only by scans that are not baseline scans: no lifecycle.
    assert statuses(found["minimist"]) == {None}
    (unit,) = units(world)
    assert unit.current_run_id == run_of(base).id
    shown = targets(world)
    assert not any(fid == row.id for row in found["minimist"] for fid, _ in shown)


def test_two_images_are_resolved_each_by_its_own_current_scan(world: World) -> None:
    report = load(ROCKY)
    app_old = world.run("container", report, image=f"{APP}:1.0")
    app_now = world.run("container", without(report, "openssl", "gnutls"), image=f"{APP}:1.1")
    worker = world.run("container", without(report, "gnutls"), image=f"{WORKER}:3")

    outcome = cut(world, "container")
    assert outcome.first_resolution.units == 2
    found = findings(world, "container")
    # The worker still shows openssl: the app's upgrade does not resolve it.
    assert statuses(found["openssl"]) == {"new"}
    # No current scan shows gnutls: resolved when the app's next scan came.
    assert statuses(found["gnutls"]) == {"fixed"}
    assert {row.resolved_at for row in found["gnutls"]} == {run_of(app_now).received_at}
    assert {row.resolution_context for row in found["gnutls"]} == {"initial_calc"}

    app_unit, worker_unit = units(world)
    assert app_unit.scan_target == f"container:{APP}"
    assert worker_unit.scan_target == f"container:{WORKER}"
    assert app_unit.current_run_id == run_of(app_now).id
    assert worker_unit.current_run_id == run_of(worker).id
    assert run_of(app_old).tool_family is None
    shown = targets(world)
    for row in found["openssl"]:
        assert shown[(row.id, worker_unit.id)] == "present"
        assert (row.id, app_unit.id) not in shown
    for row in found["gnutls"]:
        assert shown[(row.id, app_unit.id)] == "absent"
        assert (row.id, worker_unit.id) not in shown


def test_an_archived_project_gets_its_first_resolution_as_a_system_action(
    world: World,
) -> None:
    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "minimist"))
    world.archive()
    outcome = cut(world)
    assert outcome.outcome == "cut_over" and outcome.archived
    assert statuses(findings(world)["minimist"]) == {"fixed"}
    rows = audits(world, first.AUDIT_REASON)
    assert rows and all((r.diff or {}).get("system_action") is True for r in rows)
    assert all(r.actor_user_id is None for r in rows)


def test_a_current_scan_without_a_run_row_gets_one(world: World) -> None:
    report = load(NPM)
    world.run("source", report)
    current = world.run("source", without(report, "minimist"))
    world.s.execute(sa.delete(SecurityCheckRun).where(SecurityCheckRun.scan_id == current))
    world.s.commit()
    outcome = cut(world)
    assert outcome.first_resolution.runs_recorded == 1
    (unit,) = units(world)
    assert unit.current_run_id == run_of(current).id
    assert statuses(findings(world)["minimist"]) == {"fixed"}


# ---------------------------------------------------------------------------
# Pairs that get none
# ---------------------------------------------------------------------------


def test_a_pair_the_uploads_judge_gets_no_first_resolution(world: World) -> None:
    world.run("source", load(NPM))
    world.s.add(
        ProjectSecurityCheckSetting(
            project_id=world.project.id,
            check_type="sca",
            baseline_source="sarif_upload",
            baseline_source_origin="pinned",
            baseline_source_reason="CI uploads are the baseline",
            baseline_source_changed_at=datetime.now(tz=UTC),
        )
    )
    world.s.commit()
    outcome = cut(world)
    assert outcome.outcome == "cut_over"
    assert outcome.first_resolution.skipped == "not_portal_judged"
    assert {row.status for rows in findings(world).values() for row in rows} == {None}
    assert units(world) == []
    assert summary(world)["first_resolution_skipped"] == "not_portal_judged"


def test_baseline_scans_without_a_unit_target_give_none(world: World) -> None:
    # A container scan whose image reference was not recorded has no unit.
    world.run("container", load(ROCKY))
    outcome = cut(world, "container")
    assert outcome.outcome == "cut_over"
    assert outcome.first_resolution.skipped == "no_unit_target"
    assert {row.status for rows in findings(world, "container").values() for row in rows} == {None}
    assert units(world) == []


# ---------------------------------------------------------------------------
# Running again, previewing
# ---------------------------------------------------------------------------


def _state(world: World) -> tuple[Any, ...]:
    with sync_session_scope() as session:
        rows = session.execute(
            sa.text(
                "SELECT id, status, verdict_status, resolved_at, resolution_context, "
                "reopened_count, verdict_changed_at, updated_at FROM security_findings "
                "WHERE project_id = :p ORDER BY id"
            ),
            {"p": world.project.id},
        ).all()
        runs = session.execute(
            select(SecurityCheckRun.id, SecurityCheckRun.tool_family, SecurityCheckRun.scan_target)
            .where(SecurityCheckRun.project_id == world.project.id)
            .order_by(SecurityCheckRun.id)
        ).all()
        audit_rows = session.execute(select(func.count()).select_from(AuditLog)).scalar_one()
    return (
        tuple(rows),
        tuple(runs),
        tuple(u.id for u in units(world)),
        tuple(sorted(targets(world).items())),
        audit_rows,
    )


def test_a_second_run_does_nothing(world: World) -> None:
    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "minimist"))
    assert cut(world).outcome == "cut_over"
    before = _state(world)
    assert cut(world).outcome == "already"
    assert _state(world) == before


def test_a_dry_run_counts_what_a_run_resolves_and_writes_nothing(world: World) -> None:
    report = load(NPM)
    base = world.run("source", report)
    world.run("source", without(report, "minimist"))
    world.set_snapshot(base, "lodash", status="fixed", analyzed_at=T1)
    before = _state(world)
    preview = cut(world, dry_run=True)
    assert _state(world) == before
    with sync_session_scope() as session:
        assert (
            session.execute(
                select(J.sca_verdict_cutover_at).where(J.project_id == world.project.id)
            ).scalar_one_or_none()
            is None
        )
    real = cut(world)
    assert preview.first_resolution.counts() == real.first_resolution.counts()
    assert preview.audit_rows == real.audit_rows
    # minimist: gone from the current scan. lodash: a person's fixed on the
    # older scan's rows that the current scan still shows: reopened.
    assert (real.first_resolution.fixed, real.first_resolution.fixed_reopened) == (2, 7)


def test_the_script_moves_and_resolves_without_force(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "minimist"))
    assert main(["--project", str(world.project.id)]) == 0
    out = capsys.readouterr().out
    assert "pairs_cut_over: 1" in out and "first_resolution_fixed: 2" in out
    assert statuses(findings(world)["minimist"]) == {"fixed"}


# ---------------------------------------------------------------------------
# Live judgment continues
# ---------------------------------------------------------------------------


def test_live_judgment_continues_in_the_same_unit(world: World) -> None:
    report = load(NPM)
    world.run("source", report)
    current = world.run("source", without(report, "minimist"))
    cut(world)
    first_rows = len(audits(world, first.AUDIT_REASON))

    # The next baseline scan is judged live, against the first resolution.
    following = world.run("source", without(report, "minimist", "lodash"))
    found = findings(world)
    assert {(r.status, r.resolution_context) for r in found["lodash"]} == {("fixed", "general")}
    assert {r.resolved_at for r in found["lodash"]} == {run_of(following).received_at}
    # Resolved once, by the first resolution: the live judgment leaves it.
    assert {(r.status, r.resolution_context) for r in found["minimist"]} == {
        ("fixed", "initial_calc")
    }
    judged = audits(world, portal.AUDIT_REASON)
    assert {r.target_id for r in judged} == {str(r.id) for r in found["lodash"]}
    assert len(audits(world, first.AUDIT_REASON)) == first_rows
    assert statuses(found["axios"]) == {"new"}
    (unit,) = units(world)
    assert (unit.current_run_id, unit.previous_current_run_id) == (
        run_of(following).id,
        run_of(current).id,
    )

    # A finding resolved at the cutover that comes back is a recurrence.
    world.run("source", report)
    for row in findings(world)["minimist"]:
        assert (row.status, row.reopened_count, row.resolved_at) == ("new", 1, None)
