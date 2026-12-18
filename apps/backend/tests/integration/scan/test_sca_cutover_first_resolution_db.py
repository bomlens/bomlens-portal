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
from datetime import UTC, datetime, timedelta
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
ALPINE = "alpine-3.19-image-report.json"
CENTOS = "centos7-rpm-sbom-report.json"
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


def emptied(report: dict[str, Any]) -> dict[str, Any]:
    """Trivy's answer for a target it found nothing in: ``Results`` empty."""
    trimmed = copy.deepcopy(report)
    trimmed["Results"] = []
    return trimmed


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

    def scan(
        self,
        kind: str,
        *,
        ref: str | None = None,
        image: str | None = None,
        metadata: dict[str, Any] | None = None,
        document: dict[str, Any] | None = None,
    ) -> uuid.UUID:
        """``ref`` is what the trigger sent (``metadata.ref``); ``Scan.ref``
        is its retention key, as the scan service stores it."""
        metadata = dict(metadata or {})
        if image:
            metadata["image_ref"] = image
        if ref is not None:
            metadata["ref"] = ref
        scan_id: uuid.UUID = self.s.execute(
            sa.text(
                "INSERT INTO scans (project_id, kind, status, ref, metadata, input_document) "
                "VALUES (:p, CAST(:k AS scan_kind), 'running', :r, CAST(:m AS jsonb), "
                "CAST(:d AS jsonb)) RETURNING id"
            ),
            {
                "p": self.project.id,
                "k": kind,
                "r": normalize_ref(ref),
                "m": json.dumps(metadata),
                "d": json.dumps(document) if document is not None else None,
            },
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


@pytest.mark.parametrize(
    ("ref", "metadata"),
    [
        pytest.param("refs/merge-requests/7/head", None, id="merge-request"),
        pytest.param("feature/x", None, id="other-branch"),
        pytest.param("refs/tags/main", None, id="tag-named-main"),
        pytest.param(None, {"source_type": "upload"}, id="uploaded-archive"),
    ],
)
def test_scans_that_are_not_baseline_scans_drive_nothing(
    world: World, ref: str | None, metadata: dict[str, Any] | None
) -> None:
    report = load(NPM)
    base = world.run("source", without(report, "minimist"))
    # Newer than the baseline scan, without a package the baseline has.
    world.run("source", without(report, "axios"), ref=ref, metadata=metadata)

    cut(world)
    found = findings(world)
    assert statuses(found["axios"]) == statuses(found["lodash"]) == {"new"}
    # Seen only by a scan that is not a baseline scan: no lifecycle.
    assert statuses(found["minimist"]) == {None}
    (unit,) = units(world)
    assert unit.current_run_id == run_of(base).id
    shown = targets(world)
    assert not any(fid == row.id for row in found["minimist"] for fid, _ in shown)


def test_a_row_only_a_pull_request_scan_saw_keeps_no_sla_start(world: World) -> None:
    """2b-11 review follow-up: a portal row's ``pr_only`` reads its SLA start
    (unit 2b-11), so the first resolution fills ``sla_started_at`` only from
    a baseline scan. A legacy row seen only by a pull request scan keeps it
    NULL after the cutover and still reads as pull request only; a row the
    baseline scan showed gets one and does not."""
    from services.security_finding_read_service import _pr_only, is_pr_only

    report = load(NPM)
    world.run("source", without(report, "minimist"))
    world.run("source", report, ref="refs/merge-requests/7/head")

    cut(world)
    found = findings(world)
    assert found["minimist"] and found["lodash"]
    for row in found["minimist"]:
        assert (row.status, row.sla_started_at) == (None, None)
        assert is_pr_only(row)
    for row in found["lodash"]:
        assert row.sla_started_at is not None
        assert not is_pr_only(row)
    # The list filter reads the same rule in SQL.
    with sync_session_scope() as session:
        pr_only = set(
            session.execute(
                select(F.id).where(F.project_id == world.project.id, _pr_only())
            ).scalars()
        )
    assert {row.id for row in found["minimist"]} <= pr_only
    assert not pr_only & {row.id for row in found["lodash"]}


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


def test_baseline_scans_without_a_unit_target_are_not_cut_over(world: World) -> None:
    """Stage 2b-12b, plan M1: a container scan whose image reference was not
    recorded has no unit, so the first resolution has nothing to stand on and
    the pair would have neither resolution nor SLA; it is rolled back."""
    world.run("container", load(ROCKY))
    before = _state(world)
    outcome = cut(world, "container")
    assert (outcome.outcome, outcome.reason) == ("skipped", "no_unit_target")
    assert outcome.first_resolution.skipped == "no_unit_target"
    assert _state(world) == before
    assert {row.status for rows in findings(world, "container").values() for row in rows} == {None}
    assert units(world) == []
    with sync_session_scope() as session:
        assert (
            session.execute(
                select(J.sca_verdict_cutover_at).where(J.project_id == world.project.id)
            ).scalar_one()
            is None
        )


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


# ---------------------------------------------------------------------------
# Review of 2b-10c: sudden drops, judged units, SBOM units, MTTR, ordering
# ---------------------------------------------------------------------------


def test_an_empty_current_scan_holds_its_unit_while_another_proceeds(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    app_old = world.run("container", load(ALPINE), image=f"{APP}:1.0")
    app_now = world.run("container", emptied(load(ALPINE)), image=f"{APP}:1.1")
    world.run("container", load(ROCKY), image=f"{WORKER}:2")
    worker = world.run("container", without(load(ROCKY), "gnutls"), image=f"{WORKER}:3")

    assert main(["--dry-run", "--project", str(world.project.id)]) == 0
    out = capsys.readouterr().out
    assert f"scan_target=container:{APP} scan_id={app_now} shows=0 shown_before=10" in out
    assert "would_resolve=10 held=empty_scan" in out
    assert f"scan_target=container:{WORKER} scan_id={worker} shows=15" in out
    assert "would_resolve=3 held=None" in out
    assert "first_resolution_units_held=1" in out

    outcome = cut(world, "container")
    assert outcome.outcome == "cut_over"
    assert outcome.first_resolution.held_units == [f"container:{APP}"]
    found = findings(world, "container")
    # The held unit's rows are left as they were: no lifecycle, no target.
    alpine = [row for name in ("busybox", "musl", "ssl_client") for row in found[name]]
    assert alpine and statuses(alpine) == {None}
    shown = targets(world)
    assert not any(fid == row.id for row in alpine for fid, _ in shown)
    assert run_of(app_old).tool_family is None and run_of(app_now).tool_family is None
    # The other unit proceeds.
    (unit,) = units(world)
    assert unit.scan_target == f"container:{WORKER}" and unit.current_run_id == run_of(worker).id
    assert statuses(found["gnutls"]) == {"fixed"} and statuses(found["openssl"]) == {"new"}
    diff = summary(world, "container")
    assert diff["first_resolution_units_held"] == 1
    assert diff["first_resolution_held_units"] == [f"container:{APP}"]
    assert diff["first_resolution_units"] == 1


def _age_scan(world: World, scan_id: uuid.UUID, days: int) -> None:
    """Move a scan, its run and its findings ``days`` into the past."""
    by = timedelta(days=days)
    world.s.execute(
        sa.update(VF)
        .where(VF.scan_id == scan_id)
        .values(
            created_at=VF.created_at - by,
            first_detected_at=func.coalesce(VF.first_detected_at, VF.created_at) - by,
        )
    )
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == scan_id)
        .values(created_at=Scan.created_at - by, completed_at=Scan.completed_at - by)
    )
    world.s.execute(
        sa.update(SecurityCheckRun)
        .where(SecurityCheckRun.scan_id == scan_id)
        .values(
            received_at=SecurityCheckRun.received_at - by,
            executed_at=SecurityCheckRun.executed_at - by,
        )
    )
    world.s.commit()


def test_two_empty_scans_after_a_full_one_within_the_window_are_held(world: World) -> None:
    """Stage 2b-16b security review: what the unit showed before is every
    baseline scan before the current one within
    ``SECURITY_CHECK_TARGET_RETIRE_DAYS``, so a second empty scan does not
    hide the sudden drop of the first one."""
    report = load(ALPINE)
    world.run("container", report, image=f"{APP}:1.0")
    world.run("container", emptied(report), image=f"{APP}:1.1")
    world.run("container", emptied(report), image=f"{APP}:1.2")
    outcome = cut(world, "container")
    (unit_result,) = outcome.first_resolution.by_unit
    assert (unit_result.shows, unit_result.shown_before, unit_result.dropped) == (0, 10, 10)
    assert unit_result.held == "empty_scan"
    assert (outcome.outcome, outcome.reason) == ("skipped", "units_held")
    every = [row for rows in findings(world, "container").values() for row in rows]
    assert statuses(every) == {None}


def test_a_unit_that_fixed_everything_before_the_window_is_not_held(world: World) -> None:
    """Counted over every earlier scan, a project that fixed every finding
    was held as an empty scan at every attempt, for ever. Its last scan with
    findings older than the window no longer counts."""
    report = load(ALPINE)
    full = world.run("container", report, image=f"{APP}:1.0")
    fixed_at = world.run("container", emptied(report), image=f"{APP}:1.1")
    current = world.run("container", emptied(report), image=f"{APP}:1.2")
    _age_scan(world, full, 100)
    _age_scan(world, fixed_at, 95)

    outcome = cut(world, "container")

    assert (outcome.outcome, outcome.reason) == ("cut_over", None)
    (unit_result,) = outcome.first_resolution.by_unit
    assert (unit_result.shows, unit_result.shown_before, unit_result.dropped) == (0, 0, 0)
    assert unit_result.would_resolve == 10 and unit_result.held is None
    every = [row for rows in findings(world, "container").values() for row in rows]
    assert len(every) == 10
    assert {(r.status, r.resolution_context) for r in every} == {("fixed", "initial_calc")}
    # Resolved at the first baseline scan after the last one that showed them.
    assert {r.resolved_at for r in every} == {run_of(fixed_at).received_at}
    (unit,) = units(world)
    assert unit.current_run_id == run_of(current).id


def test_a_drop_followed_by_a_repeat_within_the_window_is_held(world: World) -> None:
    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "axios"))
    world.run("source", without(report, "axios"))
    outcome = cut(world)
    (unit_result,) = outcome.first_resolution.by_unit
    assert (unit_result.shown_before, unit_result.dropped, unit_result.held) == (34, 25, "drop")
    assert (outcome.outcome, outcome.reason) == ("skipped", "units_held")


def test_a_drop_before_the_window_is_not_held(world: World) -> None:
    report = load(NPM)
    full = world.run("source", report)
    middle = world.run("source", without(report, "axios"))
    world.run("source", without(report, "axios"))
    _age_scan(world, full, 100)
    _age_scan(world, middle, 1)
    outcome = cut(world)
    (unit_result,) = outcome.first_resolution.by_unit
    assert (unit_result.shown_before, unit_result.dropped, unit_result.held) == (9, 0, None)
    assert outcome.outcome == "cut_over"
    assert {(r.status, r.resolution_context) for r in findings(world)["axios"]} == {
        ("fixed", "initial_calc")
    }


def test_the_scan_just_after_a_unit_fixed_everything_is_still_held(world: World) -> None:
    """The bound does not loosen the hold itself: an empty scan right after
    one that showed findings is the sudden drop it was."""
    report = load(ALPINE)
    world.run("container", emptied(report), image=f"{APP}:0.9")
    world.run("container", report, image=f"{APP}:1.0")
    world.run("container", emptied(report), image=f"{APP}:1.1")
    outcome = cut(world, "container")
    (unit_result,) = outcome.first_resolution.by_unit
    assert (unit_result.shown_before, unit_result.dropped, unit_result.held) == (
        10,
        10,
        "empty_scan",
    )
    assert (outcome.outcome, outcome.reason) == ("skipped", "units_held")


def test_rows_another_unit_still_shows_do_not_count_toward_a_drop(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The app image dropped half its rows, but the worker image still shows
    every one of them: nothing would resolve, so nothing is held."""
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "5")
    report = load(ROCKY)
    world.run("container", report, image=f"{APP}:1.0")
    app_now = world.run(
        "container", without(report, "openssl", "openssl-libs", "gnutls"), image=f"{APP}:1.1"
    )
    world.run("container", report, image=f"{WORKER}:1")
    outcome = cut(world, "container")
    app_result = next(u for u in outcome.first_resolution.by_unit if u.scan_target.endswith("app"))
    assert (app_result.shown_before, app_result.would_resolve, app_result.held) == (18, 0, None)
    app_unit = next(u for u in units(world) if u.scan_target == f"container:{APP}")
    assert app_unit.current_run_id == run_of(app_now).id
    assert statuses(findings(world, "container")["openssl"]) == {"new"}


def test_a_drop_over_the_thresholds_holds_the_unit(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "axios"))
    # 25 of 34 at once: over the default minimum (20) and half of 34.
    before = _state(world)
    outcome = cut(world)
    (unit_result,) = outcome.first_resolution.by_unit
    assert (unit_result.would_resolve, unit_result.shown_before) == (25, 34)
    assert unit_result.held == "drop"
    assert outcome.first_resolution.units == 0
    # Its only unit held: not cut over (stage 2b-12b, plan M1), rolled back.
    assert (outcome.outcome, outcome.reason) == ("skipped", "units_held")
    assert _state(world) == before
    found = findings(world)
    assert statuses(found["axios"]) == statuses(found["lodash"]) == {None}
    assert units(world) == []
    with sync_session_scope() as session:
        assert cutover.remaining(session, [world.project.id]) == {"units_held": 1}


def test_a_drop_under_the_ratio_still_resolves(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Over the minimum (2 of 34, minimum 2), under half of what the unit
    # showed: the ratio lets it through.
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "2")
    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "minimist"))
    outcome = cut(world)
    assert outcome.first_resolution.held_units == []
    assert statuses(findings(world)["minimist"]) == {"fixed"}


def test_a_pair_with_a_unit_already_judged_is_refused_whole(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts.sca_verdict_cutover import main

    report = load(NPM)
    first_scan = world.run("source", report)
    world.run("source", without(report, "minimist"))
    world.s.execute(
        sa.update(SecurityCheckRun)
        .where(SecurityCheckRun.scan_id == first_scan)
        .values(tool_family=portal.TOOL_FAMILY, scan_target="source:")
    )
    world.s.commit()
    before = _state(world)

    outcome = cut(world)
    assert (outcome.outcome, outcome.reason) == ("skipped", "unit_already_judged")
    assert _state(world) == before
    with sync_session_scope() as session:
        assert (
            session.execute(
                select(J.sca_verdict_cutover_at).where(J.project_id == world.project.id)
            ).scalar_one_or_none()
            is None
        )
        assert cutover.remaining(session, [world.project.id]) == {"unit_already_judged": 1}
    assert main(["--check", "--project", str(world.project.id)]) == 1
    out = capsys.readouterr().out
    assert "pairs_left_unit_already_judged: 1" in out
    summary_ = cutover.run_cutover(project_ids=[world.project.id])
    assert summary_.skipped == {"unit_already_judged": 1}
    assert _state(world) == before


def test_an_sbom_upload_unit_gets_its_first_resolution(world: World) -> None:
    report = load(CENTOS)
    document = {"format": "cyclonedx", "subject_key": "name:record-input"}
    world.run("sbom", report, document=document)
    current = world.run("sbom", without(report, "curl"), document=document)
    outcome = cut(world)
    assert outcome.first_resolution.units == 1
    found = findings(world)
    assert {(r.status, r.resolution_context) for r in found["curl"]} == {("fixed", "initial_calc")}
    assert statuses(found["glibc"]) == statuses(found["openssl"]) == {"new"}
    (unit,) = units(world)
    assert unit.scan_target == "sbom:name:record-input"
    assert unit.current_run_id == run_of(current).id


def test_a_fix_the_verdict_move_resolved_is_left_out_of_mttr(world: World) -> None:
    """A person's fixed on a tracked row is resolved by the verdict move at
    the cutover; the current scan no longer shows it, so its resolution is
    the first resolution's: kept time, ``initial_calc``."""
    report = load(NPM)
    base = world.run("source", report)
    world.run("source", without(report, "minimist"))
    world.set_snapshot(base, "minimist", status="fixed", analyzed_at=T1)
    for fid in world.identities(base, "minimist"):
        world.set_finding(fid, status="new")
    outcome = cut(world)
    assert outcome.first_resolution.cutover_fixed == 2
    for row in findings(world)["minimist"]:
        assert (row.status, row.verdict_status) == ("fixed", "fixed")
        assert row.resolved_at == outcome.cutover_at
        assert row.resolution_context == "initial_calc"
    assert summary(world)["first_resolution_cutover_fixed"] == 2


def test_the_current_scan_is_the_one_live_judgment_would_pick(world: World) -> None:
    """Contract 5.3: a rebuild of an older commit does not take over, so its
    scan is not the unit's current one and resolves nothing."""
    report = load(NPM)
    old = world.run("source", report)
    new = world.run("source", report)
    rebuilt = world.run("source", without(report, "minimist"))
    for scan_id, sha in ((old, "a" * 40), (new, "b" * 40), (rebuilt, "a" * 40)):
        world.s.execute(
            sa.update(SecurityCheckRun)
            .where(SecurityCheckRun.scan_id == scan_id)
            .values(commit_sha=sha)
        )
    world.s.commit()
    cut(world)
    assert statuses(findings(world)["minimist"]) == {"new"}
    (unit,) = units(world)
    assert unit.current_run_id == run_of(new).id
