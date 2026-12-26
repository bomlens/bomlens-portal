# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Resolution and recurrence of the portal's own scans (stage 2b-09a) on real
Postgres.

A cut-over pair whose baseline source is the portal's own scan has its
identity rows judged by the stage 2a module when a scan succeeds, when a
succeeded scan is saved again (the rematch), and by the link task. Every
report is a recorded Trivy output (``tests/fixtures/trivy/PROVENANCE.md``,
rule 3) or one with packages taken out of it, as an upgrade or a withdrawn
advisory leaves it. The cut-over is written straight into the test database
(2b-10a and 2b-12 come later).

Each case runs the real entry points (``claim_success``, the reconciler, the
link task, the save step), commits, and reads the result back on a session
of its own, so a write that is never committed fails here.
"""

from __future__ import annotations

import asyncio
import copy
import json
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import event, func, select, update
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
    SecurityFindingHold,
    SecurityFindingTarget,
    Team,
    VulnerabilityFinding,
)
from services import sca_portal_judgment as portal
from services.sca_identity_link import ScanIdentityLinkBusy
from services.scan_service import normalize_ref
from services.security_check_ingest_service import acquire_judgment_lock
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

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "trivy"
NPM = "npm-lockfile-source-report.json"
CENTOS = "centos7-rpm-sbom-report.json"
ROCKY = "rocky-9-image-report.json"
ALPINE = "alpine-3.19-image-report.json"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def sent(monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:
    """The link task, never sent to a broker here."""
    from tasks import sca_identity_link as task_mod

    calls: list[uuid.UUID] = []
    monkeypatch.setattr(task_mod, "enqueue_link", calls.append)
    return calls


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


def load(name: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return report


def entries(report: dict[str, Any]) -> list[tuple[str | None, dict[str, Any]]]:
    return [(r.get("Type"), v) for r in report["Results"] for v in r.get("Vulnerabilities") or []]


def without(report: dict[str, Any], *packages: str) -> dict[str, Any]:
    """The report a scan gives once ``packages`` no longer carry these
    advisories (an upgrade, or a withdrawn advisory on a rematch)."""
    trimmed = copy.deepcopy(report)
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["PkgName"] not in packages
        ]
    return trimmed


def without_ids(report: dict[str, Any], *ids: str) -> dict[str, Any]:
    trimmed = copy.deepcopy(report)
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["VulnerabilityID"] not in ids
        ]
    return trimmed


def emptied(report: dict[str, Any]) -> dict[str, Any]:
    """Trivy's answer for a document it found nothing in: ``Results`` empty."""
    trimmed = copy.deepcopy(report)
    trimmed["Results"] = []
    return trimmed


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------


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

    def cut_over(self, gate: str) -> None:
        self.s.add(
            SecurityCheckJudgmentState(
                project_id=self.project.id,
                check_type=gate,
                sca_verdict_cutover_at=datetime.now(tz=UTC),
            )
        )
        self.s.commit()

    def scan(
        self,
        kind: str,
        *,
        ref: str | None = None,
        image: str | None = None,
        document: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        pin: tuple[str, str | None] | None = None,
    ) -> uuid.UUID:
        """``pin`` is the commit a pinned scan checked out and the tip its ref
        had then. ``ref`` is what the trigger sent (``metadata.ref``); ``Scan.ref``
        is its retention key, as the scan service stores it."""
        metadata = dict(metadata or {})
        if image:
            metadata["image_ref"] = image
        if ref is not None:
            metadata["ref"] = ref
        scan_id: uuid.UUID = self.s.execute(
            sa.text(
                "INSERT INTO scans (project_id, kind, status, ref, metadata, input_document,"
                " requested_sha, scanned_sha, sha_source, ref_tip_sha) "
                "VALUES (:p, CAST(:k AS scan_kind), 'running', :r, CAST(:m AS jsonb), "
                "CAST(:d AS jsonb), :sha, :sha, :source, :tip) RETURNING id"
            ),
            {
                "p": self.project.id,
                "k": kind,
                "r": normalize_ref(ref),
                "m": json.dumps(metadata),
                "d": json.dumps(document) if document is not None else None,
                "sha": pin[0] if pin else None,
                "source": "pinned" if pin else None,
                "tip": pin[1] if pin else None,
            },
        ).scalar_one()
        self.s.commit()
        return scan_id

    def components(self, scan_id: uuid.UUID, report: dict[str, Any]) -> None:
        seen: set[uuid.UUID] = set()
        for ecosystem, vuln in entries(report):
            purl = (vuln.get("PkgIdentifier") or {}).get("PURL") or _build_purl(
                ecosystem, vuln["PkgName"], vuln["InstalledVersion"]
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
                    ScanComponent(scan_id=scan_id, component_version_id=cv.id, dependency_path=purl)
                )
        self.s.commit()

    def save(self, scan_id: uuid.UUID, report: dict[str, Any], kind: str) -> None:
        if kind == "container":
            _persist_trivy_report(self.s, scan_uuid=scan_id, report=report)
        else:
            persist_trivy_findings(self.s, scan_uuid=scan_id, trivy_report=report)
        self.s.commit()

    def succeed(self, scan_id: uuid.UUID) -> None:
        scan = self.s.get(Scan, scan_id)
        assert scan is not None
        assert pipeline.claim_success(self.s, scan)
        self.s.commit()

    def run(self, kind: str, report: dict[str, Any], **scan: Any) -> uuid.UUID:
        scan_id = self.scan(kind, **scan)
        if kind != "container":
            self.components(scan_id, report)
        self.save(scan_id, report, kind)
        self.succeed(scan_id)
        return scan_id


@pytest.fixture
def world(sync_session: Session) -> World:
    return World(sync_session)


def findings(project_id: uuid.UUID, gate: str | None = None) -> dict[str, list[SecurityFinding]]:
    """The identity rows as committed, by package name (``name@version``)."""
    with sync_session_scope() as session:
        statement = select(SecurityFinding).where(SecurityFinding.project_id == project_id)
        if gate is not None:
            statement = statement.where(SecurityFinding.check_type == gate)
        rows = list(session.execute(statement).scalars())
        session.expunge_all()
    by_package: dict[str, list[SecurityFinding]] = {}
    for row in rows:
        name = (row.package_purl or row.package_ref or "").rpartition("/")[2]
        by_package.setdefault(name, []).append(row)
    return by_package


def of(found: dict[str, list[SecurityFinding]], package: str) -> list[SecurityFinding]:
    rows = [row for name, items in found.items() if name.startswith(f"{package}@") for row in items]
    assert rows, f"no finding of {package}"
    return rows


def everything(found: dict[str, list[SecurityFinding]]) -> list[SecurityFinding]:
    return [row for rows in found.values() for row in rows]


def audit_reasons(project_id: uuid.UUID) -> dict[str, int]:
    with sync_session_scope() as session:
        ids = select(SecurityFinding.id).where(SecurityFinding.project_id == project_id)
        rows = session.execute(
            select(AuditLog.diff["reason"].astext, func.count())
            .where(
                AuditLog.target_table == "security_findings",
                AuditLog.target_id.in_(select(sa.cast(ids.subquery().c.id, sa.String))),
            )
            .group_by(AuditLog.diff["reason"].astext)
        ).all()
    return {str(reason): int(count) for reason, count in rows}


def units(project_id: uuid.UUID) -> list[SecurityCheckUnit]:
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(SecurityCheckUnit)
                .where(SecurityCheckUnit.project_id == project_id)
                .order_by(SecurityCheckUnit.scan_target)
            ).scalars()
        )
        session.expunge_all()
    return rows


def run_of(scan_id: uuid.UUID) -> SecurityCheckRun:
    with sync_session_scope() as session:
        run = session.execute(
            select(SecurityCheckRun).where(SecurityCheckRun.scan_id == scan_id)
        ).scalar_one()
        session.expunge_all()
    return run


# ---------------------------------------------------------------------------
# Resolution and recurrence on the default branch
# ---------------------------------------------------------------------------


def test_the_first_baseline_scan_opens_every_finding(world: World) -> None:
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.run("source", report)

    found = everything(findings(world.project.id))
    assert found and {row.status for row in found} == {"new"}
    run = run_of(scan_id)
    for row in found:
        assert row.first_detected_at == row.sla_started_at == run.received_at
        assert row.first_seen_baseline_at is None  # an upload's column
        assert row.resolved_at is None and row.reopened_count == 0
        assert row.verdict_status is None
    (unit,) = units(world.project.id)
    assert (unit.tool_family, unit.scan_target) == (portal.TOOL_FAMILY, "source:")
    assert unit.current_run_id == run.id and unit.previous_current_run_id is None
    assert (run.tool_family, run.scan_target) == (portal.TOOL_FAMILY, "source:")
    assert run.baseline_eligible is False
    # One explicit audit row per transition.
    assert audit_reasons(world.project.id).get("sca_portal_judged") == len(found)


def test_removal_by_upgrade_resolves_and_the_downgrade_reopens(world: World) -> None:
    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report, ref="main")
    second = world.run("source", without(report, "lodash"), ref="main")

    found = findings(world.project.id)
    lodash = of(found, "lodash")
    resolved_at = run_of(second).received_at
    assert {(r.status, r.resolution_context) for r in lodash} == {("fixed", "general")}
    assert {r.resolved_at for r in lodash} == {resolved_at}
    assert {r.status for r in of(found, "axios") + of(found, "minimist")} == {"new"}

    # Back to the vulnerable version: a recurrence, counted once.
    world.run("source", report, ref="main")
    lodash = of(findings(world.project.id), "lodash")
    assert {(r.status, r.resolved_at, r.reopened_count) for r in lodash} == {("new", None, 1)}
    reasons = audit_reasons(world.project.id)
    # 34 opened, 7 resolved, 7 reopened.
    assert reasons["sca_portal_judged"] == 34 + 7 + 7


def test_a_version_bump_that_keeps_the_advisory_is_superseded(world: World) -> None:
    """D2-8: the new version's finding keeps the old one's SLA start, and the
    old one's resolution is ``superseded`` (left out of the remediation time)."""
    world.cut_over("sca")
    report = load(NPM)
    first = world.run("source", report)
    bumped = copy.deepcopy(report)
    for _, vuln in entries(bumped):
        if vuln["PkgName"] == "minimist":
            old = vuln["InstalledVersion"]
            vuln["InstalledVersion"] = f"{old}-bumped"
            identifier = vuln.get("PkgIdentifier") or {}
            if identifier.get("PURL"):
                identifier["PURL"] = identifier["PURL"].replace(f"@{old}", f"@{old}-bumped")
    world.run("source", bumped)

    minimist = of(findings(world.project.id), "minimist")
    old_rows = [r for r in minimist if not str(r.package_purl).endswith("-bumped")]
    new_rows = [r for r in minimist if str(r.package_purl).endswith("-bumped")]
    assert len(old_rows) == len(new_rows) == 2
    assert {(r.status, r.resolution_context) for r in old_rows} == {("fixed", "superseded")}
    assert {r.status for r in new_rows} == {"new"}
    assert {r.sla_started_at for r in new_rows} == {run_of(first).received_at}


def test_a_rematch_that_no_longer_matches_withdraws(world: World) -> None:
    """D2b-8: what a rematch of the current scan no longer reports was
    withdrawn, not fixed; a rematch that adds it back reopens it."""
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.run("source", report)
    withdrawn = entries(report)[0][1]["VulnerabilityID"]

    world.save(scan_id, without_ids(report, withdrawn), "source")
    found = everything(findings(world.project.id))
    gone = [r for r in found if str(r.vulnerability_ref).endswith(withdrawn)]
    assert gone and {(r.status, r.resolution_context) for r in gone} == {
        ("fixed", "advisory_withdrawn")
    }
    assert {r.status for r in found if r not in gone} == {"new"}
    with sync_session_scope() as session:
        assert session.execute(
            sa.text(
                "SELECT count(*) FROM audit_logs WHERE diff->>'reason' = 'sca_portal_judged' "
                "AND (diff->>'rejudged')::boolean AND diff->>'resolution_context' = "
                "'advisory_withdrawn'"
            )
        ).scalar_one() >= len(gone)

    # The same scan again with the same report: nothing to do.
    world.save(scan_id, without_ids(report, withdrawn), "source")
    again = everything(findings(world.project.id))
    assert {(r.id, r.status, r.reopened_count) for r in again} == {
        (r.id, r.status, r.reopened_count) for r in found
    }


def test_an_empty_sbom_result_is_held_not_resolved(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sharp drop (2a D2-11) holds the resolutions for a person."""
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "5")
    world.cut_over("sca")
    report = load(CENTOS)
    document = {"format": "cyclonedx", "subject_key": "name:record-input", "component_count": 3}
    world.run("sbom", report, document=document)
    empty = world.run("sbom", emptied(report), document=document)

    found = everything(findings(world.project.id))
    assert len(found) == 12 and {r.status for r in found} == {"new"}
    with sync_session_scope() as session:
        holds = session.execute(
            select(
                SecurityFindingHold.reason,
                SecurityFindingHold.finding_count,
                SecurityFindingHold.run_id,
            ).where(SecurityFindingHold.project_id == world.project.id)
        ).all()
        states = session.execute(
            select(SecurityFindingTarget.state, SecurityFindingTarget.hold_reason).where(
                SecurityFindingTarget.project_id == world.project.id
            )
        ).all()
    assert [tuple(h) for h in holds] == [("drop", 12, run_of(empty).id)]
    assert {tuple(s) for s in states} == {("held", "drop")}
    (unit,) = units(world.project.id)
    assert unit.scan_target == "sbom:name:record-input"

    # The SBOM comes back whole: the hold empties and closes, nothing resolved.
    world.run("sbom", report, document=document)
    with sync_session_scope() as session:
        status = session.execute(
            select(SecurityFindingHold.status).where(
                SecurityFindingHold.project_id == world.project.id
            )
        ).scalar_one()
    assert status == "dismissed"
    assert {r.status for r in everything(findings(world.project.id))} == {"new"}


def test_two_images_scanned_in_turn_do_not_flap(world: World) -> None:
    """Each image repository is its own unit: scanning one never resolves
    what only the other shows."""
    world.cut_over("container")
    rocky, alpine = load(ROCKY), load(ALPINE)
    for _ in range(2):
        world.run("container", rocky, image="rockylinux:9-minimal")
        world.run("container", alpine, image="docker.io/library/alpine:3.19")
    world.run("container", rocky, image="rockylinux@sha256:" + "a" * 64)

    found = everything(findings(world.project.id, "container"))
    assert len(found) == 18 + 10
    assert {(r.status, r.reopened_count, r.resolved_at) for r in found} == {("new", 0, None)}
    assert [u.scan_target for u in units(world.project.id)] == [
        "container:docker.io/library/alpine",
        "container:docker.io/library/rockylinux",
    ]
    # One opening per finding, nothing else.
    assert audit_reasons(world.project.id) == {"sca_portal_judged": 28}


def test_a_finding_another_image_still_shows_stays_open(world: World) -> None:
    """2a: resolved only once no active unit shows it. The same base image
    pushed under two repositories; one drops a package, the other still has it."""
    world.cut_over("container")
    report = load(ALPINE)
    world.run("container", report, image="registry.example/team/api:1")
    world.run("container", report, image="registry.example/team/web:1")
    world.run("container", without(report, "musl"), image="registry.example/team/api:2")
    assert {r.status for r in of(findings(world.project.id), "musl")} == {"new"}
    world.run("container", without(report, "musl"), image="registry.example/team/web:2")
    assert {r.status for r in of(findings(world.project.id), "musl")} == {"fixed"}


def _upload_unit_showing(world: World, gate: str, finding_ids: list[uuid.UUID]) -> uuid.UUID:
    """An upload's verdict unit of the pair whose targets show the findings,
    as a secondary SARIF source keeps them (R14)."""
    unit = SecurityCheckUnit(
        id=uuid.uuid4(),
        project_id=world.project.id,
        check_type=gate,
        tool_family="grype",
        scan_target="registry.example/team/api",
    )
    world.s.add(unit)
    world.s.flush()
    for finding_id in finding_ids:
        world.s.add(
            SecurityFindingTarget(
                finding_id=finding_id,
                unit_id=unit.id,
                project_id=world.project.id,
                check_type=gate,
                state="present",
            )
        )
    world.s.commit()
    return unit.id


def test_an_upload_unit_does_not_keep_a_portal_finding_open(world: World) -> None:
    """D2b-22: the lifecycle belongs to the baseline source in effect, so a
    secondary upload's unit never blocks the portal's resolution, and the
    portal's unit never blocks an upload's."""
    from services.security_finding_ingest import _seen_in_other_active_units

    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report)
    lodash = [r.id for r in of(findings(world.project.id), "lodash")]
    upload_unit = _upload_unit_showing(world, "sca", lodash)
    world.run("source", without(report, "lodash"))
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"fixed"}

    # The other direction: an upload's run of the pair does not see the
    # portal unit's targets as another unit showing them.
    world.run("source", report)
    upload_run = SecurityCheckRun(project_id=world.project.id, check_type="sca")
    assert set(_seen_in_other_active_units(world.s, upload_run, upload_unit)).isdisjoint(lodash)
    world.s.rollback()


def test_a_rematch_under_a_decided_hold_of_its_run_writes_nothing(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "5")
    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report)
    current = world.run("source", report)
    (unit,) = units(world.project.id)
    world.s.add(
        SecurityFindingHold(
            project_id=world.project.id,
            check_type="sca",
            unit_id=unit.id,
            run_id=run_of(current).id,
            reason="drop",
            finding_count=0,
            status="dismissed",
            decided_at=datetime.now(tz=UTC),
        )
    )
    world.s.commit()
    before = {(r.id, r.status) for r in everything(findings(world.project.id))}

    world.save(current, emptied(report), "source")
    assert {(r.id, r.status) for r in everything(findings(world.project.id))} == before
    with sync_session_scope() as session:
        assert session.execute(
            select(func.count()).where(SecurityFindingTarget.unit_id == unit.id)
        ).scalar_one() == len(before)
        assert set(
            session.execute(
                select(SecurityFindingTarget.state).where(SecurityFindingTarget.unit_id == unit.id)
            ).scalars()
        ) == {"present"}
    # Asked again directly: refused because of the decided hold, not because
    # writing it failed.
    acquire_judgment_lock(world.s, world.project.id, "sca")
    outcome = portal.judge_scan(world.s, current)
    world.s.rollback()
    assert (outcome.status, outcome.reason) == ("skipped", "hold_already_decided")


#: Ref kinds of the baseline matrix: the raw ``metadata.ref`` a git trigger
#: (webhook form) and a person or CI (bare form) would send.
REF_KINDS: dict[str, tuple[str | None, str | None]] = {
    "branch main": ("refs/heads/main", "main"),
    "other branch": ("refs/heads/feature/x", "feature/x"),
    "tag named main": ("refs/tags/main", "refs/tags/main"),
    "unnormalisable": ("fix#1", "fix#1"),
    "none": (None, None),
}
#: Source kinds: (scan kind, metadata, which ref form it sends).
SOURCE_KINDS: dict[str, tuple[str, dict[str, Any], int]] = {
    "git webhook": ("source", {"source_type": "git"}, 0),
    "git UI run": ("source", {}, 1),
    "zip upload": ("source", {"source_type": "upload", "archive_id": "a" * 32}, 1),
    # SBOM uploads: test_sca_portal_judgment_sbom_ingest_db.py, on rows the
    # real ingest path makes.
    "container": ("container", {}, 1),
}


@pytest.mark.parametrize("ref_kind", sorted(REF_KINDS))
@pytest.mark.parametrize("source_kind", sorted(SOURCE_KINDS))
def test_which_scans_are_baseline(world: World, ref_kind: str, source_kind: str) -> None:
    """2b-09a review M1: a baseline scan is fetched from git (an SBOM or an
    image has nothing to fetch) and either requested no ref or the main-line
    branch. Anything else only observes."""
    kind, metadata, form = SOURCE_KINDS[source_kind]
    gate = "container" if kind == "container" else "sca"
    world.cut_over(gate)
    report = load(ALPINE if kind == "container" else NPM)
    extra: dict[str, Any] = {}
    if kind == "container":
        extra["image"] = "alpine:3.19"
    world.run(kind, report, ref=REF_KINDS[ref_kind][form], metadata=metadata, **extra)

    expected = ref_kind in ("branch main", "none") and source_kind != "zip upload"
    statuses = {r.status for r in everything(findings(world.project.id, gate))}
    assert statuses == ({"new"} if expected else {None})


def test_a_fetch_that_fell_back_is_not_baseline(world: World) -> None:
    world.cut_over("sca")
    world.run(
        "source",
        load(NPM),
        metadata={"ref_fallback": {"requested_ref": "gone", "reason": "not found"}},
    )
    assert {r.status for r in everything(findings(world.project.id))} == {None}


def test_a_rematch_keeps_a_persons_fixed(world: World) -> None:
    """2b-09a review S1: a second judgment of the same run reopens nothing
    and clears no person's ``fixed``."""
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.run("source", report)
    ids = _set_verdict(world, "minimist", "fixed")
    world.s.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id.in_(ids))
        .values(status="fixed", resolved_at=func.now(), resolution_context="general")
    )
    world.s.commit()

    world.save(scan_id, report, "source")  # the rematch
    minimist = of(findings(world.project.id), "minimist")
    assert {(r.status, r.verdict_status, r.reopened_count) for r in minimist} == {
        ("fixed", "fixed", 0)
    }
    assert "sca_portal_fixed_verdict_cleared" not in audit_reasons(world.project.id)


def test_an_empty_rematch_of_a_single_run_unit_is_held(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """2b-09a review S2: with no other run to compare with, the run itself is
    the comparison, so an emptied rematch is held, not withdrawn."""
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "5")
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.run("source", report)
    world.save(scan_id, emptied(report), "source")

    found = everything(findings(world.project.id))
    assert len(found) == 34 and {r.status for r in found} == {"new"}
    with sync_session_scope() as session:
        holds = session.execute(
            select(SecurityFindingHold.reason, SecurityFindingHold.finding_count).where(
                SecurityFindingHold.project_id == world.project.id
            )
        ).all()
        states = set(
            session.execute(
                select(SecurityFindingTarget.state, SecurityFindingTarget.hold_reason).where(
                    SecurityFindingTarget.project_id == world.project.id
                )
            ).all()
        )
    assert [tuple(h) for h in holds] == [("drop", 34)]
    assert states == {("held", "drop")}


def _retire(world: World, kind: str) -> SecurityCheckUnit:
    (unit,) = units(world.project.id)
    world.s.execute(
        update(SecurityCheckUnit)
        .where(SecurityCheckUnit.id == unit.id)
        .values(
            retired_at=func.now(),
            retired_kind=kind,
            retired_reason="no longer shipped" if kind == "manual" else None,
        )
    )
    world.s.commit()
    return unit


@pytest.mark.parametrize("kind", ["manual", "auto"])
def test_a_rematch_never_brings_a_retired_unit_back(world: World, kind: str) -> None:
    """2b-09a review S3: neither the current run's rematch nor an older run's
    brings a retired unit back."""
    world.cut_over("sca")
    report = load(NPM)
    older = world.run("source", report)
    current = world.run("source", report)
    unit = _retire(world, kind)

    world.save(current, without(report, "lodash"), "source")
    world.save(older, without(report, "lodash"), "source")
    (after,) = units(world.project.id)
    assert after.retired_at is not None and after.retired_kind == kind
    assert after.current_run_id == unit.current_run_id
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"new"}

    # A new baseline run after the retirement does bring it back.
    world.run("source", report)
    (back,) = units(world.project.id)
    assert back.retired_at is None


def test_a_rematch_after_a_backdated_retirement_does_not_bring_it_back(world: World) -> None:
    """The current run's rematch stays out even when its receipt is later
    than the recorded retirement (a clock apart, or a retirement dated back)."""
    world.cut_over("sca")
    report = load(NPM)
    current = world.run("source", report)
    _retire(world, "manual")
    world.s.execute(
        update(SecurityCheckUnit)
        .where(SecurityCheckUnit.project_id == world.project.id)
        .values(retired_at=run_of(current).received_at - timedelta(minutes=1))
    )
    world.s.commit()
    world.save(current, without(report, "lodash"), "source")
    (unit,) = units(world.project.id)
    assert unit.retired_at is not None
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"new"}


def test_an_older_scan_finishing_after_the_retirement_does_not_bring_it_back(
    world: World,
) -> None:
    world.cut_over("sca")
    report = load(NPM)
    older = world.scan("source", ref="main")
    world.components(older, without(report, "lodash"))
    world.save(older, without(report, "lodash"), "source")
    world.run("source", report)
    _retire(world, "manual")
    world.succeed(older)
    (unit,) = units(world.project.id)
    assert unit.retired_at is not None
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"new"}


def test_screen_scans_and_main_line_scans_share_the_unit(world: World) -> None:
    """A scan from the screen (ref NULL) and a CI scan of the default branch
    are both baseline scans of one unit; another branch only observes."""
    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report)  # from the screen
    world.run("source", without(report, "lodash"), ref="main")
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"fixed"}

    branch = world.run("source", without(report, "minimist"), ref="feature/x")
    assert {r.status for r in of(findings(world.project.id), "minimist")} == {"new"}
    branch_run = run_of(branch)
    assert branch_run.tool_family is None  # not a run of the unit

    world.run("source", report)  # from the screen again
    found = findings(world.project.id)
    assert {(r.status, r.reopened_count) for r in of(found, "lodash")} == {("new", 1)}
    assert len(units(world.project.id)) == 1


def test_no_main_line_scan_means_no_judgment(world: World) -> None:
    """A project whose default branch is ``master`` and that scans ``main``
    in CI has no baseline scan; nothing falls back to another branch."""
    world.s.execute(
        update(Project).where(Project.id == world.project.id).values(default_branch="master")
    )
    world.s.commit()
    world.cut_over("sca")
    world.run("source", load(NPM), ref="main")
    assert {r.status for r in everything(findings(world.project.id))} == {None}
    assert units(world.project.id) == []


OLD, TIP = "a" * 40, "b" * 40


@pytest.mark.parametrize("ref", ["refs/heads/main", None])
@pytest.mark.parametrize("tip", [TIP, None])
def test_a_pin_of_an_older_commit_neither_resolves_nor_reopens(
    world: World, ref: str | None, tip: str | None
) -> None:
    """A re-run job scans the commit of its own pipeline. That commit is on the
    default branch and is not what the branch holds, so its result leaves the
    findings alone, whichever way it differs."""
    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report, ref=ref)
    world.run("source", without(report, "lodash"), ref=ref, pin=(OLD, tip))
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"new"}

    world.run("source", without(report, "lodash"), ref=ref, pin=(TIP, TIP))
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"fixed"}
    world.run("source", report, ref=ref, pin=(OLD, tip))
    found = of(findings(world.project.id), "lodash")
    assert {(r.status, r.reopened_count) for r in found} == {("fixed", 0)}

    world.run("source", report, ref=ref, pin=(TIP, TIP))
    found = of(findings(world.project.id), "lodash")
    assert {(r.status, r.reopened_count) for r in found} == {("new", 1)}


def test_a_pin_of_an_older_commit_alone_judges_nothing(world: World) -> None:
    world.cut_over("sca")
    world.run("source", load(NPM), ref="main", pin=(OLD, TIP))
    assert {r.status for r in everything(findings(world.project.id))} == {None}
    assert units(world.project.id) == []


def test_an_older_scan_finishing_later_only_observes(world: World) -> None:
    """Contract 5.3 order key: the scan started first is not the current one
    when it finishes after a later scan."""
    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report)
    # Started first (on the default branch) and finished last.
    older = world.scan("source", ref="main")
    world.components(older, without(report, "lodash"))
    world.save(older, without(report, "lodash"), "source")
    world.run("source", report)  # from the screen
    world.succeed(older)
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"new"}


# ---------------------------------------------------------------------------
# The person's verdict
# ---------------------------------------------------------------------------


def _set_verdict(world: World, package: str, verdict: str | None) -> list[uuid.UUID]:
    ids = [r.id for r in of(findings(world.project.id), package)]
    world.s.execute(
        update(SecurityFinding).where(SecurityFinding.id.in_(ids)).values(verdict_status=verdict)
    )
    world.s.commit()
    return ids


def test_a_persons_fixed_seen_again_reopens_and_is_cleared(world: World) -> None:
    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report)
    ids = _set_verdict(world, "minimist", "fixed")
    world.s.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id.in_(ids))
        .values(status="fixed", resolved_at=func.now(), resolution_context="general")
    )
    world.s.commit()
    tokens = {r.id: r.verdict_changed_at for r in of(findings(world.project.id), "minimist")}
    untouched = {r.id: r.verdict_changed_at for r in of(findings(world.project.id), "axios")}

    world.run("source", report)
    minimist = of(findings(world.project.id), "minimist")
    assert {(r.status, r.verdict_status, r.reopened_count) for r in minimist} == {("new", None, 1)}
    assert audit_reasons(world.project.id)["sca_portal_fixed_verdict_cleared"] == len(ids)
    # The cleared verdict moves the If-Match token (2b-10e): a drawer opened
    # on "fixed" must not save over it. A row whose verdict stayed keeps it.
    assert all(r.verdict_changed_at > tokens[r.id] for r in minimist)
    assert {
        r.id: r.verdict_changed_at for r in of(findings(world.project.id), "axios")
    } == untouched


def test_a_pull_request_fixed_is_cleared_at_the_first_baseline_sighting(world: World) -> None:
    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report, ref="feature/x")
    assert {r.status for r in everything(findings(world.project.id))} == {None}
    ids = _set_verdict(world, "lodash", "fixed")
    _set_verdict(world, "minimist", "not_affected")

    world.run("source", report, ref="main")
    found = findings(world.project.id)
    assert {(r.status, r.verdict_status) for r in of(found, "lodash")} == {("new", None)}
    # A person's closed verdict is the status the finding starts with.
    assert {(r.status, r.verdict_status) for r in of(found, "minimist")} == {
        ("not_affected", "not_affected")
    }
    assert audit_reasons(world.project.id)["sca_portal_fixed_verdict_cleared"] == len(ids)


def test_a_reappearance_takes_the_persons_open_verdict(world: World) -> None:
    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report)
    world.run("source", without(report, "lodash"))
    # A person looks at the automatically resolved finding (D2b-23: only the
    # verdict changes, the resolution stays).
    _set_verdict(world, "lodash", "exploitable")
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"fixed"}

    world.run("source", report)
    assert {
        (r.status, r.verdict_status, r.reopened_count)
        for r in of(findings(world.project.id), "lodash")
    } == {("exploitable", "exploitable", 1)}


# ---------------------------------------------------------------------------
# Pairs this unit leaves alone
# ---------------------------------------------------------------------------


def test_a_new_pair_is_judged_from_its_first_scan(world: World) -> None:
    """Since stage 2b-17 no pair stays on the scan rows: the first save
    starts the pair finalized (``new_pair``), so its first default branch
    scan is judged live and opens what it shows."""
    report = load(NPM)
    first = world.run("source", report)
    state = world.s.execute(
        select(
            SecurityCheckJudgmentState.sca_verdict_cutover_at,
            SecurityCheckJudgmentState.sca_verdict_finalized_reason,
        ).where(
            SecurityCheckJudgmentState.project_id == world.project.id,
            SecurityCheckJudgmentState.check_type == "sca",
        )
    ).one()
    assert state[0] is not None and state[1] == "new_pair"
    assert {r.status for r in everything(findings(world.project.id))} == {"new"}
    assert units(world.project.id) != []
    assert run_of(first).tool_family is not None


def test_a_pair_whose_source_is_the_upload_is_never_judged(world: World) -> None:
    world.cut_over("sca")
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
    report = load(NPM)
    scan_id = world.run("source", report)
    # The rematch and the link task ask under the lock, with no read before.
    world.save(scan_id, without(report, "lodash"), "source")
    from tasks import sca_identity_link as task_mod

    assert task_mod.run_link(scan_id)["judgment"] == "not_portal_judged"
    assert {r.status for r in everything(findings(world.project.id))} == {None}


def test_the_workflow_switched_off_judges_nothing(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.run("source", report)
    world.save(scan_id, without(report, "lodash"), "source")  # the rematch
    assert {r.status for r in everything(findings(world.project.id))} == {None}


def test_a_scan_running_again_is_judged_only_when_it_succeeds(world: World) -> None:
    """A succeeded scan run again keeps its run row; its save while running
    must not judge (only a success, a rematch of a succeeded scan, or the
    link task do)."""
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.run("source", report)
    world.s.execute(update(Scan).where(Scan.id == scan_id).values(status="running"))
    world.s.commit()
    world.save(scan_id, without(report, "lodash"), "source")
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"new"}
    world.succeed(scan_id)
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"fixed"}


def test_a_cancelled_scan_is_never_judged(world: World) -> None:
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.save(scan_id, report, "source")
    world.s.execute(update(Scan).where(Scan.id == scan_id).values(status="cancelled"))
    world.s.commit()
    scan = world.s.get(Scan, scan_id)
    assert scan is not None and not pipeline.claim_success(world.s, scan)
    world.s.commit()
    assert {r.status for r in everything(findings(world.project.id))} == {None}


def test_a_scan_with_an_unlinked_row_is_not_judged(world: World) -> None:
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.save(scan_id, report, "source")
    world.s.execute(
        sa.text(
            "UPDATE vulnerability_findings SET security_finding_id = NULL WHERE id = "
            "(SELECT id FROM vulnerability_findings WHERE scan_id = :s LIMIT 1)"
        ),
        {"s": scan_id},
    )
    world.s.commit()
    world.succeed(scan_id)
    assert {r.status for r in everything(findings(world.project.id))} == {None}
    assert units(world.project.id) == []


# ---------------------------------------------------------------------------
# Unit retirement (2a R2) applies to the portal's units
# ---------------------------------------------------------------------------


def test_a_retired_image_holds_what_only_it_showed(world: World) -> None:
    from services.security_check_unit_retirement import retire_due_units

    world.cut_over("container")
    world.run("container", load(ALPINE), image="alpine:3.19")
    later = datetime.now(tz=UTC) + timedelta(days=400)
    retire_due_units(world.s, world.project.id, "container", later)
    world.s.commit()
    with sync_session_scope() as session:
        states = set(
            session.execute(
                select(SecurityFindingTarget.state, SecurityFindingTarget.hold_reason).where(
                    SecurityFindingTarget.project_id == world.project.id
                )
            ).all()
        )
    assert states == {("held", "unit_retired")}
    assert {r.status for r in everything(findings(world.project.id))} == {"new"}


# ---------------------------------------------------------------------------
# The lock: success, link task, verdict writes, the save step
# ---------------------------------------------------------------------------


@pytest.fixture
def short_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    from services import security_check_ingest_service

    monkeypatch.setattr(
        security_check_ingest_service, "security_check_ingest_lock_timeout_seconds", lambda: 1
    )


class Holder:
    """Holds the pair's judgment lock on a connection of its own."""

    def __init__(self, project_id: uuid.UUID, gate: str) -> None:
        self.project_id, self.gate = project_id, gate
        self.released = False

    def __enter__(self) -> Holder:
        self._scope = sync_session_scope()
        self.session = self._scope.__enter__()
        acquire_judgment_lock(self.session, self.project_id, self.gate)
        return self

    def release(self) -> None:
        if not self.released:
            self.released = True
            self.session.rollback()
            self._scope.__exit__(None, None, None)

    def __exit__(self, *exc: object) -> None:
        self.release()


def test_a_run_received_before_the_retirement_and_judged_later_stays_out(
    world: World, sent: list[uuid.UUID]
) -> None:
    """A success that could not judge (busy lock) is judged by the link task
    after a person retired the unit: the run predates the retirement."""
    from tasks import sca_identity_link as task_mod

    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report)
    scan_id = world.scan("source")
    world.components(scan_id, without(report, "lodash"))
    world.save(scan_id, without(report, "lodash"), "source")
    with Holder(world.project.id, "sca"):
        world.succeed(scan_id)
    assert sent == [scan_id]
    _retire(world, "manual")
    assert task_mod.run_link(scan_id)["judgment"] == "unit_retired"
    (unit,) = units(world.project.id)
    assert unit.retired_at is not None
    assert {r.status for r in of(findings(world.project.id), "lodash")} == {"new"}


def test_a_busy_lock_at_success_hands_the_judgment_to_the_link_task(
    world: World, sent: list[uuid.UUID]
) -> None:
    from tasks import sca_identity_link as task_mod

    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.save(scan_id, report, "source")
    with Holder(world.project.id, "sca"):
        started = time.monotonic()
        world.succeed(scan_id)
        assert time.monotonic() - started < pipeline.SUCCESS_JUDGMENT_LOCK_SECONDS + 3
    with sync_session_scope() as session:
        assert session.get(Scan, scan_id).status == "succeeded"  # type: ignore[union-attr]
    assert {r.status for r in everything(findings(world.project.id))} == {None}
    assert sent == [scan_id]

    summary = task_mod.run_link(scan_id)
    assert summary["judgment"] == "judged"
    assert {r.status for r in everything(findings(world.project.id))} == {"new"}


def test_a_pair_the_portal_does_not_judge_never_waits_for_the_lock(
    world: World, sent: list[uuid.UUID]
) -> None:
    """The uploads are the pair's baseline source (D2b-22), so the portal's
    own scan does not judge it, and its success does not wait for the lock."""
    report = load(NPM)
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
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.save(scan_id, report, "source")
    with Holder(world.project.id, "sca"):
        started = time.monotonic()
        world.succeed(scan_id)
        assert time.monotonic() - started < 1
    assert sent == []


def test_the_success_asks_for_the_lock_only_where_the_portal_may_judge(world: World) -> None:
    """The read before the lock, on its own: cut over, and the source not
    pinned to the uploads. The full rule is asked again under the lock."""
    scan_id = world.scan("source")
    scan = world.s.get(Scan, scan_id)
    assert scan is not None
    world.s.execute(
        update(SecurityCheckJudgmentState)
        .where(SecurityCheckJudgmentState.project_id == world.project.id)
        .values(sca_verdict_cutover_at=None, sca_verdict_finalized_reason=None)
    )
    assert not portal.wants_judgment(world.s, scan)
    world.cut_over("sca")
    assert portal.wants_judgment(world.s, scan)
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
    assert not portal.wants_judgment(world.s, scan)
    world.s.rollback()


async def test_a_verdict_write_waits_for_the_judgment_and_lands_on_it(
    world: World, db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The judgment holds the pair's lock (paused inside it); a verdict write
    on the same pair waits, then applies on top of the judged rows."""
    from services import sca_verdict
    from tests._helpers import make_user

    async with db_factory() as s:
        analyst = (await make_user(s)).id
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.save(scan_id, report, "source")
    ids = list(
        world.s.execute(
            select(VulnerabilityFinding.id).where(VulnerabilityFinding.scan_id == scan_id)
        ).scalars()
    )
    entered, release = threading.Event(), threading.Event()
    original = portal._judge

    def paused(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        assert release.wait(30)
        return original(*args, **kwargs)

    monkeypatch.setattr(portal, "_judge", paused)
    errors: list[BaseException] = []

    def succeed() -> None:
        try:
            with sync_session_scope() as session:
                scan = session.get(Scan, scan_id)
                assert scan is not None and pipeline.claim_success(session, scan)
                session.commit()
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    worker = threading.Thread(target=succeed)
    worker.start()
    assert await asyncio.to_thread(entered.wait, 20), "the judgment never started"

    async def write() -> None:
        async with db_factory() as session:
            await sca_verdict.write_verdicts(
                session,
                project_id=world.project.id,
                check_type="sca",
                snapshot_ids=ids,
                change=sca_verdict.VerdictChange(target="analyzing", analyst_id=analyst),
            )
            await session.commit()

    task = asyncio.create_task(write())
    await asyncio.sleep(1.0)
    assert not task.done(), "the verdict write did not wait for the judgment lock"
    release.set()
    await task
    worker.join(timeout=30)
    assert not worker.is_alive() and errors == []
    found = everything(findings(world.project.id))
    assert {(r.status, r.verdict_status) for r in found} == {("analyzing", "analyzing")}
    assert {r.first_detected_at for r in found} == {run_of(scan_id).received_at}


async def test_a_judgment_after_a_verdict_write_starts_from_the_verdict(
    world: World, db_factory: Any
) -> None:
    """The other order: a verdict written on a pull request's rows, committed
    while the success waited, is the status the first baseline sighting
    opens with."""
    from services import sca_verdict
    from tests._helpers import make_user

    async with db_factory() as s:
        analyst = (await make_user(s)).id
    world.cut_over("sca")
    report = load(NPM)
    world.run("source", report, ref="feature/x")
    scan_id = world.scan("source", ref="main")
    world.components(scan_id, report)
    world.save(scan_id, report, "source")
    ids = list(
        world.s.execute(
            select(VulnerabilityFinding.id).where(VulnerabilityFinding.scan_id == scan_id)
        ).scalars()
    )
    errors: list[BaseException] = []
    async with db_factory() as session:
        await sca_verdict.write_verdicts(
            session,
            project_id=world.project.id,
            check_type="sca",
            snapshot_ids=ids,
            change=sca_verdict.VerdictChange(target="analyzing", analyst_id=analyst),
        )

        def succeed() -> None:
            try:
                with sync_session_scope() as other:
                    scan = other.get(Scan, scan_id)
                    assert scan is not None and pipeline.claim_success(other, scan)
                    other.commit()
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        worker = threading.Thread(target=succeed)
        worker.start()
        await asyncio.sleep(0.5)
        await session.commit()
    worker.join(timeout=30)
    assert not worker.is_alive() and errors == []
    found = everything(findings(world.project.id))
    assert {(r.status, r.verdict_status) for r in found} == {("analyzing", "analyzing")}


def test_the_save_step_runs_again_while_a_cut_over_pair_is_busy(
    world: World, short_lock: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    attempts: list[int] = []
    holder = Holder(world.project.id, "sca").__enter__()

    def save() -> int:
        attempts.append(1)
        with sync_session_scope() as session:
            persisted = persist_trivy_findings(session, scan_uuid=scan_id, trivy_report=report)
            session.commit()
        return persisted

    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        holder.release()

    monkeypatch.setattr("tasks._scan_pipeline.time.sleep", sleep)
    try:
        assert pipeline.run_save_step(scan_id, save) == 34
    finally:
        holder.release()
    assert len(attempts) == 2 and waits == [pipeline.SAVE_STEP_BACKOFF_SECONDS[0]]
    with sync_session_scope() as session:
        rows = (
            session.execute(
                select(VulnerabilityFinding.security_finding_id).where(
                    VulnerabilityFinding.scan_id == scan_id
                )
            )
            .scalars()
            .all()
        )
    assert len(rows) == 34 and all(r is not None for r in rows)


def test_the_save_step_defers_after_its_attempts(monkeypatch: pytest.MonkeyPatch) -> None:
    scan_id = uuid.uuid4()
    waits: list[float] = []
    monkeypatch.setattr("tasks._scan_pipeline.time.sleep", waits.append)
    attempts: list[int] = []

    def busy() -> None:
        attempts.append(1)
        raise ScanIdentityLinkBusy(scan_id, uuid.uuid4(), "sca")

    with pytest.raises(pipeline.ScanSaveDeferred):
        pipeline.run_save_step(scan_id, busy)
    assert len(attempts) == pipeline.SAVE_STEP_ATTEMPTS == 3
    assert waits == list(pipeline.SAVE_STEP_BACKOFF_SECONDS) and sum(waits) <= 20


class _Retried(Exception):
    pass


def _task_cases() -> list[tuple[str, str, str]]:
    return [
        ("tasks.scan_source", "scan_source_task", "source"),
        ("tasks.ingest_sbom", "ingest_sbom_task", "sbom"),
        ("tasks.scan_container", "scan_container_task", "container"),
    ]


@pytest.mark.parametrize(("module", "name", "kind"), _task_cases())
@pytest.mark.parametrize("retries", [0, pipeline.SAVE_RETRY_MAX_RETRIES])
def test_a_deferred_save_retries_the_task_instead_of_failing_the_scan(
    world: World, monkeypatch: pytest.MonkeyPatch, module: str, name: str, kind: str, retries: int
) -> None:
    """The real task body: its save step deferred, Celery runs it again later
    and the scan stays running; out of retries, the scan fails."""
    import importlib

    mod = importlib.import_module(module)
    task = getattr(mod, name)
    scan_id = world.scan(kind, image="alpine:3.19" if kind == "container" else None)

    def deferred(**_: Any) -> None:
        raise pipeline.ScanSaveDeferred(scan_id)

    asked: list[dict[str, Any]] = []

    def retry(**kwargs: Any) -> Exception:
        asked.append(kwargs)
        return _Retried()

    monkeypatch.setattr(mod, "_run_pipeline", deferred)
    monkeypatch.setattr(task, "retry", retry)
    task.push_request(id=str(uuid.uuid4()), retries=retries)
    try:
        if retries == 0:
            with pytest.raises(_Retried):
                task.__wrapped__(str(scan_id))
        else:
            task.__wrapped__(str(scan_id))
    finally:
        task.pop_request()
    with sync_session_scope() as session:
        status = session.execute(select(Scan.status).where(Scan.id == scan_id)).scalar_one()
    if retries == 0:
        assert status == "running"
        assert [a["countdown"] for a in asked] == [pipeline.SAVE_RETRY_COUNTDOWN_SECONDS]
        assert isinstance(asked[0]["exc"], pipeline.ScanSaveDeferred)
    else:
        assert status == "failed" and asked == []


def test_a_failing_judgment_leaves_the_success_standing(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.cut_over("sca")
    calls: list[uuid.UUID] = []

    def broken(session: Session, scan_uuid: uuid.UUID) -> Any:
        calls.append(scan_uuid)
        session.execute(sa.text("UPDATE security_findings SET status = 'new'"))
        raise RuntimeError("boom")

    monkeypatch.setattr(portal, "judge_scan", broken)
    scan_id = world.run("source", load(NPM))
    # The save asks too (and finds the scan still running); the success fails.
    assert calls == [scan_id, scan_id]
    with sync_session_scope() as session:
        assert session.get(Scan, scan_id).status == "succeeded"  # type: ignore[union-attr]
    # The savepoint took the partial write with it.
    assert {r.status for r in everything(findings(world.project.id))} == {None}


def test_a_judgment_failing_after_the_run_was_marked_leaves_no_stale_row(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The savepoint undoes the run's unit; the session's loaded row forgets
    it too (review note N5)."""
    world.cut_over("sca")

    def broken(*_: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(portal, "_prior_runs", broken)
    scan_id = world.run("source", load(NPM))
    loaded = world.s.execute(
        select(SecurityCheckRun).where(SecurityCheckRun.scan_id == scan_id)
    ).scalar_one()
    assert loaded.tool_family is None
    assert run_of(scan_id).tool_family is None


def test_mark_succeeded_judges_and_commits(world: World) -> None:
    """The task's own success writer, its own session and commit."""
    world.cut_over("sca")
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.save(scan_id, report, "source")
    pipeline.mark_succeeded(scan_id)
    assert {r.status for r in everything(findings(world.project.id))} == {"new"}


# ---------------------------------------------------------------------------
# Statements
# ---------------------------------------------------------------------------


@pytest.fixture
def statements(world: World) -> Iterator[list[str]]:
    seen: list[str] = []
    engine = world.s.get_bind()

    def record(_conn: Any, _cursor: Any, statement: str, *_: Any) -> None:
        seen.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", record)


def _judgment_statements(world: World, scan_id: uuid.UUID, seen: list[str]) -> int:
    acquire_judgment_lock(world.s, world.project.id, "sca")
    seen.clear()
    outcome = portal.judge_scan(world.s, scan_id)
    count = len(seen)
    world.s.rollback()
    assert outcome.status == "judged" and outcome.transitions > 0
    return count


def test_the_judgment_spends_the_same_statements_for_few_rows_and_many(
    world: World, statements: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from tasks import _scan_pipeline

    # Record the runs without judging, then judge each scan the same way.
    monkeypatch.setattr(_scan_pipeline, "judge_scan_safely", lambda *_a, **_k: None)
    world.cut_over("sca")
    small, large = load(CENTOS), load(NPM)
    few = world.run("sbom", small, document={"format": "cyclonedx", "subject_key": "name:a"})
    many = world.run("source", large)
    assert _judgment_statements(world, few, statements) == _judgment_statements(
        world, many, statements
    )


# ---------------------------------------------------------------------------
# The finding episode record (stage 5, unit 5-01a)
# ---------------------------------------------------------------------------


def _episodes(finding_ids: list[uuid.UUID]) -> list[Any]:
    from models.security_finding_episode import SecurityFindingEpisode as E

    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(E).where(E.finding_id.in_(finding_ids)).order_by(E.finding_id, E.episode_no)
            ).scalars()
        )
        session.expunge_all()
    return rows


def test_the_portal_judgment_records_episodes(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The portal's own scans write the record through the same function:
    removal by upgrade closes, the downgrade opens a second episode."""
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    world.cut_over("sca")
    report = load(NPM)
    first = world.run("source", report, ref="main")
    second = world.run("source", without(report, "lodash"), ref="main")
    third = world.run("source", report, ref="main")

    lodash = of(findings(world.project.id), "lodash")
    rows = _episodes([r.id for r in lodash])
    assert len(rows) == 2 * len(lodash)
    for finding in lodash:
        one, two = [r for r in rows if r.finding_id == finding.id]
        assert (one.open_cause, one.measured_from) == ("first_detected", run_of(first).received_at)
        assert (one.close_kind, one.resolved_at) == ("fixed_by_scan", run_of(second).received_at)
        assert (two.open_cause, two.opened_at) == ("recurred", run_of(third).received_at)
        assert not one.opened_by_rematch and not two.opened_by_rematch


def test_what_a_rematch_finds_is_marked(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    world.cut_over("sca")
    report = load(NPM)
    added = entries(report)[0][1]["VulnerabilityID"]
    scan_id = world.run("source", without_ids(report, added))
    before = {r.id for r in everything(findings(world.project.id))}

    world.save(scan_id, report, "source")  # the rematch: a new advisory matches
    new = [r for r in everything(findings(world.project.id)) if r.id not in before]
    assert new
    rows = _episodes([r.id for r in new])
    assert {(r.open_cause, r.opened_by_rematch) for r in rows} == {("first_detected", True)}
    old = _episodes(sorted(before))
    assert {r.opened_by_rematch for r in old} == {False}

    # The rematch that withdraws it again closes it as the scan's.
    world.save(scan_id, without_ids(report, added), "source")
    rows = _episodes([r.id for r in new])
    assert {(r.close_kind, r.resolution_context) for r in rows} == {
        ("fixed_by_scan", "advisory_withdrawn")
    }


async def test_a_persons_package_fixed_the_portal_still_shows_is_a_reversal(
    world: World, db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review decision A on a package gate: a person's ``fixed`` verdict that
    the next main line scan still shows reopens the finding (the portal
    clears the verdict), and the record takes the fix back."""
    from services import sca_verdict
    from tests._helpers import make_user

    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    async with db_factory() as s:
        analyst = (await make_user(s)).id
    world.cut_over("sca")
    report = load(NPM)
    first = await asyncio.to_thread(world.run, "source", report, ref="main")
    minimist = of(findings(world.project.id), "minimist")
    snapshot_ids = list(
        world.s.execute(
            select(VulnerabilityFinding.id).where(
                VulnerabilityFinding.scan_id == first,
                VulnerabilityFinding.security_finding_id.in_([r.id for r in minimist]),
            )
        ).scalars()
    )
    world.s.commit()
    assert snapshot_ids
    for target in ("analyzing", "fixed"):
        async with db_factory() as session:
            await sca_verdict.write_verdicts(
                session,
                project_id=world.project.id,
                check_type="sca",
                snapshot_ids=snapshot_ids,
                change=sca_verdict.VerdictChange(target=target, analyst_id=analyst),
            )
            await session.commit()
    rows = _episodes([r.id for r in minimist])
    assert {r.close_kind for r in rows} == {"fixed_by_person"}

    await asyncio.to_thread(world.run, "source", report, ref="main")
    assert {r.status for r in of(findings(world.project.id), "minimist")} == {"new"}
    rows = _episodes([r.id for r in minimist])
    for finding in minimist:
        one, two = [r for r in rows if r.finding_id == finding.id]
        assert one.reversed_at is not None and one.reversed_at == two.opened_at
        assert two.opened_at >= one.resolved_at
        assert (two.open_cause, two.measured_from) == (
            "reversed_by_person",
            run_of(first).received_at,
        )
