# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""VEX import writes the SCA verdict through the accessor (unit 2b-08b).

Snapshot rows come from recorded Trivy output persisted through the real save
paths, which link every row to its identity row (unit 2b-02). The documents
are recorded too (``tests/fixtures/vex/README.md``): two OpenVEX documents
written by vexctl 0.3.0 and Trivy 0.76.1's CycloneDX output. The cutover is a
timestamp on the pair's judgment state, set here directly as unit 2b-10a
will set it.

* A pair not cut over: the snapshot rows take the verdict as before, the
  identity rows stay empty, an archived project still imports.
* A cut-over pair: the identity rows take the person's verdict
  (``verdict_status`` and the analysis columns), the snapshot rows do not
  change, the lifecycle moves only on a tracked row that is not
  automatically resolved, and an archived project refuses (409).
* Both: the same response for the same document, one explicit audit row per
  hop that names the document and its author, the judgment lock (503 with
  ``Retry-After`` when it is held), the per-person limit (429), and no row of
  another project touched by a statement naming its packages.
"""

from __future__ import annotations

import copy
import json
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, func, select
from sqlalchemy.orm import Session
from structlog.testing import capture_logs

from core.db import sync_session_scope
from core.security import create_access_token
from models import (
    AuditLog,
    ComponentVersion,
    Membership,
    Organization,
    Project,
    Scan,
    ScanComponent,
    SecurityCheckJudgmentState,
    SecurityFinding,
    Team,
    User,
    Vulnerability,
    VulnerabilityFinding,
)
from services.security_check_ingest_service import acquire_judgment_lock
from services.vulnerability_matching import (
    _build_purl,
    _purl_from_identifier,
    persist_trivy_findings,
)
from tasks.scan_container import (
    _get_or_create_component,
    _get_or_create_component_version,
    _persist_trivy_report,
)
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

VF = VulnerabilityFinding
F = SecurityFinding

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
NPM = "npm-lockfile-source-report.json"
ROCKY = "rocky-9-image-report.json"
NPM_OPENVEX = "vexctl-0.3.0_npm-lockfile.openvex.json"
ROCKY_OPENVEX = "vexctl-0.3.0_rocky-9.openvex.json"
TRIVY_CDX = "trivy-0.76.1_npm-lockfile.cdx.json"
NPM_AUTHOR = "Product Security <psirt@example.com>"
NPM_DOC_ID = (
    "https://openvex.dev/docs/public/"
    "vex-3c0114c787e930f47478ff58ff9d668edcdb1c06c654409c77f58ecac2faec17"
)

Key = tuple[str, str]  # (CVE id, purl_with_version)

#: What the recorded npm document asks of the npm scan's findings, and the
#: path the importer walks from ``new``.
NPM_MOVES: dict[Key, tuple[str, ...]] = {
    ("CVE-2021-3749", "pkg:npm/axios@0.21.0"): ("analyzing", "not_affected"),
    ("CVE-2020-8203", "pkg:npm/lodash@4.17.15"): ("analyzing", "exploitable"),
    ("CVE-2020-7598", "pkg:npm/minimist@1.2.0"): ("analyzing", "fixed"),
    ("CVE-2020-28168", "pkg:npm/axios@0.21.0"): ("analyzing",),
}
#: The response every project with the recorded npm scan gets for the npm
#: document, whatever the pair's state.
NPM_SUMMARY: dict[str, Any] = {
    "format": "openvex",
    "matched": 4,
    "applied": 4,
    "skipped": 3,
    "errors": [
        {
            "vulnerability": "CVE-2024-12797",
            "product": "pkg:rpm/rocky/openssl@3.0.7-24.el9",
            "reason": "unknown_vulnerability",
            "detail": "CVE-2024-12797 has no finding in the latest scan",
        },
        {
            "vulnerability": "CVE-2021-23337",
            "product": "pkg:npm/lodash@4.17.15?vcs_url=x",
            "reason": "unknown_component",
            "detail": "CVE-2021-23337 has no finding on pkg:npm/lodash@4.17.15?vcs_url=x "
            "in the latest scan",
        },
        {
            "vulnerability": "CVE-2020-28500",
            "product": "pkg:npm/%2F..%2Flodash@@4.17.15",
            "reason": "unknown_component",
            "detail": "CVE-2020-28500 has no finding on pkg:npm/%2F..%2Flodash@@4.17.15 "
            "in the latest scan",
        },
    ],
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def load(name: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads((FIXTURES / "trivy" / name).read_text(encoding="utf-8"))
    return report


def document(name: str) -> bytes:
    return (FIXTURES / "vex" / name).read_bytes()


# ---------------------------------------------------------------------------
# World
# ---------------------------------------------------------------------------


class World:
    def __init__(self, session: Session) -> None:
        self.s = session
        suffix = uuid.uuid4().hex[:10]
        self.org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        session.add(self.org)
        session.flush()
        self.team = self.new_team()
        self.admin = self.member(self.team, "group_admin")

    def new_team(self) -> Team:
        suffix = uuid.uuid4().hex[:10]
        team = Team(organization_id=self.org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        self.s.add(team)
        self.s.commit()
        return team

    def member(self, team: Team, role: str) -> User:
        suffix = uuid.uuid4().hex[:10]
        user = User(email=f"u-{suffix}@example.com", hashed_password="x", full_name="U")
        self.s.add(user)
        self.s.flush()
        self.s.add(Membership(user_id=user.id, team_id=team.id, role=role))
        self.s.commit()
        return user

    def project(self, team: Team | None = None) -> Project:
        suffix = uuid.uuid4().hex[:10]
        project = Project(
            team_id=(team or self.team).id,
            name=f"P {suffix}",
            slug=f"p-{suffix}",
            visibility="team",
        )
        self.s.add(project)
        self.s.commit()
        return project

    def scan(self, project: Project, report: dict[str, Any], kind: str) -> uuid.UUID:
        """A succeeded scan of ``kind`` holding ``report``, saved through the
        real path of its kind, made the project's latest."""
        scan = Scan(
            project_id=project.id,
            kind=kind,
            status="succeeded",
            progress_percent=100,
            ref="main",
            scan_metadata={},
        )
        self.s.add(scan)
        self.s.commit()
        self.persist(scan.id, report, kind)
        self.s.execute(
            sa.update(Project).where(Project.id == project.id).values(latest_scan_id=scan.id)
        )
        self.s.commit()
        return scan.id

    def persist(self, scan_id: uuid.UUID, report: dict[str, Any], kind: str) -> None:
        """Save (or rematch) the report on the scan through its kind's path."""
        if kind == "container":
            _persist_trivy_report(self.s, scan_uuid=scan_id, report=report)
        else:
            self._components(scan_id, report)
            persist_trivy_findings(self.s, scan_uuid=scan_id, trivy_report=report)
        self.s.commit()

    def _components(self, scan_id: uuid.UUID, report: dict[str, Any]) -> None:
        known = set(
            self.s.execute(
                select(ScanComponent.component_version_id).where(ScanComponent.scan_id == scan_id)
            ).scalars()
        )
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
                if cv.id not in known:
                    known.add(cv.id)
                    self.s.add(
                        ScanComponent(
                            scan_id=scan_id, component_version_id=cv.id, dependency_path=purl
                        )
                    )
        self.s.commit()

    def rows(self, scan_id: uuid.UUID) -> dict[Key, Any]:
        """Each snapshot row of the scan with its verdict columns and link."""
        self.s.expire_all()
        found = self.s.execute(
            select(
                Vulnerability.external_id,
                ComponentVersion.purl_with_version,
                VF.id,
                VF.status,
                VF.analysis_state,
                VF.analysis_source,
                VF.analysis_justification,
                VF.vex_origin,
                VF.analyst_user_id,
                VF.security_finding_id,
            )
            .join(Vulnerability, Vulnerability.id == VF.vulnerability_id)
            .join(ComponentVersion, ComponentVersion.id == VF.component_version_id)
            .where(VF.scan_id == scan_id)
        ).all()
        return {(r.external_id, r.purl_with_version): r for r in found}

    def findings(self, project: Project) -> dict[uuid.UUID, Any]:
        self.s.expire_all()
        return {
            f.id: f for f in self.s.execute(select(F).where(F.project_id == project.id)).scalars()
        }

    def cut_over(self, project: Project, gate: str) -> None:
        table = SecurityCheckJudgmentState.__table__
        self.s.execute(
            sa.dialects.postgresql.insert(table)
            .values(project_id=project.id, check_type=gate, sca_verdict_cutover_at=func.now())
            .on_conflict_do_update(
                index_elements=["project_id", "check_type"],
                set_={"sca_verdict_cutover_at": func.now()},
            )
        )
        self.s.commit()

    def set_finding(self, fid: uuid.UUID, **values: Any) -> None:
        self.s.execute(sa.update(F).where(F.id == fid).values(**values))
        self.s.commit()

    def set_snapshot(self, vid: uuid.UUID, **values: Any) -> None:
        self.s.execute(sa.update(VF).where(VF.id == vid).values(**values))
        self.s.commit()

    def archive(self, project: Project) -> None:
        self.s.execute(
            sa.update(Project)
            .where(Project.id == project.id)
            .values(archived_at=datetime.now(tz=UTC))
        )
        self.s.commit()

    def audit(self, table: str, ids: set[uuid.UUID]) -> list[Any]:
        """The accessor's audit rows on ``table`` for ``ids``, oldest first."""
        self.s.expire_all()
        return list(
            self.s.execute(
                select(AuditLog)
                .where(
                    AuditLog.target_table == table,
                    AuditLog.target_id.in_([str(i) for i in ids]),
                    AuditLog.diff["reason"].astext == "sca_verdict",
                )
                .order_by(AuditLog.created_at, AuditLog.id)
            ).scalars()
        )


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


async def post(client: AsyncClient, user: User, project: Project, raw: bytes) -> Any:
    return await client.post(
        f"/v1/projects/{project.id}/vex/import",
        headers=auth(user),
        files={"upload": ("vex.json", raw, "application/json")},
    )


def trails(audit: list[Any], column: str) -> dict[uuid.UUID, list[str]]:
    """The statuses each row's audit rows walked, in order. The rows of one
    import share one ``created_at`` (one transaction), so the order comes from
    the chain itself: each row's ``previous`` is the last one's new value."""
    by_target: dict[uuid.UUID, list[Any]] = {}
    for row in audit:
        by_target.setdefault(uuid.UUID(row.target_id), []).append(row)
    walked: dict[uuid.UUID, list[str]] = {}
    for target, rows in by_target.items():
        heads = {(r.diff["previous"].get(column) or "new"): r for r in rows}
        assert len(heads) == len(rows), "two audit rows start from one status"
        current, path = "new", []
        while current in heads:
            current = heads.pop(current).diff[column]
            path.append(current)
        assert not heads, f"audit rows not on one chain from new: {heads}"
        walked[target] = path
    return walked


def snapshot_state(rows: dict[Key, Any]) -> dict[Key, tuple[Any, ...]]:
    return {
        key: (r.status, r.analysis_state, r.analysis_source, r.vex_origin, r.analyst_user_id)
        for key, r in rows.items()
    }


def finding_state(findings: dict[uuid.UUID, Any]) -> dict[uuid.UUID, tuple[Any, ...]]:
    return {
        fid: (
            f.status,
            f.verdict_status,
            f.analysis_state,
            f.analysis_source,
            f.vex_origin,
            f.analyst_user_id,
            f.analysis_justification,
            f.resolved_at,
        )
        for fid, f in findings.items()
    }


# ---------------------------------------------------------------------------
# The recorded OpenVEX document on a recorded npm scan, in both pair states
# ---------------------------------------------------------------------------


async def test_before_the_cutover_the_snapshot_rows_take_the_verdict(
    world: World, client: AsyncClient
) -> None:
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    before_findings = finding_state(world.findings(project))
    before = world.rows(scan_id)

    response = await post(client, world.admin, project, document(NPM_OPENVEX))

    assert response.status_code == 200, response.text
    assert response.json() == NPM_SUMMARY
    # Read in a new transaction: the import committed.
    after = world.rows(scan_id)
    for key, row in after.items():
        if key not in NPM_MOVES:
            assert snapshot_state({key: row}) == snapshot_state({key: before[key]}), key
            continue
        target = NPM_MOVES[key][-1]
        assert (row.status, row.analysis_state, row.analysis_source) == (
            target,
            target,
            "vex_import",
        ), key
        assert row.analyst_user_id == world.admin.id
        assert row.vex_origin["author"] == NPM_AUTHOR
        assert row.vex_origin["id"] == NPM_DOC_ID
        assert row.vex_origin["format"] == "openvex"
    impact = after[("CVE-2021-3749", "pkg:npm/axios@0.21.0")].analysis_justification
    assert impact == "The proxy code path is never reached in this build."
    # The identity rows are not the truth before the cutover: untouched.
    assert finding_state(world.findings(project)) == before_findings

    # One audit row per hop on the snapshot rows, each naming the document.
    moved = {after[key].id: path for key, path in NPM_MOVES.items()}
    audit = world.audit(VF.__tablename__, set(moved))
    assert len(audit) == sum(len(path) for path in moved.values()) == 7
    for row in audit:
        assert row.diff["reason"] == "sca_verdict"
        assert row.diff["layer"] == "snapshot"
        assert row.diff["vex_origin"]["author"]["text"] == "Product Security <***>"
        assert row.diff["vex_origin"]["id"] == NPM_DOC_ID
        assert row.actor_user_id == world.admin.id
        assert row.group_id == world.team.id
    assert trails(audit, "status") == {fid: list(path) for fid, path in moved.items()}
    assert world.audit(F.__tablename__, set(before_findings)) == []


async def test_after_the_cutover_the_identity_rows_take_the_verdict(
    world: World, client: AsyncClient
) -> None:
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    world.cut_over(project, "sca")
    rows = world.rows(scan_id)
    # One finding the lifecycle tracks (status 'new'), one it resolved by
    # itself (status 'fixed' without a person's 'fixed'); the rest are
    # observed only (no status).
    tracked = rows[("CVE-2020-8203", "pkg:npm/lodash@4.17.15")].security_finding_id
    resolved = rows[("CVE-2021-3749", "pkg:npm/axios@0.21.0")].security_finding_id
    resolved_at = datetime(2026, 12, 1, tzinfo=UTC)
    world.set_finding(tracked, status="new")
    world.set_finding(
        resolved, status="fixed", resolved_at=resolved_at, resolution_context="general"
    )
    snapshots_before = snapshot_state(rows)
    findings_before = finding_state(world.findings(project))
    tokens_before = {fid: f.verdict_changed_at for fid, f in world.findings(project).items()}

    response = await post(client, world.admin, project, document(NPM_OPENVEX))

    assert response.status_code == 200, response.text
    assert response.json() == NPM_SUMMARY
    # The SCA ``If-Match`` token (unit 2b-10e) moves on the rows the import
    # changed, and only there.
    moved_ids = {rows[key].security_finding_id for key in NPM_MOVES}
    for fid, finding in world.findings(project).items():
        if fid in moved_ids:
            assert finding.verdict_changed_at > tokens_before[fid], fid
        else:
            assert finding.verdict_changed_at == tokens_before[fid], fid
    # The snapshot rows do not change on a cut-over pair.
    assert snapshot_state(world.rows(scan_id)) == snapshots_before
    findings = world.findings(project)
    moved = {rows[key].security_finding_id: path for key, path in NPM_MOVES.items()}
    for fid, finding in findings.items():
        if fid not in moved:
            assert finding_state({fid: finding}) == {fid: findings_before[fid]}
            continue
        target = moved[fid][-1]
        assert finding.verdict_status == target
        assert finding.analysis_state == target
        assert finding.analysis_source == "vex_import"
        assert finding.analyst_user_id == world.admin.id
        assert finding.vex_origin["author"] == NPM_AUTHOR
    # The lifecycle: written on the tracked row, kept on the resolved one,
    # absent on the observed ones.
    assert findings[tracked].status == "exploitable"
    assert (findings[resolved].status, findings[resolved].resolved_at) == ("fixed", resolved_at)
    assert findings[resolved].verdict_status == "not_affected"
    for fid in set(moved) - {tracked, resolved}:
        assert findings[fid].status is None

    audit = world.audit(F.__tablename__, set(moved))
    assert len(audit) == 7
    for row in audit:
        assert row.diff["reason"] == "sca_verdict"
        assert row.diff["layer"] == "finding"
        assert row.diff["vex_origin"]["author"]["text"] == "Product Security <***>"
        assert row.diff["vex_origin"]["id"] == NPM_DOC_ID
        assert row.diff["lifecycle_written"] is (uuid.UUID(row.target_id) == tracked)
    assert trails(audit, "verdict_status") == {fid: list(path) for fid, path in moved.items()}
    assert world.audit(VF.__tablename__, {r.id for r in rows.values()}) == []


@pytest.mark.parametrize("cut_over", [False, True])
async def test_a_statement_naming_another_project_s_package_touches_nothing_of_it(
    world: World, client: AsyncClient, cut_over: bool
) -> None:
    """The recorded document names a Rocky rpm that only another team's
    project holds, a malformed purl, and npm packages another team's project
    holds too (component versions are shared). None of their rows move."""
    other_team = world.new_team()
    other = world.project(other_team)
    other_npm = world.scan(other, load(NPM), "source")
    other_rocky = world.scan(other, load(ROCKY), "container")
    for gate in ("sca", "container"):
        world.cut_over(other, gate)
    project = world.project()
    world.scan(project, load(NPM), "source")
    if cut_over:
        world.cut_over(project, "sca")
    their_rows = {**world.rows(other_npm), **world.rows(other_rocky)}
    their_findings = finding_state(world.findings(other))

    response = await post(client, world.admin, project, document(NPM_OPENVEX))

    assert response.status_code == 200, response.text
    assert response.json() == NPM_SUMMARY
    after = {**world.rows(other_npm), **world.rows(other_rocky)}
    assert snapshot_state(after) == snapshot_state(their_rows)
    assert finding_state(world.findings(other)) == their_findings
    assert world.audit(VF.__tablename__, {r.id for r in their_rows.values()}) == []
    assert world.audit(F.__tablename__, set(their_findings)) == []


# ---------------------------------------------------------------------------
# A container scan and the recorded Rocky document
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut_over", [False, True])
async def test_the_rocky_document_on_a_container_scan(
    world: World, client: AsyncClient, cut_over: bool
) -> None:
    project = world.project()
    scan_id = world.scan(project, load(ROCKY), "container")
    if cut_over:
        world.cut_over(project, "container")
    rows = world.rows(scan_id)

    response = await post(client, world.admin, project, document(ROCKY_OPENVEX))

    assert response.status_code == 200, response.text
    body = response.json()
    # The stored purl (qualifiers dropped) matches; Trivy's own purl with its
    # qualifiers does not, and is reported as before.
    assert (body["matched"], body["applied"], body["skipped"]) == (3, 3, 1)
    assert body["errors"] == [
        {
            "vulnerability": "CVE-2024-12797",
            "product": "pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3"
            "&epoch=1",
            "reason": "unknown_component",
            "detail": "CVE-2024-12797 has no finding on pkg:rpm/rocky/openssl-libs@3.0.7-24.el9"
            "?arch=x86_64&distro=rocky-9.3&epoch=1 in the latest scan",
        }
    ]
    expected = {
        ("CVE-2024-12797", "pkg:rpm/rocky/openssl@3.0.7-24.el9"): "not_affected",
        ("CVE-2024-2961", "pkg:rpm/rocky/glibc@2.34-83.el9.7"): "exploitable",
        ("CVE-2024-2961", "pkg:rpm/rocky/glibc-common@2.34-83.el9.7"): "exploitable",
    }
    assert set(expected) <= set(rows)
    after = world.rows(scan_id)
    findings = world.findings(project)
    for key, target in expected.items():
        if cut_over:
            finding = findings[rows[key].security_finding_id]
            assert (finding.verdict_status, finding.vex_origin["author"]) == (
                target,
                "Platform Team",
            )
            assert after[key].status == "new"
        else:
            assert (after[key].status, after[key].vex_origin["author"]) == (
                target,
                "Platform Team",
            )
            assert findings[rows[key].security_finding_id].verdict_status is None


# ---------------------------------------------------------------------------
# CycloneDX: Trivy's output, and an exported document taken to another project
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut_over", [False, True])
async def test_trivy_cyclonedx_output_carries_no_analysis_and_writes_nothing(
    world: World, client: AsyncClient, cut_over: bool
) -> None:
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    if cut_over:
        world.cut_over(project, "sca")
    before = (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project)))

    response = await post(client, world.admin, project, document(TRIVY_CDX))

    assert response.status_code == 200, response.text
    body = response.json()
    entries = json.loads(document(TRIVY_CDX))["vulnerabilities"]
    assert body["format"] == "cyclonedx"
    assert (body["matched"], body["applied"], body["skipped"]) == (0, 0, len(entries))
    assert {e["reason"] for e in body["errors"]} == {"malformed_statement"}
    after = (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project)))
    assert after == before


@pytest.mark.parametrize("cut_over", [False, True])
async def test_an_exported_cyclonedx_vex_imports_into_another_project(
    world: World, client: AsyncClient, cut_over: bool
) -> None:
    """The portal's own CycloneDX VEX of a recorded scan, carried to a second
    project with the same packages: every decided verdict lands there, the
    author is the tool's name."""
    source = world.project()
    source_scan = world.scan(source, load(NPM), "source")
    source_rows = world.rows(source_scan)
    decided = {
        ("CVE-2021-3749", "pkg:npm/axios@0.21.0"): "not_affected",
        ("CVE-2020-8203", "pkg:npm/lodash@4.17.15"): "false_positive",
        ("CVE-2020-7598", "pkg:npm/minimist@1.2.0"): "exploitable",
    }
    for key, status in decided.items():
        world.set_snapshot(source_rows[key].id, status=status, analysis_state=status)
    exported = await client.get(
        f"/v1/projects/{source.id}/vex", params={"format": "cyclonedx"}, headers=auth(world.admin)
    )
    assert exported.status_code == 200, exported.text

    target = world.project()
    target_scan = world.scan(target, load(NPM), "source")
    if cut_over:
        world.cut_over(target, "sca")
    response = await post(client, world.admin, target, exported.content)

    assert response.status_code == 200, response.text
    body = response.json()
    rows = world.rows(target_scan)
    # Every finding of the export: the undecided ones as in triage, which
    # imports as ``analyzing``.
    assert (body["format"], body["matched"], body["applied"]) == (
        "cyclonedx",
        len(rows),
        len(rows),
    )
    findings = world.findings(target)
    for key, row in rows.items():
        status = decided.get(key, "analyzing")
        if cut_over:
            verdict = findings[row.security_finding_id]
            assert (verdict.verdict_status, verdict.vex_origin["format"]) == (status, "cyclonedx")
            assert verdict.vex_origin["author"] == "BomLens Portal"
            assert row.status == "new"
        else:
            assert (row.status, row.vex_origin["format"]) == (status, "cyclonedx")
            assert row.vex_origin["author"] == "BomLens Portal"
            assert findings[row.security_finding_id].verdict_status is None


# ---------------------------------------------------------------------------
# One verdict per identity, and statements that follow each other
# ---------------------------------------------------------------------------


def _openvex(statements: list[tuple[str, str, str]]) -> bytes:
    return json.dumps(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://vex.example.com/doc",
            "author": "Sequence author",
            "statements": [
                {"vulnerability": {"name": v}, "products": [{"@id": p}], "status": s}
                for v, p, s in statements
            ],
        }
    ).encode()


@pytest.mark.parametrize("cut_over", [False, True])
async def test_statements_on_one_finding_apply_in_document_order(
    world: World, client: AsyncClient, cut_over: bool
) -> None:
    """The second statement moves the finding from where the first left it,
    and a repeat is already at its target."""
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    if cut_over:
        world.cut_over(project, "sca")
    key = ("CVE-2021-3749", "pkg:npm/axios@0.21.0")
    raw = _openvex(
        [
            (key[0], key[1], "not_affected"),
            (key[0], key[1], "affected"),
            (key[0], key[1], "affected"),
        ]
    )

    response = await post(client, world.admin, project, raw)

    body = response.json()
    assert (body["matched"], body["applied"], body["skipped"]) == (3, 2, 1)
    assert [e["reason"] for e in body["errors"]] == ["already_at_target"]
    row = world.rows(scan_id)[key]
    if cut_over:
        subject = row.security_finding_id
        table, column = F.__tablename__, "verdict_status"
        assert world.findings(project)[subject].verdict_status == "exploitable"
    else:
        subject = row.id
        table, column = VF.__tablename__, "status"
        assert row.status == "exploitable"
    # The walk passes ``analyzing`` twice, so the steps are compared as a
    # multiset of moves rather than chained (the rows share one timestamp).
    steps = Counter(
        (a.diff["previous"].get(column) or "new", a.diff[column])
        for a in world.audit(table, {subject})
    )
    assert steps == Counter(
        [
            ("new", "analyzing"),
            ("analyzing", "not_affected"),
            ("not_affected", "analyzing"),
            ("analyzing", "exploitable"),
        ]
    )


async def test_two_snapshot_rows_of_one_identity_share_one_verdict(
    world: World, client: AsyncClient
) -> None:
    """On a cut-over pair the verdict is the identity's: a statement naming
    two packages whose rows link to one identity row moves it once, and the
    second product reads the first one's result."""
    project = world.project()
    scan_id = world.scan(project, load(ROCKY), "container")
    rows = world.rows(scan_id)
    glibc = rows[("CVE-2024-2961", "pkg:rpm/rocky/glibc@2.34-83.el9.7")]
    common = rows[("CVE-2024-2961", "pkg:rpm/rocky/glibc-common@2.34-83.el9.7")]
    # As if the two purls normalized to one identity.
    world.set_snapshot(common.id, security_finding_id=glibc.security_finding_id)
    world.cut_over(project, "container")
    raw = _openvex(
        [
            ("CVE-2024-2961", "pkg:rpm/rocky/glibc@2.34-83.el9.7", "fixed"),
            ("CVE-2024-2961", "pkg:rpm/rocky/glibc-common@2.34-83.el9.7", "fixed"),
        ]
    )

    response = await post(client, world.admin, project, raw)

    body = response.json()
    assert (body["matched"], body["applied"], body["skipped"]) == (2, 1, 1)
    assert [e["reason"] for e in body["errors"]] == ["already_at_target"]
    assert world.findings(project)[glibc.security_finding_id].verdict_status == "fixed"
    audit = world.audit(F.__tablename__, {glibc.security_finding_id})
    assert trails(audit, "verdict_status") == {glibc.security_finding_id: ["analyzing", "fixed"]}


# ---------------------------------------------------------------------------
# Lifecycle: import, rescan, rematch, re-import
# ---------------------------------------------------------------------------


def _without(report: dict[str, Any], name: str) -> dict[str, Any]:
    trimmed = copy.deepcopy(report)
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["PkgName"] != name
        ]
    return trimmed


@pytest.mark.parametrize("cut_over", [False, True])
async def test_import_rescan_rematch_reimport(
    world: World, client: AsyncClient, cut_over: bool
) -> None:
    """The imported verdicts hold across a rescan and a rematch, and the same
    document imported again changes nothing."""
    project = world.project()
    report = load(NPM)
    world.scan(project, report, "source")
    if cut_over:
        world.cut_over(project, "sca")
    first = await post(client, world.admin, project, document(NPM_OPENVEX))
    assert first.json() == NPM_SUMMARY

    rescan = world.scan(project, report, "source")
    # Rematch of the rescan without minimist: its row goes, the rest stay.
    world.persist(rescan, _without(report, "minimist"), "source")
    rows = world.rows(rescan)
    findings = world.findings(project)
    for key, path in NPM_MOVES.items():
        if key[1].startswith("pkg:npm/minimist@"):
            assert key not in rows
            continue
        verdict = (
            findings[rows[key].security_finding_id].verdict_status if cut_over else rows[key].status
        )
        assert verdict == path[-1], key
    audit_table = F.__tablename__ if cut_over else VF.__tablename__
    subjects = {r.security_finding_id if cut_over else r.id for r in rows.values()}
    audited = len(world.audit(audit_table, subjects))

    again = await post(client, world.admin, project, document(NPM_OPENVEX))

    body = again.json()
    # minimist's statement now finds nothing; the rest are at their target.
    assert (body["matched"], body["applied"]) == (3, 0)
    reasons = [e["reason"] for e in body["errors"]]
    assert reasons.count("already_at_target") == 3
    assert len(world.audit(audit_table, subjects)) == audited


# ---------------------------------------------------------------------------
# The 2a rules on the write: archived 409, lock 503, per-person 429
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("matches", [True, False])
async def test_an_archived_project_of_a_cut_over_pair_refuses(
    world: World, client: AsyncClient, matches: bool
) -> None:
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    world.cut_over(project, "sca")
    world.archive(project)
    before = (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project)))
    raw = (
        document(NPM_OPENVEX) if matches else _openvex([("CVE-0000-0001", "pkg:npm/x@1", "fixed")])
    )

    response = await post(client, world.admin, project, raw)

    assert response.status_code == 409, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    problem = response.json()
    assert problem["type"].endswith("security-check-project-archived")
    assert problem["instance"] == f"/v1/projects/{project.id}/vex/import"
    assert (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project))) == before


async def test_an_archived_project_of_a_pair_not_cut_over_imports_as_before(
    world: World, client: AsyncClient
) -> None:
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    world.archive(project)

    response = await post(client, world.admin, project, document(NPM_OPENVEX))

    assert response.status_code == 200, response.text
    assert response.json() == NPM_SUMMARY
    assert world.rows(scan_id)[("CVE-2020-7598", "pkg:npm/minimist@1.2.0")].status == "fixed"


class Holder:
    """Holds the pair's judgment lock on a connection of its own, as a scan
    save of the same pair does."""

    def __init__(self, project_id: uuid.UUID, gate: str) -> None:
        self.project_id, self.gate = project_id, gate

    def __enter__(self) -> Holder:
        self._scope = sync_session_scope()
        session = self._scope.__enter__()
        self.session = session
        acquire_judgment_lock(session, self.project_id, self.gate)
        return self

    def __exit__(self, *exc: object) -> None:
        self.session.rollback()
        self._scope.__exit__(None, None, None)


@pytest.fixture
def short_api_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    from services import vex_import

    monkeypatch.setattr(vex_import, "security_finding_api_lock_timeout_seconds", lambda: 1)


@pytest.mark.parametrize("cut_over", [False, True])
async def test_a_held_judgment_lock_answers_503_with_retry_after(
    world: World, client: AsyncClient, short_api_lock: None, cut_over: bool
) -> None:
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    if cut_over:
        world.cut_over(project, "sca")
    before = (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project)))

    with Holder(project.id, "sca"):
        started = time.monotonic()
        response = await post(client, world.admin, project, document(NPM_OPENVEX))
        waited = time.monotonic() - started

    assert response.status_code == 503, response.text
    assert response.headers["Retry-After"] == "5"
    # The import's own lock answered, within its wait: the accessor's write
    # takes the same lock again with the API's ten seconds, and would answer
    # 503 too, but only after that.
    assert waited < 5, waited
    problem = response.json()
    assert problem["type"].endswith("security-finding-busy")
    assert "detail" in problem and "status" not in problem["detail"]
    assert (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project))) == before
    # Free again: the same request goes through.
    retried = await post(client, world.admin, project, document(NPM_OPENVEX))
    assert retried.json() == NPM_SUMMARY


async def test_imports_share_the_per_person_finding_write_limit(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "2/minute")
    project = world.project()
    world.scan(project, load(NPM), "source")
    other_admin = world.member(world.team, "group_admin")
    raw = _openvex([("CVE-0000-0001", "pkg:npm/x@1", "fixed")])

    codes = [(await post(client, world.admin, project, raw)).status_code for _ in range(3)]
    other = await post(client, other_admin, project, raw)

    assert codes == [200, 200, 429]
    assert other.status_code == 200


async def test_a_project_moved_while_the_import_waited_is_not_found(
    world: World, db_factory: Any
) -> None:
    """The import holds the project it authorized; if the project moved to
    another group meanwhile, the import refuses before writing (404)."""
    from core.security import CurrentUser
    from services.security_check_project_errors import ProjectNotVisible
    from services.vex_import import import_vex

    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    before = snapshot_state(world.rows(scan_id))
    actor = CurrentUser(
        id=world.admin.id,
        email="a@example.com",
        role="group_admin",
        team_ids=[world.team.id],
        team_roles={world.team.id: "group_admin"},
        is_active=True,
        is_superuser=False,
    )
    async with db_factory() as session:
        loaded = await session.get(Project, project.id)
        assert loaded is not None
        elsewhere = world.new_team()
        world.s.execute(
            sa.update(Project).where(Project.id == project.id).values(group_id=elsewhere.id)
        )
        world.s.commit()
        with pytest.raises(ProjectNotVisible):
            await import_vex(session, project=loaded, raw=document(NPM_OPENVEX), actor=actor)
    assert snapshot_state(world.rows(scan_id)) == before


async def test_an_unlinked_row_of_a_cut_over_pair_refuses_the_whole_import(
    world: World, db_factory: Any
) -> None:
    """The cutover links every row of a cut-over pair; a row that is not is a
    broken invariant, and the import writes nothing rather than the snapshot."""
    from core.security import CurrentUser
    from services.sca_verdict import VerdictUnlinked
    from services.vex_import import import_vex

    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    world.cut_over(project, "sca")
    rows = world.rows(scan_id)
    world.set_snapshot(
        rows[("CVE-2020-7598", "pkg:npm/minimist@1.2.0")].id, security_finding_id=None
    )
    before = (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project)))
    actor = CurrentUser(
        id=world.admin.id,
        email="a@example.com",
        role="group_admin",
        team_ids=[world.team.id],
        team_roles={world.team.id: "group_admin"},
        is_active=True,
        is_superuser=False,
    )
    async with db_factory() as session:
        loaded = await session.get(Project, project.id)
        assert loaded is not None
        with pytest.raises(VerdictUnlinked):
            await import_vex(session, project=loaded, raw=document(NPM_OPENVEX), actor=actor)
        await session.rollback()
    assert (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project))) == before


async def test_the_match_index_reads_only_the_project_s_own_scan(
    world: World, db_factory: Any
) -> None:
    """The router authorized the project and the scan is its latest, so the
    index's own project condition is a second layer the API cannot reach on
    its own: asked for another project's scan, it finds nothing."""
    from services.vex_import import _known_cve_ids, _load_findings_index

    mine = world.project()
    my_scan = world.scan(mine, load(NPM), "source")
    theirs = world.project(world.new_team())
    their_scan = world.scan(theirs, load(NPM), "source")
    async with db_factory() as session:
        own = await _load_findings_index(session, project_id=mine.id, scan_id=my_scan)
        crossed = await _load_findings_index(session, project_id=mine.id, scan_id=their_scan)
        cves = await _known_cve_ids(session, project_id=mine.id, scan_id=their_scan)
    assert len(own) == len(world.rows(my_scan))
    assert crossed == {}
    assert cves == set()


async def test_the_verdict_read_refuses_an_unlinked_row_of_a_cut_over_pair(
    world: World, db_factory: Any
) -> None:
    """The plan's own check, apart from the accessor's write (which refuses
    the same row again): an unlinked row of a cut-over pair has no verdict to
    plan from, and two of them must not share one."""
    from services.sca_verdict import VerdictUnlinked
    from services.vex_import import _current_verdicts

    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    rows = world.rows(scan_id)
    unlinked = rows[("CVE-2020-7598", "pkg:npm/minimist@1.2.0")].id
    linked = rows[("CVE-2020-8203", "pkg:npm/lodash@4.17.15")]
    world.set_snapshot(unlinked, security_finding_id=None)
    async with db_factory() as session:
        # Before the cutover the row is its own subject.
        before = await _current_verdicts(session, [unlinked, linked.id])
        assert before[unlinked].subject == unlinked
        assert before[linked.id].subject == linked.id
    world.cut_over(project, "sca")
    async with db_factory() as session:
        after = await _current_verdicts(session, [linked.id])
        assert after[linked.id].subject == linked.security_finding_id
        assert after[linked.id].status == "new"
        with capture_logs() as logs, pytest.raises(VerdictUnlinked):
            await _current_verdicts(session, [unlinked, linked.id])
    assert [(e["event"], e["log_level"], e["snapshot_id"]) for e in logs] == [
        ("vex_import.unlinked_snapshot_row", "error", str(unlinked))
    ]


# ---------------------------------------------------------------------------
# Security review of 2b-08b: lock budget, row locks, audit PII, IN lists
# ---------------------------------------------------------------------------


class Clock:
    """A monotonic clock that jumps past any budget after ``ticks`` reads."""

    def __init__(self, ticks: int) -> None:
        self.ticks = ticks
        self.reads = 0

    def __call__(self) -> float:
        self.reads += 1
        return 0.0 if self.reads <= self.ticks else 10_000.0


@pytest.mark.parametrize("cut_over", [False, True])
async def test_an_import_past_its_lock_budget_rolls_back_and_answers_503(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, cut_over: bool
) -> None:
    """The deadline is read once when the lock is taken and before each
    write; here the first write goes through and the second finds the budget
    spent. The first one is rolled back with it."""
    from services import vex_import

    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    if cut_over:
        world.cut_over(project, "sca")
    rows = world.rows(scan_id)
    before = (snapshot_state(rows), finding_state(world.findings(project)))
    clock = Clock(ticks=2)
    monkeypatch.setattr(vex_import, "_clock", clock)

    response = await post(client, world.admin, project, document(NPM_OPENVEX))

    assert response.status_code == 503, response.text
    assert response.headers["Retry-After"] == "5"
    assert response.json()["type"].endswith("security-finding-busy")
    assert clock.reads == 3  # the deadline, the first write, the refused second
    assert (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project))) == before
    subjects = {r.id for r in rows.values()} | {r.security_finding_id for r in rows.values()}
    assert world.audit(VF.__tablename__, subjects) == []
    assert world.audit(F.__tablename__, subjects) == []


async def test_a_pair_not_cut_over_locks_the_matched_snapshot_rows(
    world: World, client: AsyncClient, short_api_lock: None
) -> None:
    """Until unit 2b-08a, the SCA triage API writes snapshot rows without the
    judgment lock. The import locks the rows it plans from, so such a write
    either waits for the import or the import waits for it (here: past its
    one-second wait, 503) instead of the plan going stale under it."""
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    rows = world.rows(scan_id)
    held = rows[("CVE-2020-7598", "pkg:npm/minimist@1.2.0")].id
    before = snapshot_state(rows)

    with sync_session_scope() as holder:
        holder.execute(select(VF.id).where(VF.id == held).with_for_update())
        started = time.monotonic()
        response = await post(client, world.admin, project, document(NPM_OPENVEX))
        waited = time.monotonic() - started
        holder.rollback()

    assert response.status_code == 503, response.text
    assert response.headers["Retry-After"] == "5"
    # The plan's own row lock answered, within the import's one-second wait:
    # the accessor's write locks the rows again, but only after the plan, and
    # with the API's ten seconds.
    assert waited < 5, waited
    assert snapshot_state(world.rows(scan_id)) == before


@pytest.mark.parametrize("cut_over", [False, True])
async def test_a_plan_that_went_stale_answers_409_and_keeps_nothing(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, cut_over: bool
) -> None:
    """If a verdict changes between the plan and the write anyway (a writer
    that takes no lock), the accessor refuses; the route answers a fixed 409
    and the import keeps nothing."""
    from services import vex_import

    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    if cut_over:
        world.cut_over(project, "sca")
    before = (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project)))
    real = vex_import._current_verdicts

    async def stale(*args: Any, **kwargs: Any) -> Any:
        verdicts = await real(*args, **kwargs)
        # The plan believes every finding is already being analyzed.
        return {k: vex_import._Verdict("analyzing", v.subject) for k, v in verdicts.items()}

    monkeypatch.setattr(vex_import, "_current_verdicts", stale)

    response = await post(client, world.admin, project, document(NPM_OPENVEX))

    assert response.status_code == 409, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    problem = response.json()
    assert problem["type"].endswith("vex-import-findings-changed")
    assert "analyzing" not in problem["detail"] and "new" not in problem["detail"].split()
    assert (snapshot_state(world.rows(scan_id)), finding_state(world.findings(project))) == before


@pytest.mark.parametrize("cut_over", [False, True])
async def test_no_audit_diff_of_an_import_carries_the_author_s_email(
    world: World, client: AsyncClient, cut_over: bool
) -> None:
    """The recorded vexctl document's author is ``Product Security
    <psirt@example.com>``. The finding keeps it as written; every audit row
    the import writes carries the address only as a hash."""
    import hashlib

    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    if cut_over:
        world.cut_over(project, "sca")
    rows = world.rows(scan_id)

    response = await post(client, world.admin, project, document(NPM_OPENVEX))

    assert response.status_code == 200, response.text
    subjects = {r.id for r in rows.values()} | {r.security_finding_id for r in rows.values()}
    audit = world.audit(VF.__tablename__, subjects) + world.audit(F.__tablename__, subjects)
    assert len(audit) == 7
    digest = hashlib.sha256(b"psirt@example.com").hexdigest()
    for row in audit:
        text = json.dumps(row.diff)
        assert "psirt@example.com" not in text
        assert "@example.com" not in text
        assert row.diff["vex_origin"]["author"] == {
            "text": "Product Security <***>",
            "emails": [{"sha256": digest}],
        }
    # The column keeps the author as the user imported it.
    key = ("CVE-2020-7598", "pkg:npm/minimist@1.2.0")
    if cut_over:
        kept = world.findings(project)[rows[key].security_finding_id].vex_origin
    else:
        kept = world.rows(scan_id)[key].vex_origin
    assert kept["author"] == NPM_AUTHOR


@pytest.mark.parametrize("cut_over", [False, True])
async def test_matched_rows_go_to_the_database_in_bounded_in_lists(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, cut_over: bool
) -> None:
    """asyncpg takes at most 32767 parameters per statement. With the chunk
    size lowered to two, an exported document whose 31 in-triage statements
    share one write still imports, and no write carries more than two rows."""
    from services import sca_verdict, vex_import

    monkeypatch.setattr(vex_import, "_IN_CHUNK", 2)
    sizes: list[int] = []
    real = sca_verdict.write_verdicts

    async def recorded(*args: Any, **kwargs: Any) -> Any:
        sizes.append(len(kwargs["snapshot_ids"]))
        return await real(*args, **kwargs)

    monkeypatch.setattr(vex_import, "write_verdicts", recorded)
    source = world.project()
    world.scan(source, load(NPM), "source")
    exported = await client.get(
        f"/v1/projects/{source.id}/vex", params={"format": "cyclonedx"}, headers=auth(world.admin)
    )
    target = world.project()
    target_scan = world.scan(target, load(NPM), "source")
    if cut_over:
        world.cut_over(target, "sca")

    response = await post(client, world.admin, target, exported.content)

    assert response.status_code == 200, response.text
    rows = world.rows(target_scan)
    assert response.json()["applied"] == len(rows)
    assert sizes and max(sizes) == 2
    assert sum(sizes) == len(rows)
    findings = world.findings(target)
    for row in rows.values():
        verdict = findings[row.security_finding_id].verdict_status if cut_over else row.status
        assert verdict == "analyzing"


async def test_the_verdict_read_and_row_lock_go_in_chunks(
    world: World, db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import vex_import

    monkeypatch.setattr(vex_import, "_IN_CHUNK", 2)
    project = world.project()
    scan_id = world.scan(project, load(NPM), "source")
    ids = [r.id for r in world.rows(scan_id).values()][:5]
    statements: list[str] = []

    def record(conn: Any, cursor: Any, statement: str, *_: Any) -> None:
        statements.append(statement)

    async with db_factory() as session:
        engine = session.bind
        event.listen(engine.sync_engine, "before_cursor_execute", record)
        try:
            verdicts = await vex_import._current_verdicts(session, ids, lock_snapshots=True)
        finally:
            event.remove(engine.sync_engine, "before_cursor_execute", record)
        await session.rollback()
    assert set(verdicts) == set(ids)
    assert sum("FOR UPDATE" in s for s in statements) == 3
    assert sum("vex_import_verdict" in s for s in statements) == 3
