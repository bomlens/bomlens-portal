# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A project whose SCA and container pairs are fed recorded Trivy output.

Shared by the database tests of the finding layer's package pairs: every
scan is a recorded Trivy output (``tests/fixtures/trivy/PROVENANCE.md``,
hardening rule 3), or one with packages taken out of it as an upgrade leaves
it, saved through the real persist path (which links its rows and, since
stage 2b-17, starts a new pair finalized) and succeeded through
``claim_success`` (live judgment). Until 0.31.0 these helpers lived beside the
cutover's first resolution tests, which went with the cutover.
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


def statuses(rows: list[SecurityFinding]) -> set[Any]:
    return {row.status for row in rows}
