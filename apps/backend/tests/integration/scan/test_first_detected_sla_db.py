"""
X1 SLA: the first detection across a rescan and a rematch (real Postgres).

Hardening rule #5 (lifecycle sequences): single-action tests cannot catch a
clock that resets across a sequence, so these tests drive the real-world
sequences end to end through the SAME chokepoint the pipelines use
(``services.vulnerability_matching.persist_trivy_findings``) and read the
clock the SCA deadline reads, the verdict view's ``first_detected_at``.

Since stage 2b-17 the clock is the finding's identity row's: the earliest
detection the cutover wrote (``first_detected_at``), else the identity row's
first sighting (``first_seen_at``), which every scan row of the finding links
to. Until 0.31.0 each scan row carried its own copy from scan to scan.

  1. Re-scan:   persist(scan1) then persist(scan2): scan2's rows read scan1's
     clock.
  2. Re-match:  persist then persist again on the same scan: the clock stays.

Hardening rule #3 (recorded fixtures): the Trivy report is the recorded
realistic-density fixture (lodash carries THREE CVEs; two ecosystems), not a
synthetic 1-CVE blob — ``tests/fixtures/sbom_ingest/realistic-trivy-sbom.json``,
the same document the ingest-pipeline integration replays.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from models import (
    Component,
    ComponentVersion,
    ScanComponent,
    SecurityFinding,
    VulnerabilityFinding,
)
from services.vulnerability_matching import persist_trivy_findings
from tests._db_required import migrate_to_head

BACKEND_ROOT = Path(__file__).resolve().parent.parent.parent.parent
FIXTURES = BACKEND_ROOT / "tests" / "fixtures" / "sbom_ingest"

pytestmark = pytest.mark.integration

# PURLs matching the recorded fixture's Results — the same mapping
# ``_build_purl`` derives from (Type, PkgName, InstalledVersion).
_FIXTURE_PURLS = (
    ("npm", "lodash", "4.17.19", "pkg:npm/lodash@4.17.19"),
    ("npm", "minimist", "1.2.5", "pkg:npm/minimist@1.2.5"),
    ("pypi", "jinja2", "2.11.2", "pkg:pypi/jinja2@2.11.2"),
)
# The recorded report carries 5 findings total: lodash×3 CVEs, minimist×1,
# jinja2×1 — realistic density (multiple CVEs on one package).
_EXPECTED_FINDINGS = 5


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _trivy_report() -> dict[str, object]:
    report: dict[str, object] = json.loads((FIXTURES / "realistic-trivy-sbom.json").read_text())
    return report


def _seed_project_with_scans(n_scans: int) -> tuple[uuid.UUID, list[uuid.UUID]]:
    """Seed org/team/project + ``n_scans`` succeeded scans (async helpers)."""
    import asyncio

    from sqlalchemy.ext.asyncio import (
        AsyncSession,
        async_sessionmaker,
        create_async_engine,
    )

    from core.config import database_url
    from tests._helpers import (
        make_organization,
        make_project,
        make_scan,
        make_team,
        make_user,
    )

    async def _build() -> tuple[uuid.UUID, list[uuid.UUID]]:
        engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
        factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
        async with factory() as s:
            org = await make_organization(s)
            team = await make_team(s, organization=org)
            user = await make_user(s)
            project = await make_project(s, team=team, git_url=None)
            scan_ids = []
            for _ in range(n_scans):
                scan = await make_scan(s, project=project, requested_by=user, status="succeeded")
                scan_ids.append(scan.id)
            project_id = project.id
        await engine.dispose()
        return project_id, scan_ids

    return asyncio.run(_build())


def _seed_fixture_component_versions(session: Session, scan_ids: list[uuid.UUID]) -> None:
    """Insert Component/ComponentVersion rows matching the fixture's PURLs and
    link each ``scan_id`` to them via ``ScanComponent``.

    ``persist_trivy_findings`` matches by ``purl_with_version`` AND scopes the
    lookup to the scan's ``ScanComponent`` set (so a qualifier-less PURL match
    can never bind a finding to another project's component). cdxgen owns the
    component graph in production and writes ScanComponent before matching; here
    we stand both up directly so the recorded Trivy report resolves. The re-scan
    SLA tests reuse the same versions across ``scan1``/``scan2``, so every scan
    that is expected to match must get its own ScanComponent link.
    """
    for package_type, name, version, purl_with_version in _FIXTURE_PURLS:
        purl = purl_with_version.rsplit("@", 1)[0]
        cv = session.execute(
            select(ComponentVersion).where(ComponentVersion.purl_with_version == purl_with_version)
        ).scalar_one_or_none()
        if cv is None:
            component = session.execute(
                select(Component).where(Component.purl == purl)
            ).scalar_one_or_none()
            if component is None:
                component = Component(purl=purl, package_type=package_type, name=name)
                session.add(component)
                session.flush()
            cv = ComponentVersion(
                component_id=component.id,
                version=version,
                purl_with_version=purl_with_version,
            )
            session.add(cv)
            session.flush()
        for scan_id in scan_ids:
            linked = session.execute(
                select(ScanComponent).where(
                    ScanComponent.scan_id == scan_id,
                    ScanComponent.component_version_id == cv.id,
                )
            ).scalar_one_or_none()
            if linked is None:
                session.add(ScanComponent(scan_id=scan_id, component_version_id=cv.id))
    session.commit()


def _findings(session: Session, scan_id: uuid.UUID) -> list[VulnerabilityFinding]:
    return list(
        session.execute(
            select(VulnerabilityFinding).where(VulnerabilityFinding.scan_id == scan_id)
        ).scalars()
    )


def _pair_map(
    rows: list[VulnerabilityFinding],
) -> dict[tuple[uuid.UUID, uuid.UUID], VulnerabilityFinding]:
    return {(f.component_version_id, f.vulnerability_id): f for f in rows}


def _clock(session: Session, scan_id: uuid.UUID) -> dict[tuple[uuid.UUID, uuid.UUID], datetime]:
    """The first detection each scan row reads through the verdict view."""
    from services.sca_verdict import verdict_view

    view = verdict_view("current")
    session.expire_all()
    return {
        (row[0], row[1]): row[2]
        for row in session.execute(
            select(
                VulnerabilityFinding.component_version_id,
                VulnerabilityFinding.vulnerability_id,
                view.c.first_detected_at,
            )
            .join(view, view.c.vulnerability_finding_id == VulnerabilityFinding.id)
            .where(VulnerabilityFinding.scan_id == scan_id)
        ).all()
    }


# ---------------------------------------------------------------------------
# Sequence 1: a rescan keeps the clock
# ---------------------------------------------------------------------------


def test_rescan_keeps_the_first_detection(sync_session: Session) -> None:
    project_id, (scan1, scan2) = _seed_project_with_scans(2)
    _seed_fixture_component_versions(sync_session, [scan1, scan2])
    backdated = datetime.now(UTC).replace(microsecond=0) - timedelta(days=30)

    inserted1 = persist_trivy_findings(sync_session, scan_uuid=scan1, trivy_report=_trivy_report())
    sync_session.commit()
    assert inserted1 == _EXPECTED_FINDINGS
    first = _clock(sync_session, scan1)
    assert len(first) == _EXPECTED_FINDINGS and all(v is not None for v in first.values())

    # The earliest detection the cutover wrote on the identity rows.
    identities = [f.security_finding_id for f in _findings(sync_session, scan1)]
    assert None not in identities
    sync_session.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id.in_(identities))
        .values(first_detected_at=backdated)
    )
    sync_session.commit()

    inserted2 = persist_trivy_findings(sync_session, scan_uuid=scan2, trivy_report=_trivy_report())
    sync_session.commit()
    assert inserted2 == _EXPECTED_FINDINGS
    second = _clock(sync_session, scan2)
    assert set(second) == set(first)
    assert set(second.values()) == {backdated}


def test_without_a_cutover_detection_the_first_sighting_holds(sync_session: Session) -> None:
    """A finding the link made (no cutover wrote its detection) reads its
    first sighting, not the newer scan row's creation."""
    project_id, (scan1, scan2) = _seed_project_with_scans(2)
    _seed_fixture_component_versions(sync_session, [scan1, scan2])
    persist_trivy_findings(sync_session, scan_uuid=scan1, trivy_report=_trivy_report())
    sync_session.commit()
    identities = [f.security_finding_id for f in _findings(sync_session, scan1)]
    sighted = datetime.now(UTC).replace(microsecond=0) - timedelta(days=12)
    sync_session.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id.in_(identities))
        .values(first_detected_at=None, first_seen_at=sighted)
    )
    sync_session.commit()

    persist_trivy_findings(sync_session, scan_uuid=scan2, trivy_report=_trivy_report())
    sync_session.commit()

    assert set(_clock(sync_session, scan2).values()) == {sighted}
    newer = {f.created_at for f in _findings(sync_session, scan2)}
    assert sighted not in newer


# ---------------------------------------------------------------------------
# Sequence 2: a rematch keeps the clock
# ---------------------------------------------------------------------------


def test_rematch_keeps_the_first_detection(sync_session: Session) -> None:
    project_id, (scan1,) = _seed_project_with_scans(1)
    _seed_fixture_component_versions(sync_session, [scan1])
    persist_trivy_findings(sync_session, scan_uuid=scan1, trivy_report=_trivy_report())
    sync_session.commit()
    before = _clock(sync_session, scan1)

    persist_trivy_findings(sync_session, scan_uuid=scan1, trivy_report=_trivy_report())
    sync_session.commit()

    assert _clock(sync_session, scan1) == before
