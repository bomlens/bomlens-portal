# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Which scan is a project's (or ref's) current result (unit 4-06, PR #851 re-review M).

Scan B (unpinned) succeeds on ``main``; a later scan then succeeds on the same
ref. When the later scan is a pin of an OLDER commit of the ref (its
``scanned_sha`` is not the ``ref_tip_sha`` it was checked against), every
reader of "the latest succeeded scan" still answers B: that scan is the
older commit's result, not the ref's. A later pin of the tip, or a later
unpinned scan (the only kind that exists while ``COMMIT_PINNED_SCANS_ENABLED``
is off, so the answer there is main's), is the current result.

The rule is one predicate, ``models.scan.current_result_candidate``. The
readers called here are the ones a direct call reaches; the last test pins
that every other current-state reader applies the same predicate.
"""

from __future__ import annotations

import ast
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.db import sync_session_scope
from models import Scan
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team

pytestmark = pytest.mark.integration

SHA_OLD = "a" * 40
SHA_TIP = "b" * 40
FINGERPRINT = "f" * 64
BACKEND = Path(__file__).resolve().parents[2]
T0 = datetime(2026, 12, 1, tzinfo=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        yield session
    await engine.dispose()


def _scan(project_id: uuid.UUID, at: datetime, **pin: str | None) -> Scan:
    return Scan(
        project_id=project_id,
        kind="source",
        status="succeeded",
        progress_percent=100,
        scan_metadata={"ref": "refs/heads/main"},
        ref="main",
        created_at=at,
        completed_at=at + timedelta(minutes=5),
        dependency_fingerprint=FINGERPRINT,
        **pin,
    )


#: The later scan, and whether it is the current result.
LATER = {
    "old-pin": (
        {
            "requested_sha": SHA_OLD,
            "scanned_sha": SHA_OLD,
            "sha_source": "pinned",
            "ref_tip_sha": SHA_TIP,
        },
        False,
    ),
    "tip-pin": (
        {
            "requested_sha": SHA_TIP,
            "scanned_sha": SHA_TIP,
            "sha_source": "pinned",
            "ref_tip_sha": SHA_TIP,
        },
        True,
    ),
    "unpinned": ({"scanned_sha": SHA_TIP, "sha_source": "ref_head"}, True),
}


async def _seed(session: AsyncSession, later: str) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """``(project_id, b_id, later_id)``: B at T0, the later scan an hour on."""
    org = await make_organization(session)
    team = await make_team(session, organization=org)
    project = await make_project(session, team=team)
    b = _scan(project.id, T0, scanned_sha=SHA_OLD, sha_source="ref_head")
    late = _scan(project.id, T0 + timedelta(hours=1), **LATER[later][0])
    session.add_all([b, late])
    await session.commit()
    return project.id, b.id, late.id


@pytest.mark.parametrize("later", list(LATER))
async def test_every_current_state_reader_skips_an_older_commits_pin(
    db_session: AsyncSession, later: str
) -> None:
    from models import Project, ScanArtifact
    from services.dashboard_service import _latest_succeeded_scan_ids
    from services.dashboard_trends_service import _anchor_scan_stmt, _window_scan_rows
    from services.project_governance_service import _recent_succeeded_scans
    from services.project_list_enrichment import _latest_succeeded_scan_id_map
    from services.sbom_signature import KIND_SIGNATURE, signed_scan_stmt
    from services.scan_resolution import latest_succeeded_scan_id, latest_succeeded_scan_select
    from services.security_check_self_scan import _latest_succeeded_scan_ids as self_scan_ids

    project_id, b_id, late_id = await _seed(db_session, later)
    current = LATER[later][1]
    expected = late_id if current else b_id

    # The policy gate with a ref and no scan id, overview, Components, VEX.
    assert await latest_succeeded_scan_id(db_session, project_id, ref="main") == expected
    assert await latest_succeeded_scan_id(db_session, project_id) == expected
    # Inventory, search.
    rows = await db_session.execute(latest_succeeded_scan_select(Project.id == project_id))
    assert [tuple(r) for r in rows] == [(project_id, expected)]
    # Project list risk badge, portfolio dashboard.
    assert await _latest_succeeded_scan_id_map(db_session, project_ids=[project_id]) == {
        project_id: expected
    }
    assert await _latest_succeeded_scan_ids(db_session, project_ids=[project_id]) == [expected]
    # SBOM signature, with both scans signed.
    db_session.add_all(
        ScanArtifact(scan_id=scan_id, kind=KIND_SIGNATURE, storage_path="unread")
        for scan_id in (b_id, late_id)
    )
    await db_session.commit()
    scan = (await db_session.execute(signed_scan_stmt(project_id))).scalar_one_or_none()
    assert scan is not None and scan.id == expected
    # Trends: the window's points and the anchor from before the window.
    window = await _window_scan_rows(
        db_session,
        project_ids=[project_id],
        start_ts=T0 - timedelta(days=1),
        end_ts=T0 + timedelta(days=1),
    )
    assert [r[0] for r in window] == ([b_id, late_id] if current else [b_id])
    anchor = await db_session.execute(
        _anchor_scan_stmt(project_ids=[project_id], start_ts=T0 + timedelta(days=1))
    )
    assert [r[0] for r in anchor] == [expected]
    # Governance trend points.
    points = await _recent_succeeded_scans(db_session, project_id=project_id)
    assert [p[0] for p in points] == ([b_id, late_id] if current else [b_id])

    with sync_session_scope() as session:
        assert expected in self_scan_ids(session)
        assert (b_id if current else late_id) not in self_scan_ids(session)


@pytest.mark.parametrize("later", list(LATER))
async def test_sbom_reuse_compares_with_the_current_result(
    db_session: AsyncSession, later: str
) -> None:
    """The SBOM a new scan of the ref may reuse is the current result's."""
    from tasks.scan_source import _find_reusable_prior_scan

    project_id, b_id, late_id = await _seed(db_session, later)
    reused = _find_reusable_prior_scan(
        project_id=project_id, ref="main", scan_uuid=uuid.uuid4(), fingerprint=FINGERPRINT
    )
    assert reused == (late_id if LATER[later][1] else b_id)


async def test_a_pin_without_a_recorded_tip_is_never_current(db_session: AsyncSession) -> None:
    """A pinned row whose tip was never written (a worker from before the
    column, say) is not a candidate: NULL never equals the scanned commit."""
    from services.scan_resolution import latest_succeeded_scan_id

    project_id, b_id, late_id = await _seed(db_session, "old-pin")
    late = await db_session.get(Scan, late_id)
    assert late is not None
    late.ref_tip_sha = None
    await db_session.commit()
    assert await latest_succeeded_scan_id(db_session, project_id, ref="main") == b_id


async def test_a_component_seen_only_in_an_older_commits_pin_still_opens(
    db_session: AsyncSession,
) -> None:
    """The component drawer reads "the latest scan that observed the
    component" (superseded scans included), not the current result, so a
    component only an older-commit pin saw still opens, as on main."""
    from models import Component, ComponentVersion, ScanComponent
    from services.project_detail_service import get_component_detail
    from tests._helpers import make_membership, make_user, principal_for, unique_suffix

    project_id, _b_id, pin_id = await _seed(db_session, "old-pin")
    purl = f"pkg:npm/old-pin-only-{unique_suffix()}"
    component = Component(purl=purl, package_type="npm", name=purl.rsplit("/", 1)[-1])
    db_session.add(component)
    await db_session.flush()
    cv = ComponentVersion(
        component_id=component.id, version="1.0.0", purl_with_version=f"{purl}@1.0.0"
    )
    db_session.add(cv)
    await db_session.flush()
    db_session.add(ScanComponent(scan_id=pin_id, component_version_id=cv.id))
    from models import Project

    project = await db_session.get(Project, project_id)
    assert project is not None
    user = await make_user(db_session)
    from models import Team

    team = await db_session.get(Team, project.team_id)
    assert team is not None
    await make_membership(db_session, user=user, team=team, role="developer")
    await db_session.commit()

    detail = await get_component_detail(
        db_session,
        component_version_id=cv.id,
        actor=principal_for(user, team_ids=[project.team_id]),
    )
    # Opened, anchored on the only project that saw it.
    assert (detail["id"], detail["project_id"]) == (cv.id, project_id)


async def _due_finding(session: AsyncSession, scan_id: uuid.UUID) -> None:
    """One open critical finding on *scan_id*, past its SLA date."""
    from models import Component, ComponentVersion, Vulnerability, VulnerabilityFinding
    from tests._helpers import unique_suffix

    suffix = unique_suffix()
    purl = f"pkg:npm/pin-sla-{suffix}"
    component = Component(purl=purl, package_type="npm", name=f"pin-sla-{suffix}")
    session.add(component)
    await session.flush()
    cv = ComponentVersion(
        component_id=component.id, version="1.0.0", purl_with_version=f"{purl}@1.0.0"
    )
    vuln = Vulnerability(
        external_id=f"CVE-2099-PIN-{suffix}", source="NVD", severity="critical", summary="x"
    )
    session.add_all([cv, vuln])
    await session.flush()
    finding = VulnerabilityFinding(
        scan_id=scan_id, component_version_id=cv.id, vulnerability_id=vuln.id
    )
    session.add(finding)
    await session.commit()
    finding_id = finding.id

    from tests._verdicts import give_verdict_sync

    with sync_session_scope() as sync:
        row = sync.get(VulnerabilityFinding, finding_id)
        give_verdict_sync(
            sync, row, status="new", first_detected_at=datetime.now(UTC) - timedelta(days=8)
        )


@pytest.mark.parametrize("later", ["old-pin", "tip-pin"])
async def test_the_sla_sweep_reads_the_current_result_not_an_older_pin(
    db_session: AsyncSession, later: str
) -> None:
    """A breach on a later pin of an older commit is not the project's state,
    so the sweep counts nothing for it; the same breach on a pin of the tip
    is counted."""
    from tasks.vuln_sla_sweep import _breached_counts

    project_id, _b_id, late_id = await _seed(db_session, later)
    await _due_finding(db_session, late_id)
    now = datetime.now(UTC)
    with sync_session_scope() as session:
        breached = _breached_counts(session, window_start=now - timedelta(days=2), now=now)
    if LATER[later][1]:
        assert breached[project_id][2] == {"critical": 1}
    else:
        assert project_id not in breached


@pytest.mark.parametrize("later", list(LATER))
async def test_rematch_picks_the_current_result_not_an_older_pin(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, later: str
) -> None:
    """The rematch beat enqueues live snapshots: B and a later tip pin or
    unpinned scan, never a later pin of an older commit."""
    from services import rematch_queue
    from tasks import vulnerability_rematch as rematch

    project_id, b_id, late_id = await _seed(db_session, later)
    offered: list[uuid.UUID] = []

    def _has_sbom(_kind: str, _project_id: uuid.UUID, scan_id: uuid.UUID) -> bool:
        offered.append(scan_id)
        return False  # counted ineligible; nothing is dispatched

    monkeypatch.setenv("VULN_REMATCH_BATCH_SIZE", "5000")
    monkeypatch.setattr(rematch_queue, "_has_stored_sbom", _has_sbom)
    summary = rematch.enqueue_due_rematches()
    if summary["checked"] >= rematch_queue.EXAMINE_LIMIT:
        pytest.skip("more due scans than one tick looks at; membership is not decidable")
    # B is the ref's live snapshot only until a later current result
    # supersedes it, and nothing here supersedes, so it is always offered.
    assert b_id in offered
    assert (late_id in offered) is LATER[later][1]


#: How many times each module calls ``current_result_candidate``. Readers of
#: the current result call it once per query; readers of history, of an
#: explicit release label or scan id, or of the latest scan that observed a
#: component (the drawer, superseded scans included) call it zero times on
#: purpose. ``tasks/scan_retention.py`` calls it to let the keep-last sweep
#: retire older-commit pins.
CALL_SITES = {
    "services/baseline_scan.py": 1,
    "services/scan_resolution.py": 2,
    "services/project_list_enrichment.py": 1,
    "services/dashboard_service.py": 1,
    "services/dashboard_trends_service.py": 4,
    "services/project_governance_service.py": 1,
    "services/security_check_self_scan.py": 1,
    "services/vulnerability_service.py": 1,
    "services/sca_verdict_cutover.py": 1,
    "services/iso18974_evidence_service.py": 1,
    "tasks/vuln_sla_sweep.py": 1,
    "services/rematch_queue.py": 2,
    "tasks/scan_source.py": 1,
    "tasks/_scan_pipeline.py": 1,
    "tasks/scan_retention.py": 1,
    "services/project_detail_service.py": 0,
    "services/component_approval_service.py": 0,
    "services/release_snapshot_service.py": 0,
    "api/v1/_snapshot_anchor.py": 0,
    "services/action_queue_service.py": 0,
    "services/security_check_baseline_source.py": 0,
}


@pytest.mark.parametrize(("path", "expected"), list(CALL_SITES.items()))
def test_each_reader_calls_the_shared_predicate_as_often_as_it_queries(
    path: str, expected: int
) -> None:
    tree = ast.parse((BACKEND / path).read_text(encoding="utf-8"))
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "current_result_candidate"
    ]
    assert len(calls) == expected, f"{path}: {len(calls)} call(s), expected {expected}"
