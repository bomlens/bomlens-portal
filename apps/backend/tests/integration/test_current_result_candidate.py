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
    from models import Project
    from services.dashboard_service import _latest_succeeded_scan_ids
    from services.dashboard_trends_service import _anchor_scan_stmt, _window_scan_rows
    from services.project_governance_service import _recent_succeeded_scans
    from services.project_list_enrichment import _latest_succeeded_scan_id_map
    from services.sbom_signature import _load_latest_succeeded_scan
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
    # SBOM signature.
    scan = await _load_latest_succeeded_scan(db_session, project_id=project_id)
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


#: Every reader of the current result. Readers of history or of an explicit
#: label or scan id (releases, snapshot anchors, retention, the approval
#: license set, the stale-scan check) are deliberately not on it.
CURRENT_STATE_READERS = (
    "services/scan_resolution.py",
    "services/project_list_enrichment.py",
    "services/dashboard_service.py",
    "services/dashboard_trends_service.py",
    "services/project_governance_service.py",
    "services/project_detail_service.py",
    "services/sbom_signature.py",
    "services/security_check_self_scan.py",
    "services/vulnerability_service.py",
    "services/sca_verdict_cutover.py",
    "services/iso18974_evidence_service.py",
    "tasks/vuln_sla_sweep.py",
    "tasks/vulnerability_rematch.py",
    "tasks/scan_source.py",
    "tasks/_scan_pipeline.py",
)


@pytest.mark.parametrize("path", CURRENT_STATE_READERS)
def test_each_current_state_reader_calls_the_shared_predicate(path: str) -> None:
    tree = ast.parse((BACKEND / path).read_text(encoding="utf-8"))
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "current_result_candidate"
    ]
    assert calls, f"{path} reads the current result without current_result_candidate()"
