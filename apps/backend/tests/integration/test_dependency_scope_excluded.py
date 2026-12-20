"""``DEPENDENCY_SCOPE_EXCLUDED_ENABLED``: CycloneDX ``scope: excluded``.

The components come from a real BomLens 1.15.16 result
(``tests/fixtures/bomlens/source-go-excluded``): ``golang.org/x/sys`` is built
only for Windows and marked ``excluded``, ``github.com/google/uuid`` is
``required``. The result is written by ``apply_bomlens_result``. Each gate test
then puts the only failing finding on the excluded module.
"""

from __future__ import annotations

import asyncio
import shutil
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.security import CurrentUser
from models import (
    ComponentVersion,
    License,
    LicenseFinding,
    LicensePolicy,
    Organization,
    Scan,
    ScanComponent,
    Team,
    Vulnerability,
    VulnerabilityFinding,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    principal_for,
    unique_suffix,
)
from tests._verdicts import give_verdict

pytestmark = pytest.mark.integration

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "bomlens" / "source-go-excluded"
SETTING = "DEPENDENCY_SCOPE_EXCLUDED_ENABLED"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.delenv("GATE_EPSS_THRESHOLD", raising=False)


@pytest.fixture(params=[False, True], ids=["off", "on"])
def enabled(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    monkeypatch.setenv(SETTING, "true" if request.param else "false")
    return bool(request.param)


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    from core.audit import install_audit_listeners
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(factory)
    async with factory() as s:
        yield s
    await engine.dispose()


@dataclass
class Scanned:
    org: Organization
    team: Team
    project_id: uuid.UUID
    scan_id: uuid.UUID
    actor: CurrentUser
    excluded_cv: uuid.UUID
    required_cv: uuid.UUID
    scopes: dict[str, str | None]


@pytest.fixture
async def scanned(session: AsyncSession, tmp_path: Path) -> Scanned:
    from tasks.bomlens_result import apply_bomlens_result

    org = await make_organization(session)
    team = await make_team(session, organization=org)
    user = await make_user(session)
    await make_membership(session, user=user, team=team, role="developer")
    project = await make_project(session, team=team)
    scan = await make_scan(session, project=project, status="running")

    folder = tmp_path / "result"
    shutil.copytree(FIXTURE, folder, ignore=shutil.ignore_patterns("source"))
    await asyncio.to_thread(apply_bomlens_result, scan_uuid=scan.id, output_dir=folder)
    scan.status = "succeeded"
    await session.commit()

    rows = (
        await session.execute(
            select(ComponentVersion.purl_with_version, ScanComponent)
            .join(ScanComponent, ScanComponent.component_version_id == ComponentVersion.id)
            .where(ScanComponent.scan_id == scan.id)
        )
    ).all()
    by_name = {purl.split("@")[0].rsplit("/", 1)[-1]: row for purl, row in rows}
    return Scanned(
        org=org,
        team=team,
        project_id=project.id,
        scan_id=scan.id,
        actor=principal_for(user, team_ids=[team.id], role="developer"),
        excluded_cv=by_name["sys"].component_version_id,
        required_cv=by_name["uuid"].component_version_id,
        scopes={name: row.dependency_scope for name, row in by_name.items()},
    )


async def _critical_on(
    session: AsyncSession, scanned: Scanned, cv_id: uuid.UUID, *, epss: float | None = None
) -> None:
    vuln = Vulnerability(
        external_id=f"CVE-2026-{unique_suffix()}",
        source="NVD",
        severity="critical",
        summary="excluded scope fixture",
        epss_score=epss,
    )
    session.add(vuln)
    await session.commit()
    finding = VulnerabilityFinding(
        scan_id=scanned.scan_id, component_version_id=cv_id, vulnerability_id=vuln.id
    )
    session.add(finding)
    await session.commit()
    await give_verdict(session, finding, status="new")


async def _forbidden_license_on(
    session: AsyncSession, scanned: Scanned, *, category: str = "forbidden"
) -> str:
    suffix = unique_suffix()
    lic = License(spdx_id=f"LicenseRef-{suffix}", name=f"Fixture {suffix}", category=category)
    session.add(lic)
    await session.commit()
    session.add(
        LicenseFinding(
            scan_id=scanned.scan_id,
            component_version_id=scanned.excluded_cv,
            license_id=lic.id,
            kind="concluded",
            source_path=f"path-{suffix}",
        )
    )
    await session.commit()
    return f"LicenseRef-{suffix}"


async def _second_path(session: AsyncSession, scanned: Scanned, scope: str | None) -> None:
    session.add(
        ScanComponent(
            scan_id=scanned.scan_id,
            component_version_id=scanned.excluded_cv,
            dependency_scope=scope,
            dependency_path=f"path-{unique_suffix()}",
            raw_data={},
        )
    )
    await session.commit()


async def _verdicts(session: AsyncSession, scanned: Scanned) -> tuple[Any, list[Any], Any]:
    """The three places that judge the scan: gate, action queue, per-gate check."""
    from services.action_queue_service import _blocked_for_projects
    from services.gate_checks import evaluate_checks
    from services.policy_gate import evaluate_gate

    gate = await evaluate_gate(session, scanned.project_id)
    queue = await _blocked_for_projects(session, project_ids=[scanned.project_id])
    await session.rollback()  # evaluate_checks wants no transaction open
    checks = await evaluate_checks(session, scanned.project_id)
    return gate, queue, checks.check("sca")


# --- what is stored and shown ------------------------------------------------


async def test_the_scope_is_stored_whichever_way_the_setting_is(
    enabled: bool, scanned: Scanned
) -> None:
    assert scanned.scopes == {"sys": "excluded", "uuid": "required"}


async def test_the_component_list_filter_and_detail(
    enabled: bool, scanned: Scanned, session: AsyncSession
) -> None:
    from services.project_detail_service import get_component_detail, list_components_for_project

    async def names(**filters: Any) -> dict[str, str | None]:
        items, _ = await list_components_for_project(
            session, project_id=scanned.project_id, actor=scanned.actor, **filters
        )
        return {i["name"].rsplit("/", 1)[-1]: i["dependency_scope"] for i in items}

    shown = "excluded" if enabled else None
    assert await names() == {"sys": shown, "uuid": "required"}
    assert await names(dependency_scope=["excluded"]) == ({"sys": "excluded"} if enabled else {})
    assert await names(dependency_scope=["unspecified"]) == ({} if enabled else {"sys": None})
    detail = await get_component_detail(
        session, component_version_id=scanned.excluded_cv, actor=scanned.actor
    )
    assert detail["dependency_scope"] == shown


@pytest.mark.parametrize("other", ["required", None])
async def test_a_path_that_is_not_excluded_wins(
    scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch, other: str | None
) -> None:
    from services.project_detail_service import get_component_detail, list_components_for_project

    monkeypatch.setenv(SETTING, "true")
    await _second_path(session, scanned, other)
    await _critical_on(session, scanned, scanned.excluded_cv)
    await _forbidden_license_on(session, scanned)

    gate, queue, sca = await _verdicts(session, scanned)

    assert (gate.critical_cve_count, gate.forbidden_license_count) == (1, 1)
    assert queue and sca.blocking_count == 1
    items, _ = await list_components_for_project(
        session, project_id=scanned.project_id, actor=scanned.actor
    )
    assert {i["id"]: i["dependency_scope"] for i in items}[scanned.excluded_cv] == other
    detail = await get_component_detail(
        session, component_version_id=scanned.excluded_cv, actor=scanned.actor
    )
    assert detail["dependency_scope"] == other


# --- the gate ----------------------------------------------------------------


async def test_a_critical_cve_on_an_excluded_component(
    enabled: bool, scanned: Scanned, session: AsyncSession
) -> None:
    await _critical_on(session, scanned, scanned.excluded_cv)

    gate, queue, sca = await _verdicts(session, scanned)

    assert gate.gate == ("pass" if enabled else "fail")
    assert gate.critical_cve_count == (0 if enabled else 1)
    assert bool(queue) is not enabled
    assert sca.blocking_count == (0 if enabled else 1)
    # Still listed.
    from services.project_detail_service import list_components_for_project

    items, _ = await list_components_for_project(
        session, project_id=scanned.project_id, actor=scanned.actor
    )
    counts = {i["id"]: i["vulnerability_count"] for i in items}
    assert counts[scanned.excluded_cv] == 3  # two real ones and the critical


async def test_a_critical_cve_on_a_required_component_still_blocks(
    scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SETTING, "true")
    await _critical_on(session, scanned, scanned.required_cv)

    gate, queue, sca = await _verdicts(session, scanned)

    assert gate.critical_cve_count == 1 and queue and sca.blocking_count == 1


async def test_epss(
    enabled: bool,
    scanned: Scanned,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.9")
    await _critical_on(session, scanned, scanned.excluded_cv, epss=0.95)

    gate, queue, _ = await _verdicts(session, scanned)

    assert gate.epss_gate_count == (0 if enabled else 1)
    assert [q.epss_gate_count for q in queue] == ([] if enabled else [1])


async def test_a_forbidden_license(enabled: bool, scanned: Scanned, session: AsyncSession) -> None:
    await _forbidden_license_on(session, scanned)

    gate, queue, sca = await _verdicts(session, scanned)

    assert gate.forbidden_license_count == (0 if enabled else 1)
    assert bool(queue) is not enabled
    assert ("forbidden_license" in sca.blocked_by) is not enabled


async def test_a_license_the_team_policy_forbids(
    enabled: bool, scanned: Scanned, session: AsyncSession
) -> None:
    # Allowed in the catalogue, forbidden only by the team's policy: the
    # dynamic count is the one that has to leave it out.
    spdx_id = await _forbidden_license_on(session, scanned, category="allowed")
    session.add(
        LicensePolicy(
            organization_id=scanned.org.id,
            team_id=scanned.team.id,
            category_overrides={spdx_id: "forbidden"},
        )
    )
    await session.commit()

    gate, queue, _ = await _verdicts(session, scanned)

    assert gate.forbidden_license_count == (0 if enabled else 1)
    assert [q.forbidden_license_count for q in queue] == ([] if enabled else [1])


# --- collapsed duplicates and the feature list --------------------------------


def test_a_collapsed_duplicate_that_is_not_excluded(enabled: bool) -> None:
    from core.db import sync_session_scope
    from tasks.scan_source import persist_sbom_components

    async def _scan() -> uuid.UUID:
        from core.config import database_url

        engine = create_async_engine(database_url(), future=True)
        factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
        async with factory() as s:
            org = await make_organization(s)
            team = await make_team(s, organization=org)
            project = await make_project(s, team=team)
            scan = await make_scan(s, project=project, status="running")
        await engine.dispose()
        return scan.id

    scan_id = asyncio.run(_scan())
    purl = f"pkg:golang/example.com/dup-{unique_suffix()}@v1.0.0"
    entry = {"type": "library", "purl": purl, "name": "dup", "version": "v1.0.0"}
    with sync_session_scope() as s:
        scan = s.get(Scan, scan_id)
        assert scan is not None
        persist_sbom_components(
            s,
            scan_uuid=scan_id,
            sbom={"components": [{**entry, "scope": "excluded"}, {**entry, "scope": "required"}]},
        )
        s.commit()
    with sync_session_scope() as s:
        stored = s.execute(
            select(ScanComponent.dependency_scope).where(ScanComponent.scan_id == scan_id)
        ).scalars()
        expected: list[str | None] = [None] if enabled else ["excluded"]
        assert list(stored) == expected


def test_the_feature_is_listed_only_while_on(enabled: bool) -> None:
    from api.v1.about import get_about

    features = asyncio.run(get_about(None)).features  # type: ignore[arg-type]

    assert features.get("dependency_scope_excluded") is (True if enabled else None)
