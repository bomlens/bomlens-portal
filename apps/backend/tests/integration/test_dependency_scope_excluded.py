"""``DEPENDENCY_SCOPE_EXCLUDED_ENABLED``: CycloneDX ``scope: excluded``.

The components come from a real BomLens 1.15.16 result
(``tests/fixtures/bomlens_scope_excluded``): ``golang.org/x/sys`` is built
only for Windows and marked ``excluded``, ``github.com/google/uuid`` is
``required``. The result is written by ``apply_bomlens_result``. Each gate test
then puts the only failing finding on the excluded module.
"""

from __future__ import annotations

import asyncio
import hashlib
import shutil
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from structlog.testing import capture_logs

from core.security import CurrentUser
from models import (
    ComponentVersion,
    FindingException,
    GateVerdict,
    License,
    LicenseFinding,
    LicensePolicy,
    Organization,
    Scan,
    ScanComponent,
    SecurityCheckPolicy,
    SecurityFinding,
    Team,
    Vulnerability,
    VulnerabilityFinding,
)
from schemas.finding_exception import ProjectExceptionCreate
from services.dependency_scope import SCOPE_RULE_KEY, scope_mark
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
from tests._verdicts import give_verdict, identity_of

pytestmark = pytest.mark.integration

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "bomlens_scope_excluded"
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
    session: AsyncSession,
    scanned: Scanned,
    cv_id: uuid.UUID,
    *,
    epss: float | None = None,
    severity: str = "critical",
) -> uuid.UUID:
    vuln = Vulnerability(
        external_id=f"CVE-2026-{unique_suffix()}",
        source="NVD",
        severity=severity,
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
    return finding.id


async def _forbidden_license_on(
    session: AsyncSession,
    scanned: Scanned,
    *,
    category: str = "forbidden",
    cv_id: uuid.UUID | None = None,
) -> str:
    suffix = unique_suffix()
    lic = License(spdx_id=f"LicenseRef-{suffix}", name=f"Fixture {suffix}", category=category)
    session.add(lic)
    await session.commit()
    session.add(
        LicenseFinding(
            scan_id=scanned.scan_id,
            component_version_id=cv_id or scanned.excluded_cv,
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


async def test_the_go_build_platforms_reach_the_detail(
    enabled: bool, scanned: Scanned, session: AsyncSession
) -> None:
    from services.project_detail_service import get_component_detail

    detail = await get_component_detail(
        session, component_version_id=scanned.excluded_cv, actor=scanned.actor
    )

    assert {"name": "bomlens:go-build-platforms", "value": "windows/amd64"} in detail[
        "raw_data"
    ]["properties"]
    assert detail["dependency_scope"] == ("excluded" if enabled else None)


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
    # The drawer reads the shallowest path: make that the excluded one.
    await session.execute(
        update(ScanComponent)
        .where(
            ScanComponent.scan_id == scanned.scan_id,
            ScanComponent.component_version_id == scanned.excluded_cv,
        )
        .values(depth=1)
    )
    await session.commit()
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


@pytest.mark.parametrize("other_path", [None, "required"], ids=["only-path", "two-paths"])
async def test_a_license_the_team_policy_forbids(
    enabled: bool, scanned: Scanned, session: AsyncSession, other_path: str | None
) -> None:
    # Allowed in the catalogue, forbidden only by the team's policy: the
    # dynamic count is the one that has to leave it out.
    if other_path:
        await _second_path(session, scanned, other_path)
    left_out = enabled and not other_path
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

    assert gate.forbidden_license_count == (0 if left_out else 1)
    assert [q.forbidden_license_count for q in queue] == ([] if left_out else [1])


# --- collapsed duplicates and the feature list --------------------------------


async def _persist_entries(
    session: AsyncSession,
    scanned: Scanned,
    *scopes: str,
    engine: bool = True,
    ecosystem: str = "golang",
) -> tuple[uuid.UUID, str | None]:
    """Persist one new component listed once per scope, as identical entries."""
    from core.db import sync_session_scope
    from tasks.scan_source import persist_sbom_components

    purl = f"pkg:{ecosystem}/example.com/dup-{unique_suffix()}@1.0.0"
    entries = [{"purl": purl, "name": "dup", "version": "1.0.0", "scope": s} for s in scopes]

    def _persist() -> None:
        with sync_session_scope() as s:
            persist_sbom_components(
                s,
                scan_uuid=scanned.scan_id,
                sbom={"components": entries},
                engine_result=engine,
            )
            s.commit()

    await asyncio.to_thread(_persist)
    row = (
        await session.execute(
            select(ScanComponent.component_version_id, ScanComponent.dependency_scope)
            .join(ComponentVersion, ComponentVersion.id == ScanComponent.component_version_id)
            .where(
                ScanComponent.scan_id == scanned.scan_id,
                ComponentVersion.purl_with_version == purl,
            )
        )
    ).one()
    await session.commit()
    return row.component_version_id, row.dependency_scope


@pytest.mark.parametrize(
    "scopes",
    [("excluded", "required"), ("required", "excluded"), ("excl\nuded",)],
    ids=["excluded-first", "required-first", "not-the-exact-word"],
)
async def test_rows_stored_with_the_setting_off_are_judged_once_it_is_on(
    scanned: Scanned,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    scopes: tuple[str, ...],
) -> None:
    from services.project_detail_service import get_component_detail, list_components_for_project

    monkeypatch.setenv(SETTING, "false")
    cv_id, stored = await _persist_entries(session, scanned, *scopes)
    assert stored != "excluded"
    await _critical_on(session, scanned, cv_id)
    expected = "required" if scopes[0] == "required" else None

    for on in ("false", "true"):
        monkeypatch.setenv(SETTING, on)
        items, _ = await list_components_for_project(
            session, project_id=scanned.project_id, actor=scanned.actor
        )
        detail = await get_component_detail(
            session, component_version_id=cv_id, actor=scanned.actor
        )
        shown = {i["id"]: i["dependency_scope"] for i in items}[cv_id]
        assert (shown, detail["dependency_scope"]) == (expected, expected)
        gate, queue, sca = await _verdicts(session, scanned)
        assert gate.critical_cve_count == 1 and queue and sca.blocking_count == 1


async def test_a_scan_stored_before_the_rule_is_never_exempted(
    scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services.project_detail_service import list_components_for_project

    monkeypatch.setenv(SETTING, "true")
    scan = await session.get(Scan, scanned.scan_id)
    assert scan is not None and scan.scan_metadata[SCOPE_RULE_KEY] == scope_mark(scan.id)
    scan.scan_metadata = {k: v for k, v in scan.scan_metadata.items() if k != SCOPE_RULE_KEY}
    await session.commit()
    await _critical_on(session, scanned, scanned.excluded_cv)
    await _forbidden_license_on(session, scanned, category="forbidden")

    gate, queue, sca = await _verdicts(session, scanned)
    assert (gate.critical_cve_count, gate.forbidden_license_count) == (1, 1)
    assert queue and sca.blocking_count == 1
    assert gate.excluded_component_count == 0
    # Still shown as the SBOM says; only the gate keeps judging it.
    items, _ = await list_components_for_project(
        session, project_id=scanned.project_id, actor=scanned.actor
    )
    assert {i["id"]: i["dependency_scope"] for i in items}[scanned.excluded_cv] == "excluded"


@pytest.mark.parametrize(
    ("ecosystem", "engine"),
    [("golang", False), ("maven", False), ("maven", True)],
    ids=["uploaded-or-in-process-go", "in-process-maven", "engine-maven"],
)
async def test_only_engine_go_modules_are_left_out(
    scanned: Scanned,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    ecosystem: str,
    engine: bool,
) -> None:
    from services.project_detail_service import list_components_for_project

    monkeypatch.setenv(SETTING, "true")
    if not engine:
        # A client can write metadata; a persist that is not the engine's
        # removes the mark.
        scan = await session.get(Scan, scanned.scan_id)
        assert scan is not None
        scan.scan_metadata = {**scan.scan_metadata, SCOPE_RULE_KEY: 1}
        await session.commit()
    cv_id, stored = await _persist_entries(
        session, scanned, "excluded", engine=engine, ecosystem=ecosystem
    )
    assert stored == "excluded"
    await _critical_on(session, scanned, cv_id)

    gate, queue, sca = await _verdicts(session, scanned)

    assert gate.critical_cve_count == 1 and queue and sca.blocking_count == 1
    assert gate.excluded_component_count == 0
    items, _ = await list_components_for_project(
        session, project_id=scanned.project_id, actor=scanned.actor
    )
    assert {i["id"]: i["dependency_scope"] for i in items}[cv_id] == "excluded"


async def test_what_was_left_out_is_said(
    enabled: bool, scanned: Scanned, session: AsyncSession
) -> None:
    from api.v1.policy_gate import _build_response_body
    from services.sca_comment import CommentSummary, build_pr_comment_markdown
    from services.stated_gate import StatedVerdict

    await _critical_on(session, scanned, scanned.excluded_cv)
    await _forbidden_license_on(session, scanned)

    with capture_logs() as logs:
        gate, _, _ = await _verdicts(session, scanned)

    events = [e for e in logs if e["event"] == "policy_gate.scope_excluded"]
    body = _build_response_body(StatedVerdict(gate)).model_dump(mode="json")
    comment = build_pr_comment_markdown(
        gate_result=gate,
        summary=CommentSummary(
            components_count=2, severity_distribution={}, license_distribution={}
        ),
    )
    note = "1 scope-excluded component left out of this verdict"
    if enabled:
        # One component, though two things on it were left out.
        assert (gate.gate, gate.reason, gate.excluded_component_count) == ("pass", note, 1)
        assert body["excluded_component_count"] == 1
        assert note in comment
        assert events and all(
            e
            == {
                "event": e["event"],
                "log_level": "info",
                "scan_id": str(scanned.scan_id),
                "count": 1,
            }
            for e in events
        )
    else:
        assert gate.excluded_component_count is None
        assert "excluded_component_count" not in body
        assert "scope-excluded" not in comment
        assert not events


async def test_an_engine_row_stored_with_the_setting_off_is_left_out_once_on(
    scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SETTING, "false")
    cv_id, _ = await _persist_entries(session, scanned, "excluded")
    await _critical_on(session, scanned, cv_id)
    monkeypatch.setenv(SETTING, "true")

    gate, queue, sca = await _verdicts(session, scanned)

    assert gate.critical_cve_count == 0 and not queue and sca.blocking_count == 0


async def test_block_severity_high_and_an_excluded_component(
    enabled: bool, scanned: Scanned, session: AsyncSession
) -> None:
    session.add(
        SecurityCheckPolicy(organization_id=scanned.org.id, check_type="sca", block_severity="high")
    )
    await session.commit()
    await _critical_on(session, scanned, scanned.excluded_cv, severity="high")

    _, _, sca = await _verdicts(session, scanned)

    assert sca.verdict == ("pass" if enabled else "fail")
    assert (sca.counts.high, sca.blocking_count) == ((0, 0) if enabled else (1, 1))


async def test_the_scan_response_does_not_carry_the_mark(
    scanned: Scanned, session: AsyncSession
) -> None:
    from schemas.scan import ScanPublic

    scan = await session.get(Scan, scanned.scan_id)
    assert scan is not None and SCOPE_RULE_KEY in scan.scan_metadata
    await session.refresh(scan)

    assert SCOPE_RULE_KEY not in ScanPublic.model_validate(scan).metadata
    assert SCOPE_RULE_KEY in scan.scan_metadata


# --- the mark ------------------------------------------------------------------


@pytest.mark.parametrize(
    "forged",
    [
        lambda scan_id: 1,
        lambda scan_id: True,
        lambda scan_id: "1",
        lambda scan_id: {"rule": 1},
        lambda scan_id: {"rule": 1, "scan_id": str(uuid.uuid4())},
        lambda scan_id: {"rule": "1", "scan_id": str(scan_id)},
        lambda scan_id: {"rule": True, "scan_id": str(scan_id)},
        lambda scan_id: {"rule": 2, "scan_id": str(scan_id)},
    ],
    ids=["one", "true", "text", "no-id", "other-scan", "text-rule", "true-rule", "other-rule"],
)
async def test_only_the_scans_own_mark_is_honoured(
    scanned: Scanned,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    forged: Callable[[uuid.UUID], Any],
) -> None:
    monkeypatch.setenv(SETTING, "true")
    scan = await session.get(Scan, scanned.scan_id)
    assert scan is not None
    # An UPDATE, not an attribute write: the ORM reads {"rule": True} as equal
    # to the {"rule": 1} already there and would save nothing.
    await session.execute(
        update(Scan)
        .where(Scan.id == scan.id)
        .values(scan_metadata={**scan.scan_metadata, SCOPE_RULE_KEY: forged(scan.id)})
    )
    await session.commit()
    await _critical_on(session, scanned, scanned.excluded_cv)
    # A team policy, so the path that reads the excluded ids is judged too.
    spdx_id = await _forbidden_license_on(session, scanned, category="allowed")
    session.add(
        LicensePolicy(
            organization_id=scanned.org.id,
            team_id=scanned.team.id,
            category_overrides={spdx_id: "forbidden"},
        )
    )
    await session.commit()

    gate, queue, sca = await _verdicts(session, scanned)

    assert (gate.critical_cve_count, gate.forbidden_license_count) == (1, 1)
    assert queue and sca.blocking_count == 1
    assert gate.excluded_component_count == 0


async def test_an_engine_result_marks_a_new_scan_with_the_setting_off(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tasks.bomlens_result import apply_bomlens_result

    monkeypatch.setenv(SETTING, "false")
    org = await make_organization(session)
    team = await make_team(session, organization=org)
    project = await make_project(session, team=team)
    scan = await make_scan(session, project=project, status="running")
    assert SCOPE_RULE_KEY not in scan.scan_metadata
    folder = tmp_path / "result"
    shutil.copytree(FIXTURE, folder, ignore=shutil.ignore_patterns("source"))

    await asyncio.to_thread(apply_bomlens_result, scan_uuid=scan.id, output_dir=folder)

    await session.refresh(scan)
    assert scan.scan_metadata[SCOPE_RULE_KEY] == {"rule": 1, "scan_id": str(scan.id)}


async def test_a_team_policy_still_blocks_an_excluded_maven_component(
    scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SETTING, "true")
    cv_id, stored = await _persist_entries(session, scanned, "excluded", ecosystem="maven")
    assert stored == "excluded"
    spdx_id = await _forbidden_license_on(session, scanned, category="allowed", cv_id=cv_id)
    session.add(
        LicensePolicy(
            organization_id=scanned.org.id,
            team_id=scanned.team.id,
            category_overrides={spdx_id: "forbidden"},
        )
    )
    await session.commit()

    gate, queue, _ = await _verdicts(session, scanned)

    assert gate.forbidden_license_count == 1
    assert [q.forbidden_license_count for q in queue] == [1]


async def test_an_approved_exception_on_an_excluded_component(
    enabled: bool, scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.db import sync_session_scope
    from services.finding_approval_service import decide_approval
    from services.finding_exception_service import create_project_exception
    from services.gate_checks import evaluate_checks
    from services.sca_identity_link import link_scan_findings

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    session.add(
        SecurityCheckPolicy(organization_id=scanned.org.id, check_type="sca", block_severity="high")
    )
    admin = await make_user(session)
    await make_membership(session, user=admin, team=scanned.team, role="group_admin")
    await session.commit()
    finding_id = await _critical_on(session, scanned, scanned.excluded_cv, severity="high")

    def _link() -> None:
        with sync_session_scope() as s:
            link_scan_findings(s, scan_uuid=scanned.scan_id)
            s.commit()

    await asyncio.to_thread(_link)
    identity = await session.scalar(
        select(VulnerabilityFinding.security_finding_id).where(
            VulnerabilityFinding.id == finding_id
        )
    )
    await session.commit()
    requested = await create_project_exception(
        session,
        scanned.actor,
        scanned.project_id,
        ProjectExceptionCreate(
            scope_kind="finding",
            security_finding_id=identity,
            justification="Not reachable in the deployed build",
            decision_kind="accept",
            expires_on=datetime.now(tz=UTC).date() + timedelta(days=30),
        ),
    )
    assert requested.approval_id is not None
    await decide_approval(
        session,
        principal_for(admin, team_ids=[scanned.team.id], role="group_admin"),
        approval_id=requested.approval_id,
        approve=True,
        note=None,
    )
    await session.commit()

    sca = (await evaluate_checks(session, scanned.project_id)).check("sca")

    assert sca.blocking_count == 0
    assert sca.excepted_counts.high == (0 if enabled else 1)
    # Released by the exception, so the exclusion took nothing from the gate.
    assert sca.excluded_component_count is None


# --- the feature list ----------------------------------------------------------


def test_the_feature_is_listed_only_while_on(enabled: bool) -> None:
    from api.v1.about import get_about

    features = asyncio.run(get_about(None)).features  # type: ignore[arg-type]

    assert features.get("dependency_scope_excluded") is (True if enabled else None)


# --- the per-gate check says what it left out ---------------------------------

SHA = hashlib.sha1(b"b4 scope excluded commit").hexdigest()
NOTE = "Scope-excluded components left out: 1"


async def _sca(session: AsyncSession, scanned: Scanned) -> Any:
    from services.gate_checks import evaluate_checks

    await session.commit()
    return (await evaluate_checks(session, scanned.project_id)).check("sca")


async def _block_at(session: AsyncSession, scanned: Scanned, severity: str) -> None:
    await session.refresh(scanned.org)  # expired by the checks' rollback
    session.add(
        SecurityCheckPolicy(
            organization_id=scanned.org.id, check_type="sca", block_severity=severity
        )
    )
    await session.commit()


def _said(sca: Any) -> tuple[int | None, bool]:
    return sca.excluded_component_count, "scope_excluded" in sca.reason_codes


async def test_the_check_says_what_it_left_out(
    enabled: bool, scanned: Scanned, session: AsyncSession
) -> None:
    from api.v1.policy_gate import _gate_check
    from services.gate_verdict_service import check_record

    # Two things on one component are one component.
    await _critical_on(session, scanned, scanned.excluded_cv)
    await _forbidden_license_on(session, scanned)

    sca = await _sca(session, scanned)
    body = _gate_check(sca).model_dump(mode="json")
    record = check_record(sca)

    assert sca.verdict == ("pass" if enabled else "fail")
    assert _said(sca) == ((1, True) if enabled else (None, False))
    for answer in (body, record):
        assert answer.get("excluded_component_count") == (1 if enabled else None)
        assert ("excluded_component_count" in answer) is enabled
        assert ("scope_excluded" in answer["reason_codes"]) is enabled


async def test_the_api_reference_document_carries_the_count(scanned: Scanned) -> None:
    from schemas.gate_verdict import StoredGateCheck
    from schemas.policy_gate import GateCheck

    for model in (GateCheck, StoredGateCheck):
        assert "excluded_component_count" in model.model_fields


async def test_nothing_is_said_when_nothing_counted_was_left_out(
    scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SETTING, "true")
    assert _said(await _sca(session, scanned)) == (None, False)
    # Below the block severity it would not have counted.
    await _critical_on(session, scanned, scanned.excluded_cv, severity="high")
    assert _said(await _sca(session, scanned)) == (None, False)
    await _block_at(session, scanned, "high")
    assert _said(await _sca(session, scanned)) == (1, True)


async def test_a_finding_that_counts_by_priority_is_left_out_and_said(
    scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unit 4-23: the exclusion applies to the priority threshold as it does
    to the severity one, in the count and in what is said about it."""
    monkeypatch.setenv(SETTING, "true")
    monkeypatch.setenv("BLOCK_PRIORITY_ENABLED", "true")

    from tests.integration.test_block_priority import settled

    async def low_but_urgent(cv_id: uuid.UUID) -> None:
        # Off while the finding is saved: a save computes the priorities of
        # the whole project, over the ones written here.
        monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
        identity = await identity_of(
            session, await _critical_on(session, scanned, cv_id, severity="low")
        )
        await session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.id == identity.id)
            .values(
                priority_tier="urgent",
                priority_key=1,
                priority_reasons=[],
                priority_model="p1",
                priority_computed_at=datetime.now(tz=UTC),
            )
        )
        await session.commit()
        await session.run_sync(lambda sync: settled(sync, identity.id))
        monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")

    await low_but_urgent(scanned.excluded_cv)
    # No threshold: neither counted nor missed.
    assert _said(await _sca(session, scanned)) == (None, False)
    await session.refresh(scanned.org)
    session.add(
        SecurityCheckPolicy(organization_id=scanned.org.id, check_type="sca", block_priority="high")
    )
    await session.commit()

    left_out = await _sca(session, scanned)
    assert (left_out.verdict, left_out.priority_blocking_count) == ("pass", 0)
    assert _said(left_out) == (1, True)

    await low_but_urgent(scanned.required_cv)
    counted = await _sca(session, scanned)
    assert (counted.verdict, counted.blocking_count) == ("fail", 1)
    assert counted.priority_blocking_count == 1
    assert _said(counted) == (1, True)

    monkeypatch.setenv("BLOCK_PRIORITY_ENABLED", "false")
    off = await _sca(session, scanned)
    assert (off.verdict, off.blocking_count, off.priority_blocking_count) == ("pass", 0, 0)
    assert _said(off) == (None, False)


@pytest.mark.parametrize("what", ["license", "epss", "kev"])
async def test_the_other_blockers_of_an_excluded_component_are_said(
    what: str, scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SETTING, "true")
    if what == "license":
        await _forbidden_license_on(session, scanned)
    else:
        finding_id = await _critical_on(
            session, scanned, scanned.excluded_cv, severity="low", epss=0.9
        )
        if what == "epss":
            monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
        else:
            monkeypatch.setenv("GATE_KEV_ENABLED", "true")
            vulnerability_id = await session.scalar(
                select(VulnerabilityFinding.vulnerability_id).where(
                    VulnerabilityFinding.id == finding_id
                )
            )
            await session.execute(
                update(Vulnerability)
                .where(Vulnerability.id == vulnerability_id)
                .values(kev=True)
            )
            await session.commit()

    sca = await _sca(session, scanned)

    assert sca.verdict == "pass"
    assert _said(sca) == (1, True)


async def test_an_unreachable_critical_the_relaxation_drops_is_not_said(
    scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SETTING, "true")
    monkeypatch.setenv("GATE_REACHABLE_CRITICAL_ONLY", "true")
    for cv_id in (scanned.required_cv, scanned.excluded_cv):
        finding_id = await _critical_on(session, scanned, cv_id)
        await session.execute(
            update(VulnerabilityFinding)
            .where(VulnerabilityFinding.id == finding_id)
            .values(reachable=False)
        )
    await session.commit()

    sca = await _sca(session, scanned)

    assert sca.verdict == "pass"
    assert _said(sca) == (None, False)


@pytest.mark.parametrize("required_fails", [False, True], ids=["passes", "fails"])
async def test_the_stored_verdict_and_the_status_say_why(
    required_fails: bool, enabled: bool, scanned: Scanned, session: AsyncSession
) -> None:
    from services.gate_verdict_posting import submit_verdict
    from tests.integration.test_gate_verdict_endpoint import Host, engine_of, resolver_for

    await session.execute(update(Scan).where(Scan.id == scanned.scan_id).values(scanned_sha=SHA))
    await _critical_on(session, scanned, scanned.excluded_cv)
    if required_fails:
        await _critical_on(session, scanned, scanned.required_cv)
    host = Host()
    factory = async_sessionmaker(session.bind, expire_on_commit=False)

    submitted = await submit_verdict(
        engine_of(factory),
        project_id=scanned.project_id,
        commit_sha=SHA,
        pipeline_id=7,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )

    stored = await session.get(GateVerdict, submitted.verdict.id)
    assert stored is not None
    record = next(c for c in stored.checks if c["check_type"] == "sca")
    assert record["verdict"] == ("fail" if required_fails or not enabled else "pass")
    assert record.get("excluded_component_count") == (1 if enabled else None)
    assert ("scope_excluded" in record["reason_codes"]) is enabled
    said = enabled and not required_fails
    assert (NOTE in (stored.delivery_description or "")) is said
    assert (NOTE in host.posts[0]["description"]) is said


async def test_the_legacy_gate_counts_a_critical_alone_as_left_out(
    scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SETTING, "true")
    await _critical_on(session, scanned, scanned.excluded_cv)

    gate, _, _ = await _verdicts(session, scanned)

    assert gate.excluded_component_count == 1


# --- the gate field with GATE_FIELD_REFLECTS_EXCEPTIONS (unit 4-24) ------------


async def _except(session: AsyncSession, scanned: Scanned, finding_id: uuid.UUID) -> None:
    """An approved exception in force on the finding's identity."""
    from core.db import sync_session_scope
    from services.sca_identity_link import link_scan_findings

    def _link() -> None:
        with sync_session_scope() as s:
            link_scan_findings(s, scan_uuid=scanned.scan_id)
            s.commit()

    await asyncio.to_thread(_link)
    identity = await session.scalar(
        select(VulnerabilityFinding.security_finding_id).where(
            VulnerabilityFinding.id == finding_id
        )
    )
    assert identity is not None
    approver = await make_user(session)
    now = datetime.now(tz=UTC)
    exception = FindingException(
        project_id=scanned.project_id,
        check_type="sca",
        scope_kind="finding",
        security_finding_id=identity,
        justification="Not reachable in the deployed build",
        decision_kind="accept",
        requested_by_user_id=scanned.actor.id,
        requested_at=now,
        approver_user_id=approver.id,
        approved_at=now,
        status="approved",
        expires_on=now.date() + timedelta(days=30),
    )
    session.add(exception)
    await session.flush()
    await session.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id == identity)
        .values(active_exception_id=exception.id)
    )
    await session.commit()


async def _reflected(session: AsyncSession, scanned: Scanned) -> tuple[Any, Any, Any]:
    """The gate before and after the exceptions, and the SCA check."""
    from services.gate_checks import evaluate_checks, reflect_exceptions
    from services.policy_gate import evaluate_gate

    before = await evaluate_gate(session, scanned.project_id)
    after = await reflect_exceptions(session, scanned.project_id, before)
    await session.rollback()
    sca = (await evaluate_checks(session, scanned.project_id)).check("sca")
    return before, after, sca


@pytest.mark.parametrize(
    ("excepted", "counted_off", "left_off", "counted_on", "left_on"),
    [
        # The exclusion already left the excepted critical out: subtracting it
        # again would pass the build on the other, open one.
        (("excluded",), 2, 1, 1, 1),
        (("required",), 2, 1, 1, 0),
        (("excluded", "required"), 2, 0, 1, 0),
        ((), 2, 2, 1, 1),
    ],
    ids=["excluded", "required", "both", "neither"],
)
async def test_only_a_critical_the_gate_counted_is_subtracted(
    enabled: bool,
    scanned: Scanned,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    excepted: tuple[str, ...],
    counted_off: int,
    left_off: int,
    counted_on: int,
    left_on: int,
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    findings = {
        "excluded": await _critical_on(session, scanned, scanned.excluded_cv),
        "required": await _critical_on(session, scanned, scanned.required_cv),
    }
    for name in excepted:
        await _except(session, scanned, findings[name])

    before, after, sca = await _reflected(session, scanned)

    counted, left = (counted_on, left_on) if enabled else (counted_off, left_off)
    assert (before.gate, before.critical_cve_count) == ("fail", counted)
    assert (after.gate, after.critical_cve_count) == ("fail" if left else "pass", left)
    assert (after is before) is (left == counted)
    # The default policy: the gate field and the SCA check answer the same.
    assert (sca.verdict, sca.counts.critical) == (after.gate, left)
    note = "1 scope-excluded component left out of this verdict"
    assert (note in (after.reason or "")) is enabled


@pytest.mark.parametrize("side", ["services.gate_checks", "services.policy_gate"])
async def test_an_exclusion_on_one_side_only_subtracts_nothing(
    side: str, scanned: Scanned, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Should the two queries ever drift apart, the gate keeps failing: the
    rows released are then not the rows ``evaluate_gate`` counted."""
    monkeypatch.setenv(SETTING, "true")
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    excluded = await _critical_on(session, scanned, scanned.excluded_cv)
    await _critical_on(session, scanned, scanned.required_cv)
    await _except(session, scanned, excluded)
    monkeypatch.setattr(f"{side}.not_excluded", lambda *_: [])

    with capture_logs() as logs:
        before, after, _ = await _reflected(session, scanned)

    assert before.gate == "fail"
    assert after is before
    (said,) = [e for e in logs if e["event"] == "policy_gate.exceptions_not_reflected"]
    assert {said["gate_criticals"], said["check_criticals"]} == {1, 2}
