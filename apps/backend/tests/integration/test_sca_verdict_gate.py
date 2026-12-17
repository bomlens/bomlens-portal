# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The build gate, PR comment and SARIF filter read the verdict in
``scan_pinned`` mode (unit 2b-06).

Snapshot rows come from captured Trivy output persisted through the real save
paths (hardening rule 3): an npm lockfile source scan (minimist carries the
one critical CVE, axios 25 CVEs), a Rocky 9 image and a CentOS 7 CycloneDX
SBOM scan. The save links every row to its identity row (unit 2b-02); the
cutover is a timestamp on the pair's judgment state, set here directly, as
unit 2b-10a will set it.

* Before the cutover the gate result, the SARIF findings, the PR comment's
  numbers and its upgrade advice are what reading the snapshot columns gives,
  in either read mode, while the identity rows say something else.
* After the cutover a branch scan's gate is not changed by the default
  branch's automatic resolution: ``main`` moved off minimist and axios and
  the lifecycle resolved their findings, yet the pull request scan that still
  carries them keeps failing with the same counts. A person's ``not_affected``
  on the identity row is honoured on every scan of the package, a past one
  included (D2b-12); the snapshot's old verdict is not; an unlinked row reads
  ``new``.
* The PR comment counts a person's ``suppressed`` and SARIF leaves it out,
  the one deliberate divergence, now read from the identity row.
* The statement count does not grow with the findings and does not change at
  the cutover.
* The gate surface answers a caller outside the team, or a key scoped to a
  sibling project, with the 404 a missing resource gets, whatever state the
  pair is in.
"""

from __future__ import annotations

import dataclasses
import json
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, event, func, select
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session
from sqlalchemy.sql.selectable import Subquery

import api.v1.policy_gate as gate_api
from core.security import create_access_token
from models import (
    ComponentVersion,
    KevSyncState,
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
from services import policy_gate, sca_verdict
from services.policy_gate import GateResult, evaluate_gate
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
from tests._helpers import principal_for
from tests.integration._sca_verdict_world import cutover_held_aside

pytestmark = pytest.mark.integration

VF = VulnerabilityFinding
F = SecurityFinding

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "trivy"
NPM = "npm-lockfile-source-report.json"
ROCKY = "rocky-9-image-report.json"
CENTOS = "centos7-rpm-sbom-report.json"
AXIOS = "pkg:npm/axios@0.21.0"
LODASH = "pkg:npm/lodash@4.17.15"
MINIMIST = "pkg:npm/minimist@1.2.0"
GATE_OF_KIND = {"source": "sca", "sbom": "sca", "container": "container"}
CLOSED = ("not_affected", "fixed", "false_positive")
SARIF_EXCLUDED = (*CLOSED, "suppressed")
PROBLEM_JSON = "application/problem+json"

Key = tuple[str, str]  # (CVE id, purl_with_version)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def load(name: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return report


def only(report: dict[str, Any], *names: str) -> dict[str, Any]:
    trimmed: dict[str, Any] = json.loads(json.dumps(report))
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["PkgName"] in names
        ]
    return trimmed


def without(report: dict[str, Any], *names: str) -> dict[str, Any]:
    trimmed: dict[str, Any] = json.loads(json.dumps(report))
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["PkgName"] not in names
        ]
    return trimmed


# ---------------------------------------------------------------------------
# World
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Row:
    id: uuid.UUID
    security_finding_id: uuid.UUID | None
    vulnerability_id: uuid.UUID
    severity: str


class World:
    def __init__(self, session: Session) -> None:
        self.s = session
        suffix = uuid.uuid4().hex[:10]
        self.org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        session.add(self.org)
        session.flush()
        self.team = Team(organization_id=self.org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        session.add(self.team)
        session.flush()
        self.user = self.member(self.team)

    def member(self, team: Team) -> User:
        suffix = uuid.uuid4().hex[:10]
        user = User(email=f"dev-{suffix}@example.com", hashed_password="x", full_name="Dev")
        self.s.add(user)
        self.s.flush()
        self.s.add(Membership(user_id=user.id, team_id=team.id, role="developer"))
        self.s.commit()
        return user

    def other_team(self) -> Team:
        suffix = uuid.uuid4().hex[:10]
        team = Team(organization_id=self.org.id, name=f"O {suffix}", slug=f"o-{suffix}")
        self.s.add(team)
        self.s.commit()
        return team

    def project(self) -> Project:
        suffix = uuid.uuid4().hex[:10]
        project = Project(
            team_id=self.team.id, name=f"P {suffix}", slug=f"p-{suffix}", visibility="team"
        )
        self.s.add(project)
        self.s.commit()
        return project

    def scan(
        self, project: Project, *, kind: str, ref: str | None, age: timedelta = timedelta()
    ) -> uuid.UUID:
        scan = Scan(
            project_id=project.id,
            kind=kind,
            status="succeeded",
            progress_percent=100,
            ref=ref,
            scan_metadata={},
            created_at=datetime.now(tz=UTC) - age,
        )
        self.s.add(scan)
        self.s.commit()
        return scan.id

    def _components(self, scan_id: uuid.UUID, report: dict[str, Any]) -> None:
        """What cdxgen leaves for a source or SBOM scan: the reported purl,
        qualifiers and all, as a component of the scan."""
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

    def persist(self, scan_id: uuid.UUID, report: dict[str, Any], kind: str) -> dict[Key, Row]:
        if kind == "container":
            _persist_trivy_report(self.s, scan_uuid=scan_id, report=report)
        else:
            self._components(scan_id, report)
            persist_trivy_findings(self.s, scan_uuid=scan_id, trivy_report=report)
        self.s.commit()
        rows = self.rows(scan_id)
        assert rows and all(r.security_finding_id is not None for r in rows.values())
        return rows

    def rows(self, scan_id: uuid.UUID) -> dict[Key, Row]:
        self.s.expire_all()
        found = self.s.execute(
            select(
                Vulnerability.external_id,
                ComponentVersion.purl_with_version,
                VF.id,
                VF.security_finding_id,
                VF.vulnerability_id,
                sa.cast(Vulnerability.severity, sa.String).label("severity"),
            )
            .join(Vulnerability, Vulnerability.id == VF.vulnerability_id)
            .join(ComponentVersion, ComponentVersion.id == VF.component_version_id)
            .where(VF.scan_id == scan_id)
        ).all()
        return {
            (r.external_id, r.purl_with_version): Row(
                r.id, r.security_finding_id, r.vulnerability_id, r.severity
            )
            for r in found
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

    def set_snapshot(self, vid: uuid.UUID, **values: Any) -> None:
        self.s.execute(sa.update(VF).where(VF.id == vid).values(**values))
        self.s.commit()

    def set_finding(self, fid: uuid.UUID | None, **values: Any) -> None:
        assert fid is not None
        self.s.execute(sa.update(F).where(F.id == fid).values(**values))
        self.s.commit()


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
def catalog(sync_session: Session) -> Iterator[Callable[[dict[Key, Row]], None]]:
    """Give every CVE of the rows an EPSS score above the threshold and mark
    them known exploited, with a KEV sync after they were created, so the
    EPSS and KEV axes count every open finding. The catalog is shared, so
    the old values and the sync state are put back afterwards."""
    saved: dict[uuid.UUID, tuple[Any, bool]] = {}
    kev_state = [
        (r.id, r.last_synced_at, r.last_result)
        for r in sync_session.execute(select(KevSyncState)).scalars()
    ]

    def mark(rows: dict[Key, Row]) -> None:
        ids = sorted({r.vulnerability_id for r in rows.values()})
        for vid, epss, kev in sync_session.execute(
            select(Vulnerability.id, Vulnerability.epss_score, Vulnerability.kev).where(
                Vulnerability.id.in_(ids)
            )
        ).all():
            saved.setdefault(vid, (epss, kev))
        sync_session.execute(
            sa.update(Vulnerability)
            .where(Vulnerability.id.in_(ids))
            .values(epss_score=Decimal("0.9"), kev=True)
        )
        sync_session.execute(delete(KevSyncState))
        sync_session.add(
            KevSyncState(id=True, last_synced_at=datetime.now(tz=UTC), last_result="synced")
        )
        sync_session.commit()

    yield mark
    sync_session.rollback()
    for vid, (epss, kev) in saved.items():
        sync_session.execute(
            sa.update(Vulnerability).where(Vulnerability.id == vid).values(epss_score=epss, kev=kev)
        )
    sync_session.execute(delete(KevSyncState))
    for kid, synced, result in kev_state:
        sync_session.add(KevSyncState(id=kid, last_synced_at=synced, last_result=result))
    sync_session.commit()


@pytest.fixture
def axes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every axis that reads a finding's verdict, on."""
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
    monkeypatch.setenv("GATE_KEV_ENABLED", "true")


# ---------------------------------------------------------------------------
# What the gate surface answers for one scan
# ---------------------------------------------------------------------------

_EPOCH = datetime(2026, 1, 1, tzinfo=UTC)


@dataclasses.dataclass(frozen=True)
class Answer:
    gate: GateResult
    critical: tuple[int, int, int, int]
    epss: int
    epss_coverage: tuple[int, int]
    kev: int
    kev_coverage: tuple[int, int]
    sarif: tuple[tuple[str, str, str], ...]
    severities: tuple[tuple[str, int], ...]
    upgrades: tuple[str, ...]


async def answer(
    factory: async_sessionmaker[Any], project_id: uuid.UUID, scan_id: uuid.UUID
) -> Answer:
    """Every reading of the verdict on the gate path, for one scan: the
    verdict and each count helper behind it, the SARIF findings, the PR
    comment's severity numbers and its upgrade advice."""
    async with factory() as session:
        gate = await evaluate_gate(session, project_id, scan_id=scan_id)
        crit = await policy_gate._critical_reachability_counts(session, scan_id)
        epss = await policy_gate._count_open_epss_findings(session, scan_id, 0.5)
        epss_coverage = await policy_gate._count_epss_coverage(session, scan_id)
        kev = await policy_gate._count_open_kev_findings(session, scan_id)
        kev_coverage = await policy_gate._count_kev_coverage(session, scan_id)
        sarif = await gate_api._open_findings_for_sarif(session, scan_id=scan_id)
        summary = await gate_api._build_summary_for_scan(
            session, project_id=project_id, scan_id=scan_id
        )
    return Answer(
        gate=dataclasses.replace(gate, evaluated_at=_EPOCH),
        critical=(crit.total, crit.reachable, crit.analysed, crit.unreachable),
        epss=epss,
        epss_coverage=epss_coverage,
        kev=kev,
        kev_coverage=kev_coverage,
        sarif=tuple(
            sorted((f["cve_id"], f["component_name"], f["component_version"]) for f in sarif)
        ),
        severities=tuple(sorted(summary.severity_distribution.items())),
        upgrades=tuple(sorted(u.component_name for u in summary.recommended_upgrades)),
    )


def expected(rows: dict[Key, Row], statuses: dict[Key, str]) -> dict[str, Any]:
    """The counts a status per row gives, computed here, apart from the code."""
    open_ = [k for k in rows if statuses[k] not in CLOSED]
    in_sarif = [k for k in rows if statuses[k] not in SARIF_EXCLUDED]
    critical = sum(1 for k in open_ if rows[k].severity == "critical")
    by_severity: dict[str, int] = {}
    for k in open_:
        sev = "info" if rows[k].severity == "unknown" else rows[k].severity
        by_severity[sev] = by_severity.get(sev, 0) + 1
    return {
        "open": len(open_),
        "critical": critical,
        "sarif": len(in_sarif),
        "severities": by_severity,
    }


def _snapshot_view(mode: str, *, name: str | None = None) -> Subquery:
    """What the gate path read before unit 2b-06: the snapshot row's status."""
    return select(
        VF.id.label("vulnerability_finding_id"),
        VF.status.label("status"),
        # The snapshot has no resolution time; the open condition asks.
        sa.cast(sa.null(), sa.DateTime(timezone=True)).label("resolved_at"),
    ).subquery(name or "snapshot")


def _forced(mode: str) -> Callable[..., Subquery]:
    def view(_: str, *, name: str | None = None) -> Subquery:
        return sca_verdict.verdict_view(mode, name=name)  # type: ignore[arg-type]

    return view


def _use_view(
    monkeypatch: pytest.MonkeyPatch, view: Callable[..., Subquery], calls: list[str]
) -> None:
    """Route the gate service's and the router's view through ``view``,
    recording each call, so a test can tell the replacement was used."""

    def recorded(mode: str, *, name: str | None = None) -> Subquery:
        calls.append(mode)
        return view(mode, name=name)

    monkeypatch.setattr(policy_gate, "verdict_view", recorded)
    monkeypatch.setattr(gate_api, "verdict_view", recorded)


# ---------------------------------------------------------------------------
# Before the cutover: what the snapshot gives, in both modes
# ---------------------------------------------------------------------------

_STATUSES = (
    "new",
    "analyzing",
    "exploitable",
    "not_affected",
    "false_positive",
    "suppressed",
    "fixed",
)


@pytest.mark.parametrize(
    ("fixture", "kind"), [(NPM, "source"), (ROCKY, "container"), (CENTOS, "sbom")]
)
async def test_before_the_cutover_the_gate_path_is_the_snapshot_in_both_modes(
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    catalog: Callable[[dict[Key, Row]], None],
    axes: None,
    fixture: str,
    kind: str,
) -> None:
    project = world.project()
    scan_id = world.scan(project, kind=kind, ref="pr-12")
    rows = world.persist(scan_id, load(fixture), kind)
    catalog(rows)
    statuses: dict[Key, str] = {}
    for i, (key, row) in enumerate(sorted(rows.items())):
        statuses[key] = _STATUSES[i % len(_STATUSES)]
        world.set_snapshot(
            row.id, status=statuses[key], analysis_state=statuses[key], reachable=i % 3 == 0
        )
    # The identity rows say something else; before the cutover they are not
    # the truth, in either mode.
    for row in rows.values():
        world.set_finding(
            row.security_finding_id,
            status="fixed",
            verdict_status="not_affected",
            resolved_at=datetime.now(tz=UTC),
            resolution_context="general",
        )

    calls: list[str] = []
    _use_view(monkeypatch, sca_verdict.verdict_view, calls)
    pinned = await answer(db_factory, project.id, scan_id)
    _use_view(monkeypatch, _forced("current"), calls)
    current = await answer(db_factory, project.id, scan_id)
    _use_view(monkeypatch, _snapshot_view, calls)
    today = await answer(db_factory, project.id, scan_id)
    # Every reading went through the view, always asking for scan_pinned:
    # four in evaluate_gate (critical, EPSS count and coverage, KEV count, KEV
    # coverage), the same five helpers again, SARIF, the comment's severity
    # numbers and its upgrade advice.
    assert calls == ["scan_pinned"] * 13 * 3

    assert pinned == today
    assert current == today
    # And the answer is the snapshot statuses', counted apart from the code.
    want = expected(rows, statuses)
    assert pinned.epss_coverage == (want["open"], want["open"])
    assert pinned.kev_coverage == (want["open"], want["open"])
    assert pinned.epss == pinned.kev == want["open"] > 0
    assert pinned.critical[0] == pinned.gate.critical_cve_count == want["critical"]
    assert len(pinned.sarif) == want["sarif"] > 0
    assert {k: v for k, v in pinned.severities if v} == want["severities"]
    assert pinned.gate.gate == "fail"


# ---------------------------------------------------------------------------
# After the cutover
# ---------------------------------------------------------------------------

_SNAPSHOT_NOTE = "Old snapshot verdict, from before the cutover."


@dataclasses.dataclass
class Branches:
    project: Project
    pr: uuid.UUID
    rows: dict[Key, Row]
    critical: Key
    auto: list[Key]
    not_affected: Key
    suppressed: Key
    unlinked: Key


def _branches(world: World) -> Branches:
    """A pull request scan of the whole lockfile, then a ``main`` scan that
    dropped minimist and axios. The pair is cut over and every pull request
    snapshot row carries an old ``false_positive`` verdict, which must not
    count. A person decided on two lodash findings on the identity row
    (``not_affected``, ``suppressed``); one minimist row is unlinked."""
    project = world.project()
    report = load(NPM)
    pr = world.scan(project, kind="source", ref="pr-12")
    rows = world.persist(pr, report, "source")
    main = world.scan(project, kind="source", ref="main")
    world.persist(main, without(report, "minimist", "axios"), "source")

    # The old verdicts are written before the cutover: after it the write
    # ban (migration 0114) refuses them.
    for key, row in rows.items():
        world.set_snapshot(
            row.id,
            status="false_positive",
            analysis_state="false_positive",
            analysis_justification=_SNAPSHOT_NOTE,
            reachable=key[1] == MINIMIST,
        )
    world.cut_over(project, "sca")
    critical = next(k for k, r in rows.items() if r.severity == "critical")
    assert critical[1] == MINIMIST
    lodash = sorted(k for k in rows if k[1] == LODASH)
    not_affected, suppressed = lodash[0], lodash[1]
    for key, status in ((not_affected, "not_affected"), (suppressed, "suppressed")):
        world.set_finding(
            rows[key].security_finding_id,
            verdict_status=status,
            analysis_state=status,
            analyst_user_id=world.user.id,
            analyzed_at=datetime.now(tz=UTC),
        )
    unlinked = next(k for k in rows if k[1] == MINIMIST and k != critical)
    world.set_snapshot(rows[unlinked].id, security_finding_id=None)
    auto = sorted(k for k in rows if k[1] in (MINIMIST, AXIOS) and k != unlinked)
    return Branches(project, pr, rows, critical, auto, not_affected, suppressed, unlinked)


def _resolve_automatically(world: World, b: Branches) -> None:
    """What the portal's judgment (unit 2b-09a) does when ``main`` no longer
    carries minimist and axios: the lifecycle resolves their findings."""
    resolved = datetime.now(tz=UTC) - timedelta(minutes=5)
    for key in b.auto:
        world.set_finding(
            b.rows[key].security_finding_id,
            status="fixed",
            resolved_at=resolved,
            resolution_context="general",
        )


def _person_statuses(b: Branches) -> dict[Key, str]:
    statuses = dict.fromkeys(b.rows, "new")
    statuses[b.not_affected] = "not_affected"
    statuses[b.suppressed] = "suppressed"
    return statuses


async def test_a_branch_gate_is_not_changed_by_the_default_branch_resolution(
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    catalog: Callable[[dict[Key, Row]], None],
    axes: None,
) -> None:
    b = _branches(world)
    catalog(b.rows)
    before = await answer(db_factory, b.project.id, b.pr)
    _resolve_automatically(world, b)
    after = await answer(db_factory, b.project.id, b.pr)

    assert after == before
    want = expected(b.rows, _person_statuses(b))
    # The minimist critical still blocks; nothing but the person's
    # not_affected left the open set, and the old snapshot verdict counted
    # for nothing (it said false_positive on every row).
    assert after.gate.gate == "fail"
    assert after.gate.critical_cve_count == want["critical"] == 1
    assert after.critical == (1, 1, 1, 0)
    assert after.gate.reachable_critical_cve_count == 1
    assert after.epss == after.kev == want["open"] == len(b.rows) - 1
    assert after.gate.epss_gate_count == after.gate.kev_gate_count == want["open"]
    assert after.epss_coverage == after.kev_coverage == (want["open"], want["open"])
    assert {k: v for k, v in after.severities if v} == want["severities"]
    assert "axios" in after.upgrades and "minimist" in after.upgrades

    # The same fixture read in current mode loses the resolved findings: the
    # assertions above can fail, and fail on the rows the lifecycle closed.
    calls: list[str] = []
    _use_view(monkeypatch, _forced("current"), calls)
    lifecycle = await answer(db_factory, b.project.id, b.pr)
    assert calls
    assert lifecycle.gate.critical_cve_count == 0
    assert lifecycle.epss == want["open"] - len(b.auto)
    assert "axios" not in lifecycle.upgrades


async def test_the_gate_endpoint_keeps_the_pull_request_red(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The same, through the route a CI job calls with its own ref, and the
    PR comment on the pull request's scan."""
    b = _branches(world)
    _resolve_automatically(world, b)
    headers = _bearer(world.user)
    async with _client() as client:
        gate = await client.get(
            f"/v1/projects/{b.project.id}/gate-result", params={"ref": "pr-12"}, headers=headers
        )
        comment = await client.post(
            f"/v1/scans/{b.pr}/post-pr-comment",
            headers=headers,
            json={"repo_full_name": "bomlens/portal", "pr_number": 12, "dry_run": True},
        )
        main_gate = await client.get(
            f"/v1/projects/{b.project.id}/gate-result", params={"ref": "main"}, headers=headers
        )
    assert gate.status_code == 200, gate.text
    body = gate.json()
    assert (body["gate"], body["critical_cve_count"], body["scan_id"]) == ("fail", 1, str(b.pr))
    assert comment.status_code == 200, comment.text
    assert comment.json()["gate"] == "fail"
    # The default branch itself no longer has the critical.
    assert main_gate.json()["critical_cve_count"] == 0


async def test_a_persons_not_affected_is_honoured_on_every_scan_of_the_package(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """D2b-12: the verdict is knowledge about the package, not the scan. A
    past release scan and the pull request scan both stop counting the
    minimist critical once a person says ``not_affected`` on its identity
    row; the old snapshot verdict on another row does not decide anything."""
    b = _branches(world)
    report = load(NPM)
    release = world.scan(b.project, kind="source", ref="release/1.0", age=timedelta(days=30))
    release_rows = world.persist(release, only(report, "minimist"), "source")
    assert release_rows[b.critical].security_finding_id == b.rows[b.critical].security_finding_id
    # The release snapshot row says not_affected; after the cutover that is
    # an old verdict, and the critical still counts. Written as from before
    # the cutover, which the write ban would refuse after it.
    with cutover_held_aside(world.s, b.project.id):
        world.s.execute(
            sa.update(VF).where(VF.id == release_rows[b.critical].id).values(status="not_affected")
        )

    async def critical(scan_id: uuid.UUID) -> tuple[str, int]:
        async with db_factory() as session:
            result = await evaluate_gate(session, b.project.id, scan_id=scan_id)
        return result.gate, result.critical_cve_count

    assert await critical(b.pr) == ("fail", 1)
    assert await critical(release) == ("fail", 1)

    world.set_finding(
        b.rows[b.critical].security_finding_id,
        verdict_status="not_affected",
        analysis_state="not_affected",
        analyst_user_id=world.user.id,
        analyzed_at=datetime.now(tz=UTC),
    )
    assert (await critical(b.pr))[1] == 0
    assert (await critical(release))[1] == 0
    # A person's later exploitable opens it again on both.
    world.set_finding(b.rows[b.critical].security_finding_id, verdict_status="exploitable")
    assert await critical(b.pr) == ("fail", 1)
    assert await critical(release) == ("fail", 1)


async def test_the_comment_counts_a_suppression_that_sarif_leaves_out(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The one deliberate divergence, read from the identity row: the PR
    comment and the gate count a person's ``suppressed``, SARIF does not. A
    person's ``not_affected`` leaves both; the unlinked row is in both."""
    b = _branches(world)
    _resolve_automatically(world, b)
    got = await answer(db_factory, b.project.id, b.pr)
    want = expected(b.rows, _person_statuses(b))

    def entry(key: Key) -> tuple[str, str, str]:
        name, _, version = key[1].removeprefix("pkg:npm/").partition("@")
        return key[0], name, version

    assert entry(b.suppressed) not in got.sarif
    assert entry(b.not_affected) not in got.sarif
    assert entry(b.unlinked) in got.sarif
    assert entry(b.critical) in got.sarif
    assert {entry(k) for k in b.auto} <= set(got.sarif)
    assert len(got.sarif) == want["sarif"] == len(b.rows) - 2
    # The comment's numbers include the suppression and not the not_affected.
    severities = dict(got.severities)
    assert sum(severities.values()) == want["open"] == len(b.rows) - 1
    assert severities == {**dict.fromkeys(severities, 0), **want["severities"]}


# ---------------------------------------------------------------------------
# Statement count
# ---------------------------------------------------------------------------


async def test_the_gate_path_runs_the_same_statements_for_any_size_and_either_layer(
    world: World,
    db_factory: async_sessionmaker[Any],
    catalog: Callable[[dict[Key, Row]], None],
    axes: None,
) -> None:
    report = load(NPM)
    sizes: dict[str, tuple[Project, uuid.UUID]] = {}
    for label, part in (("small", only(report, "minimist")), ("big", report)):
        project = world.project()
        scan_id = world.scan(project, kind="source", ref="main")
        rows = world.persist(scan_id, part, "source")
        catalog(rows)
        assert len(rows) == (2 if label == "small" else 34)
        sizes[label] = (project, scan_id)

    engine = db_factory.kw["bind"].sync_engine
    statements: list[str] = []

    def record(*args: Any) -> None:
        statements.append(args[2])

    async def count(project: Project, scan_id: uuid.UUID) -> dict[str, int]:
        counts: dict[str, int] = {}
        async with db_factory() as session:
            for name, call in (
                ("gate", lambda: evaluate_gate(session, project.id, scan_id=scan_id)),
                ("sarif", lambda: gate_api._open_findings_for_sarif(session, scan_id=scan_id)),
                (
                    "comment",
                    lambda: gate_api._build_summary_for_scan(
                        session, project_id=project.id, scan_id=scan_id
                    ),
                ),
            ):
                statements.clear()
                await call()
                counts[name] = len(statements)
        return counts

    event.listen(engine, "before_cursor_execute", record)
    try:
        before = {label: await count(*sizes[label]) for label in sizes}
        for project, _ in sizes.values():
            world.cut_over(project, "sca")
        after = {label: await count(*sizes[label]) for label in sizes}
    finally:
        event.remove(engine, "before_cursor_execute", record)

    # The listener saw the statements (equal zeros would pass too).
    assert all(n > 0 for n in before["small"].values()), before
    assert before["small"] == before["big"] == after["small"] == after["big"], (before, after)


# ---------------------------------------------------------------------------
# Permission matrix: the 404 comes before any state of the pair
# ---------------------------------------------------------------------------


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


def _client() -> AsyncClient:
    from main import app

    return AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://testserver",
    )


async def _calls(
    client: AsyncClient, project_id: uuid.UUID, scan_id: uuid.UUID, headers: dict[str, str]
) -> dict[str, Any]:
    """The three gate routes, for a project and a scan of it."""
    return {
        "gate": await client.get(f"/v1/projects/{project_id}/gate-result", headers=headers),
        "pinned": await client.get(
            f"/v1/projects/{project_id}/gate-result",
            params={"scan_id": str(scan_id)},
            headers=headers,
        ),
        "sarif": await client.get(f"/v1/projects/{project_id}/gate-result/sarif", headers=headers),
        "comment": await client.post(
            f"/v1/scans/{scan_id}/post-pr-comment",
            headers=headers,
            json={"repo_full_name": "bomlens/portal", "pr_number": 12, "dry_run": True},
        ),
    }


def _shape(response: Any, ids: tuple[uuid.UUID, ...]) -> tuple[int, str, str, str]:
    """A 404 as a caller sees it, with the ids the caller sent masked."""
    body = response.json()
    detail = str(body.get("detail"))
    for value in ids:
        detail = detail.replace(str(value), "<id>")
    return response.status_code, response.headers["content-type"], body.get("title"), detail


@pytest.mark.parametrize("cut_over", [False, True])
@pytest.mark.parametrize("caller", ["outsider", "sibling_key"])
async def test_a_caller_without_access_gets_the_missing_resource_404(
    world: World, cut_over: bool, caller: str
) -> None:
    """Hardening rule 1. The gate routes have no 403 and no 409: their only
    state-derived answers are the verdict itself and the pinned scan's 404.
    The permission 404 comes first, whatever the pair's cutover state and
    whatever the person decided, and it is the 404 a project or scan that
    does not exist gets: the response does not tell the caller the resource
    exists, nor which project a scan belongs to."""
    b = _branches(world)
    _resolve_automatically(world, b)
    if not cut_over:
        world.s.execute(
            sa.update(SecurityCheckJudgmentState)
            .where(SecurityCheckJudgmentState.project_id == b.project.id)
            .values(sca_verdict_cutover_at=None)
        )
        world.s.commit()
    sibling = world.project()

    from main import app

    if caller == "outsider":
        headers = _bearer(world.member(world.other_team()))
    else:
        # A key scoped to a sibling project of the same team.
        principal = dataclasses.replace(
            principal_for(world.user, team_ids=[world.team.id], role="developer"),
            api_key_project_id=sibling.id,
        )
        app.dependency_overrides[gate_api._principal_from_jwt_or_api_key] = lambda: principal
        headers = {}
    try:
        async with _client() as client:
            real = await _calls(client, b.project.id, b.pr, headers)
            missing_project, missing_scan = uuid.uuid4(), uuid.uuid4()
            missing = await _calls(client, missing_project, missing_scan, headers)
    finally:
        app.dependency_overrides.pop(gate_api._principal_from_jwt_or_api_key, None)

    for name in real:
        assert real[name].status_code == 404, (name, real[name].text)
        assert real[name].headers["content-type"].startswith(PROBLEM_JSON), name
        assert _shape(real[name], (b.project.id, b.pr)) == _shape(
            missing[name], (missing_project, missing_scan)
        ), name
    # The comment route is called with a scan id only: its 404 must not name
    # the project the scan belongs to.
    assert str(b.project.id) not in real["comment"].text


async def test_a_member_reads_the_verdict_and_the_scoped_key_its_own_project(
    world: World,
) -> None:
    """The other side of the matrix: the same routes answer 200 to a member
    and to a key scoped to the project itself, after the cutover."""
    b = _branches(world)
    from main import app

    async with _client() as client:
        member = await _calls(client, b.project.id, b.pr, _bearer(world.user))
    principal = dataclasses.replace(
        principal_for(world.user, team_ids=[world.team.id], role="developer"),
        api_key_project_id=b.project.id,
    )
    app.dependency_overrides[gate_api._principal_from_jwt_or_api_key] = lambda: principal
    try:
        async with _client() as client:
            key = await _calls(client, b.project.id, b.pr, {})
    finally:
        app.dependency_overrides.pop(gate_api._principal_from_jwt_or_api_key, None)
    for name in member:
        assert member[name].status_code == 200, (name, member[name].text)
        assert key[name].status_code == 200, (name, key[name].text)
    assert member["pinned"].json()["critical_cve_count"] == 1


async def test_the_pinned_scan_404_is_for_members_only(world: World) -> None:
    """A member pinning a scan of another project gets the snapshot 404; an
    outsider asking the same gets the project 404 first."""
    b = _branches(world)
    other = world.project()
    other_scan = world.scan(other, kind="source", ref="main")
    outsider = world.member(world.other_team())
    async with _client() as client:
        member = await client.get(
            f"/v1/projects/{b.project.id}/gate-result",
            params={"scan_id": str(other_scan)},
            headers=_bearer(world.user),
        )
        stranger = await client.get(
            f"/v1/projects/{b.project.id}/gate-result",
            params={"scan_id": str(b.pr)},
            headers=_bearer(outsider),
        )
    assert (member.status_code, member.json()["title"]) == (404, "Scan Snapshot Not Found")
    assert (stranger.status_code, stranger.json()["title"]) == (404, "Project Not Found")


@pytest.mark.parametrize("error", ["ProjectForbidden", "ProjectSlugConflict"])
async def test_any_project_refusal_on_the_comment_is_the_unknown_scan_404(
    world: World, monkeypatch: pytest.MonkeyPatch, error: str
) -> None:
    """Only ProjectNotFound reaches the comment route today. A 403 or 409 a
    later project check might raise would tell an outsider the scan exists,
    so every project refusal answers as a scan that does not exist."""
    from services import project_service

    b = _branches(world)
    refusal = getattr(project_service, error)

    async def refuse(*_: Any, **__: Any) -> Project:
        raise refusal("refused")

    monkeypatch.setattr(gate_api, "_load_project_for_gate", refuse)
    body = {"repo_full_name": "bomlens/portal", "pr_number": 12, "dry_run": True}
    missing = uuid.uuid4()
    async with _client() as client:
        real = await client.post(
            f"/v1/scans/{b.pr}/post-pr-comment", headers=_bearer(world.user), json=body
        )
        absent = await client.post(
            f"/v1/scans/{missing}/post-pr-comment", headers=_bearer(world.user), json=body
        )
    assert real.status_code == 404, real.text
    assert _shape(real, (b.pr,)) == _shape(absent, (missing,))
    assert "refused" not in real.text


def _compiled(statement: Any) -> str:
    from sqlalchemy.dialects import postgresql

    return str(statement.compile(dialect=postgresql.dialect()))


@pytest.mark.parametrize(
    "build",
    [
        pytest.param(lambda: sca_verdict.verdict_select("scan_pinned"), id="verdict_select"),
        pytest.param(lambda: select(policy_gate._gate_verdict()), id="gate_view"),
        pytest.param(lambda: select(gate_api._scan_verdict()), id="comment_sarif_view"),
    ],
)
def test_the_gate_reads_no_exception(build: Callable[[], Any]) -> None:
    """D2b-13 on the SQL itself: what the gate path reads names neither the
    applied exception column nor the exception table. The compiled text is
    checked for the columns it does select, so an empty string cannot pass."""
    sql = _compiled(build())
    assert "vulnerability_finding_id" in sql and "verdict_status" in sql
    assert "active_exception_id" not in sql
    assert "finding_exceptions" not in sql
