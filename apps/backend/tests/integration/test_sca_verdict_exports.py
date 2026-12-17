# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The SBOM and VEX exports read the verdict in ``scan_pinned`` mode (unit 2b-07).

Snapshot rows come from captured Trivy output persisted through the real
save paths (hardening rule 3): an npm lockfile source scan (axios carries 25
CVEs), a Rocky 9 image (rpm purls with an epoch and qualifiers) and a CentOS
7 CycloneDX SBOM scan (rpm purls with qualifiers). The save links every row to
its identity row (unit 2b-02); the cutover is a timestamp on the pair's
judgment state, set here directly, as unit 2b-10a will set it.

* Before the cutover every export is byte for byte what reading the snapshot
  columns gives, in either read mode, while the identity rows say something
  else.
* After the cutover a past release scan's export never shows the automatic
  resolution: the default branch moved off axios 0.21.0 and the lifecycle
  resolved its findings, yet the release scan's SBOM and VEX still list them
  as in triage. A person's verdict on the identity row is shown (D2b-12, the
  documented trade: the verdict is knowledge about the package, not the
  scan), the old snapshot verdict is not, and an unlinked row reads ``new``.
* The statement count of an export does not grow with the findings, and does
  not change at the cutover.
"""

from __future__ import annotations

import json
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session
from sqlalchemy.sql.selectable import Subquery

from models import (
    ComponentVersion,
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
from services import sbom_export, sca_verdict, vex_export
from services.sbom_export import export_sbom
from services.vex_export import CYCLONEDX_STATE_MAP, export_vex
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

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "trivy"
NPM = "npm-lockfile-source-report.json"
ROCKY = "rocky-9-image-report.json"
CENTOS = "centos7-rpm-sbom-report.json"
AXIOS = "pkg:npm/axios@0.21.0"
LODASH = "pkg:npm/lodash@4.17.15"
MINIMIST = "pkg:npm/minimist@1.2.0"

#: Every export that carries a verdict: the two VEX formats, and the two
#: CycloneDX SBOM formats (SPDX has no vulnerability analysis).
EXPORTS: tuple[tuple[str, str], ...] = (
    ("vex", "openvex"),
    ("vex", "cyclonedx"),
    ("sbom", "cyclonedx-json"),
    ("sbom", "cyclonedx-xml"),
)
_CDX_NS = "{http://cyclonedx.org/schema/bom/1.6}"

Key = tuple[str, str]  # (CVE id, purl_with_version)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def load(name: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return report


def only(report: dict[str, Any], *names: str) -> dict[str, Any]:
    """The report with the vulnerabilities of the named packages only."""
    trimmed: dict[str, Any] = json.loads(json.dumps(report))
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["PkgName"] in names
        ]
    return trimmed


def without(report: dict[str, Any], name: str) -> dict[str, Any]:
    trimmed: dict[str, Any] = json.loads(json.dumps(report))
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["PkgName"] != name
        ]
    return trimmed


# ---------------------------------------------------------------------------
# World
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
        self.user = User(
            email=f"analyst-{suffix}@example.com", hashed_password="x", full_name="Analyst"
        )
        session.add(self.user)
        session.commit()

    def project(self) -> Project:
        suffix = uuid.uuid4().hex[:10]
        project = Project(
            team_id=self.team.id, name=f"P {suffix}", slug=f"p-{suffix}", visibility="team"
        )
        self.s.add(project)
        self.s.commit()
        return project

    def scan(self, project: Project, *, kind: str, ref: str | None) -> uuid.UUID:
        scan = Scan(
            project_id=project.id,
            kind=kind,
            status="succeeded",
            progress_percent=100,
            ref=ref,
            scan_metadata={},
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

    def persist(self, scan_id: uuid.UUID, report: dict[str, Any], kind: str) -> dict[Key, Any]:
        """Persist the captured report through the save path of its kind and
        return the snapshot rows, each linked to its identity row."""
        if kind == "container":
            _persist_trivy_report(self.s, scan_uuid=scan_id, report=report)
        else:
            self._components(scan_id, report)
            persist_trivy_findings(self.s, scan_uuid=scan_id, trivy_report=report)
        self.s.commit()
        rows = self.rows(scan_id)
        assert rows and all(r.security_finding_id is not None for r in rows.values())
        return rows

    def rows(self, scan_id: uuid.UUID) -> dict[Key, Any]:
        self.s.expire_all()
        found = self.s.execute(
            select(
                Vulnerability.external_id,
                ComponentVersion.purl_with_version,
                VF.id,
                VF.security_finding_id,
            )
            .join(Vulnerability, Vulnerability.id == VF.vulnerability_id)
            .join(ComponentVersion, ComponentVersion.id == VF.component_version_id)
            .where(VF.scan_id == scan_id)
        ).all()
        return {(r.external_id, r.purl_with_version): r for r in found}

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

    def set_finding(self, fid: uuid.UUID, **values: Any) -> None:
        self.s.execute(sa.update(F).where(F.id == fid).values(**values))
        self.s.commit()


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


async def render(
    factory: async_sessionmaker[Any],
    project_id: uuid.UUID,
    scan_id: uuid.UUID | None,
    exports: tuple[tuple[str, str], ...] = EXPORTS,
) -> dict[str, str]:
    """Each export's body. The SBOM is pinned to ``scan_id`` (feature #28);
    the VEX document is always of the project's current scan."""
    bodies: dict[str, str] = {}
    async with factory() as session:
        for kind, fmt in exports:
            if kind == "vex":
                body, _, _ = await export_vex(session, project_id=project_id, fmt=fmt)
            else:
                body, _, _ = await export_sbom(
                    session, project_id=project_id, fmt=fmt, scan_id=scan_id
                )
            bodies[f"{kind}/{fmt}"] = body
    return bodies


def analyses(bodies: dict[str, str]) -> dict[str, dict[Key, tuple[str, str | None]]]:
    """``(state, free text)`` per ``(CVE, purl)`` of each export, read back
    from the bytes: OpenVEX statuses, CycloneDX ``analysis`` in JSON and XML."""
    out: dict[str, dict[Key, tuple[str, str | None]]] = {}
    if "vex/openvex" in bodies:
        openvex = json.loads(bodies["vex/openvex"])
        out["vex/openvex"] = {
            (s["vulnerability"]["name"], s["products"][0]["@id"]): (
                s["status"],
                s.get("impact_statement"),
            )
            for s in openvex["statements"]
        }
    if "vex/cyclonedx" in bodies:
        cdx_vex = json.loads(bodies["vex/cyclonedx"])
        out["vex/cyclonedx"] = {
            (v["id"], v["affects"][0]["ref"]): (
                v["analysis"]["state"],
                v["analysis"].get("detail"),
            )
            for v in cdx_vex["vulnerabilities"]
        }
    if "sbom/cyclonedx-json" in bodies:
        sbom = json.loads(bodies["sbom/cyclonedx-json"])
        purl_of = {c["bom-ref"]: c["purl"] for c in sbom["components"]}
        out["sbom/cyclonedx-json"] = {
            (v["id"], purl_of[v["affects"][0]["ref"]]): (
                v["analysis"]["state"],
                v["analysis"].get("detail"),
            )
            for v in sbom.get("vulnerabilities", [])
        }
    if "sbom/cyclonedx-xml" not in bodies:
        return out
    root = ET.fromstring(bodies["sbom/cyclonedx-xml"])
    xml_purl_of = {
        c.get("bom-ref"): c.findtext(f"{_CDX_NS}purl") or ""
        for c in root.iter(f"{_CDX_NS}component")
    }
    out["sbom/cyclonedx-xml"] = {
        (
            v.findtext(f"{_CDX_NS}id") or "",
            xml_purl_of[v.find(f"{_CDX_NS}affects/{_CDX_NS}target/{_CDX_NS}ref").text],  # type: ignore[union-attr]
        ): (
            v.findtext(f"{_CDX_NS}analysis/{_CDX_NS}state") or "",
            v.findtext(f"{_CDX_NS}analysis/{_CDX_NS}detail"),
        )
        for v in root.iter(f"{_CDX_NS}vulnerability")
    }
    return out


def _snapshot_view(mode: str, *, name: str | None = None) -> Subquery:
    """What the exports read before unit 2b-07: the snapshot row's columns."""
    return select(
        VF.id.label("vulnerability_finding_id"),
        VF.status.label("status"),
        VF.analysis_justification.label("analysis_justification"),
    ).subquery(name or "snapshot")


def _forced(mode: str) -> Callable[..., Subquery]:
    def view(_: str, *, name: str | None = None) -> Subquery:
        return sca_verdict.verdict_view(mode, name=name)  # type: ignore[arg-type]

    return view


def _use_view(
    monkeypatch: pytest.MonkeyPatch, view: Callable[..., Subquery], calls: list[str]
) -> None:
    """Route both exporters' view through ``view``, recording each call, so a
    test can tell the replacement was used and did not pass by default."""

    def recorded(mode: str, *, name: str | None = None) -> Subquery:
        calls.append(mode)
        return view(mode, name=name)

    monkeypatch.setattr(vex_export, "verdict_view", recorded)
    monkeypatch.setattr(sbom_export, "verdict_view", recorded)


# ---------------------------------------------------------------------------
# Before the cutover: byte for byte what the snapshot gives, in both modes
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
async def test_before_the_cutover_every_export_is_the_snapshot_in_both_modes(
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    fixture: str,
    kind: str,
) -> None:
    project = world.project()
    scan_id = world.scan(project, kind=kind, ref="main")
    rows = world.persist(scan_id, load(fixture), kind)
    # Every status a person can choose, some with a note, on the snapshot.
    decided: dict[Key, tuple[str, str | None]] = {}
    for i, (key, row) in enumerate(sorted(rows.items())):
        status = _STATUSES[i % len(_STATUSES)]
        note = f"Snapshot note {i}." if i % 2 else None
        world.set_snapshot(
            row.id, status=status, analysis_state=status, analysis_justification=note
        )
        decided[key] = (status, note)
    # The identity rows say something else; before the cutover they are not
    # the truth, in either mode.
    for row in rows.values():
        world.set_finding(
            row.security_finding_id,
            status="fixed",
            verdict_status="exploitable",
            analysis_justification="Identity note.",
            resolved_at=datetime.now(tz=UTC),
            resolution_context="general",
        )

    calls: list[str] = []
    _use_view(monkeypatch, sca_verdict.verdict_view, calls)
    pinned = await render(db_factory, project.id, scan_id)
    _use_view(monkeypatch, _forced("current"), calls)
    current = await render(db_factory, project.id, scan_id)
    _use_view(monkeypatch, _snapshot_view, calls)
    today = await render(db_factory, project.id, scan_id)
    # Each export asked the view once per render, always for scan_pinned
    # (the replacements answer in their own mode).
    assert calls == ["scan_pinned"] * len(EXPORTS) * 3

    for name in pinned:
        assert pinned[name] == today[name], name
        assert current[name] == today[name], name
    # The bytes carry the snapshot verdicts, all of them, and nothing else.
    expected = {key: (CYCLONEDX_STATE_MAP[status], note) for key, (status, note) in decided.items()}
    read = analyses(pinned)
    assert read["vex/cyclonedx"] == expected
    assert read["sbom/cyclonedx-json"] == expected
    assert read["sbom/cyclonedx-xml"] == expected
    assert {state for state, _ in read["vex/openvex"].values()} == {
        "under_investigation",
        "affected",
        "not_affected",
        "fixed",
    }
    assert all("Identity note." not in body for body in pinned.values())


# ---------------------------------------------------------------------------
# After the cutover: a past release scan never shows the automatic resolution
# ---------------------------------------------------------------------------

_PERSON_NOTE = "The vulnerable path is never called."
_SNAPSHOT_NOTE = "Old snapshot verdict, from before the cutover."


def _release_world(world: World, *, main_later: bool) -> tuple[Project, uuid.UUID, dict[str, Any]]:
    """A release scan with axios 0.21.0; the lifecycle resolved axios's
    findings (the default branch moved off it); a person decided on one
    lodash finding; one minimist row is unlinked; every release row still
    carries an old snapshot verdict. Returns the project, the release scan and
    the keys the assertions need."""
    project = world.project()
    report = load(NPM)
    release = world.scan(project, kind="source", ref="release/1.0")
    rows = world.persist(release, report, "source")
    if main_later:
        main = world.scan(project, kind="source", ref="main")
        world.persist(main, without(report, "axios"), "source")

    # The old verdicts are written before the cutover: after it the write
    # ban (migration 0114) refuses them.
    for row in rows.values():
        world.set_snapshot(
            row.id,
            status="false_positive",
            analysis_state="false_positive",
            analysis_justification=_SNAPSHOT_NOTE,
        )
    world.cut_over(project, "sca")
    axios = sorted(k for k in rows if k[1] == AXIOS)
    assert len(axios) == 25
    resolved = datetime.now(tz=UTC) - timedelta(hours=1)
    for key in axios:
        world.set_finding(
            rows[key].security_finding_id,
            status="fixed",
            resolved_at=resolved,
            resolution_context="general",
        )
    decided = sorted(k for k in rows if k[1] == LODASH)[0]
    world.set_finding(
        rows[decided].security_finding_id,
        status="not_affected",
        verdict_status="not_affected",
        analysis_state="not_affected",
        analysis_justification=_PERSON_NOTE,
        analyst_user_id=world.user.id,
        analyzed_at=resolved,
    )
    unlinked = sorted(k for k in rows if k[1] == MINIMIST)[0]
    world.set_snapshot(rows[unlinked].id, security_finding_id=None)
    return (
        project,
        release,
        {"rows": rows, "axios": axios, "decided": decided, "unlinked": unlinked},
    )


def _assert_pinned(read: dict[Key, tuple[str, str | None]], keys: dict[str, Any], fmt: str) -> None:
    rows = keys["rows"]
    in_triage = "under_investigation" if fmt == "vex/openvex" else "in_triage"
    not_affected = "not_affected"
    assert set(read) == set(rows)
    for key in keys["axios"]:
        assert read[key] == (in_triage, None), (fmt, key)
    assert read[keys["decided"]] == (not_affected, _PERSON_NOTE), fmt
    assert read[keys["unlinked"]] == (in_triage, None), fmt
    others = set(rows) - set(keys["axios"]) - {keys["decided"], keys["unlinked"]}
    assert others
    for key in others:
        assert read[key] == (in_triage, None), (fmt, key)


async def test_a_past_release_sbom_keeps_its_findings_open_after_the_cutover(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    project, release, keys = _release_world(world, main_later=True)
    sbom = (("sbom", "cyclonedx-json"), ("sbom", "cyclonedx-xml"))
    bodies = await render(db_factory, project.id, release, sbom)
    read = analyses(bodies)
    for fmt in ("sbom/cyclonedx-json", "sbom/cyclonedx-xml"):
        _assert_pinned(read[fmt], keys, fmt)
        assert "resolved" not in {state for state, _ in read[fmt].values()}
        assert _SNAPSHOT_NOTE not in bodies[fmt]
    assert ">resolved<" not in bodies["sbom/cyclonedx-xml"]


async def test_a_release_vex_never_shows_the_automatic_resolution(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    # No default branch scan: the VEX document is of the release scan.
    project, release, keys = _release_world(world, main_later=False)
    bodies = await render(db_factory, project.id, release)
    read = analyses(bodies)
    for fmt in ("vex/openvex", "vex/cyclonedx"):
        _assert_pinned(read[fmt], keys, fmt)
        assert not {"fixed", "resolved"} & {state for state, _ in read[fmt].values()}
        assert _SNAPSHOT_NOTE not in bodies[fmt]


# ---------------------------------------------------------------------------
# Statement count
# ---------------------------------------------------------------------------


async def test_an_export_runs_the_same_statements_for_any_size_and_either_layer(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    report = load(NPM)
    sizes: dict[str, tuple[Project, uuid.UUID]] = {}
    for label, part in (("small", only(report, "minimist")), ("big", report)):
        project = world.project()
        scan_id = world.scan(project, kind="source", ref="main")
        rows = world.persist(scan_id, part, "source")
        assert len(rows) == (2 if label == "small" else 34)
        sizes[label] = (project, scan_id)

    engine = db_factory.kw["bind"].sync_engine
    statements: list[str] = []

    def record(*args: Any) -> None:
        statements.append(args[2])

    async def count(project: Project, scan_id: uuid.UUID) -> dict[str, int]:
        counts: dict[str, int] = {}
        for export in EXPORTS:
            statements.clear()
            await render(db_factory, project.id, scan_id, (export,))
            counts["/".join(export)] = len(statements)
        return counts

    event.listen(engine, "before_cursor_execute", record)
    try:
        before = {label: await count(*sizes[label]) for label in sizes}
        for project, _ in sizes.values():
            world.cut_over(project, "sca")
        after = {label: await count(*sizes[label]) for label in sizes}
    finally:
        event.remove(engine, "before_cursor_execute", record)

    # The listener saw the exports' statements (equal zeros would pass too).
    assert all(n > 0 for n in before["small"].values()), before
    assert before["small"] == before["big"] == after["small"] == after["big"], (before, after)
