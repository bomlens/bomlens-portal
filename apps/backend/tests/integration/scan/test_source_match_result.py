# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""How the components a source match added are stored and judged, from the real
engine output in ``fixtures/bomlens-match``."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import shutil
import uuid
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, TypeVar

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import Session

from core.config import database_url
from core.db import sync_session_scope
from integrations.bomlens.contract import BomLensContractError
from models import (
    Component,
    ComponentApproval,
    ComponentVersion,
    License,
    LicenseFinding,
    LicensePolicy,
    ScanArtifact,
    ScanComponent,
    Vulnerability,
    VulnerabilityFinding,
)
from services.eol import eol_catalog
from services.malicious import malicious_catalog
from services.policy_gate import compute_component_policy_categories, evaluate_gate
from services.vulnerability_matching import _load_matched_component_index
from tasks._scan_pipeline import mark_succeeded
from tasks.bomlens_result import apply_bomlens_result
from tasks.scan_source import _auto_create_conditional_approvals
from tasks.source_match_result import judge_source_match
from tests._db_required import migrate_to_head
from tests._source_match_world import MatchWorld, remove_worlds

pytestmark = pytest.mark.integration

MATCHED = Path(__file__).resolve().parents[2] / "fixtures" / "bomlens-match" / "matched"
OPENSSL = "pkg:github/openssl/openssl@1.1.1w"
LODASH = "pkg:npm/lodash@4.17.21"
JUDGE = partial(judge_source_match, generation=1, host="match.example.com")
T = TypeVar("T")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sync_session: Session
) -> Iterator[MatchWorld]:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    yield MatchWorld(sync_session, tmp_path)
    remove_worlds()


def _rewrite(folder: Path, role: str, edit: Callable[[dict[str, Any]], None]) -> None:
    path = folder / "bomlens-result.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    (output,) = (o for o in manifest["outputs"] if o["role"] == role)
    document = json.loads((folder / output["path"]).read_text(encoding="utf-8"))
    edit(document)
    data = json.dumps(document).encode()
    (folder / output["path"]).write_bytes(data)
    for entry in manifest["outputs"]:
        if entry["path"] == output["path"]:
            entry.update(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))
    path.write_text(json.dumps(manifest), encoding="utf-8")


def _mark_sensitive(folder: Path, role: str) -> None:
    path = folder / "bomlens-result.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    (output,) = (o for o in manifest["outputs"] if o["role"] == role)
    output["sensitive"] = True
    path.write_text(json.dumps(manifest), encoding="utf-8")


def _scan(
    world: MatchWorld,
    *,
    hour: int = 0,
    matching: bool = True,
    edits: dict[str, Callable[[dict[str, Any]], None]] | None = None,
) -> uuid.UUID:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCHED, folder)
    for role, edit in (edits or {}).items():
        _rewrite(folder, role, edit)
    scan_id = world.start_scan(hour=hour)
    apply_bomlens_result(
        scan_uuid=scan_id, output_dir=folder, judge_source_match=JUDGE if matching else None
    )
    mark_succeeded(scan_id)
    return scan_id


def _stored(scan_id: uuid.UUID) -> dict[str, tuple[str, dict[str, Any]]]:
    """Version and raw data by package URL."""
    with sync_session_scope() as session:
        rows = session.execute(
            select(ComponentVersion.purl_with_version, ComponentVersion.version, ScanComponent)
            .join(ScanComponent, ScanComponent.component_version_id == ComponentVersion.id)
            .where(ScanComponent.scan_id == scan_id)
        ).all()
        found = {purl: (version, dict(row.raw_data or {})) for purl, version, row in rows}
        assert len(found) == len(rows)
        return found


def _licenses(scan_id: uuid.UUID, purl: str) -> set[tuple[str | None, str, str | None]]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(License.spdx_id, LicenseFinding.kind, LicenseFinding.raw_data["source"].astext)
            .join(LicenseFinding, LicenseFinding.license_id == License.id)
            .join(ComponentVersion, ComponentVersion.id == LicenseFinding.component_version_id)
            .where(LicenseFinding.scan_id == scan_id, ComponentVersion.purl_with_version == purl)
        ).all()
        found = {(spdx_id, str(kind), source) for spdx_id, kind, source in rows}
        assert len(found) == len(rows)
        return found


def _ask(question: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def run() -> T:
        engine = create_async_engine(database_url())
        try:
            async with AsyncSession(engine) as session:
                return await question(session)
        finally:
            await engine.dispose()

    return asyncio.run(run())


def _forbidden(scan_id: uuid.UUID, *exceptions: dict[str, Any]) -> set[str]:
    """The names of the scan's components a policy with ``exceptions`` forbids."""
    policy = LicensePolicy(
        enabled=True,
        license_exceptions=list(exceptions),
        category_overrides={},
        compound_operator_strategy={},
        unknown_license_category="conditional",
    )
    verdicts = _ask(lambda s: compute_component_policy_categories(s, scan_id, policy))
    with sync_session_scope() as session:
        purls = {
            row.id: row.purl_with_version
            for row in session.scalars(
                select(ComponentVersion).where(ComponentVersion.id.in_(list(verdicts)))
            )
        }
    return {
        purls[key].rpartition("/")[2].partition("@")[0]
        for key, verdict in verdicts.items()
        if verdict.category == "forbidden"
    }


def test_the_stored_components_are_the_ones_the_outcome_names(world: MatchWorld) -> None:
    scan_id = _scan(world)

    result = world.result(scan_id)
    assert result is not None
    assert (result.status, result.included_count, result.review_count) == ("verified", 7, 6)
    named = {item["purl"] for item in world.evidence()["main"].components}
    stored = _stored(scan_id)
    assert set(stored) == named | {LODASH}
    assert stored[OPENSSL] == ("1.1.1w", {"source": "scanoss", "matched_files": 2})
    assert stored["pkg:github/example/named"][0] == "unknown"


def test_a_declared_library_stays_one_component_with_the_match_noted(world: MatchWorld) -> None:
    scan_id = _scan(world)

    _, raw = _stored(scan_id)[LODASH]
    assert raw["bom-ref"] == LODASH
    assert raw["fingerprint_match"] == {
        "purl": "pkg:npm/lodash",
        "version": "4.17.21",
        "matched_files": 2,
        "licenses": ["MIT"],
    }
    assert {kind for _, kind, _ in _licenses(scan_id, LODASH)} == {"declared"}


def test_every_licence_a_match_lists_is_stored_on_its_own(world: MatchWorld) -> None:
    scan_id = _scan(world)

    def expect(*names: str) -> set[tuple[str | None, str, str | None]]:
        return {(name, "detected", "scanoss") for name in names}

    base = "pkg:github/example"
    assert _licenses(scan_id, f"{base}/mitgpl@1.0.0") == expect("MIT", "GPL-2.0-only")
    assert _licenses(scan_id, f"{base}/twogpl@1.0.0") == expect("GPL-2.0-only", "GPL-3.0-only")
    assert _licenses(scan_id, f"{base}/sixlic@1.0.0") == expect(
        "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "GPL-2.0-only", "ISC", "LGPL-2.1-or-later"
    )
    assert _licenses(scan_id, f"{base}/named") == expect("Apache-2.0", "Example Source Licence")


def test_a_changed_licence_of_a_match_is_asked_about_again(world: MatchWorld) -> None:
    """In the order of the pipeline: the components first, then the approvals."""

    def scan(hour: int, licence: str) -> list[tuple[str, list[str] | None]]:
        def edit(document: dict[str, Any]) -> None:
            for component in document["components"]:
                if component["name"] == "openssl":
                    component["licenses"] = [{"license": {"id": licence}}]

        edits = {"sbom.cyclonedx": edit, "vendored.cyclonedx": edit}
        scan_id = _scan(world, hour=hour, edits=edits)
        _auto_create_conditional_approvals(scan_uuid=scan_id, project_id=world.project_id)
        mine = ComponentApproval.project_id == world.project_id
        with sync_session_scope() as session:
            rows = session.scalars(
                select(ComponentApproval)
                .join(Component, Component.id == ComponentApproval.component_id)
                .where(mine, Component.name == "openssl")
                .order_by(ComponentApproval.created_at)
            )
            found = [(str(row.status), row.decided_license_ids) for row in rows]
            session.execute(
                update(ComponentApproval)
                .where(mine, ComponentApproval.status == "pending")
                .values(
                    status="approved", decided_license_ids=[licence], decided_at=datetime.now(UTC)
                )
            )
            session.commit()
        return found

    assert scan(0, "MPL-2.0") == [("pending", None)]
    assert scan(1, "MPL-2.0") == [("approved", ["MPL-2.0"])]
    assert scan(2, "EPL-2.0") == [("approved", ["MPL-2.0"]), ("pending", None)]


def test_the_gate_blocks_on_any_licence_of_a_match(world: MatchWorld) -> None:
    scan_id = _scan(world)

    gate = _ask(lambda s: evaluate_gate(s, world.project_id, scan_id=scan_id))
    assert (gate.gate, gate.forbidden_license_count) == ("fail", 4)
    assert _forbidden(scan_id) == {"onegpl", "mitgpl", "twogpl", "sixlic"}


def test_an_exception_for_one_licence_covers_that_licence_only(world: MatchWorld) -> None:
    scan_id = _scan(world)

    def waive(name: str, licence: str = "GPL-2.0-only") -> dict[str, Any]:
        return {
            "spdx_id": licence,
            "component_purl": f"pkg:github/example/{name}@1.0.0",
        }

    assert _forbidden(scan_id, {"spdx_id": "GPL-2.0-only"}) == {"twogpl"}
    assert _forbidden(scan_id, waive("mitgpl")) == {"onegpl", "twogpl", "sixlic"}
    assert _forbidden(scan_id, waive("twogpl"), waive("sixlic")) == {"onegpl", "mitgpl", "twogpl"}
    assert _forbidden(scan_id, waive("twogpl"), waive("twogpl", "GPL-3.0-only")) == {
        "onegpl",
        "mitgpl",
        "sixlic",
    }


def test_a_matched_component_gets_the_catalog_verdicts(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    index = malicious_catalog.load_index()
    assert index is not None
    listed = replace(index, packages={**index.packages, "pkg:github/example/named": "MAL-1"})
    monkeypatch.setattr(malicious_catalog, "load_index", lambda: listed)
    _scan(world)

    with sync_session_scope() as session:
        states = dict(
            session.execute(
                select(ComponentVersion.purl_with_version, ComponentVersion.malicious_state).where(
                    ComponentVersion.purl_with_version.in_([OPENSSL, "pkg:github/example/named"])
                )
            )
            .tuples()
            .all()
        )
    assert states == {OPENSSL: "clear", "pkg:github/example/named": "flagged"}


@pytest.mark.parametrize("broken_one", [eol_catalog, malicious_catalog])
def test_a_catalog_that_cannot_answer_does_not_fail_the_scan_or_stop_the_other(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch, broken_one: Any
) -> None:
    def broken(*_: Any) -> None:
        raise RuntimeError("no catalog")

    asked: list[str] = []
    for catalog in (eol_catalog, malicious_catalog):
        monkeypatch.setattr(
            catalog,
            "stamp_component_version",
            broken
            if catalog is broken_one
            else lambda row, *_: asked.append(row.purl_with_version),
        )
    assert OPENSSL in _stored(_scan(world))
    assert OPENSSL in asked


@pytest.mark.parametrize("role", ["sbom.cyclonedx", "vulnerabilities.trivy"])
def test_a_scan_whose_sbom_or_report_is_marked_sensitive_fails(
    world: MatchWorld, role: str
) -> None:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCHED, folder)
    _mark_sensitive(folder, role)
    with pytest.raises(BomLensContractError, match="marked sensitive"):
        apply_bomlens_result(scan_uuid=world.start_scan(hour=0), output_dir=folder)


def test_a_licence_report_marked_sensitive_is_left_out_and_the_scan_goes_on(
    world: MatchWorld,
) -> None:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCHED.parents[1] / "bomlens" / "source-deep-license", folder)
    _mark_sensitive(folder, "license-scan.scancode")
    scan_id = world.start_scan(hour=0)
    applied = apply_bomlens_result(scan_uuid=scan_id, output_dir=folder)

    with sync_session_scope() as session:
        kinds = set(
            session.scalars(select(ScanArtifact.kind).where(ScanArtifact.scan_id == scan_id))
        )
    assert kinds == {"sbom_cyclonedx", "trivy_sbom_report"}
    assert applied.detections_persisted > 0


def test_the_evidence_is_what_is_stored(world: MatchWorld) -> None:
    """Both from the one reading of the SBOM, whatever is in the file by then."""
    seen: list[Any] = []

    def look(result: Any, folder: Path, libraries: Any) -> Any:
        (folder / "demo_1.0.0_bom.json").write_text("{}")
        seen.append(JUDGE(result, folder, libraries))
        return seen[0]

    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCHED, folder)
    scan_id = world.start_scan(hour=0)
    apply_bomlens_result(scan_uuid=scan_id, output_dir=folder, judge_source_match=look)
    assert {c.purl for c in seen[0].components} == set(_stored(scan_id)) - {LODASH}


def test_two_versions_of_a_library_are_two_rows(world: MatchWorld) -> None:
    def newer(sbom: dict[str, Any]) -> None:
        (component,) = (c for c in sbom["components"] if c["name"] == "openssl")
        component["version"] = "3.0.0"

    first = _scan(world)
    second = _scan(world, hour=1, edits={"sbom.cyclonedx": newer})

    assert OPENSSL in _stored(first)
    after = _stored(second)
    assert after["pkg:github/openssl/openssl@3.0.0"][0] == "3.0.0"
    assert OPENSSL not in after


def test_a_scan_finds_only_its_own_matched_components(world: MatchWorld) -> None:
    def gone(sbom: dict[str, Any]) -> None:
        sbom["components"] = [c for c in sbom["components"] if c["name"] != "openssl"]

    first, second = _scan(world), _scan(world, hour=1, edits={"sbom.cyclonedx": gone})
    with sync_session_scope() as session:
        found = [_load_matched_component_index(session, scan_uuid=s) for s in (first, second)]
    assert "pkg:github/openssl/openssl" in found[0]
    assert set(found[0]) - set(found[1]) == {"pkg:github/openssl/openssl"}


def test_cves_reported_without_the_version_reach_the_component_and_the_evidence(
    world: MatchWorld,
) -> None:
    """Trivy names a component as the SBOM does, and a match has no version there.

    Trivy itself reports nothing for these package URLs today, so the entries
    are the capture's own lodash ones under openssl's name.
    """
    cves = [f"CVE-2099-{uuid.uuid4().int % 10**9}" for _ in range(2)]

    def report(document: dict[str, Any]) -> None:
        (block,) = document["Results"]
        entry = block["Vulnerabilities"][0]
        extra = []
        for cve in cves:
            found = copy.deepcopy(entry)
            found.update(
                VulnerabilityID=cve,
                PkgName="openssl",
                InstalledVersion="",
                PkgIdentifier={"PURL": "pkg:github/openssl/openssl"},
                Severity="CRITICAL",
                VendorIDs=[],
            )
            extra.append(found)
        document["Results"].append(
            {"Target": "x", "Class": "lang-pkgs", "Type": "github", "Vulnerabilities": extra}
        )

    scan_id = _scan(world, edits={"vulnerabilities.trivy": report})

    with sync_session_scope() as session:
        found = session.execute(
            select(Vulnerability.external_id, ComponentVersion.purl_with_version)
            .join(VulnerabilityFinding, VulnerabilityFinding.vulnerability_id == Vulnerability.id)
            .join(
                ComponentVersion, ComponentVersion.id == VulnerabilityFinding.component_version_id
            )
            .where(VulnerabilityFinding.scan_id == scan_id)
        ).all()
    assert sorted(cve for cve, purl in found if purl == OPENSSL) == sorted(cves)
    # The declared component keeps its own.
    assert len([cve for cve, purl in found if purl == LODASH]) == 2
    critical = {c["purl"]: c["critical_cves"] for c in world.evidence()["main"].components}
    assert critical[OPENSSL] == sorted(cves)


def test_no_artifact_quotes_the_scanned_sources(world: MatchWorld) -> None:
    scan_id = _scan(world)

    with sync_session_scope() as session:
        kinds = {
            str(row.kind)
            for row in session.scalars(select(ScanArtifact).where(ScanArtifact.scan_id == scan_id))
        }
    assert kinds == {"sbom_cyclonedx", "trivy_sbom_report"}


def test_a_scan_nobody_asked_to_match_records_no_result(world: MatchWorld) -> None:
    scan_id = _scan(world, matching=False)
    assert world.result(scan_id) is None
    assert OPENSSL in _stored(scan_id)
