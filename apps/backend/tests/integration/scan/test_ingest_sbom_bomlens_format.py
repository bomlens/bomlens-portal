"""
SBOM ingest of a BomLens 1.15.13+ document (``BOMLENS_FORMAT_COMPAT_ENABLED``).

The upload is the SBOM BomLens 1.15.16 wrote for ``traefik/whoami`` and the
report is the one Trivy wrote for the 1.15.7 SBOM of the same image
(``tests/fixtures/bomlens-next``, see its PROVENANCE.md). The Trivy stub does
what Trivy 0.76 does with the two files: a standard library named
``pkg:github/golang/go`` matches nothing. The last test runs the real binary
where one with a database is installed.
"""

from __future__ import annotations

import json
import os
import shutil
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from integrations.trivy import TrivyResult
from models import (
    ComponentVersion,
    Scan,
    ScanComponent,
    Vulnerability,
    VulnerabilityFinding,
)
from services import sbom_completeness, scan_outcome
from services.sbom_component_walk import MAX_NESTING_DEPTH, iter_components
from tests._db_required import migrate_to_head
from tests.integration.scan.test_ingest_sbom_pipeline import _seed_queued_sbom_scan

pytestmark = pytest.mark.integration

NEXT = Path(__file__).resolve().parents[2] / "fixtures" / "bomlens-next"
NEW_SBOM = NEXT / "image-go-binary" / "image_1.0.0_bom.json"
OLD_SBOM = NEXT / "image-go-binary-1.15.7" / "image_1.0.0_bom.json"
TRIVY_REPORT = NEXT / "image-go-binary-1.15.7" / "image_1.0.0_security.json"

WEBSOCKET = "pkg:golang/github.com/gorilla/websocket@v1.4.2"
WHOAMI = "pkg:golang/github.com/traefik/whoami@v1.10.1"
STDLIB = "pkg:golang/stdlib@1.20.5"
NEW_STDLIB = "pkg:github/golang/go@go1.20.5"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _workspace(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")


#: What Trivy was handed; the scan workspace is emptied when the task ends.
_READ: dict[Path, bytes] = {}


def _stub_trivy(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    seen: list[Path] = []

    def _fake_run(sbom_path: Path, output_dir: Path, **_kwargs: object) -> TrivyResult:
        seen.append(sbom_path)
        _READ[sbom_path] = sbom_path.read_bytes()
        components = json.loads(sbom_path.read_bytes())["components"]
        stdlib = [c for c in iter_components(components) if c.get("name") == "stdlib"]
        report = json.loads(TRIVY_REPORT.read_text())
        if not any(c.get("purl") == STDLIB for c in stdlib):
            for block in report["Results"]:
                block["Vulnerabilities"] = [
                    v for v in block.get("Vulnerabilities", []) if v["PkgName"] != "stdlib"
                ]
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "trivy-sbom.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return TrivyResult(report_path=report_path, report=report)

    monkeypatch.setattr("tasks.ingest_sbom.run_trivy_sbom", _fake_run)
    return seen


def _ingest(tmp_path: Path, sbom: Path) -> tuple[uuid.UUID, Path]:
    from tasks.ingest_sbom import ingest_sbom_task

    scan_id, project_id = _seed_queued_sbom_scan(tmp_path, sbom_src=sbom)
    result = ingest_sbom_task.apply(args=[str(scan_id)])
    assert result.successful(), f"task failed: {result.traceback}"
    return scan_id, tmp_path / "sbom-ingest" / str(project_id) / f"{scan_id}.cdx.json"


def _stored(session: Session, scan_id: uuid.UUID) -> dict[str, tuple[bool, int | None]]:
    session.expire_all()
    scan = session.get(Scan, scan_id)
    assert scan is not None and scan.status == "succeeded", scan and scan.error_message
    rows = session.execute(
        select(ComponentVersion.purl_with_version, ScanComponent.direct, ScanComponent.depth)
        .join(ScanComponent, ScanComponent.component_version_id == ComponentVersion.id)
        .where(ScanComponent.scan_id == scan_id)
    ).all()
    return {purl: (direct, depth) for purl, direct, depth in rows}


def _findings(session: Session, scan_id: uuid.UUID) -> list[tuple[str, str]]:
    session.expire_all()
    rows = session.execute(
        select(Vulnerability.external_id, ComponentVersion.purl_with_version)
        .join(VulnerabilityFinding, VulnerabilityFinding.vulnerability_id == Vulnerability.id)
        .join(ComponentVersion, ComponentVersion.id == VulnerabilityFinding.component_version_id)
        .where(VulnerabilityFinding.scan_id == scan_id)
    ).all()
    return sorted((cve, purl) for cve, purl in rows)


def _record(session: Session, scan_id: uuid.UUID) -> dict[str, int] | None:
    session.expire_all()
    scan = session.get(Scan, scan_id)
    assert scan is not None
    return (scan.scan_metadata or {}).get("bomlens_format_compat")


def _assert_compat_result(session: Session, scan_id: uuid.UUID) -> None:
    stored = _stored(session, scan_id)
    assert STDLIB in stored and NEW_STDLIB not in stored
    assert not any(purl.startswith("pkg:oci/") for purl in stored)
    assert stored[WHOAMI] == (True, 1)
    # syft lists no entry for a leaf, so it has no depth, as in the 1.15.7 SBOM.
    assert stored[STDLIB] == (False, None)
    findings = _findings(session, scan_id)
    assert len(findings) == 96
    assert sum(purl == STDLIB for _, purl in findings) == 95


@pytest.mark.parametrize("slashes", ["/", "\\/"], ids=["plain", "escaped-slash"])
def test_a_next_release_upload_is_stored_and_matched_like_the_previous_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session, slashes: str
) -> None:
    """``\\/`` is legal JSON: the rewrite of Trivy's copy must not depend on how
    the upload spells the purl."""
    monkeypatch.setenv("BOMLENS_FORMAT_COMPAT_ENABLED", "true")
    seen = _stub_trivy(monkeypatch)
    upload = tmp_path / "upload.json"
    upload.write_text(NEW_SBOM.read_text().replace("/", slashes))

    scan_id, ingested = _ingest(tmp_path, upload)

    _assert_compat_result(sync_session, scan_id)
    assert _record(sync_session, scan_id) == {"scan_targets_removed": 1, "stdlib_renamed": 1}
    assert ingested.read_bytes() == upload.read_bytes()
    assert seen[0] != ingested
    before, _ = _ingest(tmp_path, OLD_SBOM)
    assert _stored(sync_session, scan_id) == _stored(sync_session, before)


def _purls(path: Path) -> list[str]:
    raw = _READ.get(path) or path.read_bytes()
    components = json.loads(raw)["components"]
    return [c["purl"] for c in iter_components(components) if "purl" in c]


def test_what_the_scan_target_contains_is_kept(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session
) -> None:
    """The capture with a library moved under the scan target."""
    monkeypatch.setenv("BOMLENS_FORMAT_COMPAT_ENABLED", "true")
    seen = _stub_trivy(monkeypatch)
    document = json.loads(NEW_SBOM.read_text())
    components = document["components"]
    target = next(c for c in components if c["name"] == "traefik/whoami")
    moved = next(c for c in components if c.get("purl") == WEBSOCKET)
    components.remove(moved)
    target["components"] = [moved]
    upload = tmp_path / "nested.json"
    upload.write_text(json.dumps(document))

    scan_id, _ = _ingest(tmp_path, upload)

    _assert_compat_result(sync_session, scan_id)
    assert WEBSOCKET in _stored(sync_session, scan_id)
    assert not any(p.startswith("pkg:oci/") for p in _purls(seen[0]))


@pytest.mark.parametrize("place", ["nested under a library", "not under the root"])
def test_a_mark_outside_the_engines_shape_is_an_ordinary_component(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session, place: str
) -> None:
    monkeypatch.setenv("BOMLENS_FORMAT_COMPAT_ENABLED", "true")
    _stub_trivy(monkeypatch)
    document = json.loads(NEW_SBOM.read_text())
    components = document["components"]
    target = next(c for c in components if c["name"] == "traefik/whoami")
    if place == "nested under a library":
        components.remove(target)
        next(c for c in components if c.get("purl") == WHOAMI)["components"] = [target]
    else:
        root = document["metadata"]["component"]["bom-ref"]
        entry = next(d for d in document["dependencies"] if d["ref"] == root)
        entry["dependsOn"] = []
    upload = tmp_path / "moved.json"
    upload.write_text(json.dumps(document))

    scan_id, _ = _ingest(tmp_path, upload)

    assert any(p.startswith("pkg:oci/") for p in _stored(sync_session, scan_id))
    assert _record(sync_session, scan_id) == {"scan_targets_removed": 0, "stdlib_renamed": 1}


@pytest.mark.parametrize(
    ("first", "removed"), [(True, 1), (False, 0)], ids=["first", "later"]
)
def test_without_a_graph_only_the_first_component_can_be_the_target(
    monkeypatch: pytest.MonkeyPatch, first: bool, removed: int
) -> None:
    from tasks.ingest_sbom import _apply_bomlens_format_compat

    monkeypatch.setenv("BOMLENS_FORMAT_COMPAT_ENABLED", "true")
    document = json.loads(NEW_SBOM.read_text())
    del document["dependencies"]
    components = document["components"]
    target = next(c for c in components if c["name"] == "traefik/whoami")
    components.remove(target)
    components.insert(0 if first else 1, target)

    assert _apply_bomlens_format_compat(document) == (removed, 1)


def test_a_copy_that_cannot_be_written_fails_the_scan_and_says_why(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session
) -> None:
    from tasks.ingest_sbom import ingest_sbom_task

    monkeypatch.setenv("BOMLENS_FORMAT_COMPAT_ENABLED", "true")
    seen = _stub_trivy(monkeypatch)
    scan_id, _ = _seed_queued_sbom_scan(tmp_path, sbom_src=NEW_SBOM)
    real_write = Path.write_text

    def _full_disk(self: Path, *args: Any, **kwargs: Any) -> int:
        if self.parent.name == "bomlens-format":
            raise OSError("no space left on device")
        return real_write(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", _full_disk)

    ingest_sbom_task.apply(args=[str(scan_id)])

    sync_session.expire_all()
    scan = sync_session.get(Scan, scan_id)
    assert scan is not None and scan.status == "failed"
    assert scan.error_message is not None
    assert "Go standard library (OSError)" in scan.error_message
    assert seen == []


def test_trivys_copy_skips_what_the_persist_walk_skips(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tasks.ingest_sbom import _bomlens_trivy_copy

    deep: dict[str, Any] = {"name": "stdlib", "purl": NEW_STDLIB}
    for _ in range(MAX_NESTING_DEPTH + 1):
        deep = {"name": "layer", "components": [deep]}
    path = tmp_path / "deep.json"
    path.write_text(
        json.dumps({"components": [{"name": "stdlib", "purl": NEW_STDLIB}, deep]})
    )

    copy = _bomlens_trivy_copy(path, workspace=tmp_path / "w")

    assert _purls(copy) == [STDLIB]
    assert NEW_STDLIB in copy.read_text()


def test_with_the_setting_off_the_upload_is_read_as_it_is(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session
) -> None:
    monkeypatch.delenv("BOMLENS_FORMAT_COMPAT_ENABLED", raising=False)
    seen = _stub_trivy(monkeypatch)

    scan_id, ingested = _ingest(tmp_path, NEW_SBOM)

    stored = _stored(sync_session, scan_id)
    assert NEW_STDLIB in stored and STDLIB not in stored
    assert any(purl.startswith("pkg:oci/") for purl in stored)
    assert [purl for _, purl in _findings(sync_session, scan_id)] == [WEBSOCKET]
    assert seen == [ingested]
    assert _record(sync_session, scan_id) is None


def test_another_tools_component_named_stdlib_is_left_alone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session
) -> None:
    monkeypatch.setenv("BOMLENS_FORMAT_COMPAT_ENABLED", "true")
    seen = _stub_trivy(monkeypatch)
    document = json.loads(NEW_SBOM.read_text())
    document["metadata"]["tools"] = {"components": [{"name": "syft", "type": "application"}]}
    upload = tmp_path / "other.json"
    upload.write_text(json.dumps(document))

    scan_id, ingested = _ingest(tmp_path, upload)

    stored = _stored(sync_session, scan_id)
    assert NEW_STDLIB in stored and STDLIB not in stored
    assert any(purl.startswith("pkg:oci/") for purl in stored)
    assert seen == [ingested]


def test_hostile_shapes_are_skipped_not_raised_on(monkeypatch: pytest.MonkeyPatch) -> None:
    from tasks.ingest_sbom import _apply_bomlens_format_compat

    monkeypatch.setenv("BOMLENS_FORMAT_COMPAT_ENABLED", "true")
    target = {
        "type": "container",
        "properties": [None, "x", {"name": "bomlens:scan-target", "value": "true"}],
    }
    metadata = {"tools": [None, {"name": "BomLens"}], "component": {"bom-ref": "root"}}
    sbom: dict[str, Any] = {
        "metadata": metadata,
        "components": [
            None,
            "text",
            {"name": "stdlib", "purl": 5},
            {"name": "stdlib", "purl": ["pkg:github/golang/go@go1.0"]},
            {"name": ["stdlib"], "type": ["container"], "properties": 3},
            {**target, "bom-ref": {"a": 1}},
            {**target, "bom-ref": "t", "components": 7},
            {"name": "x", "components": [{"name": "stdlib", "purl": NEW_STDLIB}]},
        ],
        "dependencies": [
            None,
            {"ref": ["root"], "dependsOn": 3},
            {"ref": "root", "dependsOn": [{"a": 1}, ["t"], "t"]},
            # A plain string ref, so only dependsOn's members are hostile.
            {"ref": "parent", "dependsOn": [{"a": 1}, ["t"], "t"]},
        ],
    }

    assert _apply_bomlens_format_compat(sbom) == (1, 1)
    assert sbom["components"][-1]["components"][0]["purl"] == STDLIB
    assert sbom["dependencies"][-2:] == [
        {"ref": "root", "dependsOn": [{"a": 1}, ["t"]]},
        {"ref": "parent", "dependsOn": [{"a": 1}, ["t"]]},
    ]
    for components in (None, {"a": 1}):
        other = {"metadata": metadata, "components": components}
        assert _apply_bomlens_format_compat(other) == (0, 0)
    for root in ("root", {"bom-ref": ["root"]}):
        other = {**sbom, "metadata": {**metadata, "component": root}}
        assert _apply_bomlens_format_compat(other) == (0, 0)


def _trivy_database_present() -> bool:
    cache = os.environ.get("TRIVY_CACHE_DIR")
    roots = (
        [Path(cache)]
        if cache
        else [Path.home() / "Library/Caches/trivy", Path.home() / ".cache/trivy"]
    )
    return any((root / "db" / "trivy.db").is_file() for root in roots)


@pytest.mark.skipif(
    shutil.which("trivy") is None or not _trivy_database_present(),
    reason="needs the trivy binary and a downloaded vulnerability database",
)
def test_real_trivy_finds_the_standard_library_of_a_next_release_upload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session
) -> None:
    monkeypatch.setenv("BOMLENS_FORMAT_COMPAT_ENABLED", "true")

    scan_id, _ = _ingest(tmp_path, NEW_SBOM)

    findings = _findings(sync_session, scan_id)
    # A newer database may know more CVEs than the recording, never none.
    assert sum(purl == STDLIB for _, purl in findings) >= 95


def test_an_upload_with_two_distributions_says_what_it_did_not_match(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session
) -> None:
    """Real merge output: Debian and Alpine images in one document."""
    merged = NEXT.parent / "sbom_ingest" / "nested-hierarchical-merge.cdx.json"

    def _empty(sbom_path: Path, output_dir: Path, **_kwargs: object) -> TrivyResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "trivy-sbom.json"
        report_path.write_text("{}", encoding="utf-8")
        return TrivyResult(report_path=report_path, report={"Results": []})

    monkeypatch.setattr("tasks.ingest_sbom.run_trivy_sbom", _empty)

    scan_id, _ = _ingest(tmp_path, merged)

    sync_session.expire_all()
    scan = sync_session.get(Scan, scan_id)
    assert scan is not None and scan.status == "succeeded"
    assert scan_outcome.degraded_stage_details(scan.scan_metadata) == [
        {
            "stage": "matching",
            "reason": "unmatched_distribution",
            "engine_detail": None,
            "left_out": {"apk": 2},
        }
    ]
    counts = {"component_count": 2, "edge_count": 1}
    exported = sbom_completeness.assess(
        scan_kind=scan.kind, metadata=scan.scan_metadata, **counts
    )
    # The document says what it said before the gap was recorded.
    assert (exported.assemblies, exported.basis) == ("unknown", "ingested_document")
    gate = sbom_completeness.with_matching_gap(exported, scan.scan_metadata)
    assert (gate.assemblies, gate.basis) == ("incomplete", "stage_degraded:matching")


@pytest.mark.parametrize(
    ("system", "namespace", "family"),
    [("almalinux", "almalinux", "alma"), ("amzn", "amzn", "amazon"), ("rhel", "redhat", "redhat")],
)
def test_a_finding_on_a_renamed_distribution_lands_on_the_uploaded_component(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    sync_session: Session,
    system: str,
    namespace: str,
    family: str,
) -> None:
    """Trivy reports the PURL of the copy it read, not the stored one."""
    name = f"openssl-{uuid.uuid4().hex[:8]}"
    stored = f"pkg:rpm/{namespace}/{name}@3.0.7-1.el9"
    upload = tmp_path / "upload.cdx.json"
    upload.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {"type": "operating-system", "name": system, "version": "9"},
                    {
                        "type": "library",
                        "name": name,
                        "version": "3.0.7-1.el9",
                        "purl": f"{stored}?arch=x86_64",
                    },
                ],
            }
        )
    )
    cve = f"CVE-2099-{uuid.uuid4().int % 10**7}"

    def _report_on_what_was_read(sbom_path: Path, output_dir: Path, **_: object) -> TrivyResult:
        read = json.loads(sbom_path.read_text())["components"]
        assert read[0]["name"] == family
        purl = read[1]["purl"]
        assert purl.startswith(f"pkg:rpm/{family}/")
        report = {
            "Results": [
                {
                    "Class": "os-pkgs",
                    "Type": family,
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": cve,
                            "PkgName": name,
                            "InstalledVersion": "3.0.7-1.el9",
                            "Severity": "HIGH",
                            "PkgIdentifier": {"PURL": purl},
                        }
                    ],
                }
            ]
        }
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "trivy-sbom.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return TrivyResult(report_path=report_path, report=report)

    monkeypatch.setattr("tasks.ingest_sbom.run_trivy_sbom", _report_on_what_was_read)

    scan_id, _ = _ingest(tmp_path, upload)

    assert [purl for _, purl in _findings(sync_session, scan_id)] == [f"{stored}?arch=x86_64"]


@pytest.mark.parametrize(
    "image", ["almalinux", "amazonlinux", "oraclelinux", "ubi", "sles", "mariner"]
)
def test_a_syft_sbom_gets_findings_on_its_own_components(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session, image: str
) -> None:
    """Real Syft output, and the report Trivy gave on the prepared copy of it."""
    fixtures = NEXT.parent / "os_names"
    upload = fixtures / f"{image}.cdx.json"
    report = json.loads((fixtures / f"{image}.trivy-report.json").read_text())
    reported = [v for r in report["Results"] for v in r.get("Vulnerabilities", [])]

    def _recorded(sbom_path: Path, output_dir: Path, **_: object) -> TrivyResult:
        read = {c.get("purl") for c in json.loads(sbom_path.read_text())["components"]}
        assert {v["PkgIdentifier"]["PURL"] for v in reported} <= read
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "trivy-sbom.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return TrivyResult(report_path=report_path, report=report)

    monkeypatch.setattr("tasks.ingest_sbom.run_trivy_sbom", _recorded)

    scan_id, _ = _ingest(tmp_path, upload)

    findings = _findings(sync_session, scan_id)
    uploaded = {c.get("purl") for c in json.loads(upload.read_text())["components"]}
    assert reported
    assert len(findings) == len({(v["VulnerabilityID"], v["PkgName"]) for v in reported})
    assert {purl for _, purl in findings} <= uploaded


def test_a_rhel_10_upload_is_scanned_without_its_rpm_packages(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session
) -> None:
    """Syft's UBI 10 output, with an npm package beside it."""
    document = json.loads((NEXT.parent / "os_names" / "ubi10.cdx.json").read_text())
    npm = f"pkg:npm/lodash-{uuid.uuid4().hex[:8]}@4.17.20"
    document["components"].append(
        {"type": "library", "name": npm.split("/")[1], "version": "4.17.20", "purl": npm}
    )
    upload = tmp_path / "upload.cdx.json"
    upload.write_text(json.dumps(document))
    cve = f"CVE-2099-{uuid.uuid4().int % 10**7}"

    def _fails_on_rpm(sbom_path: Path, output_dir: Path, **_: object) -> TrivyResult:
        read = [c.get("purl") or "" for c in json.loads(sbom_path.read_text())["components"]]
        assert not any(p.startswith("pkg:rpm/") for p in read)
        found = {
            "VulnerabilityID": cve,
            "PkgName": npm.split("/")[1].split("@")[0],
            "InstalledVersion": "4.17.20",
            "Severity": "HIGH",
            "PkgIdentifier": {"PURL": npm},
        }
        report = {"Results": [{"Class": "lang-pkgs", "Vulnerabilities": [found]}]}
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "trivy-sbom.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return TrivyResult(report_path=report_path, report=report)

    monkeypatch.setattr("tasks.ingest_sbom.run_trivy_sbom", _fails_on_rpm)

    scan_id, _ = _ingest(tmp_path, upload)

    assert _findings(sync_session, scan_id) == [(cve, npm)]
    scan = sync_session.get(Scan, scan_id)
    assert scan is not None
    assert scan.scan_metadata["stage_outcomes"]["matching"]["left_out"] == {"rpm": 3}


SPDX = NEXT.parent / "os_names_spdx"


@pytest.mark.parametrize(
    "image", ["almalinux", "amazonlinux", "oraclelinux", "ubi", "sles", "mariner"]
)
def test_a_syft_spdx_gets_findings_on_its_own_components(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session, image: str
) -> None:
    upload = SPDX / f"{image}.syft.spdx.json"
    report = json.loads((SPDX / f"{image}.trivy-report.json").read_text())
    reported = [v for r in report["Results"] for v in r.get("Vulnerabilities", [])]

    def _refs(raw: str) -> set[str]:
        return {
            r["referenceLocator"]
            for p in json.loads(raw)["packages"]
            for r in p.get("externalRefs", [])
            if r["referenceType"] == "purl"
        }

    def _recorded(sbom_path: Path, output_dir: Path, **_: object) -> TrivyResult:
        assert {v["PkgIdentifier"]["PURL"] for v in reported} <= _refs(sbom_path.read_text())
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "trivy-sbom.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return TrivyResult(report_path=report_path, report=report)

    monkeypatch.setattr("tasks.ingest_sbom.run_trivy_sbom", _recorded)

    scan_id, _ = _ingest(tmp_path, upload)

    findings = _findings(sync_session, scan_id)
    assert reported
    assert len(findings) == len({(v["VulnerabilityID"], v["PkgName"]) for v in reported})
    assert {purl for _, purl in findings} <= _refs(upload.read_text())


@pytest.mark.parametrize("name", ["ubi10.syft.spdx.json", "ubi10.trivy.spdx"])
def test_a_rhel_10_spdx_upload_records_what_it_did_not_match(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sync_session: Session, name: str
) -> None:
    def _fails_on_rpm(sbom_path: Path, output_dir: Path, **_: object) -> TrivyResult:
        assert "pkg:rpm/" not in sbom_path.read_text()
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "trivy-sbom.json"
        report_path.write_text("{}", encoding="utf-8")
        return TrivyResult(report_path=report_path, report={"Results": []})

    monkeypatch.setattr("tasks.ingest_sbom.run_trivy_sbom", _fails_on_rpm)
    upload = SPDX / name

    scan_id, ingested = _ingest(tmp_path, upload)

    sync_session.expire_all()
    scan = sync_session.get(Scan, scan_id)
    assert scan is not None and scan.status == "succeeded"
    assert scan.scan_metadata["stage_outcomes"]["matching"]["left_out"] == {"rpm": 3}
    assert ingested.read_bytes() == upload.read_bytes()
    assert any(p.startswith("pkg:rpm/") for p in _stored(sync_session, scan_id))
