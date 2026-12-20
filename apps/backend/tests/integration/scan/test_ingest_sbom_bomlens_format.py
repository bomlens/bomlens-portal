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


def _stub_trivy(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    seen: list[Path] = []

    def _fake_run(sbom_path: Path, output_dir: Path, **_kwargs: object) -> TrivyResult:
        seen.append(sbom_path)
        components = json.loads(sbom_path.read_bytes())["components"]
        report = json.loads(TRIVY_REPORT.read_text())
        if any(str(c.get("purl", "")).startswith("pkg:github/golang/go@") for c in components):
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
    assert ingested.read_bytes() == upload.read_bytes()
    assert seen[0] != ingested
    before, _ = _ingest(tmp_path, OLD_SBOM)
    assert _stored(sync_session, scan_id) == _stored(sync_session, before)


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
    sbom: dict[str, Any] = {
        "metadata": {"tools": [None, {"name": "BomLens"}], "component": "root"},
        "components": [
            None,
            "text",
            {"name": "stdlib", "purl": 5},
            {"name": "stdlib", "purl": ["pkg:github/golang/go@go1.0"]},
            {"name": ["stdlib"], "type": ["container"], "properties": 3},
            {**target, "bom-ref": {"a": 1}},
            {**target, "bom-ref": "t"},
            {"name": "x", "components": [{"name": "stdlib", "purl": NEW_STDLIB}]},
        ],
        "dependencies": [None, {"ref": ["t"], "dependsOn": [{"a": 1}, ["t"], "t"]}],
    }

    assert _apply_bomlens_format_compat(sbom) == 1
    assert sbom["components"][-1]["components"][0]["purl"] == STDLIB
    assert sbom["dependencies"][1]["dependsOn"] == [{"a": 1}, ["t"]]
    for components in (None, {"a": 1}):
        other = {"metadata": sbom["metadata"], "components": components}
        assert _apply_bomlens_format_compat(other) == 0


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
