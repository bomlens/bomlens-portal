# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The Go standard library keeps one identity, on real BomLens 1.15.16 output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from integrations.bomlens import go_stdlib
from tasks.bomlens_result import sbom_for_persistence

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
NEXT = FIXTURES / "bomlens-next" / "image-go-binary"


def _load(path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def _sbom() -> dict[str, Any]:
    return _load(NEXT / "image_1.0.0_bom.json")


def _stdlib_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [v for r in report["Results"] for v in r["Vulnerabilities"] if v["PkgName"] == "stdlib"]


def _write(tmp_path: Path, document: dict[str, Any]) -> Path:
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _with_the_go_repository(document: dict[str, Any]) -> dict[str, Any]:
    """The capture plus a dependency on the golang/go repository itself, under
    the purl the standard library has."""
    document["components"].append(
        {
            "type": "library",
            "bom-ref": "repo",
            "name": "go",
            "version": "go1.20.5",
            "purl": "pkg:github/golang/go@go1.20.5",
        }
    )
    return document


def test_the_report_is_translated_and_the_original_left_alone() -> None:
    report = _load(NEXT / "image_1.0.0_security.json")
    untouched = json.dumps(report)

    out = go_stdlib.portal_trivy_report(report, _sbom())

    stdlib = _stdlib_findings(out)
    assert len(stdlib) == 95
    assert {(v["InstalledVersion"], v["PkgIdentifier"]["PURL"]) for v in stdlib} == {
        ("1.20.5", "pkg:golang/stdlib@1.20.5")
    }
    assert json.dumps(report) == untouched


def test_a_finding_of_another_component_with_the_same_purl_is_left_alone() -> None:
    report = _load(NEXT / "image_1.0.0_security.json")
    other = _stdlib_findings(report)[0]
    other["PkgName"] = "go"
    other["PkgIdentifier"]["BOMRef"] = "repo"

    out = go_stdlib.portal_trivy_report(report, _with_the_go_repository(_sbom()))

    kept = [v for r in out["Results"] for v in r["Vulnerabilities"] if v["PkgName"] == "go"]
    assert [v["PkgIdentifier"]["PURL"] for v in kept] == ["pkg:github/golang/go@go1.20.5"]


def test_the_go_repository_is_stored_under_its_own_purl() -> None:
    persisted, _ = sbom_for_persistence(_with_the_go_repository(_sbom()), container_image=True)
    purls = {c["name"]: c.get("purl") for c in persisted["components"]}
    assert purls["go"] == "pkg:github/golang/go@go1.20.5"
    assert purls["stdlib"] == "pkg:golang/stdlib@1.20.5"


def test_an_older_report_is_returned_as_is() -> None:
    older = FIXTURES / "bomlens-next" / "image-go-binary-1.15.7"
    report = _load(older / "image_1.0.0_security.json")
    assert go_stdlib.portal_trivy_report(report, _load(older / "image_1.0.0_bom.json")) is report


def test_trivy_view_rewrites_the_standard_library_of_a_bomlens_sbom(tmp_path: Path) -> None:
    sbom = _write(tmp_path, _with_the_go_repository(_sbom()))

    view = go_stdlib.trivy_view(sbom, workspace=tmp_path)

    purls = {c["name"]: c.get("purl") for c in _load(view)["components"]}
    assert purls["stdlib"] == "pkg:golang/stdlib@1.20.5"
    assert purls["go"] == "pkg:github/golang/go@go1.20.5"

    older = FIXTURES / "bomlens-next" / "image-go-binary-1.15.7" / "image_1.0.0_bom.json"
    assert go_stdlib.trivy_view(older, workspace=tmp_path) == older


def test_trivy_view_leaves_another_tools_sbom_alone(tmp_path: Path) -> None:
    document = _sbom()
    document["metadata"]["tools"] = {"components": [{"name": "cdxgen"}]}
    sbom = _write(tmp_path, document)

    assert go_stdlib.trivy_view(sbom, workspace=tmp_path) == sbom


@pytest.mark.parametrize("failure", ["unparseable", "unwritable"])
def test_trivy_view_raises_rather_than_hand_back_the_unrewritten_sbom(
    tmp_path: Path, failure: str
) -> None:
    sbom = tmp_path / "bom.json"
    data = (NEXT / "image_1.0.0_bom.json").read_bytes()
    if failure == "unparseable":
        sbom.write_bytes(data[:-20])
    else:
        sbom.write_bytes(data)
        (tmp_path / "go-stdlib").write_text("in the way", encoding="utf-8")

    with pytest.raises(go_stdlib.GoStdlibRewriteError):
        go_stdlib.trivy_view(sbom, workspace=tmp_path)


@pytest.mark.parametrize(
    ("purl", "alias"),
    [
        ("pkg:github/golang/go@go1.20.5", "pkg:golang/stdlib@1.20.5"),
        ("pkg:github/golang/go@v1.20.5", None),
        ("pkg:github/golang/tools@go1.20.5", None),
        ("pkg:golang/stdlib@1.20.5", None),
    ],
)
def test_only_the_standard_librarys_new_purl_has_a_stored_alias(
    purl: str, alias: str | None
) -> None:
    assert go_stdlib.stored_purl_alias(purl) == alias


@pytest.mark.parametrize(
    ("value", "enabled"),
    [(None, True), ("false", False), ("OFF", False), ("0", False), ("yess", True), ("TRUE", True)],
)
def test_the_format_setting_is_on_unless_clearly_off(
    monkeypatch: pytest.MonkeyPatch, value: str | None, enabled: bool
) -> None:
    from core.config import bomlens_format_compat_enabled

    if value is None:
        monkeypatch.delenv("BOMLENS_FORMAT_COMPAT_ENABLED", raising=False)
    else:
        monkeypatch.setenv("BOMLENS_FORMAT_COMPAT_ENABLED", value)
    assert bomlens_format_compat_enabled() is enabled


def _scan_target_document(ref: Any) -> dict[str, Any]:
    return {
        "components": [
            {
                "bom-ref": ref,
                "type": "container",
                "properties": [{"name": "bomlens:scan-target", "value": "true"}],
            }
        ],
        "dependencies": [{"ref": ref, "dependsOn": []}, {"ref": "p", "dependsOn": [ref]}],
    }


def test_the_engine_path_still_removes_a_numeric_scan_target_ref() -> None:
    """The result path does not read the upload setting and keeps its own
    handling of shapes the engine never writes."""
    document, left_out = sbom_for_persistence(_scan_target_document(7))
    assert left_out == 1
    assert document["dependencies"] == [{"ref": "p", "dependsOn": []}]


def test_the_engine_path_still_raises_on_a_list_scan_target_ref() -> None:
    with pytest.raises(TypeError):
        sbom_for_persistence(_scan_target_document(["x"]))
