# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The Go standard library keeps one identity, on real BomLens 1.15.16 output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from integrations.bomlens import go_stdlib

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
NEXT = FIXTURES / "bomlens-next" / "image-go-binary"


def _load(path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def test_the_report_is_translated_and_the_original_left_alone() -> None:
    report = _load(NEXT / "image_1.0.0_security.json")
    untouched = json.dumps(report)

    out = go_stdlib.portal_trivy_report(report)

    stdlib = [v for r in out["Results"] for v in r["Vulnerabilities"] if v["PkgName"] == "stdlib"]
    assert len(stdlib) == 95
    assert {(v["InstalledVersion"], v["PkgIdentifier"]["PURL"]) for v in stdlib} == {
        ("1.20.5", "pkg:golang/stdlib@1.20.5")
    }
    assert json.dumps(report) == untouched


def test_an_older_report_is_returned_as_is() -> None:
    report = _load(
        FIXTURES / "bomlens-next" / "image-go-binary-1.15.7" / "image_1.0.0_security.json"
    )
    assert go_stdlib.portal_trivy_report(report) is report


def test_trivy_view_rewrites_only_a_document_that_needs_it(tmp_path: Path) -> None:
    sbom = NEXT / "image_1.0.0_bom.json"

    view = go_stdlib.trivy_view(sbom, workspace=tmp_path)

    assert view != sbom
    purls = {c.get("purl") for c in _load(view)["components"]}
    assert "pkg:golang/stdlib@1.20.5" in purls
    assert not any(p and p.startswith("pkg:github/golang/go@") for p in purls)

    older = FIXTURES / "bomlens-next" / "image-go-binary-1.15.7" / "image_1.0.0_bom.json"
    assert go_stdlib.trivy_view(older, workspace=tmp_path) == older
