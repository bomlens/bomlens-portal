# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A Trivy that knows what a test tells it, for ``tasks.source_match_trivy``."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tasks import source_match_trivy


class Trivy:
    """Answers each component by its package URL as the SBOM it reads has it."""

    def __init__(self, known: dict[str, list[tuple[str, str]]]) -> None:
        self.known = known
        self.asked: list[list[dict[str, Any]]] = []
        #: Package URLs of a kind it reads no packages of.
        self.unread: set[str] = set()
        self.given: dict[str, Any] = {}
        self.change: Callable[[dict[str, Any]], None] = lambda _report: None

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """In the place of Trivy. The libraries of the recorded answers are of GitHub,
        which the real one has no advisories for. This one has, but for ``unread``."""
        of = source_match_trivy._type

        def kind(purl: str) -> str:
            known = of(purl) != "github" or purl in self.unread
            return of(purl) if known else "npm"

        monkeypatch.setattr(source_match_trivy, "_type", kind)
        monkeypatch.setattr(source_match_trivy, "run_trivy_sbom", self)

    def __call__(self, sbom: Path, _folder: Path, **given: Any) -> Any:
        self.given = given
        components = json.loads(sbom.read_text())["components"]
        self.asked.append(components)
        report: dict[str, Any] = {
            "SchemaVersion": 2,
            "ArtifactType": "cyclonedx",
            "Results": [
                {
                    "Type": "node-pkg",
                    "Packages": [
                        {
                            "Name": c["name"],
                            "Version": c["version"],
                            "Identifier": {"PURL": c["purl"] + "?x=1", "BOMRef": c["bom-ref"]},
                        }
                        for c in components
                        if c["purl"] not in self.unread
                    ],
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": cve,
                            "PkgName": c["name"],
                            "InstalledVersion": c["version"],
                            "Severity": severity,
                            # Not as it was asked: Trivy writes the address itself.
                            "PkgIdentifier": {"PURL": c["purl"] + "?x=1", "BOMRef": c["bom-ref"]},
                        }
                        for c in components
                        for cve, severity in self.known.get(c["purl"], ())
                    ],
                }
            ]
        }
        self.change(report)
        return SimpleNamespace(report=report)
