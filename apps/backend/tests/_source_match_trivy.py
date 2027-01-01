# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A Trivy that knows what a test tells it, for ``tasks.source_match_trivy``."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any


class Trivy:
    """Answers each component by its package URL as the SBOM it reads has it."""

    def __init__(self, known: dict[str, list[tuple[str, str]]]) -> None:
        self.known = known
        self.asked: list[list[dict[str, Any]]] = []
        self.change: Callable[[dict[str, Any]], None] = lambda _report: None

    def __call__(self, sbom: Path, _folder: Path) -> Any:
        components = json.loads(sbom.read_text())["components"]
        self.asked.append(components)
        report: dict[str, Any] = {
            "Results": [
                {
                    "Type": "node-pkg",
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
