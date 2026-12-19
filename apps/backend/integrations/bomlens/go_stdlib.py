# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One identity for the Go standard library, whichever engine release wrote it.

BomLens up to 1.15.12 names it ``pkg:golang/stdlib@1.25.5``; from 1.15.13 it is
``pkg:github/golang/go@go1.25.5``, and Trivy's report carries the new purl with
``InstalledVersion`` ``v1.25.5``. BomLens Portal keeps the older form, so the
findings still attach (Trivy's copy of the SBOM is matched as
``pkg:golang/stdlib``) and triage decisions, which are keyed by purl, carry
over from scans taken before the engine change.

Only the standard library is translated: a purl with the ``go`` tag prefix.
Outputs without it are returned unchanged.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Final

_NEW_PREFIX: Final = "pkg:github/golang/go@go"
_OLD_PREFIX: Final = "pkg:golang/stdlib@"

#: A preserved SBOM larger than this is handed to Trivy as it is. The rematch
#: extractor's own ceiling is 128 MiB.
_MAX_REWRITE_BYTES: Final = 128 * 1024 * 1024


def portal_purl(purl: Any) -> Any:
    """``pkg:golang/stdlib@X`` for the standard library's new purl, else ``purl``."""
    if isinstance(purl, str) and purl.startswith(_NEW_PREFIX):
        return _OLD_PREFIX + purl[len(_NEW_PREFIX) :]
    return purl


def portal_trivy_report(report: dict[str, Any]) -> dict[str, Any]:
    """``report`` with the standard library's findings named the older way.

    Returns the same object when nothing needs translating. The engine's file
    on disk, and the artifact kept of it, are not touched.
    """
    results = report.get("Results")
    if not isinstance(results, list):
        return report
    changed = False
    new_results: list[Any] = []
    for block in results:
        vulns = block.get("Vulnerabilities") if isinstance(block, dict) else None
        if not isinstance(vulns, list):
            new_results.append(block)
            continue
        new_vulns = [_portal_vulnerability(v) for v in vulns]
        if any(a is not b for a, b in zip(new_vulns, vulns, strict=True)):
            changed = True
            block = {**block, "Vulnerabilities": new_vulns}
        new_results.append(block)
    return {**report, "Results": new_results} if changed else report


def _portal_vulnerability(vuln: Any) -> Any:
    identifier = vuln.get("PkgIdentifier") if isinstance(vuln, dict) else None
    if not isinstance(identifier, dict):
        return vuln
    purl = identifier.get("PURL")
    if not isinstance(purl, str) or not purl.startswith(_NEW_PREFIX):
        return vuln
    old = portal_purl(purl)
    version = old[len(_OLD_PREFIX) :].split("?", 1)[0].split("#", 1)[0]
    return {
        **vuln,
        "InstalledVersion": version,
        "PkgIdentifier": {**identifier, "PURL": old},
    }


def trivy_view(sbom_path: Path, *, workspace: Path) -> Path:
    """The SBOM Trivy should read: ``sbom_path``, or a rewritten copy.

    For the rematch beat, which runs Trivy on the preserved SBOM exactly as
    the engine wrote it. Trivy does not match ``pkg:github/golang/go``, so
    without this the reconcile would delete the standard library's findings.
    Any read, parse or write failure falls back to ``sbom_path``.
    """
    try:
        if sbom_path.stat().st_size > _MAX_REWRITE_BYTES:
            return sbom_path
        data = sbom_path.read_bytes()
        if _NEW_PREFIX.encode() not in data:
            return sbom_path
        document = json.loads(data)
        _rewrite_purls(document.get("components"))
        target_dir = workspace / "go-stdlib"
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / sbom_path.name
        target.write_text(json.dumps(document), encoding="utf-8")
    except (OSError, ValueError, AttributeError, RecursionError):
        return sbom_path
    return target


def _rewrite_purls(components: Any) -> None:
    if not isinstance(components, list):
        return
    for component in components:
        if not isinstance(component, dict):
            continue
        if "purl" in component:
            component["purl"] = portal_purl(component["purl"])
        _rewrite_purls(component.get("components"))


__all__ = ["portal_purl", "portal_trivy_report", "trivy_view"]
