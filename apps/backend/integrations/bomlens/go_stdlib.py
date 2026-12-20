# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One identity for the Go standard library, whichever engine release wrote it.

BomLens up to 1.15.12 names it ``pkg:golang/stdlib@1.25.5``; from 1.15.13 it is
``pkg:github/golang/go@go1.25.5``, the component still named ``stdlib``, and
Trivy's report carries the new purl with ``InstalledVersion`` ``v1.25.5``.
BomLens Portal keeps the older form, so the findings still attach (Trivy's copy
of the SBOM is matched as ``pkg:golang/stdlib``) and triage decisions, which are
keyed by purl, carry over from scans taken before the engine change.

Only the standard library is translated: a component BomLens named ``stdlib``
with a ``go`` release tag. A dependency on the ``golang/go`` repository itself
has another name and is left alone.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

_NEW_PREFIX: Final = "pkg:github/golang/go@go"
_OLD_PREFIX: Final = "pkg:golang/stdlib@"
_STDLIB_NAME: Final = "stdlib"
_ENGINE_TOOL: Final = "BomLens"


class GoStdlibRewriteError(Exception):
    """The SBOM Trivy should read could not be prepared, so matching it would
    miss the standard library."""


def is_stdlib_component(component: Any) -> bool:
    """Whether ``component`` is the Go standard library in BomLens' new form."""
    if not isinstance(component, dict) or component.get("name") != _STDLIB_NAME:
        return False
    purl = component.get("purl")
    return isinstance(purl, str) and purl.startswith(_NEW_PREFIX)


def portal_purl(purl: str) -> str:
    """``pkg:golang/stdlib@X`` for the standard library's new purl ``purl``."""
    return _OLD_PREFIX + purl[len(_NEW_PREFIX) :]


def stored_purl_alias(purl: str) -> str | None:
    """The purl BomLens Portal stores for ``purl`` when it names the standard
    library in BomLens' new form, else ``None``."""
    return portal_purl(purl) if purl.startswith(_NEW_PREFIX) else None


def _walk(components: Any) -> Iterator[dict[str, Any]]:
    if not isinstance(components, list):
        return
    for component in components:
        if isinstance(component, dict):
            yield component
            yield from _walk(component.get("components"))


def portal_trivy_report(report: dict[str, Any], sbom: dict[str, Any]) -> dict[str, Any]:
    """``report`` with the findings of ``sbom``'s standard library renamed.

    A finding is matched to its component by ``BOMRef`` (by package name and
    purl when the report has none). Returns the same object when nothing needs
    translating; the engine's file and the artifact kept of it are untouched.
    """
    stdlib = [c for c in _walk(sbom.get("components")) if is_stdlib_component(c)]
    results = report.get("Results")
    if not stdlib or not isinstance(results, list):
        return report
    refs = {c["bom-ref"] for c in stdlib if isinstance(c.get("bom-ref"), str)}
    purls = {c["purl"] for c in stdlib}
    changed = False
    new_results: list[Any] = []
    for block in results:
        vulns = block.get("Vulnerabilities") if isinstance(block, dict) else None
        if not isinstance(vulns, list):
            new_results.append(block)
            continue
        new_vulns = [_portal_vulnerability(v, refs, purls) for v in vulns]
        if any(a is not b for a, b in zip(new_vulns, vulns, strict=True)):
            changed = True
            block = {**block, "Vulnerabilities": new_vulns}
        new_results.append(block)
    return {**report, "Results": new_results} if changed else report


def _portal_vulnerability(vuln: Any, refs: set[str], purls: set[str]) -> Any:
    identifier = vuln.get("PkgIdentifier") if isinstance(vuln, dict) else None
    if not isinstance(identifier, dict):
        return vuln
    purl = identifier.get("PURL")
    if not isinstance(purl, str) or not purl.startswith(_NEW_PREFIX):
        return vuln
    ref = identifier.get("BOMRef")
    if isinstance(ref, str) and ref:
        if ref not in refs:
            return vuln
    elif vuln.get("PkgName") != _STDLIB_NAME or purl not in purls:
        return vuln
    old = portal_purl(purl)
    version = old[len(_OLD_PREFIX) :].split("?", 1)[0].split("#", 1)[0]
    return {
        **vuln,
        "InstalledVersion": version,
        "PkgIdentifier": {**identifier, "PURL": old},
    }


def written_by_bomlens(document: dict[str, Any]) -> bool:
    metadata = document.get("metadata")
    tools = metadata.get("tools") if isinstance(metadata, dict) else None
    if isinstance(tools, dict):
        tools = tools.get("components")
    return isinstance(tools, list) and any(
        isinstance(t, dict) and t.get("name") == _ENGINE_TOOL for t in tools
    )


def trivy_view(sbom_path: Path, *, workspace: Path, require_marker: bool = True) -> Path:
    """The SBOM Trivy should read: ``sbom_path``, or a rewritten copy.

    For the rematch beat, which runs Trivy on the preserved SBOM exactly as the
    engine wrote it. Trivy does not match ``pkg:github/golang/go``, so matching
    such a document as it is would let the reconcile delete the standard
    library's findings. Raises :class:`GoStdlibRewriteError` when the document
    may need the rewrite and it cannot be made; the caller must then not match.

    ``require_marker`` skips the parse of a file whose bytes never spell the new
    purl. A caller that has parsed the document and found the standard library
    passes ``False``: an uploaded file may write ``/`` as ``\\/``.
    """
    try:
        try:
            data = sbom_path.read_bytes()
        except FileNotFoundError:
            # Nothing to match: ``run_trivy_sbom`` reports the missing file.
            return sbom_path
        if require_marker and _NEW_PREFIX.encode() not in data:
            return sbom_path
        document = json.loads(data)
        if not written_by_bomlens(document):
            return sbom_path
        stdlib = [c for c in _walk(document.get("components")) if is_stdlib_component(c)]
        if not stdlib:
            return sbom_path
        for component in stdlib:
            component["purl"] = portal_purl(component["purl"])
        target_dir = workspace / "go-stdlib"
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / sbom_path.name
        target.write_text(json.dumps(document), encoding="utf-8")
    except (OSError, ValueError, AttributeError, RecursionError) as exc:
        raise GoStdlibRewriteError(type(exc).__name__) from exc
    return target


__all__ = [
    "GoStdlibRewriteError",
    "is_stdlib_component",
    "portal_purl",
    "portal_trivy_report",
    "stored_purl_alias",
    "trivy_view",
    "written_by_bomlens",
]
