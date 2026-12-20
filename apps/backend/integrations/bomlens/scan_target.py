# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The artifact BomLens scanned, as distinct from what it depends on.

BomLens (1.15.13+) keeps the scanned image, binary or firmware as a component
with the ``bomlens:scan-target`` property under a root named after the product.
It is what was scanned, not a dependency, and upstream leaves it out of its
counts. Used for a BomLens run's result and for an uploaded BomLens SBOM, so
the second is untrusted input: a shape that is not the engine's is skipped,
never raised on.
"""

from __future__ import annotations

from typing import Any, Final

_SCAN_TARGET: Final = "bomlens:scan-target"
_SCAN_TARGET_TYPES: Final = ("container", "firmware", "file", "device", "platform")


def is_scan_target(component: Any) -> bool:
    if not isinstance(component, dict) or component.get("type") not in _SCAN_TARGET_TYPES:
        return False
    properties = component.get("properties")
    return isinstance(properties, list) and any(
        isinstance(p, dict) and p.get("name") == _SCAN_TARGET and p.get("value") == "true"
        for p in properties
    )


def without_scan_targets(
    sbom: dict[str, Any], components: list[Any]
) -> tuple[list[Any], Any, int]:
    """``components`` and the dependency graph without the scan target, and how
    many targets were left out.

    The engine links the product root to the target and the target to what has
    no other parent. With both entries gone, the graph is the one the engine
    wrote before 1.15.13, so direct dependencies stay at depth 1.
    """
    targets = [c for c in components if is_scan_target(c)]
    dependencies = sbom.get("dependencies")
    if not targets:
        return components, dependencies, 0
    kept = [c for c in components if not is_scan_target(c)]
    refs = {c["bom-ref"] for c in targets if isinstance(c.get("bom-ref"), str) and c["bom-ref"]}
    if not isinstance(dependencies, list):
        return kept, dependencies, len(targets)
    metadata = sbom.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    root_ref = root.get("bom-ref") if isinstance(root, dict) else None

    def is_target(ref: Any) -> bool:
        return isinstance(ref, str) and ref in refs

    pruned: list[Any] = []
    for entry in dependencies:
        if not isinstance(entry, dict):
            pruned.append(entry)
            continue
        depends_on = entry.get("dependsOn")
        if is_target(entry.get("ref")):
            continue
        if isinstance(depends_on, list) and any(is_target(r) for r in depends_on):
            if entry.get("ref") == root_ref and all(is_target(r) for r in depends_on):
                continue
            entry = {**entry, "dependsOn": [r for r in depends_on if not is_target(r)]}
        pruned.append(entry)
    return kept, pruned, len(targets)


__all__ = ["is_scan_target", "without_scan_targets"]
