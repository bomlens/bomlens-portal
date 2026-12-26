# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The artifact BomLens scanned, as distinct from what it depends on.

BomLens (1.15.13+) keeps the scanned image, binary or firmware as a component
with the ``bomlens:scan-target`` property under a root named after the product.
It is what was scanned, not a dependency, and upstream leaves it out of its
counts. :func:`is_scan_target` is shared by a BomLens run's result and an
uploaded BomLens SBOM. The pruning below is the upload's, which is untrusted
input: a shape that is not the engine's is skipped, never raised on.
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


def _root_ref(sbom: dict[str, Any]) -> str | None:
    metadata = sbom.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    ref = root.get("bom-ref") if isinstance(root, dict) else None
    return ref if isinstance(ref, str) else None


def engine_scan_targets(sbom: dict[str, Any], components: list[Any]) -> list[Any]:
    """The marked components that sit where the engine puts its scan target.

    The mark alone is only a property anyone can write. BomLens lists the
    target at the top level as a component the product root
    (``metadata.component``) depends on, or, in a document with no dependency
    graph, first. A marked component anywhere else is kept as an ordinary one.
    """
    dependencies = sbom.get("dependencies")
    if not isinstance(dependencies, list) or not dependencies:
        return components[:1] if components and is_scan_target(components[0]) else []
    root_ref = _root_ref(sbom)
    if root_ref is None:
        return []
    direct: set[str] = set()
    for entry in dependencies:
        if isinstance(entry, dict) and entry.get("ref") == root_ref:
            depends_on = entry.get("dependsOn")
            if isinstance(depends_on, list):
                direct.update(r for r in depends_on if isinstance(r, str))
    return [
        c
        for c in components
        if is_scan_target(c) and isinstance(c.get("bom-ref"), str) and c["bom-ref"] in direct
    ]


def without_uploaded_scan_targets(
    sbom: dict[str, Any], components: list[Any]
) -> tuple[list[Any], Any, int]:
    """``components`` and the dependency graph of an uploaded document without
    its scan target, and how many were left out.

    Only the target itself goes: what it contains takes its place, with its
    refs and graph entries. Edges to and from it are dropped, as the product
    root's only edge leads to it.
    """
    targets = engine_scan_targets(sbom, components)
    dependencies = sbom.get("dependencies")
    if not targets:
        return components, dependencies, 0
    target_ids = {id(c) for c in targets}
    kept: list[Any] = []
    for component in components:
        if id(component) not in target_ids:
            kept.append(component)
        elif isinstance(component.get("components"), list):
            kept.extend(component["components"])
    refs = {c["bom-ref"] for c in targets if isinstance(c.get("bom-ref"), str) and c["bom-ref"]}
    if not isinstance(dependencies, list):
        return kept, dependencies, len(targets)
    root_ref = _root_ref(sbom)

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


__all__ = ["engine_scan_targets", "is_scan_target", "without_uploaded_scan_targets"]
