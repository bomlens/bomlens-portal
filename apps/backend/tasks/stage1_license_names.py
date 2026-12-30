# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""License names that list several licenses, put back into the engine's SBOM.

The engine can write one SPDX id for a name such as "GPL-2.0-only, Apache-2.0".
Stage 1 still had the name (``integrations.bomlens.stage1_names``), and all the
licenses it lists apply (``services.license_normalize.read_license_names``).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import Any

import structlog

from integrations.bomlens.stage1_names import LicenseEntryNames, component_key
from services.sbom_component_walk import iter_components
from tasks.scan_source import (
    _CATEGORY_RANK,
    _classify_license_category,
    _extract_spdx_ids,
    _read_license_name,
)

log = structlog.get_logger("tasks.stage1_license_names")


def _rank(component: Mapping[str, Any]) -> int:
    """How strict the component is, by the strictest of what is stored for it."""
    stored = _extract_spdx_ids(dict(component))
    return max((_CATEGORY_RANK[_classify_license_category(i)] for i, _ in stored), default=0)


def _with_names(component: dict[str, Any], names: tuple[str | None, ...]) -> dict[str, Any]:
    """``component`` with each name of which the engine kept one license."""
    entries = component.get("licenses")
    if not isinstance(entries, list) or len(entries) != len(names):
        # Which entry a name belongs to cannot be told.
        return component
    changed = list(entries)
    for place, (entry, name) in enumerate(zip(entries, names, strict=True)):
        held = entry.get("license") if isinstance(entry, dict) else None
        if name is None or not isinstance(held, dict):
            continue
        kept = held.get("id") or held.get("name")
        read = _read_license_name(name, component.get("purl"))
        if kept == name or kept not in read.ids or (len(read.ids) < 2 and not read.unread):
            continue
        rest = {key: value for key, value in held.items() if key not in ("id", "name")}
        changed[place] = {**entry, "license": {**rest, "name": name}}
    if changed == entries:
        return component
    restored = {**component, "licenses": changed}
    return component if _rank(restored) < _rank(component) else restored


def restore_listed_names(sbom: dict[str, Any], names: LicenseEntryNames) -> dict[str, Any]:
    """``sbom`` with the names of stage 1 that list several licenses.

    A component is the same one by its package URL and version. One that is
    there more than once is left as it is.
    """
    components = sbom.get("components")
    if not names or not isinstance(components, list):
        return sbom
    count = Counter(map(component_key, iter_components(components)))
    restored = 0

    def restore(component: Any) -> Any:
        nonlocal restored
        if not isinstance(component, dict):
            return component
        key = component_key(component)
        found = component
        if key is not None and key in names and count[key] == 1:
            found = _with_names(component, names[key])
            restored += found is not component
        inner = component.get("components")
        if isinstance(inner, list) and inner:
            found = {**found, "components": [restore(item) for item in inner]}
        return found

    try:
        document = {**sbom, "components": [restore(component) for component in components]}
    except RecursionError:
        return sbom
    if not restored:
        return sbom
    log.info("bomlens_license_names_restored", components=restored)
    return document


__all__ = ["restore_listed_names"]
