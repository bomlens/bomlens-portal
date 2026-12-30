# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""License names that list several licenses, put back into the engine's SBOM.

The engine can write one SPDX id for a name such as "GPL-2.0-only, Apache-2.0".
Stage 1 still had the name (``integrations.bomlens.stage1_names``), and all the
licenses it lists apply (``services.license_normalize.read_license_names``).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

import structlog

from integrations.bomlens.stage1_names import MAX_KEPT_CHARS, LicenseEntryNames, component_key
from services.license_normalize import normalize_license_name
from tasks.scan_source import (
    _CATEGORY_RANK,
    _classify_license_category,
    _extract_spdx_ids,
    _read_license_name,
)

log = structlog.get_logger("tasks.stage1_license_names")


#: What the engine writes on a component that the project's own declaration gave.
_DECLARED: Final = {"name": "bomlens:declared", "value": "true"}


def _rank(component: Mapping[str, Any]) -> int:
    """How strict the component is, by the strictest of what is stored for it."""
    stored = _extract_spdx_ids(dict(component))
    return max((_CATEGORY_RANK[_classify_license_category(i)] for i, _ in stored), default=0)


def _is_declared(component: Mapping[str, Any]) -> bool:
    properties = component.get("properties")
    return isinstance(properties, list) and _DECLARED in properties


class _Restorer:
    """Puts names back, each read once and all of them within a bound."""

    def __init__(self) -> None:
        self.restored = 0
        self.chars = 0
        self._read: dict[tuple[str, str], frozenset[str]] = {}

    def _one_of(self, name: str, purl: object) -> frozenset[str]:
        """The ids the engine can have kept of a name that lists several
        licenses; none for a name of one."""
        # The package type is all of a package URL that the reading depends on.
        key = (name, purl.partition("/")[0] if isinstance(purl, str) else "")
        if key not in self._read:
            read = _read_license_name(name, purl)
            ids: set[str] = set()
            if len(read.ids) > 1 or read.unread:
                # The engine can also have read the whole name as one license.
                ids = {*read.ids, *filter(None, [normalize_license_name(name)])}
            self._read[key] = frozenset(ids)
        return self._read[key]

    def with_names(
        self, component: dict[str, Any], names: tuple[str | None, ...]
    ) -> dict[str, Any]:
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
            if kept == name or kept not in self._one_of(name, component.get("purl")):
                continue
            rest = {key: value for key, value in held.items() if key not in ("id", "name")}
            changed[place] = {**entry, "license": {**rest, "name": name}}
            self.chars += len(name)
            if self.chars > MAX_KEPT_CHARS:
                raise _TooLong
        if changed == entries:
            return component
        restored = {**component, "licenses": changed}
        was = _rank(component)
        # An allowed license beside one nobody can read is unknown. A restricted
        # one stays.
        if was > _CATEGORY_RANK["allowed"] and _rank(restored) < was:
            return component
        self.restored += 1
        return restored


class _TooLong(Exception):
    """The names to put back are longer than what is kept of them."""


def restore_listed_names(sbom: dict[str, Any], names: LicenseEntryNames) -> dict[str, Any]:
    """``sbom`` with the names of stage 1 that list several licenses.

    A component is the same one by its package URL and version; each entry of
    one that is there more than once is judged by itself. What the project
    declared (``sbom-declared.cdx.json``, added by stage 2) stays as declared.
    """
    components = sbom.get("components")
    if not names or not isinstance(components, list):
        return sbom
    restorer = _Restorer()

    def restore(component: Any) -> Any:
        if not isinstance(component, dict):
            return component
        key = component_key(component)
        found = component
        if key is not None and key in names and not _is_declared(component):
            found = restorer.with_names(component, names[key])
        inner = component.get("components")
        if isinstance(inner, list) and inner:
            found = {**found, "components": [restore(item) for item in inner]}
        return found

    try:
        document = {**sbom, "components": [restore(component) for component in components]}
    except (RecursionError, _TooLong) as exc:
        log.warning("bomlens_license_names_not_restored", problem=type(exc).__name__)
        return sbom
    if not restorer.restored:
        return sbom
    log.info("bomlens_license_names_restored", components=restorer.restored)
    return document


__all__ = ["restore_listed_names"]
