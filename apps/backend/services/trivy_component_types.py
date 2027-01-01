# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""CycloneDX component types Trivy cannot read, for the copy it matches.

Measured on Trivy 0.72.0 with every value of the CycloneDX 1.6 ``type`` enum:

* ``metadata.component.type`` outside :data:`TRIVY_COMPONENT_TYPES` (a missing
  or unknown value included) fails the whole run with ``unsupported type``. A
  firmware image SBOM has exactly such a root.
* The same value on an entry of ``components`` does not fail the run: the
  component is left out of the matching without a word.

Both are answered by naming a type Trivy reads. Only Trivy's copy is edited
(``tasks/_trivy_input.py``): the uploaded or generated document, which backs
the inventory, the conformance verdict and the signature, is never touched.
SPDX documents need nothing, every ``primaryPackagePurpose`` is read.

Trivy looks a package up by the component's ``group`` and ``name``, not by its
purl. A component that a source match found has the name its match service gave,
so :func:`name_matched_libraries` names it as its purl does.

Nesting is a separate matter, handled by :mod:`services.trivy_component_tree`.
"""

from __future__ import annotations

from typing import Any, Final
from urllib.parse import unquote

from integrations.bomlens.scan_target import engine_scan_targets
from services import sbom_component_walk

#: ``operating-system`` is read (it selects the distro advisory database) and
#: so is never replaced.
TRIVY_COMPONENT_TYPES: Final[frozenset[str]] = frozenset(
    {
        "application",
        "container",
        "file",
        "framework",
        "library",
        "operating-system",
        "platform",
    }
)

_MATCHED: Final = {"name": "bomlens:identifiedBy", "value": "scanoss"}
_ROOT_REPLACEMENT: Final = "application"
_COMPONENT_REPLACEMENT: Final = "library"


def replace_unreadable_types(doc: dict[str, Any]) -> int:
    """Edit ``doc`` (CycloneDX) in place; return how many types were replaced.

    A component without a purl has nothing to match and keeps its type. So
    does the engine's marked scan target, which ``_bomlens_trivy_copy``
    recognises by type and takes out.
    """
    replaced = 0
    metadata = doc.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    if isinstance(root, dict) and not _readable(root.get("type")):
        root["type"] = _ROOT_REPLACEMENT
        replaced += 1
    components = doc.get("components")
    if not isinstance(components, list):
        return replaced
    # Only a mark where the engine puts it counts: the property alone is
    # something any document can carry.
    targets = {id(c) for c in engine_scan_targets(doc, components)}
    for component in sbom_component_walk.iter_components(components):
        if (
            component.get("purl")
            and not _readable(component.get("type"))
            and id(component) not in targets
        ):
            component["type"] = _COMPONENT_REPLACEMENT
            replaced += 1
    return replaced


def name_matched_libraries(doc: dict[str, Any]) -> int:
    """Edit ``doc`` (CycloneDX) in place; return how many components were renamed.

    Only a purl with a version is matched, and a source match gives one only to a
    library whose version a person decided on."""
    renamed = 0
    for component in sbom_component_walk.iter_components(doc.get("components")):
        purl = component.get("purl")
        properties = component.get("properties")
        if (
            not isinstance(purl, str)
            or not isinstance(properties, list)
            or _MATCHED not in properties
        ):
            continue
        head = purl.split("?", 1)[0].split("#", 1)[0]
        path, slash, last = head.partition("/")[2].rpartition("/")
        name, versioned, _ = last.partition("@")
        if not versioned or not name:
            continue
        group = unquote(path) if slash else None
        if component.get("name") == unquote(name) and component.get("group") == group:
            continue
        component["name"] = unquote(name)
        component.pop("group", None)
        if group is not None:
            component["group"] = group
        renamed += 1
    return renamed


def _readable(value: Any) -> bool:
    return isinstance(value, str) and value in TRIVY_COMPONENT_TYPES
