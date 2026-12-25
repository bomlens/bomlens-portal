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

Trivy also does not match components nested inside another component. That is
not a matter of their type and is not changed here.
"""

from __future__ import annotations

from typing import Any, Final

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


def _readable(value: Any) -> bool:
    return isinstance(value, str) and value in TRIVY_COMPONENT_TYPES
