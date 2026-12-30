# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The free-text license names in the SBOM of stage 1.

Stage 2 rewrites that SBOM, and can put one SPDX id in the place of a name that
lists several licenses. The names are read right before stage 2 starts, when the
container of stage 1 is gone.

They only add to what the scan has: a file that is not there, or cannot be read,
leaves the result as the engine wrote it. The file was made from the scanned
source, so its size and what is kept of it are bounded.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any, Final

import structlog

from services.sbom_component_walk import iter_components

log = structlog.get_logger("integrations.bomlens.stage1_names")

_FILE_SUFFIX: Final = "_bom.json"
MAX_BYTES: Final = 128 * 1024 * 1024
MAX_COMPONENTS: Final = 50_000
#: Longer than any list a name is read as (``services.license_normalize``).
MAX_NAME_CHARS: Final = 4096
_MAX_ENTRIES: Final = 64
_MAX_KEY_CHARS: Final = 2048

#: By package URL and version: the name of each license entry, ``None`` for an
#: entry that has an id or an expression.
LicenseEntryNames = dict[tuple[str, str], tuple[str | None, ...]]


def component_key(component: dict[str, Any]) -> tuple[str, str] | None:
    purl, version = component.get("purl"), component.get("version")
    if not isinstance(purl, str) or not purl or len(purl) > _MAX_KEY_CHARS:
        return None
    version = version if isinstance(version, str) else ""
    return (purl, version) if len(version) <= _MAX_KEY_CHARS else None


def _entry_names(component: dict[str, Any]) -> tuple[str | None, ...]:
    entries = component.get("licenses")
    if not isinstance(entries, list) or len(entries) > _MAX_ENTRIES:
        return ()
    names: list[str | None] = []
    for entry in entries:
        held = entry.get("license") if isinstance(entry, dict) else None
        name = held.get("name") if isinstance(held, dict) and not held.get("id") else None
        fits = isinstance(name, str) and len(name) <= MAX_NAME_CHARS
        names.append(name if fits else None)
    return tuple(names)


def _read(path: Path) -> Any:
    # The folder was written by the engine: no link is followed, and no pipe
    # that nothing writes to is waited for.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a file")
        data = file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("too large")
    return json.loads(data)


def read_names(output_dir: Path) -> LicenseEntryNames:
    """The names in the one SBOM of ``output_dir``; none when it cannot be read."""
    try:
        paths = [path for path in output_dir.iterdir() if path.name.endswith(_FILE_SUFFIX)]
        if len(paths) != 1:
            raise ValueError(f"{len(paths)} SBOMs")
        document = _read(paths[0])
        components = iter_components(
            document.get("components") if isinstance(document, dict) else None
        )
        if len(components) > MAX_COMPONENTS:
            raise ValueError("too many components")
    except (OSError, ValueError, RecursionError) as exc:
        log.warning("bomlens_stage1_names_unreadable", problem=type(exc).__name__)
        return {}
    found: LicenseEntryNames = {}
    unclear: set[tuple[str, str]] = set()
    for component in components:
        key = component_key(component)
        if key is None:
            continue
        names = _entry_names(component)
        if found.setdefault(key, names) != names:
            unclear.add(key)
    return {
        key: names for key, names in found.items() if key not in unclear and any(names)
    }


__all__ = ["LicenseEntryNames", "component_key", "read_names"]
