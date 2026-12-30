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
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, NamedTuple

import structlog

from services.sbom_component_walk import iter_components

log = structlog.get_logger("integrations.bomlens.stage1_names")

_FILE_SUFFIX: Final = "_bom.json"
MAX_BYTES: Final = 32 * 1024 * 1024
#: Objects and lists, counted before the file is parsed: what parsing it costs.
MAX_VALUES: Final = 1_000_000
MAX_COMPONENTS: Final = 50_000
_MAX_FILES: Final = 10_000
#: All names that are kept.
MAX_KEPT_CHARS: Final = 4 * 1024 * 1024
#: Longer than any list a name is read as (``services.license_normalize``).
MAX_NAME_CHARS: Final = 4096
_MAX_ENTRIES: Final = 64
_MAX_KEY_CHARS: Final = 2048

#: What stage 2 writes on a component that the project's own declaration gave.
_DECLARED: Final = {"name": "bomlens:declared", "value": "true"}


class ComponentNames(NamedTuple):
    #: The name of each license entry, ``None`` for one with an id or an expression.
    names: tuple[str | None, ...]
    #: The component had the mark of a declared one before stage 2 can have set it.
    marked: bool = False


#: By package URL and version.
LicenseEntryNames = dict[tuple[str, str], ComponentNames]


class _Unusable(Exception):
    """Why no name is read: ``missing``, ``too_large`` or ``invalid``."""


def component_key(component: dict[str, Any]) -> tuple[str, str] | None:
    purl, version = component.get("purl"), component.get("version")
    if not isinstance(purl, str) or not purl or len(purl) > _MAX_KEY_CHARS:
        return None
    version = version if isinstance(version, str) else ""
    return (purl, version) if len(version) <= _MAX_KEY_CHARS else None


def is_marked_declared(component: Mapping[str, Any]) -> bool:
    properties = component.get("properties")
    return isinstance(properties, list) and _DECLARED in properties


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


def _sbom_path(output_dir: Path) -> Path:
    found: list[Path] = []
    with os.scandir(output_dir) as files:
        for number, file in enumerate(files):
            if number >= _MAX_FILES:
                raise _Unusable("too_large")
            if file.name.endswith(_FILE_SUFFIX):
                found.append(Path(file.path))
    if len(found) != 1:
        raise _Unusable("invalid" if found else "missing")
    return found[0]


def _read(path: Path) -> Any:
    # The folder was written by the engine: no link is followed, and no pipe
    # that nothing writes to is waited for.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _Unusable("invalid")
        data = file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES or data.count(b"{") + data.count(b"[") > MAX_VALUES:
        raise _Unusable("too_large")
    return json.loads(data)


def read_names(output_dir: Path) -> LicenseEntryNames:
    """The names in the one SBOM of ``output_dir``; none when it cannot be read."""
    try:
        return _names_of(_read(_sbom_path(output_dir)))
    except FileNotFoundError:
        reason = "missing"
    except _Unusable as exc:
        reason = str(exc)
    except (OSError, ValueError, RecursionError):
        reason = "invalid"
    # A stage 1 that made no SBOM is no fault: stage 2 then has none to rewrite.
    tell = log.info if reason == "missing" else log.warning
    tell("bomlens_stage1_names_not_read", reason=reason)
    return {}


def _names_of(document: Any) -> LicenseEntryNames:
    components = iter_components(document.get("components") if isinstance(document, dict) else None)
    if len(components) > MAX_COMPONENTS:
        raise _Unusable("too_large")
    kept = 0
    found: dict[tuple[str, str], tuple[str | None, ...]] = {}
    unclear: set[tuple[str, str]] = set()
    marked: set[tuple[str, str]] = set()
    for component in components:
        key = component_key(component)
        if key is None:
            continue
        if is_marked_declared(component):
            marked.add(key)
        names = _entry_names(component)
        kept += sum(len(name) for name in names if name)
        if kept > MAX_KEPT_CHARS:
            raise _Unusable("too_large")
        if found.setdefault(key, names) != names:
            unclear.add(key)
    return {
        key: ComponentNames(names, key in marked)
        for key, names in found.items()
        if key not in unclear and any(names)
    }


__all__ = [
    "MAX_KEPT_CHARS",
    "LicenseEntryNames",
    "component_key",
    "is_marked_declared",
    "read_names",
]
