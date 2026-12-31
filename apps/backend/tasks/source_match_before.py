# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``portal-before.json``: what Portal made of a source match before any decision.

The engine files of a review are not enough to work a scan's libraries out again:
Portal first restores licence names of stage 1, reads the declared packages with
the licences it stores for them, and finds libraries the SBOM lost. This file
keeps that beside them, so a preview starts from what the scan stored.

``candidates`` is what each library was recognised by, file by file, before
libraries of one package URL were joined.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any, Final

from integrations.bomlens.contract import MAX_OUTPUT_BYTES
from integrations.bomlens.stage1_names import ComponentNames, LicenseEntryNames
from services import sbom_component_walk
from services.sbom_conformance import sanitize_jsonb_text
from services.source_match import SameAddress
from services.source_match_files import PORTAL_BEFORE_NAME, PORTAL_BEFORE_ROLE, PortalFile
from tasks.scan_source import _extract_spdx_ids
from tasks.source_match_result import MatchedLibraries, MatchedLibrary

SCHEMA: Final = 1


@dataclass(frozen=True)
class Before:
    stage1_names: LicenseEntryNames
    declared: tuple[dict[str, Any], ...]
    #: What the engine compared the match with.
    names: tuple[Any, ...]
    libraries: tuple[MatchedLibrary, ...]
    candidates: tuple[dict[str, Any], ...]


def _declared(sbom: dict[str, Any]) -> list[dict[str, Any]]:
    components = sbom.get("components")
    found = []
    for component in sbom_component_walk.iter_components(
        components if isinstance(components, list) else []
    ):
        name, purl, version = (component.get(key) for key in ("name", "purl", "version"))
        if not isinstance(name, str) or not name:
            continue
        found.append(
            {
                "name": sanitize_jsonb_text(name),
                "purl": sanitize_jsonb_text(purl) if isinstance(purl, str) else None,
                "version": sanitize_jsonb_text(version) if isinstance(version, str) else None,
                "licenses": sorted({spdx_id for spdx_id, _ in _extract_spdx_ids(component)}),
            }
        )
    return found


def _candidates(queue: dict[str, Any] | None) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for item in (queue or {}).get("items", ()):
        files = item.get("files") if isinstance(item, dict) else None
        for file in files if isinstance(files, list) else ():
            if not isinstance(file, dict):
                continue
            key = file.get("name_key")
            entry = found.setdefault(
                str(key), {"name_key": key, "name": file.get("component"), "files": []}
            )
            entry["files"].append(
                {
                    name: file.get(name)
                    for name in ("path", "lines", "rkey", "akey", "purl", "version", "licenses")
                }
            )
    return [found[key] for key in sorted(found)]


def portal_before(
    *,
    stage1_names: LicenseEntryNames,
    declared: dict[str, Any],
    names: Iterable[Any],
    matched: MatchedLibraries,
) -> PortalFile | None:
    """The file, or ``None`` when it is larger than an engine output may be."""
    document = {
        "schema": SCHEMA,
        "stage1_names": [
            [purl, version, list(entry.names), entry.marked]
            for (purl, version), entry in stage1_names.items()
        ],
        "declared": _declared(declared),
        "names": list(names),
        "libraries": [asdict(library) for library in matched.libraries],
        "candidates": _candidates(matched.queue),
    }
    # Escaped, so a lone surrogate in a name does not stop it.
    data = json.dumps(document, separators=(",", ":")).encode("ascii")
    if len(data) > MAX_OUTPUT_BYTES:
        return None
    return PortalFile(role=PORTAL_BEFORE_ROLE, name=PORTAL_BEFORE_NAME, data=data)


def _library(entry: dict[str, Any]) -> MatchedLibrary:
    also = tuple(
        SameAddress(**{**other, "licenses": tuple(other["licenses"])}) for other in entry["also"]
    )
    lists = ("licenses", "declared_licenses", "declared_unread")
    return MatchedLibrary(**{**entry, **{name: tuple(entry[name]) for name in lists}, "also": also})


def read_before(data: bytes) -> Before:
    """What :func:`portal_before` wrote. The caller has checked the digest, so a
    file that does not fit is a defect and raises."""
    document = json.loads(data)
    if document["schema"] != SCHEMA:
        raise ValueError("portal-before.json has another schema")
    return Before(
        stage1_names={
            (purl, version): ComponentNames(tuple(names), marked)
            for purl, version, names, marked in document["stage1_names"]
        },
        declared=tuple(document["declared"]),
        names=tuple(document["names"]),
        libraries=tuple(map(_library, document["libraries"])),
        candidates=tuple(document["candidates"]),
    )


__all__ = ["SCHEMA", "Before", "portal_before", "read_before"]
